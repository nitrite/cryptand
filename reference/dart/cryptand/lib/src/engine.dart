/// An LSM engine over the segments of `spec/04-segments.md`: a memtable, an
/// L0, range-partitioned tiered levels, a levelled last level, the manifest as
/// a copy-on-write tree, and the two-tier value log.
///
/// **Scope, stated plainly.** Phase 2 built the smallest engine that could
/// measure prediction P8 — an aged scan over separated values — and had one
/// L0 and one last level. Phase 3 adds §3's level policy and §3.2's manifest,
/// which is what prediction P10 (the bounded read tail) is a claim about. It
/// still does **not** implement range deletes, TTL, transactions, or
/// concurrency: Dart has no threads, so `spec/10-transactions.md` §2 cannot be
/// measured here at all, and `REPORT.md` says so rather than pretending.
library;

import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'bytes.dart';
import 'changefeed.dart';
import 'container.dart';
import 'checkpoint.dart';
import 'cke.dart';
import 'cow.dart';
import 'crc32c.dart';
import 'errors.dart';
import 'filter.dart' show cfh64;
import 'manifest.dart';
import 'multiproc.dart';
import 'profile.dart';
import 'security.dart';
import 'segment.dart';
import 'txn.dart';
import 'value.dart';
import 'vlog.dart';

part 'maint.dart';

/// One compaction in progress, `spec/04-segments.md` §5.2.
///
/// A compaction job is **decomposable into steps of at most
/// `compaction_step_bytes`, between which it can yield**. That is a normative
/// MUST and it is what `spec/12-profiles.md` §4's foreground stall budget rests
/// on: on a runtime with no threads to move compaction to, the only way not to
/// block the caller for 22 ms is to do 256 KiB of the work and come back.
///
/// The reason it is cheap to hold this state is §5.2's own: "Because segments
/// are built bottom-up from a sorted stream, the partially built output is just
/// a prefix — abandoning it costs the work done and nothing else, and no reader
/// can see it." Nothing here is published until [Engine.finishCompaction], so a
/// job may be dropped at any point without touching a live structure.
final class CompactionJob {
  CompactionJob({
    required this.inputs,
    required this.target,
    required this.levelled,
    required this.group,
    required this.sources,
    required this.out,
    required this.retained,
    required this.published,
    required this.nowMs,
    required this.recluster,
  });

  final List<SegmentRef> inputs;
  final int target;
  final bool levelled;
  final int group;
  final List<RunCursor> sources;
  /// F-236: dead value-log bytes and records per segment, applied at finish.
  /// One pointer per record held a whole last-level job's worth (40M+ at P2).
  final DeadTally dead = DeadTally();

  /// BLOB pointers of dropped entries; their extents are freed at finish.
  final List<Uint8List> deadBlobs = [];
  /// Placed as each one fills, so a job holds one output in memory, not all.
  final List<SegmentRef> outputs = [];

  SegmentBuilder out;
  Uint8List? lastUserKey;
  int newestSeq = 0;
  int pinned = 0;

  final int retained;
  final int published;
  final int nowMs;
  final bool recluster;

  /// Logical bytes merged, which is what the step budget is measured in.
  int bytesMerged = 0;
  int steps = 0;
  bool exhausted = false;

  /// The input segment ids, so a job can be abandoned when the manifest moves
  /// underneath it (§5: "A job whose input segments were removed by another
  /// job in the meantime MUST abort and be rescheduled").
  Set<int> get inputIds => {for (final r in inputs) r.segmentId};
}

/// Disjoint input segments merged as one source, read one at a time, so a
/// compaction holds a resident segment per run rather than the whole level
/// (10^7 build peaked at 2.3 GB RSS merging the last level).
final class RunCursor {
  RunCursor(this._engine, this._refs) {
    _open();
  }

  final Engine _engine;
  final List<SegmentRef> _refs;
  var _i = 0;
  SegmentCursor? _c;

  void _open() {
    _c = null;
    while (_i < _refs.length) {
      final c = _engine.segmentStream(_refs[_i++]).cursor()..seekFirst();
      if (c.isValid) {
        _c = c;
        return;
      }
    }
  }

  bool get isValid => _c != null;
  Uint8List key() => _c!.key();
  SegRecord record() => _c!.record();
  void next() {
    if (!_c!.next()) _open();
  }

  /// Interval partitioning: segments sorted by `min_key`, each appended to
  /// the first run it follows strictly. Overlapping segments get their own.
  static List<RunCursor> of(Engine e, List<SegmentRef> refs) {
    final sorted = [...refs]..sort((a, b) => compareKeys(a.minKey, b.minKey));
    final runs = <List<SegmentRef>>[];
    for (final r in sorted) {
      final run = runs
          .where((run) => compareKeys(run.last.maxKey, r.minKey) < 0)
          .firstOrNull;
      run == null ? runs.add([r]) : run.add(r);
    }
    return [for (final run in runs) RunCursor(e, run)];
  }
}

/// One buffered write, before it reaches a segment.
final class _Pending {
  _Pending(this.internalKey, this.valueKind, this.value, {this.expiryMs});
  final Uint8List internalKey;
  final int valueKind;
  final Uint8List value;

  /// `spec/04-segments.md` §9 — Unix milliseconds, UTC.
  final int? expiryMs;
}

/// How aggressively the engine keeps values near their keys.
///
/// Every one of these is a MUST in the spec. They are switchable here for one
/// reason: prediction P8 says an aged scan costs "≥ 6× with all three
/// disabled", and a claim about what happens when a mechanism is off can only
/// be measured by turning it off.
final class LocalityPolicy {
  const LocalityPolicy({
    this.clusteredPromotion = true,
    this.readahead = true,
  });

  /// `spec/04-segments.md` §6.3 — promote surviving hot values into the cold
  /// tier during last-level compaction, in key order.
  final bool clusteredPromotion;

  /// §8.1 — a cursor dereferencing values issues its reads in non-decreasing
  /// `(segment, offset)` order over a sliding window.
  final bool readahead;

  static const LocalityPolicy none =
      LocalityPolicy(clusteredPromotion: false, readahead: false);
}

/// The level policy of `spec/04-segments.md` §3.1 — lazy levelling with
/// range-partitioned tiers.
///
/// **Deliberately not in the file format.** §3.1: "A conforming reader MUST
/// NOT depend on the policy. It reads the manifest and resolves by `seq`."
/// These are superblock fields (`spec/01-container.md` §2, offsets 181, 182,
/// 217), advisory to a reader and binding only on the writer.
final class LevelPolicy {
  const LevelPolicy({
    this.l0Trigger = 4,
    this.tierWidth = 4,
    this.overlapBound = 2,
    this.levelCount = 4,
    this.fanout = 4,
  });

  /// L0 segments before compaction.
  final int l0Trigger;

  /// Segments per tiered level.
  final int tierWidth;

  /// Max segments at one tiered level covering any single key. Each group is
  /// one mutually disjoint run, so this is also the group count.
  final int overlapBound;

  /// L0 … L(levelCount-1); the last is levelled and disjoint.
  final int levelCount;

  /// F-189: size ratio between adjacent levels (superblock `fanout`).
  final int fanout;

  /// `desktop`, `spec/12-profiles.md` §1.
  static const LevelPolicy desktop = LevelPolicy();

  /// `mobile`: `overlap_bound = 1` makes tiered levels fully range-partitioned,
  /// so a lookup consults one segment per level (`spec/12-profiles.md` §4).
  static const LevelPolicy mobile =
      LevelPolicy(l0Trigger: 2, tierWidth: 2, overlapBound: 1, fanout: 4);

  /// **Plain tiering**, which is this policy with `overlap_bound = tier_width`
  /// and nothing else changed.
  ///
  /// That equality is the whole content of §3.1's addition: "Plain tiering lets
  /// all `tier_width` segments at a level overlap a key, so a point lookup's
  /// worst case grows with the tier width. Range partitioning splits each
  /// tiered level's segments into `overlap_bound` groups of mutually disjoint
  /// segments." A level holds `overlap_bound` disjoint runs of
  /// `tier_width / overlap_bound` segments each; setting the two equal gives
  /// `tier_width` runs of one whole-range segment, which is plain tiering.
  /// It is therefore the control for prediction P10, and it needs no switch in
  /// the engine — only a different policy.
  LevelPolicy get plainTiered => LevelPolicy(
        l0Trigger: l0Trigger,
        tierWidth: tierWidth,
        overlapBound: tierWidth,
        levelCount: levelCount,
        fanout: fanout,
      );

  /// The candidate bound of §4.1:
  /// `l0_trigger + overlap_bound × (level_count − 2) + 1`.
  int get candidateBound => l0Trigger + overlapBound * (levelCount - 2) + 1;
}

/// A store over the trees of one file.
final class Engine {
  Engine({
    this.pageSize = 8192, // Profile.desktop.pageSize, the default profile
    int? inlineMax,
    int valueCodec = Codec.lz4, // 12 §1: every profile
    this.memtableEntries,
    this.policy = const LocalityPolicy(),
    this.levels = LevelPolicy.desktop,
    this.spaceBudgetPct = 150,
    this.localityDebtPct = 20,
    this.filters = true,
    this.earlyExit = true,
    this.segmentTargetBytes,
    int? vlogSegmentBytes,
    int cachePages = 256,
    PageStore? store,
    int manifestRoot = 0,
    int freelistRoot = 0,
    int checkpointRoot = 0,
    int changefeedRoot = 0,
    List<int> rootNonces = const [0, 0, 0, 0, 0, 0, 0],
  })  : inlineMax = inlineMax ?? 64, // 04 §6.5, every profile
        store = store ?? PageStore(pageSize: pageSize) {
    vlog = ValueLog(
      pageSize: pageSize,
      // 12 §1: the default profile's (desktop, 64 MiB), F-256.
      segmentBytes: vlogSegmentBytes ?? Profile.desktop.vlogSegmentBytes,
      cachePages: cachePages,
      store: this.store,
    );
    vlog
      ..nextSeq = (() => _nextSeq)
      ..valueCodec = valueCodec;

    manifest =
        Manifest(this.store, root: manifestRoot, rootNonce: rootNonces[3]);
    freelist = CowTree(this.store,
        treeId: TreeId.freeSpace, root: freelistRoot, rootNonce: rootNonces[1]);
    checkpoints = CheckpointStore(this.store,
        root: checkpointRoot, rootNonce: rootNonces[5]);
    changeFeed =
        ChangeFeed(this.store, root: changefeedRoot, rootNonce: rootNonces[6]);
    // 04 §6.8: an empty segment freed directly is carried by a synced
    // superblock, so its extent is reusable at once (barriers only, no step D).
    vlog.freeExtent = (start, pages) => this.store
      ..freeExtent(start, pages)
      ..syncNext = true;
    _refreshRetention();
  }

  /// Adopts the counters a file carries (`spec/01-container.md` §2).
  ///
  /// Ids are "never reused" (`spec/00-conventions.md` §7), and that has to
  /// survive a reopen for the same reason it has to survive a crash — so the
  /// counters are restored, never recomputed from what happens to be present.
  void restoreCounters({
    required int nextSeq,
    required int nextSegmentId,
    required int visibleSeq,
    required int commitId,
  }) {
    _nextSeq = nextSeq;
    _nextSegmentId = nextSegmentId;
    this.visibleSeq = visibleSeq;
    _flushedSeq = visibleSeq;
    this.commitId = commitId;
    _refreshRetention();
  }

  int get nextSeq => _nextSeq;
  int get nextSegmentId => _nextSegmentId;

  final int pageSize;

  /// `spec/00-conventions.md` §8: MUST be ≤ page_size / 4.
  final int inlineMax;
  /// Test knob only (default off): flush by entry count, as 1.x did. CFF 2.0
  /// flushes by 10 §6.1 memtable bytes; a trace never sets this.
  final int? memtableEntries;

  /// §3.1 (F-161): compaction outputs are capped at this many bytes; null
  /// takes the profile's `segment_target_bytes`.
  int? segmentTargetBytes;

  final LocalityPolicy policy;
  /// F-233: `levelCount` grows with the data (levels by size).
  LevelPolicy levels;

  /// Whether segments carry a §2.4 filter. Off is the second control for
  /// prediction P10, and it is also what `filter_page = 0` means on disk.
  final bool filters;

  /// Whether a lookup stops at the first candidate that holds the key.
  ///
  /// §4 permits this "only when it can prove no unexamined candidate can hold
  /// a newer version of *this* key — the standard proof is level discipline:
  /// L0 newest-flush-first, then strictly increasing level." That proof holds
  /// for this level policy, and [candidatesFor] emits candidates in exactly
  /// that order. Off, every candidate is examined and the winner is chosen by
  /// its own seq, which is what §4 requires absent the proof.
  ///
  /// It is a switch because prediction P10's arithmetic silently assumes the
  /// early exit — it counts false positives and nothing else — and the two
  /// paths measure very different numbers under an update-heavy load.
  final bool earlyExit;

  /// `vlog_space_target_pct` (`spec/01-container.md` §2). Crossing it is what
  /// triggers a cold-tier collection, which is also what restores clustering
  /// across compactions.
  final int spaceBudgetPct;

  /// `locality_debt_pct` (`spec/01-container.md` §2, `spec/04-segments.md`
  /// §6.9). The ceiling on the fraction of live value bytes in surplus runs.
  final int localityDebtPct;

  /// Wall clock used for §9's expiry when a caller supplies none.
  ///
  /// §9: "expiry uses wall-clock time and is therefore subject to clock
  /// changes... an implementation MUST treat a backwards clock jump as
  /// resurrecting entries rather than as corruption." Making the clock an
  /// injectable field is what lets that rule be tested rather than asserted.
  // F-208: tests set a fixed clock; unset (the default) reads the wall clock.
  int? _clockMs;
  int get nowMs => _clockMs ?? DateTime.now().millisecondsSinceEpoch;
  set nowMs(int v) => _clockMs = v;

  late final ValueLog vlog;

  /// `database_uuid` (`spec/01-container.md` §2).
  ///
  /// Load-bearing beyond identity: `spec/14-security.md` §3.4 derives every
  /// subkey with it as the HKDF salt, so two files sharing a uuid share a
  /// content key — which is why `13-operations.md` §2.1 forbids a backup from
  /// copying it, with one stated exception.
  Uint8List databaseUuid = Uint8List(16);

  /// `writer_id` (`spec/01-container.md` §2) — accumulated into the `writers`
  /// list of `05-catalog.md` §7.
  String writerId = 'cryptand-dart';

  /// Every distinct writer that has modified this file (`05-catalog.md` §7).
  /// "A genuinely useful field the moment a file is being handed between SDKs,
  /// and the first thing to look at when a file misbehaves."
  final List<String> writers = ['cryptand-dart'];

  /// The file's page space. The manifest lives in it; segment extents do not,
  /// which `REPORT.md` §5 states as a limit of this implementation.
  final PageStore store;

  /// Tree 6.
  late final Manifest manifest;

  /// Tree 1, `spec/01-container.md` §6. Held across saves rather than rebuilt,
  /// so the pages of the previous free tree are freed rather than orphaned.
  late final CowTree freelist;

  /// Trees in this page space that the engine does not hold itself: the
  /// catalog, tree 3 and the attributes, which [Database] registers, and tree
  /// 7 as the file last named it, which `DatabaseFile` does. Section 9 step 7
  /// has to walk them as well; without them every page they own was reported
  /// as a leak, on files the Rust and Java verifiers call clean.
  final Map<String, CowTree> outerTrees = {};

  /// Tree 8, `spec/13-operations.md` §1.
  late final CheckpointStore checkpoints;

  /// Tree 9, `spec/13-operations.md` §7. Off by default: it costs a write per
  /// mutation and most databases do not sync.
  late final ChangeFeed changeFeed;

  /// Trees whose mutations are appended to the feed —
  /// `params.change_feed = true` (`05-catalog.md` §3.1).
  final Set<int> changeFeedTrees = {};

  // -------------------------------------------------------------------------
  // Sequencing and visibility — `spec/10-transactions.md` §1, §2
  // -------------------------------------------------------------------------

  /// The greatest seq that is committed and durable, §1. A new reader takes
  /// `S.seq = visible_seq`.
  int visibleSeq = 0;

  int commitId = 1;

  /// Live snapshots, §8. They pin space, versions **and value-log segments**,
  /// and the amount "is not obvious from the outside", which is why §8 requires
  /// the watermarks and the age to be exposed.
  final Set<Snapshot> _liveSnapshots = {};

  /// Keys written by committed batches, with the seq that wrote them.
  ///
  /// This is what §3's conflict detection compares against. It is pruned at
  /// [minRetainedSeq] — no live snapshot can be older, so an entry below it can
  /// never conflict with a transaction that is still open — which is what keeps
  /// it bounded by the oldest live reader rather than by history.
  final Map<String, int> _writtenAt = {};

  /// Transactions that have begun and not yet committed or aborted.
  ///
  /// [_writtenAt] exists for one caller — `10-transactions.md` §3's conflict
  /// detection, which asks whether a key was written after a transaction's
  /// snapshot. A write made while no transaction is open cannot conflict with
  /// one that begins later, because that transaction's snapshot is taken after
  /// the write and the conflict test is `seq > snapshot.seq`. So the map only
  /// has to be maintained while a transaction is live.
  ///
  /// Recording it unconditionally was not a small cost: the key is
  /// [Transaction.keyOf], which builds a **hex string** — a `StringBuffer`, a
  /// `toRadixString(16)` and a `padLeft` per byte of the key — on every single
  /// write. Measured on the cross-language CRUD matrix, that was most of a
  /// 3.5 µs `put` against a 0.6 µs one.
  int _liveTransactions = 0;

  /// §9. Events are appended after durability, never before.
  final List<StoreEvent> events = [];

  /// §7. What this implementation actually performs, not what was asked for.
  ///
  /// In-memory extents with no file under them cannot survive a process crash,
  /// so the honest report is `none`. §7's rule is that an implementation
  /// records what it did; claiming a mode it did not reach is the silent
  /// failure the chapter exists to prevent.
  Durability durabilityAchieved = Durability.none;

  /// 01 §1 (CFF 2.0): S, the last synced superblock, and the slot (0 = A,
  /// 1 = B) holding it. Every commit writes the other slot. Set by
  /// `DatabaseFile` on a writable file.
  int syncedSlot = 1;

  /// S's page_count: 01 §6 never cuts the file below it.
  int syncedPageCount = 0;

  /// The greatest commit_id either slot held at open (10 §2 F's jump base).
  int slotCeiling = 0;

  /// 04 §2.4 / 12 §1: filter bits per key above the last level and at it,
  /// from the profile or the superblock (F-271).
  int filterBitsUpper = 16, filterBitsLast = 10;

  /// Synced superblocks this session wrote (tool/p2.dart reports it).
  int syncedSuperblocks = 0;

  /// 04 §8.1's minimum readahead window and 01 §2's advisory memtable_shards,
  /// from the profile or the superblock (F-271).
  int readaheadWindow = 256, memtableShards = 8;

  /// 10 §10 step 4: after the final synced superblock, if the other slot names
  /// more pages, the same superblock with the next commit_id goes there too
  /// and the file is cut to page_count. Set by `DatabaseFile`.
  void Function()? releaseTail;

  /// 10 §2 F: this session has not yet published its first unsynced
  /// superblock, before which a synced one jumps commit_id by 2^32.
  bool needJump = true;

  /// [bytesWrittenTo] the file when S was published (10 §7 `sync_window`).
  int writtenAtSync = 0;

  /// 10 §7: an os/none commit is upgraded to a synced superblock once this
  /// many bytes (superblocks excluded) were written since S.
  bool get syncWindowDue => _syncWindowDue;
  bool get _syncWindowDue {
    final f = store.file;
    return f != null && bytesWrittenTo(f) - writtenAtSync >= vlog.segmentBytes;
  }

  /// M5 step 5: set by `DatabaseFile` on a writable file. [commit] calls it
  /// after the barriers to write the trees and the superblock (Rust
  /// `Engine::commit` step G). `null` in memory and read-only.
  void Function(Durability)? publisher;

  /// Closes the store's handle in place of `closeSync`, set by `DatabaseFile`
  /// so the writer lock is released (or kept) correctly.
  void Function()? onClose;

  bool _closed = false;

  /// M5: resident segments by `segment_id`, a cache over the store. Every
  /// segment is placed in the store when published ([place]), so an evicted
  /// one is read back through its manifest entry ([segment]). Insertion order
  /// is recency: [segment] re-inserts on a hit.
  final Map<int, Segment> extents = {};

  int cacheHits = 0, cacheMisses = 0, cacheEvictions = 0;

  /// F-245: filter layouts of evicted segments, by `segment_id`, so a miss
  /// does not re-read every filter page to probe one block. A few ints per
  /// segment; dropped when the segment leaves the manifest.
  /// ponytail: unbounded by count, one entry per live segment.
  final Map<int, FilterLayout> _filterLayouts = {};

  /// Overrides the profile's page cache budget; for tests.
  int? pageCacheBytes;

  /// Key-page reads of segments evicted since the last [resetCounters], so
  /// [_collectKeyReads] does not lose them with the segment.
  int _evictedPageReads = 0;

  /// The segment [r] names: resident, or read from its extent and admitted.
  Segment segment(SegmentRef r) {
    final hit = extents.remove(r.segmentId);
    if (hit != null) {
      cacheHits++;
      extents[r.segmentId] = hit;
      // F-151: a lazy segment grows after it is admitted.
      _evict(hit);
      return hit;
    }
    cacheMisses++;
    final p = store.segmentPages(r.startPage, r.pages, r.nonce);
    final seg = _named(r, Segment.lazy(p.head, p.page, r.pages, pageSize))
      ..filterLayout = _filterLayouts.remove(r.segmentId);
    _admit(seg);
    return seg;
  }

  /// F-158: [r] read front to back outside the cache, holding no page the
  /// cursor has left: compaction inputs, as Rust's `SegmentStream`.
  /// Never the cached copy: filling every page into it pinned the extent.
  Segment segmentStream(SegmentRef r) {
    final p = store.segmentPages(r.startPage, r.pages, r.nonce);
    return _named(r, Segment.lazy(p.head, p.page, r.pages, pageSize, retain: false))
      ..cacheEnabled = false;
  }

  /// F-220: the extent at [r]'s start page is the segment the manifest names,
  /// not another one moved into pages reused under a reader.
  Segment _named(SegmentRef r, Segment seg) {
    if (seg.header.segmentId != r.segmentId) {
      throw CorruptionException(
          'page ${r.startPage} holds segment ${seg.header.segmentId}, the '
          'manifest names ${r.segmentId}',
          pageId: r.startPage);
    }
    return seg;
  }

  /// `spec/12-profiles.md` §1's page cache budget, as Rust `Engine::admit`:
  /// evict least recently used until under budget, never [seg] itself.
  /// ponytail: whole segments, not pages (REPORT M5.1 item 2).
  void _admit(Segment seg) {
    final id = seg.header.segmentId;
    extents.remove(id);
    extents[id] = seg;
    _evict(seg);
  }

  /// ponytail: sums every cached segment per fetch; a running total if the
  /// cache ever holds thousands.
  void _evict(Segment seg) {
    var resident = 0;
    for (final s in extents.values) {
      resident += s.residentBytes;
    }
    final budget = pageCacheBytes ?? profile.pageCacheBytes;
    while (resident > budget && extents.length > 1) {
      final victim = extents.keys.first;
      if (identical(extents[victim], seg)) break;
      final v = extents.remove(victim)!;
      if (v.filterLayout case final l?) _filterLayouts[victim] = l;
      resident -= v.residentBytes;
      _evictedPageReads += v.pageReads;
      cacheEvictions++;
    }
  }

  /// Writes [seg]'s extent into the store and returns its placed entry.
  /// F-158: a compaction output is not admitted ([admit] false), as Rust
  /// `rotate_output`: a whole output extent evicted the cache and stayed.
  SegmentRef place(Segment seg,
      {required int level, required int group, bool admit = true}) {
    final start = store.allocExtent(seg.pageCount);
    store.writeExtent(start, seg.extent);
    if (admit) _admit(seg);
    return SegmentRef.of(seg, level: level, group: group)
        .placedAt(start, store.writtenNonce);
  }

  /// Segments a checksum failure has taken out of service, and the key range
  /// each one covered — `spec/13-operations.md` §4.
  ///
  /// "A single damaged page MUST NOT make the whole database unreadable." The
  /// alternative, which every engine Nitrite uses today exhibits, is that one
  /// bad block turns a phone user's entire journal into an error message.
  final Map<int, SegmentRef> quarantined = {};

  /// §4 step 5: trees whose data is now incomplete, so a planner must not
  /// silently substitute an index scan that would return partial results.
  Set<int> get affectedTrees =>
      {for (final r in quarantined.values) ...r.trees};

  /// Takes a segment out of service after a checksum failure, §4 steps 1–2.
  ///
  /// Returns the manifest entry, whose `min_key`/`max_key` are the affected
  /// key range the chapter requires be *reported* — the range is knowable
  /// without touching the damaged extent at all, which is what makes
  /// containment cheap.
  SegmentRef quarantine(int segmentId) {
    final existing = quarantined[segmentId];
    if (existing != null) return existing;
    for (var l = 0; l <= lastLevel; l++) {
      for (final r in refsAt(l)) {
        if (r.segmentId == segmentId) {
          quarantined[segmentId] = r;
          return r;
        }
      }
    }
    throw InvalidArgumentException('no segment $segmentId in the manifest');
  }

  /// Verifies every live segment's page checksums, quarantining what fails.
  ///
  /// `spec/01-container.md` §9 step 2, with §4's containment applied rather
  /// than an exception thrown: verification **reports**.
  List<SegmentRef> verify() {
    final bad = <SegmentRef>[];
    for (var l = 0; l <= lastLevel; l++) {
      for (final r in refsAt(l)) {
        if (quarantined.containsKey(r.segmentId)) continue;
        try {
          segmentStream(r).verifyChecksums(); // F-158
        } on CorruptionException {
          bad.add(quarantine(r.segmentId));
        }
      }
    }
    return bad;
  }

  /// The memtable, ordered by internal key.
  ///
  /// This was a `Map<Uint8List, _Pending>`, and a plain `Map` keyed by
  /// `Uint8List` cannot be looked up at all: Dart gives `Uint8List` identity
  /// equality, so a key rebuilt from the same bytes is a *different* key. Every
  /// point read therefore walked the whole memtable comparing prefixes by hand
  /// — O(pending writes) per `get`, against `memtableEntries` of 4096 — and the
  /// scan path sorted a filtered copy of the keys on every call.
  ///
  /// The Rust implementation range-seeks an ordered map and breaks when the
  /// prefix stops matching; Java uses a `ConcurrentSkipListMap`. An ordered map
  /// here makes the lookup O(log n), makes `_memtable[k]` work by content, and
  /// makes the two sorts below redundant, because `keys` is already in
  /// `compareKeys` order.
  /// Range deletes resident in [_memtable].
  ///
  /// `_rangeDeleteSeq` runs on **every point read**, and its memtable half was
  /// a full iteration of every key in the memtable — `hasAnyRangeDeletes`
  /// walked the whole map to return `false`, which is the overwhelmingly common
  /// answer. Measured on the cross-language CRUD matrix, that was **479 ms of a
  /// 521 ms mixed-phase read cost**: 14 015 reads against a memtable averaging
  /// 1 137 entries, so reads ran 15x slower whenever writes were interleaved
  /// and full speed whenever they were not. A count at the one point every
  /// memtable write funnels through makes the scan skippable.
  ///
  /// The Rust implementation carries the same counter for the same reason. This
  /// one did not.
  int _memtableRangeDeletes = 0;

  final SplayTreeMap<Uint8List, _Pending> _memtable =
      SplayTreeMap<Uint8List, _Pending>(compareKeys);

  int _nextSeq = 1;
  int _nextSegmentId = 1;

  // 10 §6.1 (CFF 2.0): credit (not persisted), memtable bytes, the open
  // batch's logical bytes, and the running set of 10 §6.2.
  int _credit = 0;
  int _memBytes = 0;
  int _batchLogical = 0;
  final List<_Job> _running = [];
  bool _inMaint = false;

  /// Run after each non-maintenance commit (a conversion finishing once a
  /// snapshot releases its pinned old-mode segments, 14 §8.3).
  void Function()? afterCommit;

  /// 04 §6.7 `live_key_bytes` (superblock offset 200), exact.
  int liveKeyBytes = 0;
  Durability _maintDurability = Durability.sync;
  Durability get maintDurability => _maintDurability; // tests

  /// 14 §8.3: encrypt()/decrypt() finish the running jobs before the switch.
  void finishRunning() => _finishRunning();
  bool get jobsRunning => _running.isNotEmpty;

  /// Superblock `compaction_jobs` (04 §5.1).
  int compactionJobs = Profile.desktop.compactionJobs;

  /// Times a commit ran collection first at the hard space bound (10 §6).
  int spaceWaits = 0;

  /// Waits that finished a running collection job (its victim the only one).
  int spaceWaitsOnRunningJob = 0;

  /// 04 §6.7 / 13 §6, bytes: `used` (pages − free extents in tree 1, pinned
  /// free extents and unpublished outputs as in the spec), `space_bound`, the
  /// collection trigger's level (where backpressure starts), and
  /// pct × max(L, space_floor).
  (int used, int bound, int trigger, int base) get spaceState {
    var raw = 0;
    for (final x in vlog.segments.values) {
      raw += x.liveRaw;
    }
    final l = raw + liveKeyBytes;
    final floor = 4 * vlog.segmentBytes + 4 * _segTarget;
    final m = l > floor ? l : floor;
    final held = store.held.values.fold(0, (a, h) => a + h.$2);
    final used = (store.pageCount - store.freedPages - held) * pageSize;
    final base = spaceBudgetPct * m ~/ 100;
    return (used, base + 3 * vlog.segmentBytes,
        (spaceBudgetPct - 10) * m ~/ 100, base);
  }

  /// 16841d6: free extents a live snapshot keeps from reuse (retired
  /// value-log segments), not in `used`.
  int get pinnedFreeBytes =>
      vlog.retired.values.fold(0, (a, r) => a + r.$1.pageCount * pageSize);

  /// Tests: start a collection job in the maintenance loop on the best
  /// eligible victim and leave it running after one tiny step.
  bool startCollection() {
    sessionPublish();
    if (_running.isNotEmpty) return false;
    final v = _pickVictim(eligibleOnly: true, exclude: {
      for (final x in vlog.segments.values)
        if (x.liveBytes == 0) x.id
    });
    if (v == null) return false;
    _running.add(_GJob(this, v)..step(1));
    return true;
  }

  /// Peak of (used − pct × max(L, floor)) / vlog_segment_bytes at commits.
  double spacePeak = double.negativeInfinity;

  /// `maint_pace` from the superblock (01 §2); null takes the profile's.
  int? maintPace;

  /// The compaction in flight, if any. At most one, because this SDK is
  /// single-writer (`spec/11-conformance.md` §1.1); §5.1's parallel jobs on
  /// disjoint ranges need threads.
  CompactionJob? _job;

  /// Whether a compaction is part-done. Exposed because a caller pacing
  /// maintenance needs to know there is work outstanding.
  bool get hasPendingCompaction => _job != null;

  /// F-182: a job has placed outputs the manifest does not name yet.
  /// Placed outputs of running compaction jobs, not yet in the manifest.
  Iterable<SegmentRef> get unpublishedOutputs => [
        for (final j in _running)
          if (j is _CJob) ...j.outputs
      ];

  bool get hasUnpublishedOutputs =>
      (_job?.outputs.isNotEmpty ?? false) ||
      _running.any((j) => j is _CJob && j.outputs.isNotEmpty);

  int get lastLevel => levels.levelCount - 1;

  /// The oldest live snapshot's seq, or [visibleSeq] when none is live.
  ///
  /// §8: it "bounds version collapsing in compaction" — a compaction may drop
  /// a superseded version only when the *newer* version is at or below this.
  ///
  /// **A checkpoint counts exactly as a live reader does**
  /// (`13-operations.md` §1): it holds the watermarks down to its own values,
  /// which is what makes `open_at` work later and what makes a forgotten
  /// checkpoint an unbounded space leak.
  int _flushedSeq = 0;

  /// 10 §1 (CFF 2.0): the superblock's `visible_seq`, the last seq its roots
  /// reach: the last step-D flush, or every committed seq when the memtable
  /// holds nothing. In-process readers use [visibleSeq].
  int get superblockVisibleSeq =>
      _memtable.isEmpty ? visibleSeq : _flushedSeq;

  int get minRetainedSeq {
    var m = visibleSeq;
    for (final s in _liveSnapshots) {
      if (s.seq < m) m = s.seq;
    }
    for (final c in checkpoints.all) {
      if (c.seq < m) m = c.seq;
    }
    return m;
  }

  // -------------------------------------------------------------------------
  // `spec/14-security.md` — the ring, and the one nonce cursor under it
  // -------------------------------------------------------------------------

  /// The unlocked key material, or null on an unencrypted database.
  KeyRing? keys;

  NonceAllocator? _nonces;

  /// Installs the page cipher (section 5.2) and the value-log record cipher
  /// (section 5.3) from **one** allocator.
  ///
  /// One cursor for both, because two would be two chances to hand the same
  /// counter out twice, and section 4 opens by saying nonce uniqueness "is not
  /// a hardening measure; it is the whole thing".
  void installKeys(KeyRing ring, NonceAllocator nonces) {
    keys = ring;
    _nonces = nonces;
    store.crypto = PageCrypto(ring, nonces);
    // F-127: the read rule follows the MAC'd superblock, never the pages.
    store.strict = featuresOptional & (1 << Feature.converting) == 0;
    vlog.crypto = VlogCrypto(ring, nonces.allocate, strict: store.strict);
  }

  NonceAllocator? get nonces => _nonces;

  /// The superblock this engine was opened from, when there is a file under
  /// it. `spec/01-container.md` §9 step 8 needs it: `sb_mac` is verified
  /// against the fields it authenticates, and only the container has them.
  Superblock? superblock;

  /// The superblock's `features_optional`, carried across commits (F-142):
  /// bit 16 CONVERTING is what keeps a half-converted file readable (F-127).
  int featuresOptional = 0;

  /// Section 11: "an implementation MUST zero the master key and every subkey
  /// on close()."
  void destroyKeys() {
    keys?.destroy();
    keys = null;
    store.crypto = null;
    store.strict = false;
    vlog.crypto = null;
    _nonces = null;
  }

  /// §8: bounds page reuse.
  ///
  /// One below the minimum, not the minimum. The reclamation rule of
  /// `spec/01-container.md` §6 is "an extent freed at `commit_id = N` may be
  /// reallocated once `N <= min_retained_commit`", so returning the current
  /// commit id would make a page freed by *this* commit immediately
  /// reallocatable — and the previous superblock still names it. That is the
  /// one thing copy-on-write must never do: "no page that a live superblock
  /// references is ever overwritten."
  int get minRetainedCommit {
    var m = commitId;
    // 13 §8 rule 2: other processes' live slots pin like our snapshots.
    final p = _readerPin;
    if (p != null && p < m) m = p;
    for (final s in _liveSnapshots) {
      if (s.commitId < m) m = s.commitId;
    }
    for (final c in checkpoints.all) {
      if (c.commitId < m) m = c.commitId;
    }
    return m > 0 ? m - 1 : 0;
  }

  /// Opens a new commit for a superblock that is about to be published.
  ///
  /// Publishing a superblock **is** a commit (`spec/01-container.md` §2), and
  /// the commit id is what §6's reclamation rule is stated over: pages the new
  /// superblock orphans are attributed to it, and everything the *previous*
  /// commits freed becomes reallocatable. Without this a file written by
  /// `save` alone never advances past commit 1, `min_retained_commit` stays 0,
  /// and the free tree accumulates space no session may ever reuse.
  int beginPublish() {
    commitId++;
    _refreshRetention(publishing: true);
    return commitId;
  }

  /// Pushes §6's retention floor and the committing id into the page space.
  /// The store is what allocates, so it is what has to know both.
  ///
  /// F-146: a page freed between commits is orphaned by the *next* commit,
  /// not by [commitId], which is already durable: attributed to [commitId],
  /// the next publish reused it (and zeroed it) while the live superblock
  /// still named it, and a kill before that publish left a torn file.
  // -------------------------------------------------------------------------
  // 13 §8 — multi-process readers
  // -------------------------------------------------------------------------

  /// This handle's side of the lock sidecar, set by `file.dart`.
  Multiproc? multiproc;

  /// For a volatile reader: the writer's published floor, read from the file.
  int Function()? currentFloor;

  /// The lowest commit a live reader slot pinned at the last commit.
  int? _readerPin;

  /// Rules 2 and 3 at a commit: reclaim stale slots, refresh, take the pin.
  void _refreshReaderPin() {
    final mp = multiproc;
    if (mp == null || !mp.writer) return;
    final now = wallMs();
    mp.sidecar!.refreshWriter(now);
    _readerPin = mp.sidecar!.reclaimAndHold(now);
  }

  /// Before each read: rule 3, and rule 4's revalidation for a volatile
  /// reader. Its snapshot is intact while the writer's published floor is
  /// below it: an extent live at commit C is freed at C+1 or later.
  void _checkReader() {
    final mp = multiproc;
    if (mp == null || mp.writer) return;
    mp
      ..beatIfDue()
      ..checkSlot();
    final floor = currentFloor;
    if (mp.volatileReason != null && floor != null && floor() > commitId) {
      throw const LockedException(
          'volatile reader: the writer reclaimed past this snapshot (13 §8 rule 4): reopen');
    }
  }

  void _refreshRetention({bool publishing = false}) {
    store
      ..commitId = publishing ? commitId : commitId + 1
      ..minRetainedCommit = minRetainedCommit;
    final floor = minRetainedCommit;
    vlog.retired.removeWhere((_, r) => r.$2 <= floor);
  }

  // -------------------------------------------------------------------------
  // Checkpoints — `spec/13-operations.md` §1
  // -------------------------------------------------------------------------

  /// §1: refuse by default to create a checkpoint pinning more than this
  /// fraction of the live size. Default 25 %.
  int checkpointSpaceLimitPct = 25;

  /// Creates a named, retained snapshot.
  ///
  /// One small write; it costs nothing until the data diverges from it.
  Future<Checkpoint> createCheckpoint(String name,
      {int? expires, int nowMs = 0, bool force = false}) async {
    if (checkpoints.get(name) != null) {
      throw InvalidArgumentException('a checkpoint named "$name" exists');
    }
    if (!force) {
      final pinned = checkpointWouldPin();
      final live = vlog.liveBytes;
      if (live > 0 && pinned * 100 > live * checkpointSpaceLimitPct) {
        throw LimitException(
            'this checkpoint would pin $pinned B against a live size of '
            '$live B, over checkpoint_space_limit of '
            '$checkpointSpaceLimitPct% — pass force to override');
      }
    }
    final s = snapshot(nowMs: nowMs);
    release(s); // the checkpoint pins it from now on; the snapshot need not
    final c = Checkpoint.of(name, s, expires: expires);
    checkpoints.put(c);
    return c;
  }

  /// What a checkpoint taken now would pin, §1's "report the space each
  /// checkpoint pins".
  int checkpointWouldPin() => vlog.allocatedBytes - vlog.liveBytes;

  /// Space each existing checkpoint is holding down.
  Map<String, int> get checkpointPinning => {
        for (final c in checkpoints.all) c.name: pinnedBySnapshots,
      };

  /// `open_at(checkpoint)` — a read-only view at that snapshot, §1.
  Snapshot openAt(String name) {
    final c = checkpoints.get(name);
    if (c == null) throw InvalidArgumentException('no checkpoint "$name"');
    final s = c.snapshot;
    _liveSnapshots.add(s);
    return s;
  }

  /// Restores the database to a checkpoint, §1.
  ///
  /// **Roots roll back; counters never do.** `next_seq`, `next_segment_id` and
  /// the rest keep their current values — and on an encrypted file so does
  /// `next_nonce`, because rolling it back would reissue nonce values the
  /// abandoned commits already used against pages still present in the file:
  /// same key, same nonce, two plaintexts. Ids that are "never reused" must
  /// survive a restore for the same reason they survive a crash.
  ///
  /// `checkpoint_root` is *not* restored, so a restore does not delete the
  /// other checkpoints — including the one just used.
  void restore(String name) {
    final c = checkpoints.get(name);
    if (c == null) throw InvalidArgumentException('no checkpoint "$name"');

    final seqBefore = _nextSeq;
    final segBefore = _nextSegmentId;
    final commitBefore = commitId;

    // §5.2: a job whose inputs the manifest no longer names must be abandoned,
    // and abandoning costs only the work done.
    abandonCompaction();
    manifest.tree
      ..root = c.manifestRoot
      ..rootNonce = c.rootNonces[3];
    _levelCache.clear();
    _invalidateCandidateOrder();
    visibleSeq = c.seq;
    commitId = commitBefore + 1; // a restore is itself a commit

    // The counters MUST NOT move backwards.
    assert(_nextSeq == seqBefore, 'restore rolled next_seq back');
    assert(_nextSegmentId == segBefore, 'restore rolled next_segment_id back');

    _emit(StoreEvent(StoreEventKind.commit,
        commitId: commitId,
        visibleSeq: visibleSeq,
        detail: 'restored checkpoint "$name"'));
  }

  /// §1: honour `expires` and drop the checkpoint automatically past it.
  List<String> dropExpiredCheckpoints(int nowMs) =>
      checkpoints.dropExpired(nowMs);

  int get liveSnapshotCount => _liveSnapshots.length;

  /// §6 / `13-operations.md` §6: how old the oldest live snapshot is.
  int oldestSnapshotAgeMs(int nowMs) {
    var oldest = 0;
    for (final s in _liveSnapshots) {
      if (s.takenAtMs != 0 && (oldest == 0 || s.takenAtMs < oldest)) {
        oldest = s.takenAtMs;
      }
    }
    return oldest == 0 ? 0 : nowMs - oldest;
  }

  /// Takes a read snapshot at `visible_seq`, §1.
  ///
  /// The snapshot carries **all nine** roots. It needs no locks, no copying and
  /// no coordination with writers, because segments are immutable and every
  /// version carries its own seq.
  Snapshot snapshot({int nowMs = 0}) {
    // F-203: the snapshot names the in-memory roots, published or not, so
    // nothing allocated so far may be reused as if no one named it.
    store.published();
    final s = Snapshot(
      seq: visibleSeq,
      commitId: commitId,
      catalogRoot: 0,
      freelistRoot: 0,
      attributesRoot: 0,
      manifestRoot: manifest.root,
      vlogStatsRoot: 0,
      checkpointRoot: 0,
      changefeedRoot: 0,
      takenAtMs: nowMs,
      rootNonces: [0, 0, 0, manifest.tree.rootNonce, 0, 0, 0],
    );
    _liveSnapshots.add(s);
    return s;
  }

  /// Releases a snapshot. §8: "never break a live snapshot to reclaim space" —
  /// the corollary is that an unreleased one holds space indefinitely, and
  /// abandoned cursors are the realistic failure mode.
  void release(Snapshot s) {
    _liveSnapshots.remove(s);
    // `spec/13-operations.md` §6: `pinned_by_snapshots` is "bytes retained
    // because a live snapshot needs them". With no live snapshot there is
    // nothing retaining them, whether or not a compaction has got around to
    // collapsing the versions yet — so the answer is exactly 0, not the last
    // figure a levelled compaction happened to record. Leaving the stale
    // number is the same failure §6 already names: a metric that cannot be
    // computed must be reported unavailable, never given a plausible value.
    if (_liveSnapshots.isEmpty) pinnedBySnapshots = 0;
    _pruneWrittenAt();
  }

  void _pruneWrittenAt() {
    final floor = minRetainedSeq;
    _writtenAt.removeWhere((_, seq) => seq < floor);
  }

  /// Space a snapshot is holding that would otherwise be reclaimable, §8.
  ///
  /// **Measured where it happens, not inferred.** The first version of this
  /// metric reported `allocated − live` value-log bytes, which is exactly
  /// wrong: a live snapshot's effect is to stop superseded versions from
  /// *becoming* dead in the first place, so the very bytes it pins never enter
  /// that difference and the metric read 0 on a database holding a large
  /// pinned set. It is now accumulated during compaction — the bytes of every
  /// entry retained *solely* because §5's condition 2 was not met.
  ///
  /// §8 requires a warning past a configurable amount, default 64 MiB, because
  /// "a reader held open across a heavy update burst can hold far more space
  /// than its own data, and the amount is not obvious from the outside".
  int pinnedBySnapshots = 0;

  int snapshotPinWarningBytes = 64 << 20;

  bool get snapshotPinExceeded =>
      _liveSnapshots.isNotEmpty && pinnedBySnapshots > snapshotPinWarningBytes;

  /// How many cold-tier collections have run. A collection is a third write of
  /// a value, which §6.3's "at most twice" does not account for.
  int coldCollections = 0;


  int keyPageReads = 0;
  int get valuePageReads => vlog.valuePageReads;
  int get valueReads => vlog.valueReads;

  /// Rows returned by the most recent [scanDocuments], so
  /// `value_reads_per_scanned_row` has a denominator.
  int lastScanRows = 0;

  /// `segments_probed_per_lookup` (`spec/13-operations.md` §6), one sample per
  /// [get]. This is the metric prediction P10 bounds.
  final SmallHistogram segmentsProbed = SmallHistogram();

  /// Probes the filter admitted that the segment did not in fact hold, over
  /// probes the filter admitted: `filter_false_positive_rate`.
  int filterAdmitted = 0;
  int filterFalsePositives = 0;

  void resetCounters() {
    keyPageReads = 0;
    segmentsProbed.clear();
    filterAdmitted = 0;
    filterFalsePositives = 0;
    vlog.resetCounters();
    for (final s in extents.values) {
      s.resetCounters();
    }
    _evictedPageReads = 0;
    cacheHits = cacheMisses = cacheEvictions = 0;
    store.resetCounters();
  }

  int _collectKeyReads() {
    var n = keyPageReads + _evictedPageReads;
    for (final s in extents.values) {
      n += s.pageReads;
    }
    return n;
  }

  // -------------------------------------------------------------------------
  // Write path
  // -------------------------------------------------------------------------

  // M9.2: the public write API is async only (human 12-05). Each call runs
  // the synchronous step below and returns; 9.3 makes the paced steps await
  // the maintenance isolate. Library code writes through [EngineSync].

  /// Writes one document. See [EngineSync.putSync].
  Future<void> put(int treeId, CValue key, Uint8List encodedValue,
          {int? expiryMs}) async {
    _putS(treeId, key, encodedValue, expiryMs: expiryMs);
    await _yieldToWorker();
  }

  /// Deletes `[start, end)` in one write. See [EngineSync.removeRangeSync].
  Future<void> removeRange(int treeId, CValue start, CValue end) async =>
      _removeRangeS(treeId, start, end);

  /// Writes a tombstone. See [EngineSync.removeSync].
  Future<void> remove(int treeId, CValue key) async {
    _removeS(treeId, key);
    await _yieldToWorker();
  }

  /// Writes an `EMPTY` entry. See [EngineSync.putEmptySync].
  Future<void> putEmpty(int treeId, CValue key) async =>
      _putEmptyS(treeId, key);

  /// Commits; returns the commit id. See [EngineSync.commitSync].
  Future<int> commit({Durability durability = Durability.sync}) async {
    if (_remoteActive > 0) await Future<void>.delayed(Duration.zero);
    return _commitS(durability: durability);
  }

  /// Turns the memtable into an L0 segment. See [EngineSync.flushSync].
  Future<void> flush() async => _flushS();

  /// Merges everything into the last level. See [EngineSync.compactSync].
  Future<void> compact() async => _compactS();

  /// Closes the engine. See [EngineSync.closeSync].
  Future<void> close({bool flushMemtable = true}) async =>
      _closeS(flushMemtable: flushMemtable);

  /// Writes one document.
  ///
  /// [expiryMs] is §9's per-entry time to live, in Unix milliseconds UTC. A
  /// tree may also carry `params.ttl_ms`, which the layer above applies.
  void _putS(int treeId, CValue key, Uint8List encodedValue, {int? expiryMs}) =>
      _write(treeId, key, encodedValue, Op.put, expiryMs: expiryMs);

  /// Deletes the half-open interval `[start, end)` in one write,
  /// `spec/04-segments.md` §2.5.
  ///
  /// This is what makes `clear()`, `drop()` and the rollback of a bulk insert
  /// **O(1) writes rather than O(n) tombstones** — the single largest
  /// asymptotic difference between this format and a per-key tombstone engine
  /// on those three operations.
  void _removeRangeS(int treeId, CValue start, CValue end) {
    final startCke = encodeKey(start);
    final endCke = encodeKey(end);
    if (compareKeys(startCke, endCke) >= 0) {
      throw const InvalidArgumentException(
          'a range delete needs start < end; the interval is half-open');
    }
    // 04 §6.7: every covered VLOG record dies with the range.
    for (final (k, rec) in _liveIn(treeId, startCke, endCke)) {
      liveKeyBytes -= _Maintain._keyShare(
          rec.op, rec.valueKind, rec.value.length, k.length);
      if (rec.valueKind == ValueKind.vlog) {
        vlog.markDead(VlogPointer.decode(rec.value));
      }
    }
    final seq = _nextSeq++;
    final ik = internalKey(treeId, startCke, seq, Op.rangeDelete);
    // §2.5: "The value payload holds `uvar end_key_len || end_key`."
    final w = ByteWriter(endCke.length + 4)
      ..uvar(endCke.length)
      ..bytes(endCke);
    if (_memtable[ik] == null) _memtableRangeDeletes++;
    _memPut(ik, ValueKind.inline, w.takeBytes(), null);
    _batchLogical += startCke.length + endCke.length; // 10 §6.1
    if (_offloadScan != null) _rangeSince = true; // M9.3
    if (_liveTransactions > 0) {
      _writtenAt[Transaction.keyOf(treeId, startCke)] = seq;
    }
    _feed(treeId, seq, 'range_delete', startCke, start);
  }

  /// §7: "Entries are appended in the same batch as the mutation, so the feed
  /// is exactly consistent with the data." There is no window in which a
  /// change exists and its feed entry does not, and none in which the reverse
  /// is true — which is the only property a replication layer can build on.
  void _feed(int treeId, int seq, String op, Uint8List cke, CValue key) {
    if (!changeFeedTrees.contains(treeId)) return;
    changeFeed.append(Change(
      treeId: treeId,
      seq: seq,
      op: op,
      key: cke,
      id: key,
    ));
  }

  /// Writes a tombstone.
  void _removeS(int treeId, CValue key) =>
      _write(treeId, key, Uint8List(0), Op.delete);

  /// Writes an entry whose value is `EMPTY` (`value_kind` 3, zero bytes).
  ///
  /// Every secondary-index entry is one of these: `spec/06-indexes.md` §1 puts
  /// the indexed values *and* the document id in the key, so the value carries
  /// nothing and an index entry costs no value bytes at all.
  void _putEmptyS(int treeId, CValue key) {
    final cke = encodeKey(key);
    _accountOverwrite(userKeyPrefix(treeId, cke)); // 04 §6.7
    final seq = _nextSeq++;
    final ik = internalKey(treeId, cke, seq, Op.put);
    _memPut(ik, ValueKind.empty, Uint8List(0), null);
    liveKeyBytes += cke.length; // 04 §6.7
    _touch(treeId, cke);
    _writtenAt[Transaction.keyOf(treeId, cke)] = seq;
    _feed(treeId, seq, 'put', cke, key);
    _batchLogical += cke.length; // 10 §6.1
  }

  // -------------------------------------------------------------------------
  // Transactions — §3
  // -------------------------------------------------------------------------

  /// Begins a transaction at a fresh snapshot, §3.
  ///
  /// Writes are buffered and sequenced at [Transaction.commit]; nothing
  /// durable exists before then, which is what makes rollback free and what
  /// makes an abort leave no trace.
  Transaction begin({Isolation isolation = Isolation.snapshot, int nowMs = 0}) {
    final s = snapshot(nowMs: nowMs);
    // From here until this transaction finishes, every write records its seq —
    // see [_liveTransactions].
    _liveTransactions++;
    return Transaction(
      snapshot: s,
      isolation: isolation,
      writtenSeqOf: (key) => _writtenAt[key] ?? 0,
      onCommit: (txn) {
        for (final w in txn.writes) {
          final seq = _nextSeq++;
          final ik = internalKey(
              w.treeId, w.cke, seq, w.isDelete ? Op.delete : Op.put);
          _accountOverwrite(userKeyPrefix(w.treeId, w.cke)); // 04 §6.7
          _memPut(ik, w.isDelete ? ValueKind.empty : ValueKind.inline,
              w.isDelete ? Uint8List(0) : w.value, null);
          if (!w.isDelete) liveKeyBytes += w.cke.length + w.value.length;
          _batchLogical +=
              w.cke.length + (w.isDelete ? 0 : w.value.length); // 10 §6.1
          _touch(w.treeId, w.cke);
          _writtenAt[Transaction.keyOf(w.treeId, w.cke)] = seq;
        }
        release(s);
        _commitS();
      },
      onFinish: () {
        _liveTransactions--;
        if (_liveTransactions == 0) _writtenAt.clear();
      },
    );
  }

  void _write(int treeId, CValue key, Uint8List encodedValue, int op,
      {int? expiryMs}) {
    multiproc?.beatIfDue(); // 13 §8 rule 5
    sessionPublish();
    final cke = encodeKey(key);
    _accountOverwrite(userKeyPrefix(treeId, cke)); // 04 §6.7
    final seq = _nextSeq++;
    final ik = internalKey(treeId, cke, seq, op);

    int kind;
    Uint8List stored;
    if (op == Op.delete) {
      kind = ValueKind.empty;
      stored = Uint8List(0);
    } else if (encodedValue.length > inlineMax) { // 04 §6.5
      final ptr = vlog.append(
          treeId: treeId, ckeKey: cke, value: encodedValue, seq: seq);
      kind = ValueKind.vlog;
      stored = ptr.encode();
    } else {
      kind = ValueKind.inline;
      stored = encodedValue;
    }
    _memPut(ik, kind, stored, expiryMs);
    if (op != Op.delete) {
      liveKeyBytes += cke.length + (kind == ValueKind.vlog ? 0 : stored.length);
    }
    _touch(treeId, cke);
    if (_liveTransactions > 0) {
      _writtenAt[Transaction.keyOf(treeId, cke)] = seq;
    }
    _feed(treeId, seq, op == Op.delete ? 'delete' : 'put', cke, key);
    // 10 §6.1 logical bytes: CKE key + raw value (a delete: the key).
    _batchLogical += cke.length + (op == Op.delete ? 0 : encodedValue.length);
  }



  // -------------------------------------------------------------------------
  // Commit — `spec/10-transactions.md` §2, §5, §9, §10
  // -------------------------------------------------------------------------

  /// The committer of §2 steps A–G, in its single-writer form.
  ///
  /// **The step order is the correctness, not the performance.** §2.3 states
  /// two ordering invariants whose violation "produces a database that opens
  /// cleanly and is wrong", and both are about this sequence:
  ///
  ///  1. A superblock MUST NOT name a segment whose value-log records are not
  ///     already durable — so the value-log barrier (C) precedes the segment
  ///     write (D) and the superblock (F). Reversed, the key index points into
  ///     bytes that were never written, "a dangling pointer that no checksum
  ///     catches, because the key side is intact".
  ///  2. The `bytes` watermark of a value-log segment advances only over a
  ///     **contiguous prefix of completed reservations** — a writer that
  ///     reserved and died leaves a hole, and advancing past it publishes
  ///     garbage as a live record.
  ///
  /// `visible_seq` advancing past a batch's seq range is the commit: §2.3,
  /// "there is no commit record and no two-phase protocol; the watermark is
  /// the commit".
  /// Run first by every [commit] (F-195/F-196): spatial and vector indexes
  /// hold copied pages in memory and write them back and republish their
  /// descriptors here, before the catalog is published, as Java's commit
  /// hooks do. A commit without them would free pages the published
  /// descriptor still names.
  final List<void Function()> commitHooks = [];

  int _commitS({Durability durability = Durability.sync}) {
    if (_closed) throw const InvalidArgumentException('engine is closed');
    sessionPublish();
    if (!_inMaint && !_committing) _waitForSpace(); // 10 §6, F-258
    _publishDue = false;
    _committing = true;
    try {
      for (final h in commitHooks) {
        h();
      }
      return _commit(durability);
    } finally {
      _committing = false;
    }
  }

  // F-194: a compaction's frees are reusable only once a superblock names
  // its result (01 §6), and only a commit wrote one: between a host's commits
  // every output grew the file (Dart text 10^5: 721 MB for 86 MB live). Java
  // publishes at the end of each compaction; here a compaction can end inside
  // a multi-key write, so it only marks a publish due and the write's caller
  // ([Collection]) runs [publishIfDue] once the write is whole.
  bool _publishDue = false;
  bool _committing = false;

  /// Commits if a compaction finished since the last commit (F-194). Call
  /// only between whole writes.
  void publishIfDue() {
    if (_publishDue && !_closed) _commitS();
  }

  int _commit(Durability durability) {
    // 10 §7: maintenance commits take the mode the user asked for, not the
    // one a window or rule upgraded it to.
    final asked = durability;
    // B/C: barrier over the open value-log segments' tails BEFORE anything
    // names them (§2.3 invariant 1).
    //
    // Step B **flushes**; it does not seal. Sealing is `04-segments.md` §6.2's
    // terminal state, and doing it here retires the open run on every commit —
    // one value-log run per commit, which is exactly the surplus §6.9 bounds.
    // This implementation used to seal here and read 45 % locality debt on a
    // freshly written database. Sealing belongs at close, and at open for a
    // segment a previous session left open (`14-security.md` §4.3).
    vlog.flushTails();
    _barrier(durability);

    // D: memtable -> L0 when over its budget (10 §2.1.1), or forced by a mode
    // that acknowledges only once the write is on the device: every sync/full
    // commit, none/os never.
    final sequenced = _nextSeq - 1;
    // F-264: the memtableEntries cap is checked here, over whole batches
    // only (10 §2.3), never between two writes of one batch.
    final cap = memtableEntries;
    if (_memBytes > _memBudget ||
        (cap != null && _memtable.length >= cap) ||
        (!_inMaint &&
            (durability == Durability.sync || durability == Durability.full))) {
      _flushS();
    }

    // E: barrier over the segment and manifest writes. 10 §7 sync_window: an
    // os/none commit past the window publishes a synced superblock (no
    // step D forced: that decision is above).
    if (durability.code < Durability.sync.code &&
        (_syncWindowDue ||
            store.syncNext ||
            (store.file != null && store.namesAcrossSync))) {
      durability = Durability.sync;
    }
    _barrier(durability);

    // F/G: publish. Everything at or below `sequenced` is now durable.
    // F-222: no claim lands between this read of the slots and the superblock.
    try {
      _refreshReaderPin();
      commitId++;
      visibleSeq = sequenced;
      _refreshRetention(publishing: true);
      try {
        publisher?.call(durability);
      } catch (_) {
        // F-095: not a commit. Left numbered, the retry skipped an id and, slots
        // alternating by id, overwrote the last durable superblock; the raised
        // floor let this commit's frees be reused early.
        commitId--;
        _refreshRetention();
        rethrow;
      }
    } finally {
      multiproc?.sidecar?.releaseClaims();
    }
    store.published();
    _refreshRetention();
    _pruneWrittenAt();
    _emit(StoreEvent(StoreEventKind.commit,
        commitId: commitId, visibleSeq: visibleSeq));
    _commitTouched();
    final d = _awaitCommit;
    _awaitCommit = null;
    if (d != null && !_inlineOnly) _scanRemote(d);
    final id = commitId;
    // 10 §6.1: credit after step G, then the loop (10 §6.2).
    if (!_inMaint) {
      _credit += (maintPace ?? profile.maintPace) * _batchLogical;
      _batchLogical = 0;
      _maintDurability = asked;
      _maintain();
      afterCommit?.call();
    }
    return id;
  }

  /// 01 §2.2 (ceff981d), the session publish: before a writer session writes
  /// anything else, in every mode, a synced superblock whose commit_id is
  /// either slot's greatest + 2^32, so no page or value-log segment a lost
  /// commit left can carry an id this session's superblocks would accept.
  void sessionPublish() {
    if (needJump && publisher != null && store.file != null) jumpPublish();
  }

  /// The session publish itself: synced, no batch (visibleSeq unchanged).
  void jumpPublish() {
    final saved = commitId;
    vlog.flushTails();
    _barrier(Durability.sync);
    try {
      _refreshReaderPin();
      commitId = (slotCeiling > commitId ? slotCeiling : commitId) + (1 << 32);
      _refreshRetention(publishing: true);
      publisher!.call(Durability.sync);
    } catch (_) {
      commitId = saved;
      _refreshRetention();
      rethrow;
    } finally {
      multiproc?.sidecar?.releaseClaims();
    }
    needJump = false;
    store.published();
    _refreshRetention();
  }

  /// §7: an implementation records what it actually performed.
  ///
  /// In memory no barrier reaches stable storage, so the record is `none`
  /// whatever was requested. Claiming the requested mode here is precisely the
  /// silent failure §7 exists to prevent.
  void _barrier(Durability requested) {
    if (store.file == null || requested == Durability.none) {
      durabilityAchieved = Durability.none;
      return;
    }
    // `os`: the positioned writes are already in the OS. `full`: Dart has no
    // `F_FULLFSYNC`, so it is performed, and recorded, as `sync` (§7).
    if (requested == Durability.os) {
      durabilityAchieved = Durability.os;
      return;
    }
    store.sync();
    durabilityAchieved = Durability.sync;
  }

  void _emit(StoreEvent e) => events.add(e);

  /// 10 §10 steps 1–4, without releasing the handle: what [close] does
  /// before it lets go, and what 13 §5 rotation runs after its sync commit.
  void closeSteps({bool flushMemtable = true}) {
    // F-150: a job in flight is finished, not dropped. Each session's
    // bounded steps restarted the same last-level merge and none ever
    // finished it, so superseded versions were never dropped and their
    // value-log space never came back (460 MB for 1 MB live).
    final pending = _job;
    if (flushMemtable && pending != null) {
      while (!stepCompaction(pending)) {}
      finishCompaction(pending);
      _job = null;
    }
    // 10 §10 step 1: running jobs are abandoned; their placed outputs are
    // debris no root names (§4).
    _running.clear();
    _credit = 0;
    // 10 §10: seal (sealed_seq = next_seq), then one step-D flush outside
    // maintain(), no credit; one last commit puts both into tree 7.
    vlog.sealOpen();
    if (flushMemtable) _flushS();
    if (flushMemtable && publisher != null) {
      // 10 §10 step 4 (bd033b0): the final superblock, synced; if the
      // other slot names more pages, one more synced superblock to it,
      // and the file is cut to page_count. No batch, step D or credit.
      _shrinkCommit();
      releaseTail?.call();
    }
  }

  /// §10. Close is not a special case: "the file is valid at every commit, and
  /// reopening after a kill takes the same path as after a clean close".
  void _closeS({bool flushMemtable = true}) {
    if (_closed) return;
    _inlineOnly = true;
    _emit(const StoreEvent(StoreEventKind.closing));
    try {
      closeSteps(flushMemtable: flushMemtable);
    } finally {
      // The handle, and with it the writer lock, goes even when the last
      // commit fails, as Rust's drop releases it.
      // F-204: clearing [store.file] first closes its pread descriptor
      // before the handle, so `_close` re-taking §10's writer lock is last.
      final f = store.file;
      store.file = null;
      multiproc?.detach(); // rule 5: writer_pid 0, or the slot released
      multiproc = null;
      if (onClose != null) {
        onClose!();
      } else {
        f?.closeSync();
      }
      _closed = true;
    }
    _emit(const StoreEvent(StoreEventKind.closed));
  }

  bool get isClosed => _closed;

  // -------------------------------------------------------------------------
  // Backpressure — §6
  // -------------------------------------------------------------------------

  /// The bounds §6 requires an implementation to keep, with their soft and
  /// hard thresholds.
  List<Bound> get bounds => [
        Bound('l0_segment_count', refsAt(0).length, levels.l0Trigger,
            levels.l0Trigger * 4),
        for (var l = 1; l < lastLevel; l++)
          Bound('runs_at_L$l', groupsAt(l).length, levels.overlapBound,
              levels.overlapBound * 2),
        Bound('memtable_bytes', _memBytes, _memBudget, 2 * _memBudget),
        // 04 §6.7, 13 §6: backpressure rises from the trigger's level.
        Bound('space_used', spaceState.$1, spaceState.$3, spaceState.$2),
        Bound('vlog_space_amplification', vlog.spaceAmplification,
            spaceBudgetPct / 100, 2 * spaceBudgetPct / 100),
        Bound('locality_debt', (_boundsDebt ??= vlog.localityDebt) * 100,
            localityDebtPct,
            2 * localityDebtPct),
      ];

  /// §6's normative curve. An implementation MUST expose the delay and the
  /// bound that caused it (`13-operations.md` §6).
  Backpressure get backpressure => Backpressure.compute(bounds);

  /// F-246: [bounds]' `locality_debt`, refreshed at a flush, a finished
  /// compaction or move job. [ValueLog.localityDebt] sorts every cold segment
  /// and [bounds] runs once per paced step: 13 % of the writer at P2 39.6M.
  /// ponytail: lags by at most one memtable; the debt checks that start or
  /// stop a pass read [ValueLog.localityDebt] fresh.
  double? _boundsDebt;

  /// Turns the memtable into an L0 segment, §2.3, and publishes it.
  void _flushS() {
    if (_memtable.isEmpty) return;
    _boundsDebt = null;
    _flush2(); // 10 §2 step D (CFF 2.0): one L0 segment, every entry
    // §2 steps D/F: what a segment the manifest names holds is published, and
    // `min_retained_seq` floors at `visible_seq` (§8).
    visibleSeq = _nextSeq - 1;
    _flushedSeq = visibleSeq;
    _emit(const StoreEvent(StoreEventKind.flushed));
  }

  /// `compaction_step_bytes`, `spec/12-profiles.md` §1.
  ///
  /// Settable so a test can shrink it; the profile default is what a real
  /// caller gets.
  int? compactionStepBytes;

  SegmentBuilder _builder({required int level, int group = 0}) =>
      _builderId(level: level, group: group, id: _nextSegmentId++);

  SegmentBuilder _builderId(
          {required int level, required int group, required int id}) =>
      SegmentBuilder(
        pageSize: pageSize,
        tagReserve: store.tagReserve,
        segmentId: id,
        commitId: store.commitId, // 01 §3: the commit that publishes it (§2.2)
        level: level,
        group: group,
        // §2.4: the profile's upper rate above the last level (16 on desktop),
        // its last-level rate at it (10). The upper levels hold
        // little data, so a high rate there is nearly free and it is what
        // bounds the read tail.
        filterBitsPerKey:
            !filters ? 0 : (level == lastLevel ? filterBitsLast : filterBitsUpper),
      );

  Segment _publish(SegmentBuilder b, {required int level, required int group}) {
    final seg = Segment(b.build(), pageSize);
    manifest.add(place(seg, level: level, group: group));
    _levelCache.remove(level);
    _invalidateCandidateOrder();
    return seg;
  }

  void _retire(SegmentRef ref) {
    manifest.remove(ref);
    extents.remove(ref.segmentId);
    _filterLayouts.remove(ref.segmentId);
    // A segment a file placed keeps its extent there until something frees
    // it, and nothing else does: every segment compacted away after a reopen
    // was a leak. At the store's commit id, so the live superblock's pages
    // are not reused before the next save replaces it.
    if (ref.startPage != 0) store.freeExtent(ref.startPage, ref.pages);
    _levelCache.remove(ref.level);
    _invalidateCandidateOrder();
  }

  // -------------------------------------------------------------------------
  // Levels
  // -------------------------------------------------------------------------

  /// The manifest entries at [level], from an in-memory mirror.
  ///
  /// §4.1 costs manifest key-range pruning at **no I/O**, which is a statement
  /// that the manifest is resident. Decoding a CVE descriptor per candidate per
  /// lookup is not what the chapter describes and it dominates everything else
  /// when measured. The mirror is rebuilt from tree 6 whenever the manifest
  /// changes, so tree 6 stays the authority.
  /// Every segment the manifest currently names, quarantined ones excluded.
  ///
  /// The manifest is the authority on what is live; [extents] merely holds the
  /// bytes. Every scan and every lookup goes through here.
  Iterable<Segment> get liveSegments sync* {
    for (var l = 0; l <= lastLevel; l++) {
      for (final r in refsAt(l)) {
        if (quarantined.containsKey(r.segmentId)) continue;
        yield segment(r);
      }
    }
  }

  List<SegmentRef> refsAt(int level) {
    final cached = _levelCache[level];
    if (cached != null) return cached;
    return _levelCache[level] = manifest.level(level).toList();
  }

  final Map<int, List<SegmentRef>> _levelCache = {};

  /// §4's candidate order, flattened across levels and already sorted, valid
  /// for as long as [_levelCache] is.
  ///
  /// The order does not depend on the key -- only the `covers` test and the
  /// filter probe do -- so it is built once per manifest change instead of
  /// once per point read. [candidatesFor] used to allocate a filtered list and
  /// **sort it** for every level on every `get`.
  List<SegmentRef>? _candidateOrder;

  /// Whether any live segment carries a `RANGE_DELETE`, on the same validity.
  bool _anyRefRangeDeletes = false;

  void _invalidateCandidateOrder() {
    _candidateOrder = null;
  }

  List<SegmentRef> _candidateRefs() {
    final cached = _candidateOrder;
    if (cached != null) return cached;
    final out = <SegmentRef>[];
    for (var l = 0; l <= lastLevel; l++) {
      final refs = [
        for (final r in refsAt(l))
          if (!quarantined.containsKey(r.segmentId)) r
      ];
      // **Level discipline, and the ordering §4 does not spell out.** §4 names
      // "L0 newest-flush-first, then strictly increasing level", which predates
      // §3.1's range-partition groups: a *tiered* level holds up to
      // `overlap_bound` runs and a key may sit in more than one of them, so the
      // proof needs an order inside a level too. `segment_id` supplies it at no
      // cost -- `spec/00-conventions.md` §7 makes it globally unique and never
      // reused, allocated from the superblock's `next_segment_id`, so a higher
      // id was created later, and a later run at a level was compacted from
      // later data. Descending `segment_id` within a level is therefore
      // newest-first, and `max_seq` -- which §4 explicitly disqualifies for
      // picking a winner -- is not needed for the ordering either.
      // **Newest by creation, not by contents** (F-053): a run compacted from
      // an old segment of its group carries that segment's old versions, so
      // `_winner` may not stop at a hit before the level ends.
      refs.sort((a, b) => b.segmentId.compareTo(a.segmentId));
      out.addAll(refs);
    }
    _anyRefRangeDeletes = out.any((r) => r.hasRangeDeletes);
    return _candidateOrder = out;
  }

  /// Drops the in-memory manifest mirror. Repair rewrites tree 6 underneath
  /// the engine, so the mirror has to be told.
  void clearLevelCache() {
    _levelCache.clear();
    _invalidateCandidateOrder();
  }

  /// Group ids in use at [level].
  Set<int> groupsAt(int level) => {for (final r in refsAt(level)) r.group};

  /// Runs the level policy of §3.1 until every bound holds.
  ///
  /// **Bounded when [budgetBytes] is given** — that is `spec/04-segments.md`
  /// §5.2, and it is what keeps a `put` inside `spec/12-profiles.md` §4's
  /// foreground stall budget. Work left over is picked up by the next call;
  /// nothing is published until a job finishes, so stopping is free.
  /// The most bytes any single [maybeCompact] call has merged.
  ///
  /// This is what `04-segments.md` §5.2's step bound actually constrains, and
  /// it is a counter rather than a stopwatch. `12-profiles.md` §4's budget is
  /// stated in milliseconds, so the *positive* test has to be timed — but its
  /// **control**, which shows that removing the bound breaks it, must not be:
  /// a control that trips only because the engine is slow stops tripping the
  /// moment the engine gets faster, and then silently proves nothing. This one
  /// did, when CRC-32C stopped being a byte-at-a-time table.
  int maxCompactionSpendBytes = 0;

  /// 2.0: [budgetBytes] of credit for the loop (10 §6.2); unbounded drains.
  /// Returns the step bytes spent (10 §6.1).
  int maybeCompact({int? budgetBytes}) {
    _credit = budgetBytes ?? 1 << 62;
    try {
      return _maintain();
    } finally {
      _credit = 0;
    }
  }

  /// No maintenance job is running.
  bool get maintIdle => _running.isEmpty;

  /// `compaction_step_bytes` in force: the test knob, else the profile's.
  int get stepBytes => compactionStepBytes ?? profile.compactionStepBytes;

  // ponytail: dormant 1.x maintenance, deleted in N4.
  // ignore: unused_element
  void _maybeCompact1x({int? budgetBytes}) {
    var spent = 0;
    try {
      // Finish what is already in flight before starting anything new.
      final pending = _job;
      if (pending != null) {
        final before = pending.bytesMerged;
        final done = stepCompaction(pending,
            budgetBytes: budgetBytes == null ? null : budgetBytes - spent);
        spent += pending.bytesMerged - before;
        if (!done) return;
        finishCompaction(pending);
        _job = null;
        if (budgetBytes != null && spent >= budgetBytes) return;
      }

      var guard = 0;
      while (guard++ < 1000) {
        final next = _pickCompaction();
        if (next == null) return;
        final job = beginCompaction(next.$1, next.$2);
        if (job == null) return;
        final done = stepCompaction(job,
            budgetBytes: budgetBytes == null ? null : budgetBytes - spent);
        spent += job.bytesMerged;
        if (!done) {
          _job = job; // resume on the next call
          return;
        }
        finishCompaction(job);
        if (budgetBytes != null && spent >= budgetBytes) return;
      }
      throw StateError('compaction did not converge');
    } finally {
      if (spent > maxCompactionSpendBytes) maxCompactionSpendBytes = spent;
    }
  }

  /// The next compaction the level policy wants, or null when every bound
  /// holds. `(inputs, target)`.
  (List<SegmentRef>, int)? _pickCompaction() {
    if (refsAt(0).length >= levels.l0Trigger) {
      final inputs = refsAt(0);
      return (inputs, lastLevel <= 1 ? lastLevel : 1);
    }
    for (var l = 1; l < lastLevel; l++) {
      final refs = refsAt(l);
      // §3.1 (F-161): a tiered level counts runs (groups), not segments;
      // outputs are capped in bytes, so a run may be many segments.
      final runs = groupsAt(l).length;
      if (runs >= levels.overlapBound) {
        final next = l + 1 >= lastLevel ? lastLevel : l + 1;
        // F-189: a full tiered level moves down only once it holds 1/fanout
        // of the next level's bytes; until then its runs merge into one run
        // in place. Pushing every full level down rewrote the whole last
        // level each time L(max-1) filled.
        final down = runs <= 1 ||
            _bytesOf(refs) * (levels.fanout < 1 ? 1 : levels.fanout) >=
                _bytesOf(refsAt(next));
        return (refs, down ? next : l);
      }
    }
    return null;
  }

  /// Runs the level policy to quiescence.
  ///
  /// An **explicitly requested bulk operation**, which `spec/12-profiles.md`
  /// §4 exempts from the stall budget — the ordinary write path uses the
  /// bounded form instead.
  void drainCompaction() => maybeCompact();

  /// `01-container.md` §6's `shrink()`: relocate live extents downward and
  /// truncate, as Rust `relocate_and_truncate`. An ordinary sequence of
  /// commits. Returns the pages cut off the file.
  ///
  /// ponytail: no hop over a hole below the highest extent (Rust's `hop`);
  /// add it if a settled file still ends above its live data.
  int relocateAndTruncate() {
    sessionPublish();
    final pending = _job;
    if (pending != null) {
      while (!stepCompaction(pending)) {}
      finishCompaction(pending);
      _job = null;
    }
    // 1769917 step 1: finish the running jobs, then seal.
    _finishRunning();
    vlog.sealOpen();
    final before = store.pageCount;
    // Step 2: one ordinary sync commit (step D, credit, maintain()), even
    // when nothing will move; then finish what it left running.
    _commitS(durability: Durability.sync);
    _finishRunning();
    // Step 3: moves and the cut, each commit a synced maintenance publish.
    store.lowFirst = true;
    try {
      _relocateTrees();
      for (var pass = 0; pass < 2; pass++) {
        store.coalesceReclaimable();
        _relocateDown();
        _shrinkCommit();
      }
      _relocateTrees();
      // Tree 1's own pages can stand right above the live data, where the
      // cut refuses to go (F-054); one more commit rewrites it low-first.
      if (!_cutTail()) {
        _shrinkCommit();
        _cutTail();
      }
    } finally {
      store.lowFirst = false;
    }
    return before - store.pageCount;
  }

  /// F-211: writes the edits the catalog, tree 3 and attributes hold in
  /// memory. Runs before anything reads those trees' pages or roots.
  void flushOuter() {
    for (final t in outerTrees.values) {
      t.flush();
    }
  }

  List<CowTree> get _relocatableTrees {
    flushOuter(); // F-211: their pages are about to be read
    return [
      manifest.tree,
      checkpoints.tree,
      changeFeed.tree,
      ...outerTrees.values,
    ];
  }

  void _relocateTrees() {
    for (final t in _relocatableTrees) {
      t.relocate(low: true);
    }
    _commitS();
  }

  /// Highest extent first, each into the lowest free extent below it that
  /// fits.
  void _relocateDown() {
    final all = <(int, int, Object)>[
      for (var l = 0; l <= lastLevel; l++)
        for (final r in refsAt(l))
          if (!quarantined.containsKey(r.segmentId)) (r.startPage, r.pages, r),
      for (final v in vlog.segments.values)
        if (v.startPage != 0) (v.startPage, v.pageCount, v),
    ]..sort((a, b) => b.$1.compareTo(a.$1));
    for (final (start, pages, what) in all) {
      final to = store.allocBelow(pages, start);
      if (to == null) continue;
      if (what is SegmentRef) {
        // F-157: page by page; a full compaction leaves the last level as one
        // segment, and moving it whole held the whole store in memory.
        final src = store.segmentPages(start, pages, what.nonce);
        store.writeInExtent(to, src.head);
        final head = store.writtenNonce;
        for (var i = 1; i < pages; i++) {
          store.writeInExtent(to + i, src.page(i));
        }
        store.writtenNonce = head;
        // F-128: the head's nonce, before the manifest edit writes pages.
        final moved = what.placedAt(to, store.writtenNonce);
        manifest
          ..remove(what)
          ..add(moved);
        // F-156: a cached segment reads its pages lazily (F-151) from where
        // it stood, which is freed below and reused.
        extents.remove(what.segmentId);
        clearLevelCache();
      } else if (what is VlogSegment) {
        // Head in the clear and records sealed by segment id and offset
        // (14 §5.3): the bytes move as they are, in 256-page slices.
        for (var done = 0; done < pages; done += 256) {
          final n = pages - done < 256 ? pages - done : 256;
          store.writeExtentClear(
              to + done, store.readExtentClear(start + done, n));
        }
        what.startPage = to;
      }
      store.freeExtent(start, pages);
    }
  }

  /// Ends the file at its highest live page. The commit rewrites tree 1 at
  /// that page while the live superblock still names the old tree 1, so the
  /// cut is skipped when the two could overlap (Rust `cut_tail`).
  /// Whether it cut.
  bool _cutTail() {
    var high = 2;
    void top(int end) => high = end > high ? end : high;
    for (var l = 0; l <= lastLevel; l++) {
      for (final r in refsAt(l)) {
        top(r.startPage + r.pages);
      }
    }
    for (final v in vlog.segments.values) {
      if (v.startPage != 0) top(v.startPage + v.pageCount);
    }
    for (final h in store.held.entries) {
      top(h.key + h.value.$2);
    }
    for (final t in _relocatableTrees) {
      for (final p in t.reachablePages()) {
        top(p + 1);
      }
    }
    // A retained snapshot or checkpoint can still read what it freed: an
    // extent tagged past the floor stays above the cut (01 §6).
    for (final e in store.freeExtents) {
      if (e.commitId > minRetainedCommit) {
        top(e.startPage + e.pages);
      }
    }
    final old = freelist.reachablePages().toList();
    // Never below a page that is neither free nor tree 1's own (F-054).
    // Keyed by end page: O(extents), not O(pages) (F-167).
    final startByEnd = <int, int>{
      for (final p in old) p + 1: p,
      for (final e in store.freeExtents) e.startPage + e.pages: e.startPage,
    };
    var end = store.pageCount;
    while (end > high) {
      final start = startByEnd[end];
      if (start == null) break;
      end = start > high ? start : high;
    }
    high = end;
    final room = old.length + 8;
    // Tree 1's own pages just above the live data: cut above them instead
    // (they are freed below the cut once the new free tree is written).
    for (final p in old) {
      if (p >= high && p < high + room) high = p + 1;
    }
    if (high + room >= store.pageCount ||
        old.any((p) => p >= high && p < high + room)) {
      return false;
    }
    store.cutAt(high);
    // Released here rather than by the commit, which would read it back from
    // past the new end.
    for (final p in old) {
      if (p < high) store.free(p);
    }
    freelist.dropRoot();
    _shrinkCommit();
    // Only now: until that superblock, the old one named pages past it.
    store.truncateFile();
    return true;
  }

  /// Drops a part-done compaction, §5.2.
  ///
  /// "The partially built output is just a prefix — abandoning it costs the
  /// work done and nothing else, and no reader can see it." Called whenever
  /// the manifest moves under a job: a checkpoint restore, or a repair.
  /// Its placed outputs are owned by nothing, so their pages go back.
  void abandonCompaction() {
    for (final r in _job?.outputs ?? const <SegmentRef>[]) {
      store.freeExtent(r.startPage, r.pages);
    }
    _job = null;
  }

  /// Merges everything down into the last level.
  ///
  /// The public "make it tidy" operation, and what the P8 harness calls: it
  /// forces the last-level compaction that promotion and cold-tier collection
  /// hang off (§6.3, §6.8).

  // ponytail: dormant 1.x maintenance, deleted in N4.
  // ignore: unused_element
  void _compactAll() {
    _flushS();
    drainCompaction();
    // F-039: every level in one job, as Java's `compactLevels(0, last - 1)`.
    // Merging one level at a time put L0 into the last level while L1 still
    // held older versions, so §5's condition 3 failed silently: a tombstone was
    // dropped over a version outside the job, and the key came back.
    // F-233: a compaction into the last level can open a new one, so repeat
    // until nothing is left above whichever level is last.
    for (var last = -1; last != lastLevel;) {
      last = lastLevel;
      final upper = [for (var l = 0; l < last; l++) ...refsAt(l)];
      if (upper.isEmpty) break;
      _compactInto(upper, last);
    }
  }

  /// Collects the cold tier until `locality_debt` is back inside its bound.
  ///
  /// **§6.9's bound is on the state, not on the moment a compaction starts.**
  /// A merge that promotes a fresh generation without collecting — because the
  /// debt was inside the bound when it began — leaves a new surplus run behind
  /// and can end *above* it, and nothing looks again until the next compaction
  /// happens to. At 20 000 documents that window never showed; at 2×10⁵ the
  /// aged scan ended at 25.6 % debt against a 20 % bound, which is the failure
  /// `REPORT.md` asked for when it said "P8 is a claim about databases that get
  /// old and large, and only one of those two has been tested".
  ///
  /// F-236: each pass is [_mergeColdRuns], bounded; it was a recluster of the
  /// whole last level, every cold value rewritten, run to completion.
  void collectWhileOverDebt({int maxPasses = 4}) {
    final outer = _collecting;
    final outerInline = _inlineOnly;
    _collecting = true;
    _inlineOnly = true;
    try {
      var passes = 0;
      var debt = vlog.localityDebt;
      while (debt * 100 > localityDebtPct && passes++ < maxPasses) {
        if (!_mergeColdRuns()) return;
        // F-209: a pass that did not lower the debt cannot be helped by
        // another (values too big to pack runs to `vlog_segment_bytes`); four
        // of them rewrote 1 GB of 16 MiB values four times over in one commit.
        final after = vlog.localityDebt;
        if (after >= debt) return;
        debt = after;
      }
    } finally {
      _collecting = outer;
      _inlineOnly = outerInline;
    }
  }

  /// F-236: cold runs one debt pass merges at most.
  static const debtPassRuns = 16;

  /// §6.8 for the debt bound: merges the least-live sealed cold runs, at most
  /// [debtPassRuns] of them and one `vlog_segment_bytes` of live data, as a
  /// streaming k-way merge (each run is already key-ordered, so the output is
  /// one clustered run). Memory is one record per run. Returns whether it
  /// merged anything.
  bool _mergeColdRuns() {
    _clusterStep(); // F-243: a pass in progress first
    final pass = _debtPass();
    if (pass == null) return false;
    _clustering = _MoveJob(pass);
    _clusterStep();
    return true;
  }

  /// The least-live sealed cold runs, at most [debtPassRuns] of them and one
  /// `vlog_segment_bytes` of live data; null under two.
  List<VlogSegment>? _debtPass() {
    // Under a snapshot too: only current records move, a rewrite's fresh seq
    // is above every snapshot, and a victim an older cell still names is not
    // freed ([_finishCollection]).
    vlog.sealCold();
    final runs = vlog.segments.values
        .where((s) =>
            s.sealed && s.tier == VlogTier.cold && s.liveBytes > 0)
        .toList()
      ..sort((a, b) => a.liveBytes.compareTo(b.liveBytes));
    final pass = <VlogSegment>[];
    var moved = 0;
    for (final s in runs) {
      if (pass.length >= debtPassRuns ||
          (pass.length >= 2 && moved + s.liveBytes > vlog.segmentBytes)) {
        break;
      }
      moved += s.liveBytes;
      pass.add(s);
    }
    return pass.length < 2 ? null : pass;
  }

  /// F-243: the debt pass in progress, resumed by each [_clusterStep].
  _MoveJob? _clustering;
  double _debtBefore = 0;
  bool _debtStuck = false;

  /// F-243: about [budget] bytes of a debt pass (§6.9) read or written, as
  /// promotion (F-239) and Java's F-240; null runs the rest of the pass. A
  /// whole pass (four of them, after every paced compaction) ran on the
  /// writer's thread: a 17 s commit and 18x Rust's overwrite time at P2.
  /// Survivors are sorted by key, so the output is one clustered run.
  void _clusterStep([int? budget]) {
    if (_promoting != null || _spacing != null) return; // one move job
    var j = _clustering;
    if (j == null) {
      if (budget == null ||
          _debtStuck ||
          vlog.localityDebt * 100 <= localityDebtPct) {
        return;
      }
      final pass = _debtPass();
      if (pass == null) return;
      j = _clustering = _MoveJob(pass);
      _debtBefore = vlog.localityDebt;
      _offload(j);
    }
    final outer = _collecting;
    _collecting = true;
    try {
      if (_moveStep(j, budget ?? 1 << 50)) {
        _clustering = null;
        _finishCollection();
        coldCollections++;
        // F-209 (lost in F-243): a pass that did not lower the debt cannot
        // be helped by another until a compaction changes the runs.
        if (vlog.localityDebt >= _debtBefore) _debtStuck = true;
      }
    } finally {
      _collecting = outer;
    }
  }

  /// §6.8 steps 2-4 for one record: appended cold and its pointer rewritten
  /// only if the current entry for its key names this exact record.
  bool _moveIfLive(VlogPointer ptr, Uint8List uk, Uint8List value) {
    // F-244: one lookup decides liveness and supplies the expiry.
    final cur = _winnerAt(uk, null, expiry: false);
    if (cur == null || cur.valueKind != ValueKind.vlog) return false;
    final p = VlogPointer.decode(cur.value);
    if (p.segmentId != ptr.segmentId || p.offset != ptr.offset) return false;
    _rewrite(ptr, uk, value, cur.expiryMs);
    return true;
  }

  /// §6.8 steps 2-4 once liveness is decided: appended cold, the pointer
  /// rewritten, the old record dead.
  void _rewrite(VlogPointer ptr, Uint8List uk, Uint8List value, int? expiryMs) {
    final treeId = ByteData.sublistView(uk).getUint32(0);
    final cke = Uint8List.sublistView(uk, 4);
    final seq = _nextSeq++;
    final moved = vlog.append(
        treeId: treeId,
        ckeKey: Uint8List.fromList(cke),
        value: value,
        seq: seq,
        tier: VlogTier.cold);
    final ik = internalKey(treeId, cke, seq, Op.put);
    _memtable[ik] = _Pending(ik, ValueKind.vlog, moved.encode(),
        expiryMs: expiryMs);
    _touch(treeId, cke);
    vlog.markDead(ptr);
  }

  // -------------------------------------------------------------------------
  // M9.3: value-log moves scanned off the writer's isolate
  // -------------------------------------------------------------------------

  /// Scans a move job's victims on a read-only view of the last commit in
  /// another isolate and returns the survivors sorted by key, or null if a
  /// victim is not in that view. Set by `DatabaseFile` for a plaintext file
  /// writer; null (in memory, encrypted) scans inline.
  Future<List<_Survivor>?> Function(List<int> victimIds)? _offloadScan;

  /// Keys written since the last commit, while a scanned job may still be
  /// applied: their snapshot verdict may be stale. Hashes, so a collision
  /// only costs the full lookup.
  final Set<int> _recent = {};
  bool _rangeSince = false;
  int _remoteActive = 0;

  /// Jobs scanned by the worker, and ones that fell back inline.
  int workerJobs = 0, workerFallbacks = 0;

  /// Worker survivors rewritten without a lookup.
  int workerFastMoves = 0;

  /// Set while a synchronous caller needs a job finished now (`compact`,
  /// close, an unbounded pass): no offload, and a scan in flight is redone
  /// inline.
  bool _inlineOnly = false;

  static int _keyHash(int treeId, List<int> cke) =>
      Object.hash(treeId, Object.hashAll(cke));

  void _touch(int treeId, List<int> cke) {
    if (_offloadScan != null) _recent.add(_keyHash(treeId, cke));
  }

  /// At a commit with no scanned job pending, every later reader view
  /// includes what is recorded so far.
  void _commitTouched() {
    if (_remoteActive > 0) return;
    _recent.clear();
    _rangeSince = false;
  }

  /// A paced job waits for the next commit, whose state the worker reads:
  /// a write still in the memtable could make a victim record live that the
  /// last commit calls dead.
  _MoveJob? _awaitCommit;

  int _sinceYield = 0;

  /// A worker's answer is an event; a writer that never leaves the
  /// microtask queue would never see it.
  Future<void> _yieldToWorker() async {
    if (_remoteActive > 0 && ++_sinceYield >= 256) {
      _sinceYield = 0;
      await Future<void>.delayed(Duration.zero);
    }
  }

  void _offload(_MoveJob j) {
    if (_offloadScan == null || _inlineOnly) return;
    j.remote = true;
    _remoteActive++;
    workerJobs++;
    _awaitCommit = j;
  }

  void _scanRemote(_MoveJob j) {
    if (!j.remote) return;
    // The scan reads this commit, which holds every write so far; only keys
    // written from here on can be newer than its verdict. One job at a time,
    // so nothing else needs them (while any job was pending they were kept,
    // and every apply took the full lookup).
    _recent.clear();
    _rangeSince = false;
    final token = j.token = Object();
    unawaited(_offloadScan!([for (final s in j.runs) s.id]).then((r) {
      if (!identical(j.token, token) || _closed) return;
      if (r == null) {
        _unremote(j);
        return;
      }
      j.live.addAll(r);
      j.fast = true;
    }, onError: (Object _) {
      if (identical(j.token, token)) _unremote(j);
    }));
  }

  /// Back to an inline scan from the start; a late worker answer is dropped.
  void _unremote(_MoveJob j) {
    if (!j.remote) return;
    j.remote = false;
    j.token = null;
    if (identical(_awaitCommit, j)) _awaitCommit = null;
    j.live.clear();
    j.fast = false;
    _remoteActive--;
    workerFallbacks++;
  }

  void _remoteDone(_MoveJob j) {
    if (!j.remote) return;
    if (identical(_awaitCommit, j)) _awaitCommit = null;
    j.remote = false;
    j.token = null;
    _remoteActive--;
  }

  /// A worker survivor: rewritten without a lookup unless its key was
  /// written since the snapshot it was decided on.
  bool _applyMoved(VlogPointer ptr, Uint8List uk, Uint8List value, int? expiryMs) {
    if (_rangeSince ||
        _recent.contains(_keyHash(
            ByteData.sublistView(uk).getUint32(0), Uint8List.sublistView(uk, 4)))) {
      return _moveIfLive(ptr, uk, value);
    }
    workerFastMoves++;
    _rewrite(ptr, uk, value, expiryMs);
    return true;
  }

  /// The survivors of [victimIds] as this engine (a read-only view) sees
  /// them, sorted by key; null if one is not in this view.
  List<_Survivor>? _liveSurvivors(List<int> victimIds) {
    final out = <_Survivor>[];
    for (final id in victimIds) {
      final seg = vlog.segments[id];
      if (seg == null || !seg.sealed) return null;
      for (final (ptr, treeId, key, value) in seg.scan(crypto: vlog.crypto)) {
        out.add((ptr, userKeyPrefix(treeId, key), value, null));
      }
    }
    // F-250: liveness in key order, as the inline scan.
    out.sort((a, b) => compareKeys(a.$2, b.$2));
    final live = <_Survivor>[];
    for (final (ptr, uk, value, _) in out) {
      final cur = _winnerAt(uk, null, expiry: false);
      if (cur == null || cur.valueKind != ValueKind.vlog) continue;
      final p = VlogPointer.decode(cur.value);
      if (p.segmentId != ptr.segmentId || p.offset != ptr.offset) continue;
      live.add((ptr, uk, value, cur.expiryMs));
    }
    return live;
  }

  /// §6.8 invariant 1: the current entry for [uk] names exactly [ptr].
  bool _isLive(VlogPointer ptr, Uint8List uk) {
    final cur = _winnerAt(uk, null, expiry: false);
    if (cur == null || cur.valueKind != ValueKind.vlog) return false;
    final p = VlogPointer.decode(cur.value);
    return p.segmentId == ptr.segmentId && p.offset == ptr.offset;
  }

  /// Publishes the rewrites, then frees the victims no cell names any more
  /// (F-055: the counters alone are not proof).
  void _finishCollection() {
    _boundsDebt = null;
    _flushS();
    vlog.reclaimEmpty(referenced: referencedVlogSegments);
  }

  /// One step of [j], about [budget] bytes scanned or written; true when it
  /// is over. F-239: a step boundary lets writes, compaction and collection
  /// run in between, so the write side rechecks liveness ([_moveIfLive]).
  /// ponytail: survivors stay in memory across steps (at most one
  /// `vlog_segment_bytes`, as the one-shot move held); spill if it matters.
  bool _moveStep(_MoveJob j, int budget) {
    // Collected and freed meanwhile: stop reading its extent.
    // F-243: a debt pass stops there too, as Java's; what it rewrote is
    // garbage in the runs it leaves.
    for (final s in j.runs) {
      if (!identical(vlog.segments[s.id], s)) {
        _remoteDone(j);
        return true;
      }
    }
    if (j.remote && !j.fast) {
      // M9.3: the worker has not answered; a synchronous caller redoes the
      // scan inline. F-249: so does a job whose scan has waited one segment's
      // worth of steps for a commit to start it: one job per commit starved
      // the space pass under large transactions (P2 commits every 100k puts:
      // vlog 3.3x live at 1M).
      final starved = identical(j, _spacing) &&
          identical(_awaitCommit, j) &&
          (j.waited += budget) >= vlog.segmentBytes;
      if (!_inlineOnly && budget < 1 << 50 && !starved) return false;
      _unremote(j);
    }
    if (j.fast && !j.scanned) {
      j.scanned = true;
      vlog.sealCold();
      _sizeColdFor(j);
    }
    var spent = 0;
    // F-250: read the victims whole, then decide liveness in key order.
    // In segment order each lookup landed on cold index pages (P2 6M: 49 %
    // of the writer, a third of it page CRCs); in key order consecutive
    // lookups share them.
    while (!j.scanned && !j.read) {
      if (spent >= budget) return false;
      final w = j.walk;
      if (w == null || !w.moveNext()) {
        if (j.run < j.runs.length) {
          j.walk = j.runs[j.run++].scan(crypto: vlog.crypto).iterator;
          continue;
        }
        j.read = true;
        j.walk = null;
        j.pending.sort((a, b) => compareKeys(a.$2, b.$2));
        break;
      }
      final (ptr, treeId, key, value) = w.current;
      spent += ptr.len;
      j.pending.add((ptr, userKeyPrefix(treeId, key), value, null));
    }
    while (!j.scanned) {
      if (spent >= budget) return false;
      if (j.checked == j.pending.length) {
        j.scanned = true;
        j.pending.clear();
        vlog.sealCold();
        _sizeColdFor(j);
        break;
      }
      final r = j.pending[j.checked++];
      spent += r.$1.len;
      if (_isLive(r.$1, r.$2)) j.live.add(r);
    }
    // F-248: between steps a compaction resets the sizing; restate it.
    vlog.nextColdBytes = j.coldLeft;
    while (j.next < j.live.length) {
      if (spent >= budget) return false;
      final (ptr, uk, value, expiryMs) = j.live[j.next++];
      j.coldLeft -= value.length + 32;
      if (j.fast
          ? _applyMoved(ptr, uk, value, expiryMs)
          : _moveIfLive(ptr, uk, value)) {
        spent += value.length;
      }
    }
    vlog.sealCold();
    vlog.nextColdBytes = 0; // F-248: what the job did not use
    _remoteDone(j);
    return true;
  }

  /// F-248: the cold runs [j] opens are sized for its survivors, as Rust's
  /// `next_cold_bytes` per move job (F-094); 32 bytes per record of framing.
  /// A full extent per open left each promoted run's rollover ~5 % used:
  /// P2 6M load, 12.4 GB reserved for 6.2 GB.
  void _sizeColdFor(_MoveJob j) {
    var bytes = 0;
    for (final r in j.live) {
      bytes += r.$3.length + 32;
    }
    j.coldLeft = bytes;
  }

  /// §6.3 (F-237): sealed hot segments a last-level compaction has passed.
  final List<int> _promoteDue = [];

  void _queueHotPromotion() {
    // The control that measures what promotion is worth turns it off.
    if (!policy.clusteredPromotion) return;
    for (final v in vlog.segments.values) {
      if (v.tier == VlogTier.hot &&
          v.sealed &&
          v.liveBytes > 0 &&
          !_promoteDue.contains(v.id) &&
          _promoting?.runs.first.id != v.id) {
        _promoteDue.add(v.id);
      }
    }
  }

  /// F-239: the promotion in progress, resumed by each [_promoteStep].
  _MoveJob? _promoting;

  /// §6.3 (F-237): one step of promotion, about [compactionStepBytes] of a
  /// due hot segment ([_moveStep]). Promoting inside the last-level merge read
  /// every value with its own random read, in key order (F-235: a ~17 min
  /// commit at P2).
  // ponytail: dormant 1.x maintenance, deleted in N4.
  // ignore: unused_element
  void _promoteStep() {
    // F-241: one move job writes the cold run at a time; interleaved steps
    // cut each other's runs.
    if (_spacing != null || _clustering != null) return;
    var j = _promoting;
    // F-249: a queued space pass goes first. Promotion is due again the
    // moment a victim's job ends, so it took the slot back every time and a
    // pass starved (P2 6M: one pass, 73 MB moved, vlog 2.6x live).
    if (j == null && _spaceDue.isNotEmpty) return;
    while (j == null) {
      if (_promoteDue.isEmpty) return;
      final v = vlog.segments[_promoteDue.removeLast()];
      if (v != null && v.tier == VlogTier.hot) j = _MoveJob([v]);
    }
    if (!identical(_promoting, j)) _offload(j);
    _promoting = j;
    final outer = _collecting;
    _collecting = true;
    try {
      if (_moveStep(j, compactionStepBytes ?? profile.compactionStepBytes)) {
        _promoting = null;
        _finishCollection();
      }
    } finally {
      _collecting = outer;
    }
  }

  /// §6.8 for `vlog_space_target_pct` (F-150): sealed segments at most half
  /// live, least live first, until one `vlog_segment_bytes` of live data has
  /// moved. Each victim's survivors (bounded by its size) are sorted, so its
  /// output is a clustered run.
  ///
  /// F-241: queues the pass; [_spaceStep] runs it. A pass run whole after a
  /// paced compaction read every victim in full on the writer's thread (580 s
  /// at P2: the cap is on live bytes moved, not bytes read).
  void _collectOverSpaceTarget() {
    if (_spacing != null || _spaceDue.isNotEmpty) return; // one in progress
    if (vlog.allocatedBytes * 100 <= vlog.liveBytes * spaceBudgetPct) {
      return;
    }
    final victims = vlog.segments.values
        .where((s) => s.sealed && s.liveBytes * 2 <= s.bytes)
        .toList()
      ..sort((a, b) =>
          (a.liveBytes / (a.bytes == 0 ? 1 : a.bytes))
              .compareTo(b.liveBytes / (b.bytes == 0 ? 1 : b.bytes)));
    if (victims.isEmpty) return;
    _spaceDue.addAll(victims.reversed.map((v) => v.id));
    _spaceMoved = 0;
  }

  /// F-241: victims of the queued space pass, least live last (popped first).
  final List<int> _spaceDue = [];

  /// F-241: the victim being moved, resumed by each [_spaceStep].
  _MoveJob? _spacing;

  /// Live bytes the space pass in progress has taken.
  int _spaceMoved = 0;

  /// F-241: about [budget] bytes of the space pass read or written, as
  /// promotion (F-239); null runs the rest of the pass. A dead victim is not
  /// read: [_finishCollection]'s reclaim retires it.
  // ponytail: dormant 1.x maintenance, deleted in N4.
  // ignore: unused_element
  void _spaceStep([int? budget]) {
    // F-241: one move job at a time
    if (_promoting != null || _clustering != null) return;
    final outer = _collecting;
    _collecting = true;
    try {
      while (true) {
        var j = _spacing;
        if (j == null) {
          if (_spaceDue.isEmpty) return;
          final v = vlog.segments[_spaceDue.removeLast()];
          if (v == null || _promoting?.runs.first.id == v.id) continue;
          if (v.liveBytes > 0 &&
              _spaceMoved > 0 &&
              _spaceMoved + v.liveBytes > vlog.segmentBytes) {
            _spaceDue.clear();
            _finishCollection();
            return;
          }
          _spaceMoved += v.liveBytes;
          if (v.liveBytes > 0) {
            j = _spacing = _MoveJob([v]);
            if (budget != null) _offload(j);
          }
        }
        if (j != null) {
          if (!_moveStep(j, budget ?? 1 << 50)) return;
          _spacing = null;
        }
        if (_spaceDue.isEmpty) {
          _finishCollection();
          return;
        }
        if (budget != null && j != null) return;
      }
    } finally {
      _collecting = outer;
    }
  }

  /// Runs a whole compaction to completion. The bulk path.
  ///
  /// Used by [compact], which `spec/12-profiles.md` §4 exempts from the stall
  /// budget because the application asked for it explicitly. The incremental
  /// path is [beginCompaction] + [stepCompaction] + [finishCompaction].
  void _compactInto(List<SegmentRef> inputs, int target,
      {bool forceRecluster = false}) {
    final job = beginCompaction(inputs, target, forceRecluster: forceRecluster);
    if (job == null) return;
    while (!stepCompaction(job)) {}
    finishCompaction(job);
  }

  /// Sets a compaction up without doing any of its work, §5.2.
  CompactionJob? beginCompaction(List<SegmentRef> inputs, int target,
      {bool forceRecluster = false}) {
    if (inputs.isEmpty) return null;
    final levelled = target == lastLevel;
    final all = <SegmentRef>[...inputs];
    final seen = {for (final r in inputs) r.segmentId};
    if (levelled) {
      // The last level is disjoint, so the compaction must include every
      // last-level segment whose range the inputs touch — that is also §5's
      // condition 3, the one that makes dropping a superseded version legal.
      //
      // **The test is on USER keys, and testing it on internal keys is a
      // silent correctness bug.** An internal key is
      // `tree_id || CKE(key) || ~seq || op` (§1), so two segments holding
      // *different versions of the same key* occupy disjoint internal-key
      // ranges — one holds `~11 … ~5`, the other `~4 … ~1`. An overlap test on
      // internal keys reports them as non-overlapping, the merge leaves both
      // in place, and the last level stops being disjoint while every
      // structural check still passes (`04-segments.md` §3.1.1).
      final lo = _userLow(_minOf(inputs));
      final hi = _maxOf(inputs);
      for (final r in refsAt(lastLevel)) {
        if (seen.contains(r.segmentId)) continue;
        if (compareKeys(_userLow(r.minKey), hi) <= 0 &&
            compareKeys(r.maxKey, lo) >= 0) {
          all.add(r);
        }
      }
      // §3.1 (F-161): an undersized neighbour joins, or sequential keys
      // leave a trail of tiny last-level segments that nothing merges.
      SegmentRef? before, after;
      for (final r in refsAt(lastLevel)) {
        if (seen.contains(r.segmentId) || all.contains(r)) continue;
        if (compareKeys(r.maxKey, lo) < 0 &&
            (before == null || compareKeys(r.maxKey, before.maxKey) > 0)) {
          before = r;
        }
        if (compareKeys(_userLow(r.minKey), hi) > 0 &&
            (after == null || compareKeys(r.minKey, after.minKey) < 0)) {
          after = r;
        }
      }
      final small = (segmentTargetBytes ?? profile.segmentTargetBytes) ~/ 4;
      for (final r in [before, after]) {
        if (r != null && r.pages * pageSize < small) all.add(r);
      }
    }

    // §6.8 step 1: collection is triggered by whichever bound is breached
    // first — the space target, or the locality debt. The two have the same
    // cause (surplus runs) without being the same quantity.
    // F-236: only on request (conversion). Collection by either bound is now
    // [collectWhileOverDebt] and [_collectOverSpaceTarget], each bounded; a
    // recluster rewrote every cold value with the whole last level.
    final recluster = levelled && forceRecluster;
    // F-094: a last-level compaction moves at most every live value into one
    // fresh cold run.
    // ponytail: 2x + 64 KiB covers the framing a re-encrypted record adds
    // (keys and tags are not in liveBytes); a run that still overflows rolls
    // over into a full extent, as Rust's.
    if (levelled) vlog.nextColdBytes = 2 * vlog.liveBytes + (64 << 10);

    // **The group is decided before the outputs are built, not after.**
    // `group` is written into each segment's header (§2.1) *and* into its
    // manifest key (§3.2), and `13-operations.md` §3 rebuilds the manifest by
    // reading it back out of the headers — so a header that disagrees makes the
    // rebuild silently re-file two disjoint runs into one group, which then
    // overlaps and breaks §4's early exit. The verifier of `verify.dart` is
    // what caught that, which is the rot `13-operations.md` §3 says the check
    // exists to prevent.
    // F-189: an in-place merge takes the whole level, so group 0 is free.
    final inPlace = inputs.every((r) => r.level == target);
    final group = levelled || inPlace ? 0 : _freeGroup(target);

    // §9: an expired entry may be dropped only when its deadline is older than
    // the oldest live snapshot's wall-clock floor.
    final floor = _liveSnapshots.isEmpty
        ? nowMs
        : _liveSnapshots
            .map((s) => s.takenAtMs == 0 ? nowMs : s.takenAtMs)
            .reduce((a, b) => a < b ? a : b);

    return CompactionJob(
      inputs: all,
      target: target,
      levelled: levelled,
      group: group,
      sources: RunCursor.of(this, all),
      out: _builder(level: target, group: group),
      // §5's conditions 2 and 3: a version may be dropped only at the last
      // level, and only once the version superseding it is visible to every
      // live snapshot.
      retained: minRetainedSeq,
      published: visibleSeq,
      nowMs: floor,
      recluster: recluster,
    );
  }

  /// Merges at most [budgetBytes] and returns true when the job is finished.
  ///
  /// §5.2: "A step boundary is any point between two output leaf pages." This
  /// yields at a **user-key** boundary, which is stricter — two versions of one
  /// key must not be split across output segments (§3.1) — and is therefore
  /// always a legal place to stop.
  bool stepCompaction(CompactionJob job, {int? budgetBytes}) {
    if (job.exhausted) return true;
    job.steps++;
    final startBytes = job.bytesMerged;

    while (true) {
      // Pick the smallest internal key across the sources. Newest-first is
      // built into the key: seq is inverted (§1), so the first entry seen for
      // a user key is the newest version of it.
      RunCursor? pick;
      for (final c in job.sources) {
        if (!c.isValid) continue;
        if (pick == null || compareKeys(c.key(), pick.key()) < 0) pick = c;
      }
      if (pick == null) {
        job.exhausted = true;
        return true;
      }

      final rec = pick.record();
      final parsed = parseInternalKey(rec.internalKey);
      final userKey =
          Uint8List.sublistView(rec.internalKey, 0, rec.internalKey.length - 9);
      final isNewest = job.lastUserKey == null ||
          compareKeys(job.lastUserKey!, userKey) != 0;

      if (isNewest) {
        // The only legal step boundary, checked before anything is consumed.
        if (budgetBytes != null &&
            job.bytesMerged - startBytes >= budgetBytes) {
          return false;
        }
        job.lastUserKey = Uint8List.fromList(userKey);
        job.newestSeq = parsed.seq;
        // A segment boundary is only legal between user keys: two versions of
        // one key in two segments of the same disjoint run would break the
        // "at most one segment per group covers a key" invariant of §3.1.
        if (job.out.bytes >= (segmentTargetBytes ?? profile.segmentTargetBytes) ||
            job.out.treeSpanFull(rec.internalKey)) {
          _rotate(job);
        }
        if (job.levelled &&
            (rec.op == Op.delete ||
                _isExpired(rec, job.nowMs) && rec.op != Op.rangeDelete) &&
            rec.seq <= job.retained) {
          // §5: a tombstone may be dropped when the compaction reaches the
          // last level **and** its own seq is at or below the oldest live
          // snapshot's. The second half is not optional: a snapshot older than
          // the tombstone still sees the versions it hides, so dropping the
          // tombstone alone would resurrect them for every later reader.
          if (rec.valueKind == ValueKind.blob) job.deadBlobs.add(rec.value);
          // F-145: a dropped expired value's record is dead too, or its
          // segment is never reclaimed (and a conversion never finishes).
          if (rec.valueKind == ValueKind.vlog) {
            job.dead.add(VlogPointer.decode(rec.value));
          }
        } else {
          job.out.add(_promote(rec, parsed.treeId, job.dead, job.recluster,
              levelled: job.levelled));
        }
      } else if (job.newestSeq <= job.retained &&
          // F-033: a RANGE_DELETE is keyed at its start key but is not a
          // version of it; dropped as "superseded" by a newer put there, it
          // took every row it covered back with it.
          rec.op != Op.rangeDelete) {
        // §5 (F-150): a superseded version may be dropped at any level once
        // the version that supersedes it is visible to every live snapshot
        // (condition 2); the newer version shadows everything below it.
        if (rec.valueKind == ValueKind.vlog) {
          // §6.7 lets liveness be decremented only when a compaction has
          // *observed* the value superseded, which is here.
          job.dead.add(VlogPointer.decode(rec.value));
        }
        if (rec.valueKind == ValueKind.blob) job.deadBlobs.add(rec.value);
      } else {
        if (job.levelled && job.newestSeq <= job.published) {
          // Kept only because a snapshot older than the superseding version is
          // live: without it, §5 would have dropped this entry here.
          job.pinned += rec.value.length + rec.internalKey.length;
        }
        // F-144: a recluster moves pinned versions' values too, or a
        // conversion under a live snapshot never leaves their segment.
        job.out.add(job.recluster
            ? _promote(rec, parsed.treeId, job.dead, true,
                levelled: job.levelled)
            : SegEntry(rec.internalKey, rec.valueKind, rec.value,
                expiryMs: rec.expiryMs));
      }
      // F-235: a promoted value was read and rewritten; it is the step's cost.
      job.bytesMerged +=
          rec.internalKey.length + rec.value.length + job.dead.takeMoved();
      pick.next();
    }
  }

  void _rotate(CompactionJob job) {
    if (job.out.entryCount == 0) return;
    job.outputs.add(place(Segment(job.out.build(), pageSize),
        level: job.target, group: job.group, admit: false));
    job.out = _builder(level: job.target, group: job.group);
  }

  /// Publishes a finished job: retire the inputs, add the outputs, §5 and §5.2.
  void finishCompaction(CompactionJob job) {
    _boundsDebt = null;
    if (!_committing && publisher != null) _publishDue = true;
    _rotate(job);
    for (final r in job.inputs) {
      _retire(r);
    }
    for (final r in job.outputs) {
      manifest.add(r);
    }
    _levelCache.remove(job.target);
    _invalidateCandidateOrder();
    // F-233: levels by size. Once the last level holds more than
    // l0_trigger x segment_target_bytes x fanout^last, a new empty last level
    // opens below it; the old one, disjoint, is a valid one-group tiered
    // level. Otherwise the level above the last rewrites itself in place
    // until it is last/fanout, and the last grows with the data.
    final last = lastLevel;
    if (job.target == last && levels.levelCount < 16) {
      var cap = (levels.l0Trigger < 1 ? 1 : levels.l0Trigger) *
          (segmentTargetBytes ?? profile.segmentTargetBytes);
      for (var i = 0; i < last; i++) {
        cap *= levels.fanout < 2 ? 2 : levels.fanout;
      }
      if (_bytesOf(refsAt(last)) > cap) {
        levels = LevelPolicy(
            l0Trigger: levels.l0Trigger,
            tierWidth: levels.tierWidth,
            overlapBound: levels.overlapBound,
            levelCount: levels.levelCount + 1,
            fanout: levels.fanout);
        _invalidateCandidateOrder();
      }
    }

    if (job.levelled) pinnedBySnapshots = job.pinned;
    if (job.recluster) coldCollections++;
    if (job.levelled) _queueHotPromotion();
    _emit(StoreEvent(StoreEventKind.compacted,
        detail: 'level ${job.target}, ${job.outputs.length} segments, '
            '${job.inputs.length} inputs, ${job.steps} steps'));
    job.dead.applyTo(vlog);
    // F-050: 01 §5, "a very large value is reclaimed on its own".
    for (final b in job.deadBlobs) {
      final r = ByteReader(b);
      final start = r.u64(), len = r.u32();
      store.freeExtent(start, blobPages(start, len));
    }
    vlog
      ..sealCold()
      ..reclaimEmpty(referenced: referencedVlogSegments);

    // §6.9's bound is a MUST on the *state*, and promotion is what moves it:
    // every levelled compaction lands a fresh cold generation, so a database
    // written without anyone ever calling `compact()` accumulates one surplus
    // run per compaction and ends over the bound with nothing looking. It read
    // 45 % on a plainly written 400-document database, which §11's invariant
    // 11 flags and which the writer had no way to see.
    //
    // Collection compacts, so the flag is what stops it recursing into itself.
    // After **every** compaction, not only a levelled one. Promotion into the
    // cold tier is what creates a generation, and by the time
    // `finishCompaction` runs the job that did it no longer reports itself as
    // levelled — so gating on `job.levelled` never fired, and a database
    // written without anyone calling `compact()` accumulated one surplus run
    // per compaction and ended at 45 % against a 20 % bound with nothing
    // looking. Collection compacts, so `_collecting` is what stops the
    // recursion.
    if (autoCollect && !_collecting) {
      _collecting = true;
      try {
        // F-243: the debt pass is stepped by the write path.
        _debtStuck = false;
        _collectOverSpaceTarget();
      } finally {
        _collecting = false;
      }
    }
  }

  /// §6.8's collection runs automatically once §6.9's bound is exceeded.
  /// Off only for the controls that measure what it is worth.
  bool autoCollect = true;
  bool _collecting = false;

  /// The lowest group id not in use at [level].
  ///
  /// One compaction's output is one **disjoint run**, so it becomes one group.
  /// That is range partitioning (§3.1): a lookup consults at most one segment
  /// per group and there are at most `overlap_bound` groups, which converts an
  /// unbounded read tail into a bounded one.
  int _bytesOf(List<SegmentRef> refs) =>
      refs.fold(0, (n, r) => n + r.pages * pageSize);

  int _freeGroup(int level) {
    final used = groupsAt(level);
    for (var g = 0; g < 256; g++) {
      if (!used.contains(g)) return g;
    }
    throw const LimitException('a tiered level cannot hold 256 groups');
  }

  /// The user-key prefix of a segment bound, for the disjointness test.
  ///
  /// Conservative in both directions, which is what a correctness test wants:
  /// `min_key` may have been *shortened* by §2.1's truncation and is then
  /// already at or below every user key in the segment, and an internal key is
  /// always at or above its own user prefix, so an untruncated `max_key` is a
  /// valid upper bound on user keys as it stands. Erring toward "overlaps"
  /// merges more than strictly necessary; erring the other way loses a key.
  static String _hexBound(Uint8List b) {
    final sb = StringBuffer();
    for (var i = 0; i < b.length && i < 8; i++) {
      sb.write(b[i].toRadixString(16).padLeft(2, '0'));
    }
    if (b.length > 8) sb.write('…');
    return sb.toString();
  }

  static Uint8List _userLow(Uint8List bound) => bound.length >= 13
      ? Uint8List.sublistView(bound, 0, bound.length - 9)
      : bound;

  Uint8List _minOf(List<SegmentRef> refs) {
    var m = refs.first.minKey;
    for (final r in refs) {
      if (compareKeys(r.minKey, m) < 0) m = r.minKey;
    }
    return m;
  }

  Uint8List _maxOf(List<SegmentRef> refs) {
    var m = refs.first.maxKey;
    for (final r in refs) {
      if (compareKeys(r.maxKey, m) > 0) m = r.maxKey;
    }
    return m;
  }

  /// §9: an entry whose `expiry_ms` is at or before the clock is invisible,
  /// "treated exactly as a `DELETE`". Evaluated at read time, so it is exact
  /// regardless of when compaction runs.
  static bool _isExpired(SegRecord rec, int nowMs) =>
      rec.expiryMs != null && rec.expiryMs! <= nowMs;

  /// §6.3 — **during a compaction that outputs the last level**, every
  /// surviving hot-tier value is promoted into a cold segment. The entries
  /// arrive in internal-key order, so the cold log is key-clustered for free.
  ///
  /// The `levelled` gate is the whole mechanism and it was missing. Promoting
  /// during a tiered merge produces a cold run ordered by that merge rather
  /// than by key, and — worse — one that collection can never reach:
  /// [collectWhileOverDebt] reclusters *last-level* segments, and a database
  /// whose compactions never reached the last level had no last-level segments
  /// at all. It accumulated one unreachable cold generation per compaction and
  /// sat at 45 % locality debt against a 20 % bound, with collection running
  /// and returning immediately every time.
  SegEntry _promote(
      SegRecord rec, int treeId, DeadTally dead, bool recluster,
      {required bool levelled}) {
    // §6.3 (F-237): hot values are promoted after the job, a segment at a
    // time ([_promoteStep]); only a recluster (conversion) moves them here.
    if (!levelled || !recluster) {
      return SegEntry(rec.internalKey, rec.valueKind, rec.value,
          expiryMs: rec.expiryMs);
    }
    if (rec.valueKind != ValueKind.vlog || !policy.clusteredPromotion) {
      return SegEntry(rec.internalKey, rec.valueKind, rec.value,
          expiryMs: rec.expiryMs);
    }
    final ptr = VlogPointer.decode(rec.value);
    // A snapshot's version may point into a collected segment (04 §6.8);
    // a recluster (conversion) moves it too, while the key still opens it.
    final seg = vlog.segments[ptr.segmentId] ?? vlog.retired[ptr.segmentId]?.$1;
    if (seg == null) {
      return SegEntry(rec.internalKey, rec.valueKind, rec.value,
          expiryMs: rec.expiryMs);
    }
    if (seg.tier == VlogTier.cold && !recluster) {
      // Already clustered within its own generation, and the log is inside its
      // space target, so leave it: §6.3's "values are written at most twice".
      return SegEntry(rec.internalKey, rec.valueKind, rec.value,
          expiryMs: rec.expiryMs);
    }
    final value = vlog.readValue(ptr);
    final pik = parseInternalKey(rec.internalKey);
    final cke = pik.cke;
    final moved = vlog.append(
      treeId: treeId,
      ckeKey: Uint8List.fromList(cke),
      value: value,
      seq: pik.seq,
      tier: VlogTier.cold,
    );
    dead
      ..add(ptr)
      ..moved += value.length;
    return SegEntry(rec.internalKey, ValueKind.vlog, moved.encode(),
        expiryMs: rec.expiryMs);
  }

  // -------------------------------------------------------------------------
  // Read path — `spec/04-segments.md` §4
  // -------------------------------------------------------------------------

  /// Every segment that may hold [userKeyPrefix], in the order §4 walks them.
  ///
  /// Manifest key-range pruning costs no I/O; the filter costs one page read
  /// of an already-hot page. What survives both is what gets descended into,
  /// and its count is `segments_probed_per_lookup`.
  /// Segments that may hold a `RANGE_DELETE` covering [userKeyPrefix], §4.
  ///
  /// **These MUST NOT be filter-pruned.** The filter holds the segment's
  /// *point* keys (§2.4); a range delete covers keys that are not in it, so
  /// filtering such a segment out loses the delete and resurrects a deleted
  /// key. `flags.HAS_RANGE_DELETES` exists exactly so this test costs no I/O.
  List<RangeDelete> rangeDeletesFor(Uint8List prefix) {
    final out = <RangeDelete>[];
    for (var l = 0; l <= lastLevel; l++) {
      for (final ref in refsAt(l)) {
        if (!ref.hasRangeDeletes) continue;
        for (final rd in segment(ref).rangeDeletes) {
          if (rd.covers(prefix)) out.add(rd);
        }
      }
    }
    if (_memtableRangeDeletes > 0) {
      for (final e in _memtable.entries) {
        final k = e.key;
        if (k[k.length - 1] != Op.rangeDelete) continue;
        final p = parseInternalKey(k);
        final r = ByteReader(e.value.value);
        final end = r.bytesCopy(r.uvar());
        final rd = RangeDelete(
          treeId: p.treeId,
          start: userKeyPrefix(p.treeId, Uint8List.fromList(p.cke)),
          end: userKeyPrefix(p.treeId, end),
          seq: p.seq,
        );
        if (rd.covers(prefix)) out.add(rd);
      }
    }
    return out;
  }

  /// Whether any live segment or buffered write carries a `RANGE_DELETE`.
  ///
  /// §4: "range deletes are rare, so the number of segments in `rd_sources` is
  /// normally zero." This makes that the *measured* common case rather than an
  /// assumption — with no range deletes anywhere, the read and scan paths skip
  /// the whole mechanism on one boolean instead of walking the manifest.
  bool get hasAnyRangeDeletes {
    // A counter, not a scan of the memtable — see [_memtableRangeDeletes] —
    // and for the segments, the flag [_candidateRefs] computes on the walk it
    // already does. This runs on **every point read**, and walking every level
    // of the manifest to answer it was the un-cached half of that walk.
    if (_memtableRangeDeletes > 0) return true;
    _candidateRefs();
    return _anyRefRangeDeletes;
  }

  /// The greatest range-delete seq covering [prefix] at or below [ceiling],
  /// or 0 when none does. §4's `rd`.
  int _rangeDeleteSeq(Uint8List prefix, int? ceiling) {
    if (!hasAnyRangeDeletes) return 0;
    return _rangeDeleteSeqIn(rangeDeletesFor(prefix), prefix, ceiling);
  }

  static int _rangeDeleteSeqIn(
      List<RangeDelete> all, Uint8List prefix, int? ceiling) {
    var rd = 0;
    for (final r in all) {
      if (!r.covers(prefix)) continue;
      if (ceiling != null && r.seq > ceiling) continue;
      if (r.seq > rd) rd = r.seq;
    }
    return rd;
  }

  /// Every range delete in [treeId], gathered once.
  ///
  /// A scan hoists this: recomputing it per row would make a scan cost
  /// O(rows × segments) for a mechanism that is normally not in use at all.
  List<RangeDelete> _allRangeDeletes(int treeId) {
    if (!hasAnyRangeDeletes) return const [];
    final out = <RangeDelete>[];
    for (var l = 0; l <= lastLevel; l++) {
      for (final ref in refsAt(l)) {
        if (!ref.hasRangeDeletes) continue;
        for (final rd in segment(ref).rangeDeletes) {
          if (rd.treeId == treeId) out.add(rd);
        }
      }
    }
    if (_memtableRangeDeletes > 0) {
      for (final e in _memtable.entries) {
        final k = e.key;
        if (k[k.length - 1] != Op.rangeDelete) continue;
        final p = parseInternalKey(k);
        if (p.treeId != treeId) continue;
        final r = ByteReader(e.value.value);
        final end = r.bytesCopy(r.uvar());
        out.add(RangeDelete(
          treeId: p.treeId,
          start: userKeyPrefix(p.treeId, Uint8List.fromList(p.cke)),
          end: userKeyPrefix(p.treeId, end),
          seq: p.seq,
        ));
      }
    }
    return out;
  }

  List<Segment> candidatesFor(Uint8List userKeyPrefix) {
    final out = <Segment>[];
    for (final ref in _candidateRefs()) {
      if (!ref.covers(userKeyPrefix)) continue;
      final seg = segment(ref);
      final f = seg.hasFilter;
      // §4: a segment that may hold a covering range delete MUST NOT be
      // pruned by its filter, which contains point keys only.
      if (f && !ref.hasRangeDeletes && !seg.mayContain(userKeyPrefix)) {
        continue;
      }
      if (f) filterAdmitted++;
      out.add(seg);
    }
    return out;
  }

  /// Reads one key at the current snapshot.
  ///
  /// §4, with the two rules that were wrong in an earlier draft: every
  /// candidate is examined and the winner is the entry with the greatest seq,
  /// never the first hit in segment order.
  Uint8List? get(int treeId, CValue key, {Snapshot? at}) {
    _checkReader();
    final rec = _winner(treeId, key, at);
    return rec == null ? null : _resolve(rec);
  }

  /// [get] without the copy: an **unmodifiable view** of the value where it
  /// already lives -- the segment extent or the memtable -- rather than a
  /// fresh array. A value in the value log is read out either way.
  ///
  /// For a caller that only reads the bytes: decoding a document, comparing,
  /// writing them somewhere. The view keeps what it points into alive, so a
  /// caller that holds values for long should take [get]'s copy instead.
  Uint8List? getView(int treeId, CValue key, {Snapshot? at}) {
    final rec = _winner(treeId, key, at);
    if (rec == null) return null;
    return ValueKind.isPointer(rec.valueKind)
        ? _resolve(rec)
        : rec.value.asUnmodifiableView();
  }

  /// The record [get] resolves, or null when the key is absent, deleted or
  /// expired.
  SegRecord? _winner(int treeId, CValue key, Snapshot? at) {
    // `userKeyPrefix(treeId, encodeKey(key))` in one buffer: that was two
    // arrays and two copies per read to build thirteen bytes.
    final w = _keyWriter
      ..clear()
      ..u32be(treeId);
    writeKey(w, key);
    return _winnerAt(w.takeBytes(), at?.seq);
  }

  /// [_winner] by user key, `u32be(tree_id) || CKE(key)`. [expiry] false is
  /// §6.8's liveness test: an expired cell still exists and a backwards clock
  /// resurrects it (04 §9, F-060), so collection moves its value too.
  SegRecord? _winnerAt(Uint8List prefix, int? ceiling, {bool expiry = true}) {
    // The memtable holds records that are sequenced but not yet in a segment.
    // `spec/10-transactions.md` §2 step 5 publishes into it, and a reader at
    // `visible_seq` sees them; a `get` that skipped it would lose every write
    // since the last flush.
    SegRecord? best = _memtableLookup(prefix, ceiling);
    // Nothing in a segment can be newer than an unflushed record, so a hit
    // skips the segments -- but not the checks after them (F-032: it returned
    // a RANGE_DELETE's payload as the value of its start key, and ignored
    // range deletes and expiry for every memtable hit).
    final memHit = best != null && earlyExit;

    // §4 step 4: a read landing inside an unavailable range fails naming the
    // range, "never with a wrong or empty answer". The test is on the manifest
    // entry, so it costs no I/O and works even though the extent is unreadable.
    for (final r in memHit || quarantined.isEmpty
        ? const <SegmentRef>[]
        : quarantined.values) {
      if (r.covers(prefix)) {
        throw UnavailableRangeException(
            'key falls inside the range of quarantined segment '
            '${r.segmentId} (level ${r.level}); '
            '${_hexBound(r.minKey)}..${_hexBound(r.maxKey)} is unavailable',
            segmentId: r.segmentId,
            treeIds: r.trees);
      }
    }

    // [candidatesFor], walked in place: it built a list per read. Every
    // candidate the filter admits is still counted after an early exit,
    // exactly as that list counted them.
    final hash = cfh64(prefix);
    var probed = 0;
    var stop = false;
    // F-053 (Java's F-029): a hit at L1+ proves nothing about the level's
    // *other* range-partition groups. A newer run there may have been compacted
    // from older data (it took in an old segment of its group), so descending
    // segment_id is not newest-first across groups: finish the level first.
    // L0 is flush-ordered, so its first hit is its newest.
    int? hitLevel;
    for (final ref in memHit ? const <SegmentRef>[] : _candidateRefs()) {
      if (hitLevel != null && (hitLevel == 0 || ref.level > hitLevel)) {
        stop = true;
      }
      if (!ref.covers(prefix)) continue;
      final s = segment(ref);
      final f = s.hasFilter;
      // §4: a segment that may hold a covering range delete MUST NOT be
      // pruned by its filter, which contains point keys only.
      if (f && !ref.hasRangeDeletes && !s.mayContainHash(hash)) {
        continue;
      }
      if (f) filterAdmitted++;
      if (stop) continue;
      probed++;
      var rec = s.pointLookup(prefix, hash, ceiling);
      if (identical(rec, Segment.unindexed)) rec = _seekIn(s, prefix, ceiling);
      if (rec == null) {
        if (f) filterFalsePositives++;
        continue;
      }
      if (best == null || rec.seq > best.seq) best = rec;
      if (earlyExit) hitLevel ??= ref.level;
    }
    segmentsProbed.add(probed);

    // §4: `rd` is the greatest RANGE_DELETE seq covering this key at or below
    // the snapshot. A delete newer than the winning entry hides it.
    final rd = _rangeDeleteSeq(prefix, ceiling);
    if (best == null || rd > best.seq) return null;
    if (best.op == Op.delete || best.op == Op.rangeDelete) return null;
    // §9: an expired entry is invisible, "treated exactly as a DELETE".
    if (expiry && _isExpired(best, nowMs)) return null;
    return best;
  }

  /// [get]'s key buffer, reused: `get` is not re-entered while it is building.
  final ByteWriter _keyWriter = ByteWriter(32);

  SegRecord? _memtableLookup(Uint8List prefix, int? ceiling) {
    // Every internal key for this user key is `prefix || u64 ~seq || u8 op`, so
    // they form one contiguous run in the ordered memtable. Seek to the start
    // of that run and stop at its end, rather than walking every pending write.
    // Nothing buffered: no bound to build and no tree to walk. After a flush
    // this is every read until the next write, and the allocation plus two
    // splay-tree descents below were paid to discover it.
    if (_memtable.isEmpty) return null;
    final lo = Uint8List(prefix.length + 9)..setRange(0, prefix.length, prefix);
    SegRecord? best;
    Uint8List? k = _memtable.containsKey(lo) ? lo : _memtable.firstKeyAfter(lo);
    while (k != null && k.length == prefix.length + 9) {
      var match = true;
      for (var i = 0; i < prefix.length; i++) {
        if (k[i] != prefix[i]) {
          match = false;
          break;
        }
      }
      if (!match) break;
      if (ceiling == null || parseInternalKey(k).seq <= ceiling) {
        final p = _memtable[k]!;
        final rec = SegRecord(k, p.valueKind, p.value, p.expiryMs);
        if (best == null || rec.seq > best.seq) best = rec;
      }
      k = _memtable.firstKeyAfter(k);
    }
    return best;
  }

  /// The newest entry for [prefix] in [s] at or below [ceiling].
  ///
  /// §1: "A read at snapshot S sees exactly the records with `seq ≤ S.seq`."
  /// Because seq is inverted in the internal key (§1 of `04`), versions of one
  /// key run newest-first, so the walk stops at the first visible one.
  SegRecord? _seekIn(Segment s, Uint8List prefix, int? ceiling) {
    final c = s.cursor()..seekCeiling(prefix);
    while (c.isValid) {
      // Tested **in place**. This built the whole internal key to compare its
      // head against `prefix`, and then built it a second time inside
      // `record()` for the entry it returned -- two allocations and four copies
      // per candidate segment per point read, on a path where the answer is
      // usually decided by the first few bytes.
      if (!c.keyIsVersionOf(prefix)) return null;
      if (ceiling == null || c.seq() <= ceiling) return c.record();
      c.next(); // a version newer than the snapshot; keep walking down
    }
    return null;
  }

  Uint8List _resolve(SegRecord rec, {bool coalesce = true}) =>
      _resolveKind(rec.valueKind, rec.value, coalesce: coalesce);

  Uint8List _resolveKind(int kind, Uint8List value, {bool coalesce = true}) =>
      switch (kind) {
        ValueKind.vlog =>
          vlog.readValue(VlogPointer.decode(value), coalesce: coalesce),
        ValueKind.blob => readBlob(value),
        _ => Uint8List.fromList(value),
      };

  /// F-044: `spec/01-container.md` §5's BLOB, which another implementation
  /// writes for a value at or above `blob_threshold` (this one never does).
  /// Pointer `u64 start_page || u32 byte_len || u32 crc32c`; the payload
  /// follows the head page's 40-byte header and runs on through header-less
  /// interior pages, or, encrypted, one §5.4 chunk per page.
  /// F-055: every value-log segment that a memtable entry or a cell of a live
  /// segment points into. A full walk, so [ValueLog.reclaimEmpty] runs it
  /// only when a segment looks empty (ponytail: per-segment reference counts
  /// if that becomes frequent at scale).
  Set<int> referencedVlogSegments() {
    final out = <int>{};
    for (final p in _memtable.values) {
      if (p.valueKind == ValueKind.vlog) {
        out.add(VlogPointer.decode(p.value).segmentId);
      }
    }
    final live = <int>{};
    for (var l = 0; l <= lastLevel; l++) {
      for (final r in refsAt(l)) {
        if (quarantined.containsKey(r.segmentId)) continue;
        live.add(r.segmentId);
        out.addAll(_vlogRefs.putIfAbsent(
            r.segmentId, () => _vlogRefsOf(segment(r))));
      }
    }
    _vlogRefs.removeWhere((id, _) => !live.contains(id));
    return out;
  }

  /// F-242: the value-log segments each live key segment's cells name. A
  /// placed segment never changes and `segment_id` is never reused, so each
  /// is walked once: walking the whole key index on every reclaim (each
  /// promoted hot segment, F-237) made a bulk load quadratic.
  final Map<int, Set<int>> _vlogRefs = {};

  /// Key segments [_vlogRefsOf] has walked (F-242's control).
  int vlogRefWalks = 0;

  Set<int> _vlogRefsOf(Segment seg) {
    vlogRefWalks++;
    final out = <int>{};
    final c = seg.cursor()..seekFirst();
    while (c.isValid) {
      final r = c.record();
      if (r.valueKind == ValueKind.vlog) {
        out.add(VlogPointer.decode(r.value).segmentId);
      }
      c.next();
    }
    return out;
  }

  /// Pages a blob of [len] bytes occupies: the head page's payload follows its
  /// 40-byte header; encrypted, each page holds one §5.4 chunk.
  int blobPages(int start, int len) {
    final chunk = _blobEncrypted(start) ? pageSize - 24 : pageSize;
    final head = chunk - PageHeader.size;
    return len <= head ? 1 : 1 + (len - head + chunk - 1) ~/ chunk;
  }

  /// A blob is chunked per its own head page's `flags.ENCRYPTED`, never per
  /// the key in hand (14 §5.2, F-215); a strict file has no plaintext blob.
  bool _blobEncrypted(int start) =>
      store.strict ||
      PageHeader.read(store.readClear(start), pageId: start).isEncrypted;

  Uint8List readBlob(Uint8List pointer) {
    if (pointer.length != kPointerBytes) {
      throw CorruptionException(
          'a BLOB pointer is $kPointerBytes bytes, got ${pointer.length}');
    }
    final r = ByteReader(pointer);
    final start = r.u64(), len = r.u32(), crc = r.u32();
    final out = BytesBuilder(copy: false);
    final encrypted = _blobEncrypted(start);
    final crypto = store.crypto;
    if (encrypted && crypto == null) throw const CannotUnlockException();
    // §5.4: a page less the 8-byte counter and the 16-byte tag.
    final chunk = encrypted ? pageSize - 24 : pageSize;
    for (var i = 0; out.length < len; i++) {
      final page = store.readClear(start + i);
      final at = i == 0 ? PageHeader.size : 0;
      final n = (len - out.length).clamp(0, chunk - at);
      out.add(!encrypted
          ? Uint8List.sublistView(page, at, at + n)
          : decryptExtentChunk(
              keys: crypto!.ring,
              headPageId: start,
              chunkIndex: i,
              stored: Uint8List.sublistView(page, at, at + 8 + n + 16)));
    }
    final value = out.takeBytes();
    if (crc32c(value) != crc) {
      throw CorruptionException('blob checksum mismatch at page $start',
          pageId: start);
    }
    return value;
  }

  /// A key-ordered scan of one tree, optionally bounded by [range].
  ///
  /// This is what `spec/06-indexes.md` §7 is written against: every predicate
  /// it permits is a half-open `[lower, upper)` over CKE bytes, and every one
  /// of them arrives here. Versions are resolved as §4 requires — the newest
  /// entry for a user key wins, and a `DELETE` hides it.
  Iterable<({Uint8List cke, Uint8List value})> scanTree(int treeId,
      {KeyRange? range, Snapshot? at, bool keysOnly = false}) sync* {
    _checkReader();
    final ceiling = at?.seq;
    final rangeDeletes = _allRangeDeletes(treeId);
    final lower = userKeyPrefix(treeId, range?.lower ?? Uint8List(0));
    final upperKey = range?.upper;
    final upper = upperKey == null ? null : userKeyPrefix(treeId, upperKey);

    // The memtable is ordered, so filtering preserves the order and no sort
    // is needed here any more.
    // F-192: seek to `lower` and stop at the first key out of range (the merge
    // below stops there too). Filtering every memtable key made each bounded
    // scan O(memtable): 0.5 ms per full-text write lookup, 24x Java's build.
    final pending = <Uint8List>[];
    for (var k = _memtable.containsKey(lower) ? lower : _memtable.firstKeyAfter(lower);
        k != null && _inRange(k, treeId, lower, upper);
        k = _memtable.firstKeyAfter(k)) {
      pending.add(k);
    }
    var pi = 0;

    // **Sourced from the manifest, not from the extent map.** The manifest is
    // what says which segments are live (§3.2); `extents` is only where their
    // bytes are. A scan that walked the extent map would read segments the
    // manifest has retired — which is invisible while the two are kept in step
    // by compaction, and wrong the moment they are not: after a checkpoint
    // restore (`13-operations.md` §1) the manifest points at an older root
    // while every later segment's bytes are still present, so an extent-driven
    // scan would return data the restore was supposed to abandon.
    // F-171: unbounded still means this tree only, as Java's `treeCeiling`.
    final treeEnd = upper ??
        (treeId < 0xFFFFFFFF ? userKeyPrefix(treeId + 1, Uint8List(0)) : null);
    // A segment whose [min_key, max_key] misses the range is never opened
    // (F-169): without this, every scan loaded and seeked every live segment
    // of the database, +165 MB for a 100k-row range at 10^8. As Rust and Java.
    final sources = <SegmentCursor>[
      for (var l = 0; l <= lastLevel; l++)
        for (final r in refsAt(l))
          if (!quarantined.containsKey(r.segmentId) &&
              (r.maxKey.isEmpty || compareKeys(r.maxKey, lower) >= 0) &&
              (treeEnd == null ||
                  r.minKey.isEmpty ||
                  compareKeys(_userLow(r.minKey), treeEnd) < 0))
            // F-184: a whole-tree scan reads every page once, uncached, as
            // `verify` (F-158). Through the cache it decoded every node into
            // the segment's node cache, pinned until the scan ended (the budget
            // is only checked per `segment()` call): +300 MB at 10^7.
            (range == null ? segmentStream(r) : segment(r)).cursor()
              ..seekCeiling(lower),
    ];

    Uint8List? lastUserKey;
    while (true) {
      // The memtable is one more source in the same k-way merge, and it is
      // newest, so on a tie its entry has the greater seq and sorts first
      // anyway (§1 inverts seq in the internal key).
      Uint8List? bestKey;
      SegmentCursor? pick;
      var fromMem = false;
      if (pi < pending.length) {
        bestKey = pending[pi];
        fromMem = true;
      }
      for (final c in sources) {
        if (!c.isValid) continue;
        final k = c.key();
        if (bestKey == null || compareKeys(k, bestKey) < 0) {
          bestKey = k;
          pick = c;
          fromMem = false;
        }
      }
      if (bestKey == null) return;
      if (!_inRange(bestKey, treeId, lower, upper)) return;

      final int op;
      final int valueKind;
      final Uint8List value;
      final int? expiry;
      if (fromMem) {
        final p = _memtable[bestKey]!;
        op = bestKey[bestKey.length - 1];
        valueKind = p.valueKind;
        value = p.value;
        expiry = p.expiryMs;
        pi++;
      } else {
        final rec = pick!.record();
        op = rec.op;
        valueKind = rec.valueKind;
        value = rec.value;
        expiry = rec.expiryMs;
        pick.next();
      }

      final userKey = Uint8List.sublistView(bestKey, 0, bestKey.length - 9);
      if (ceiling != null && parseInternalKey(bestKey).seq > ceiling) {
        continue; // invisible at this snapshot; a lower version may still show
      }
      if (op == Op.rangeDelete) continue; // not an entry, a tombstone interval
      if (lastUserKey != null && compareKeys(lastUserKey, userKey) == 0) {
        continue; // an older version of a key already yielded
      }
      lastUserKey = Uint8List.fromList(userKey);
      if (op == Op.delete) continue;
      final entrySeq = parseInternalKey(bestKey).seq;
      if (rangeDeletes.isNotEmpty &&
          _rangeDeleteSeqIn(rangeDeletes, userKey, ceiling) > entrySeq) {
        continue;
      }
      if (keysOnly) {
        // 04 §6.7 range-delete accounting: expired entries still count.
        yield (cke: Uint8List.sublistView(userKey, 4), value: Uint8List(0));
        continue;
      }
      if (expiry != null && expiry <= nowMs) continue;
      multiproc
        ?..beatIfDue()
        ..checkSlot();
      yield (
        cke: Uint8List.sublistView(userKey, 4),
        value: _resolveKind(valueKind, value),
      );
    }
  }

  static bool _inRange(
      Uint8List ik, int treeId, Uint8List lower, Uint8List? upper) {
    if (ik.length < 13) return false;
    final t = (ik[0] << 24) | (ik[1] << 16) | (ik[2] << 8) | ik[3];
    if (t != treeId) return false;
    final user = Uint8List.sublistView(ik, 0, ik.length - 9);
    if (compareKeys(user, lower) < 0) return false;
    if (upper != null && compareKeys(user, upper) >= 0) return false;
    return true;
  }

  /// A full scan returning whole documents.
  ///
  /// With [LocalityPolicy.readahead] on, values are dereferenced in
  /// non-decreasing `(segment, offset)` order over a sliding window of
  /// [readaheadWindow] entries, which is §8.1's MUST. Turning
  /// it off is what lets P8's "≥ 6× with the mechanisms disabled" be measured
  /// rather than asserted.
  ScanResult scanDocuments() {
    resetCounters();
    final entries = <SegRecord>[];
    final seen = <String>{};
    final sources = <SegmentCursor>[
      for (final seg in liveSegments) seg.cursor()..seekFirst(),
    ];
    while (true) {
      SegmentCursor? pick;
      for (final c in sources) {
        if (!c.isValid) continue;
        if (pick == null || compareKeys(c.key(), pick.key()) < 0) pick = c;
      }
      if (pick == null) break;
      final rec = pick.record();
      final userKey = String.fromCharCodes(Uint8List.sublistView(
          rec.internalKey, 0, rec.internalKey.length - 9));
      if (seen.add(userKey) && rec.op != Op.delete) entries.add(rec);
      pick.next();
    }

    var bytes = 0;
    if (policy.readahead) {
      for (var i = 0; i < entries.length; i += readaheadWindow) {
        final end = (i + readaheadWindow).clamp(0, entries.length);
        final window = entries.sublist(i, end)
          ..sort((a, b) {
            if (a.valueKind != ValueKind.vlog) return -1;
            if (b.valueKind != ValueKind.vlog) return 1;
            final pa = VlogPointer.decode(a.value);
            final pb = VlogPointer.decode(b.value);
            final c = pa.segmentId.compareTo(pb.segmentId);
            return c != 0 ? c : pa.offset.compareTo(pb.offset);
          });
        for (final e in window) {
          bytes += _resolve(e).length;
        }
      }
    } else {
      // §8.1's other half goes with it: without the window there is nothing to
      // coalesce reads *within*, so every dereference is its own I/O. Keeping
      // the coalescing here is what made this control inert.
      for (final e in entries) {
        bytes += _resolve(e, coalesce: false).length;
      }
    }

    lastScanRows = entries.length;
    return ScanResult(
      rows: entries.length,
      bytes: bytes,
      keyPageReads: _collectKeyReads(),
      valuePageReads: vlog.valuePageReads,
      valueReads: vlog.valueReads,
      localityDebt: vlog.localityDebt,
      liveVlogSegments: vlog.liveSegments,
      spaceAmplification: vlog.spaceAmplification,
    );
  }
}

/// What one scan cost. The counters, not the clock, are the result:
/// `design/performance-model.md` §8 forbids gating on wall time.
final class ScanResult {
  const ScanResult({
    required this.rows,
    required this.bytes,
    required this.keyPageReads,
    required this.valuePageReads,
    required this.valueReads,
    required this.localityDebt,
    required this.liveVlogSegments,
    required this.spaceAmplification,
  });

  final int rows;
  final int bytes;
  final int keyPageReads;
  final int valuePageReads;
  final int valueReads;
  final double localityDebt;

  /// The number of value-log segments a key-ordered scan interleaves. One is
  /// perfect clustering; nineteen is what ageing produced before the cold tier
  /// was collected.
  final int liveVlogSegments;

  final double spaceAmplification;

  int get totalPageReads => keyPageReads + valuePageReads;

  /// The metric `spec/13-operations.md` §6 calls "the number that predicts
  /// scan decay", and that P8 bounds at 0.3.
  double get valueReadsPerScannedRow => rows == 0 ? 0 : valuePageReads / rows;

  @override
  String toString() => 'rows $rows, key pages $keyPageReads, '
      'value pages $valuePageReads, '
      'v/row ${valueReadsPerScannedRow.toStringAsFixed(3)}, '
      'debt ${(localityDebt * 100).toStringAsFixed(1)}%';
}

/// A percentile over a sample of `segments_probed_per_lookup`, the metric
/// `spec/13-operations.md` §6 requires at p50 and p99 and that prediction P10
/// bounds at p99 ≤ 2 and p99.9 ≤ 3.
int percentile(List<int> samples, double p) {
  if (samples.isEmpty) return 0;
  final sorted = [...samples]..sort();
  final i = ((sorted.length - 1) * p).round();
  return sorted[i];
}

/// A count per observed value, for a quantity that is small and bounded.
///
/// [Engine.segmentsProbed] was a `List<int>` with one sample appended per
/// point read and never trimmed: an engine serving reads grew by eight bytes a
/// read for as long as it ran, and reporting a percentile copied and sorted the
/// whole history. Rust's engine had the same list and replaced it with this;
/// probes per lookup are bounded by the live segment count, so a bucket per
/// value answers the same question in constant space. Same nearest-rank
/// definition as [percentile]: the element at `round((n - 1) * p)` of the
/// sorted samples.
final class SmallHistogram {
  final List<int> _buckets = [];
  int _count = 0;

  void add(int v) {
    while (_buckets.length <= v) {
      _buckets.add(0);
    }
    _buckets[v]++;
    _count++;
  }

  void clear() {
    _buckets.clear();
    _count = 0;
  }

  int get length => _count;

  /// The largest value recorded, or 0 when nothing has been.
  int get max {
    final i = _buckets.lastIndexWhere((n) => n > 0);
    return i < 0 ? 0 : i;
  }

  double get mean {
    if (_count == 0) return 0;
    var sum = 0;
    for (var v = 0; v < _buckets.length; v++) {
      sum += v * _buckets[v];
    }
    return sum / _count;
  }

  int percentile(double p) {
    if (_count == 0) return 0;
    final target = ((_count - 1) * p).round();
    var seen = 0;
    for (var v = 0; v < _buckets.length; v++) {
      seen += _buckets[v];
      if (seen > target) return v;
    }
    return _buckets.length - 1;
  }
}

/// F-239: a value-log segment being moved into the cold tier (§6.3, §6.8).
/// A value-log record to move: pointer, user key, value, and the expiry
/// its current cell carries (set when the worker decided liveness).
typedef _Survivor = (VlogPointer, Uint8List, Uint8List, int?);

final class _MoveJob {
  _MoveJob(this.runs);
  /// One segment (promotion, space) or a debt pass's runs (F-243).
  final List<VlogSegment> runs;
  int run = 0;
  Iterator<(VlogPointer, int, Uint8List, Uint8List)>? walk;
  bool scanned = false;
  final live = <_Survivor>[];

  /// F-250: the victims' records, read whole and sorted by key, and how
  /// many of them liveness has been decided for.
  bool read = false;
  final pending = <_Survivor>[];
  int checked = 0;

  /// F-248: cold bytes this job still has to write.
  int coldLeft = 0;
  int next = 0;

  /// M9.3: scanned by the worker ([Engine._offload]); [fast] once its
  /// survivors are here.
  bool remote = false, fast = false;
  Object? token;

  /// F-249: step budget spent waiting for the commit that starts the scan.
  int waited = 0;
}

/// M9.2: the synchronous write path, for this package's own code (catalog,
/// indexes, file operations, the maintenance steps). Not exported: the
/// public API is [Engine]'s async methods.
extension EngineSync on Engine {
  /// M9.3: the worker's half, on a read-only view.
  List<(VlogPointer, Uint8List, Uint8List, int?)>? liveSurvivorsSync(
          List<int> victimIds) =>
      _liveSurvivors(victimIds);
  set offloadScan(
          Future<List<(VlogPointer, Uint8List, Uint8List, int?)>?> Function(
                  List<int>)?
              f) =>
      _offloadScan = f;
  void putSync(int treeId, CValue key, Uint8List encodedValue,
          {int? expiryMs}) =>
      _putS(treeId, key, encodedValue, expiryMs: expiryMs);
  void removeRangeSync(int treeId, CValue start, CValue end) =>
      _removeRangeS(treeId, start, end);
  void removeSync(int treeId, CValue key) => _removeS(treeId, key);
  void putEmptySync(int treeId, CValue key) => _putEmptyS(treeId, key);
  int commitSync({Durability durability = Durability.sync}) =>
      _commitS(durability: durability);
  void flushSync() => _flushS();
  void compactSync() => _compactS();
  void collectSync() => _collectS();
  void closeSync({bool flushMemtable = true}) =>
      _closeS(flushMemtable: flushMemtable);
}
