/// An LSM engine over the segments of `spec/04-segments.md`: a memtable, an
/// L0, range-partitioned tiered levels, a levelled last level, the manifest as
/// a copy-on-write tree, and the value log.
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
import 'cve.dart';
import 'errors.dart';
import 'filter.dart' show cfh64;
import 'manifest.dart';
import 'memtable.dart';
import 'multiproc.dart';
import 'profile.dart';
import 'security.dart';
import 'segment.dart';
import 'txn.dart';
import 'value.dart';
import 'verify.dart';
import 'vlog.dart';

part 'maint.dart';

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

/// How aggressively the engine keeps values near their keys.
///
/// Every one of these is a MUST in the spec. They are switchable here for one
/// reason: prediction P8 says an aged scan costs "≥ 6× with all three
/// disabled", and a claim about what happens when a mechanism is off can only
/// be measured by turning it off.
final class LocalityPolicy {
  const LocalityPolicy({
    this.readahead = true,
  });

  /// §8.1 — a cursor dereferencing values issues its reads in non-decreasing
  /// `(segment, offset)` order over a sliding window.
  final bool readahead;

  static const LocalityPolicy none =
      LocalityPolicy(readahead: false);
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
    this.spaceBudgetPct = 175,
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
    // Not _refreshRetention: it reads tree 8, and the keys come later (F-288).
    this.store.commitId = 1;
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
    bool encrypted = false, // [installKeys] follows, and reads tree 8 then
  }) {
    _nextSeq = nextSeq;
    _nextSegmentId = nextSegmentId;
    this.visibleSeq = visibleSeq;
    _flushedSeq = visibleSeq;
    this.commitId = commitId;
    if (!encrypted) _refreshRetention();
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
  /// triggers a value-log collection.
  final int spaceBudgetPct;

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

  /// Set by [Database]: reloads what it derives from the catalog after a
  /// restore and returns the pages only the catalog names (F-079).
  List<(int, int, String)> Function()? afterRestore;

  /// Tree 7's rows as last written, by segment id.
  final Map<int, Uint8List> vlogWritten = {};

  /// Writes the tree-7 entries whose record changed since the last call.
  void writeVlogStats() {
    if (_memtable.isEmpty) settleCounts();
    final stats = outerTrees['tree 7'] ??=
        (CowTree(store, treeId: TreeId.vlogStats)..deferred = true);
    for (final id in vlogWritten.keys.toList()) {
      if (!vlog.segments.containsKey(id)) {
        stats.remove(encodeKey(CInt.of(NumType.u64, id)));
        vlogWritten.remove(id);
      }
    }
    for (final v in vlog.segments.values) {
      final rec = encodeVlogStats(v, startPage: v.startPage);
      final was = vlogWritten[v.id];
      if (was != null && compareKeys(was, rec) == 0) continue;
      stats.put(encodeKey(CInt.of(NumType.u64, v.id)), rec);
      vlogWritten[v.id] = rec;
    }
    // F-316: at once; a flush changes nearly every entry, and a path copy
    // each wrote the tree many times over.
    stats.flush();
  }

  /// Rebuilds the value log from tree 7. [restored]: a checkpoint's. A segment
  /// open at the checkpoint was sealed since, and its unused tail freed as
  /// commit 0 and reused (04 §6.2), so it is sealed with the tail unclaimed.
  void loadVlogStats({bool restored = false}) {
    final stats = outerTrees['tree 7'];
    if (stats == null) return;
    for (final (k, v) in stats.scan()) {
      final int id;
      final VlogSegment seg;
      // 14 §9.1 (F-117, as F-110): a stats entry of the wrong shape is
      // corruption, not a `TypeError`.
      try {
        id = ((decodeKey(k) as CInt).magnitude).lo;
        final d = decodeValue(v) as CDoc;
        int u(String f) => ((d[f]! as CInt).magnitude).lo;
        bool b(String f) => (d[f] as CBool?)?.value ?? false;
        final trim = restored && !b('sealed');
        final used = (VlogSegment.dataOffset + u('bytes') + store.pageSize - 1) ~/
            store.pageSize;
        seg = VlogSegment.fromExtent(
          store,
          u('start_page'),
          trim ? used : u('pages'),
          bytes: u('bytes'),
          records: u('records'),
          sealed: trim || b('sealed'),
          sealedSeq: trim ? _nextSeq : u('sealed_seq'),
          liveBytes: u('live_bytes'),
          liveRaw: u('live_raw'),
          liveRecords: u('live_records'),
        );
        if (u('stream') != seg.stream) {
          // 04 §11 invariant 8b: head page and tree 7 agree on identity.
          throw CorruptionException('value-log segment $id: tree 7 stream '
              '${u('stream')}, head page ${seg.stream}');
        }
      } on TypeError catch (e) {
        throw CorruptionException(
            'value-log stats entry has the wrong shape: $e');
      }
      // §4.3 of `spec/14-security.md` and §4 of `spec/10-transactions.md`: on
      // open, every unsealed value-log segment is sealed at its durable
      // watermark and a fresh segment is opened for new writes. Unencrypted
      // that is housekeeping; encrypted, re-appending would reuse a nonce.
      if (!seg.sealed) seg.seal(seq: _nextSeq);
      if (seg.id != id) {
        // §11 invariant 8b: a head page and a tree-7 entry that disagree on
        // `segment_id` is corruption.
        throw CorruptionException(
            'value-log head page says segment ${seg.id}, tree 7 says $id');
      }
      vlog.adopt(seg);
      vlogWritten[id] = v;
    }
  }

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
  /// [check] false leaves the budget check on a hit to the caller: a lookup
  /// that asks many segments checks once after the last (F-310).
  Segment segment(SegmentRef r, {bool check = true}) {
    final hit = extents.remove(r.segmentId);
    if (hit != null) {
      cacheHits++;
      extents[r.segmentId] = hit;
      // F-151: a lazy segment grows after it is admitted.
      if (check) _evict(hit);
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
      // F-307: leaves go first, as Rust: a lookup needs the filter and inner
      // pages of every segment on its path, and one leaf.
      final leafy = extents.values
          .where((s) => s.hasLeaves && !identical(s, seg))
          .firstOrNull;
      if (leafy != null) {
        resident -= leafy.residentBytes;
        leafy.releaseLeaves();
        resident += leafy.residentBytes;
        cacheEvictions++;
        continue;
      }
      final victim = extents.keys.first;
      if (identical(extents[victim], seg)) break;
      final v = extents.remove(victim)!;
      if (v.filterLayout case final l?) _filterLayouts[victim] = l;
      resident -= v.residentBytes;
      _evictedPageReads += v.pageReads;
      cacheEvictions++;
    }
  }

  /// Writes a segment's [pages] into the store and returns its placed entry.
  /// F-158: not admitted to the cache, as Rust `rotate_output`: a whole output
  /// extent evicted the cache and stayed.
  SegmentRef place(List<Uint8List> pages,
      {required int level, required int group}) {
    final start = store.allocExtent(pages.length);
    var nonce = 0;
    for (var i = 0; i < pages.length; i++) {
      store.writeInExtent(start + i, pages[i]);
      if (i == 0) nonce = store.writtenNonce; // F-128: the head's
    }
    return _placed(pages.first, start, pages.length, nonce, level, group);
  }

  SegmentRef _placed(Uint8List head, int start, int pages, int nonce, int level,
          int group) =>
      SegmentRef.of(
              Segment.lazy(head, (i) => store.read(start + i), pages, pageSize,
                  retain: false),
              level: level,
              group: group)
          .placedAt(start, nonce);

  /// Segments a checksum failure has taken out of service, and the key range
  /// each one covered — `spec/13-operations.md` §4.
  ///
  /// "A single damaged page MUST NOT make the whole database unreadable." The
  /// alternative, which every engine Nitrite uses today exhibits, is that one
  /// bad block turns a phone user's entire journal into an error message.
  final Map<int, SegmentRef> quarantined = {};

  /// F-283, 13 §4: why background compaction and collection stopped, if a
  /// damaged input did it; commits and flushes go on. Merging around the
  /// damage is not safe: a tombstone could sink past an older row the damaged
  /// segment holds. ponytail: all maintenance stops, not one key range, until
  /// the segment is dropped or repaired and the file reopened.
  String? maintenanceStopped;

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

  /// Range deletes resident in [_memtable].
  ///
  /// `_rangeDeleteSeq` runs on **every point read**, and its memtable half was
  /// a full iteration of every key in the memtable — `hasAnyRangeDeletes`
  /// walked the whole map to return `false`, which is the overwhelmingly common
  /// answer. Measured on the cross-language CRUD matrix, that was **479 ms of a
  /// 521 ms mixed-phase read cost**: 14 015 reads against a memtable averaging
  /// 1 137 entries, so reads ran 15x slower whenever writes were interleaved
  /// and full speed whenever they were not. A list kept at the one point every
  /// range delete funnels through replaces the scan (F-309).
  ///
  /// The Rust implementation carries the same list for the same reason.
  final List<RangeDelete> _memtableRangeDeletes = [];

  /// For tests: the value-log pointers of unflushed entries, by internal key.
  List<(Uint8List, VlogPointer)> get memtablePointers => [
        for (final e in _memtable.entries())
          if (e.valueKind == ValueKind.vlog)
            (e.internalKey, VlogPointer.decode(e.value))
      ];

  /// A restore put older roots back: the next `verify` sets [liveKeyBytes].
  bool recountKeyBytes = false;

  /// 04 §6.7, from the index: every value-log segment's live (bytes, raw,
  /// records), and `live_key_bytes`. F-310: one merge of every run and the
  /// memtable, newest version of a key first. Looking each row up asked every
  /// L0 segment, and an aged file has hundreds.
  (Map<int, (int, int, int)>, int) liveTotals() {
    final refs = [for (var l = 0; l <= lastLevel; l++) ...refsAt(l)];
    final rds = RangeSweep([
      ..._memtableRangeDeletes,
      for (final r in refs)
        if (r.hasRangeDeletes) ...segment(r).rangeDeletes
    ]);
    final runs = [
      _memtable.entries().map(
          (p) => SegRecord(p.internalKey, p.valueKind, p.value, p.expiryMs)),
      for (final c in RunCursor.of(this, refs)) _drain(c),
    ].map((r) => r.iterator).toList();
    final heads = SplayTreeSet<(SegRecord, int)>((a, b) {
      final c = compareKeys(a.$1.internalKey, b.$1.internalKey);
      return c != 0 ? c : a.$2.compareTo(b.$2);
    });
    for (var i = 0; i < runs.length; i++) {
      if (runs[i].moveNext()) heads.add((runs[i].current, i));
    }
    final live = <int, (int, int, int)>{};
    var keyBytes = 0;
    Uint8List? last;
    while (heads.isNotEmpty) {
      final head = heads.first;
      heads.remove(head);
      final (rec, i) = head;
      if (runs[i].moveNext()) heads.add((runs[i].current, i));
      // 04 §5: a RANGE_DELETE is not a version of its start key.
      if (rec.op == Op.rangeDelete) continue;
      final ik = rec.internalKey;
      final user = Uint8List.sublistView(ik, 0, ik.length - 9);
      if (last != null && compareKeys(last, user) == 0) continue;
      last = user;
      if (rec.op != Op.put || rds.seqAt(user) > rec.seq) continue;
      final cke = user.length - 4;
      keyBytes +=
          cke + (rec.valueKind == ValueKind.inline ? rec.value.length : 0);
      if (rec.valueKind == ValueKind.vlog) {
        final p = VlogPointer.decode(rec.value);
        final (b, r, n) = live[p.segmentId] ?? (0, 0, 0);
        live[p.segmentId] = (b + p.len, r + cke + p.rawLen, n + 1);
      }
    }
    return (live, keyBytes);
  }

  static Iterable<SegRecord> _drain(RunCursor c) sync* {
    for (; c.isValid; c.next()) {
      yield c.record();
    }
  }

  final Memtable _memtable = Memtable();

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

  /// [liveKeyBytes] of the entries in segments: what a superblock carries
  /// ([VlogSegment.unflushed]).
  int flushedKeyBytes = 0;

  /// The memtable is empty: every count is about an entry in a segment.
  void settleCounts() {
    flushedKeyBytes = liveKeyBytes;
    for (final s in vlog.segments.values) {
      s.unflushed = (0, 0, 0);
    }
  }
  Durability _maintDurability = Durability.sync;
  Durability get maintDurability => _maintDurability; // tests

  /// 14 §8.3: encrypt()/decrypt() finish the running jobs before the switch.
  void finishRunning() => _finishRunning();
  bool get jobsRunning => _running.isNotEmpty;

  /// Tests: jobs begun and not yet published.
  int get runningJobs => _running.length;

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

  /// F-182: a job has placed outputs the manifest does not name yet.
  /// Placed outputs of running compaction jobs, not yet in the manifest.
  Iterable<SegmentRef> get unpublishedOutputs => [
        for (final j in _running)
          if (j is _CJob) ...j.outputs
      ];

  bool get hasUnpublishedOutputs =>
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
    _refreshRetention();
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
    // 10 §2: a checkpoint forces step D.
    if (_memtable.isNotEmpty) {
      _flushS();
      _commitS(durability: _maintDurability);
    }
    // 13 §1 (F-287): every root, as they stand in memory.
    flushOuter();
    writeVlogStats();
    final s = snapshot(nowMs: nowMs);
    release(s); // the checkpoint pins it from now on; the snapshot need not
    final (cat, attrs, stats) = (
      outerTrees['the catalog'],
      outerTrees['the attributes'],
      outerTrees['tree 7']!
    );
    final c = Checkpoint(
      name: name,
      commitId: s.commitId,
      seq: s.seq,
      created: s.takenAtMs,
      expires: expires,
      catalogRoot: cat?.root ?? 0,
      freelistRoot: freelist.root,
      attributesRoot: attrs?.root ?? 0,
      manifestRoot: s.manifestRoot,
      vlogStatsRoot: stats.root,
      changefeedRoot: changeFeed.root,
      rootNonces: [
        cat?.rootNonce ?? 0,
        freelist.rootNonce,
        attrs?.rootNonce ?? 0,
        manifest.tree.rootNonce,
        stats.rootNonce,
        0,
        changeFeed.tree.rootNonce,
      ],
    );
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

    // F-280: both hold rows written after the checkpoint.
    abandonRunning();
    _memtable.clear();
    _memtableRangeDeletes.clear();
    _memBytes = 0;
    // Index handles opened before the restore would publish abandoned roots;
    // reopen them.
    commitHooks.clear();
    void root(CowTree? t, int root, int nonce) => t
      ?..discardPending()
      ..root = root
      ..rootNonce = nonce;
    root(manifest.tree, c.manifestRoot, c.rootNonces[3]);
    root(outerTrees['the catalog'], c.catalogRoot, c.rootNonces[0]);
    root(outerTrees['the attributes'], c.attributesRoot, c.rootNonces[2]);
    root(outerTrees['tree 7'], c.vlogStatsRoot, c.rootNonces[4]);
    root(changeFeed.tree, c.changefeedRoot, c.rootNonces[6]);
    _levelCache.clear();
    _invalidateCandidateOrder();
    visibleSeq = c.seq;
    _flushedSeq = c.seq;

    final abandoned = {...vlog.segments};
    vlog.segments.clear();
    vlog.dropOpen();
    vlogWritten.clear();
    loadVlogStats(restored: true);
    abandoned.forEach((id, s) {
      // A live snapshot still reads segments the checkpoint does not name.
      if (!vlog.segments.containsKey(id)) vlog.retired[id] = (s, commitId);
    });
    vlog.retired.removeWhere((id, _) => vlog.segments.containsKey(id));

    // F-281: the free list that fits these roots. A page freed since the
    // checkpoint may be live again; a page written since belongs to nobody.
    // ponytail: finds them with a full verify, so a restore reads the whole
    // file; walk page references alone if restores of large files are slow.
    final kept =
        store.freeExtents.where((x) => x.commitId < c.commitId).toList();
    store
      ..loadFree(kept)
      ..published();
    final leaks = <(int, int)>[];
    final claims = afterRestore?.call() ?? const [];
    // Damage hides pages from the walk: leave them leaked, never free them.
    recountKeyBytes = true;
    final sound = verifyStructure(claims: claims, leaks: leaks).isSound;
    recountKeyBytes = false;
    if (sound) {
      for (final (start, end) in leaks) {
        store.freeExtent(start, end - start);
      }
    }

    // 13 §1: a restore is itself a commit, one synced superblock.
    if (publisher != null) sessionPublish();
    _barrier(Durability.sync);
    commitId++;
    _refreshRetention(publishing: true);
    publisher?.call(Durability.sync);
    store.published();
    _refreshRetention();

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

  /// How many value-log collections have run (04 §6.8).
  int vlogCollections = 0;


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
  }

  /// Deletes `[start, end)` in one write. See [EngineSync.removeRangeSync].
  Future<void> removeRange(int treeId, CValue start, CValue end) async =>
      _removeRangeS(treeId, start, end);

  /// Writes a tombstone. See [EngineSync.removeSync].
  Future<void> remove(int treeId, CValue key) async {
    _removeS(treeId, key);
  }

  /// Writes an `EMPTY` entry. See [EngineSync.putEmptySync].
  Future<void> putEmpty(int treeId, CValue key) async =>
      _putEmptyS(treeId, key);

  /// Commits; returns the commit id. See [EngineSync.commitSync].
  Future<int> commit({Durability durability = Durability.sync}) async {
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
        vlog.markDead(VlogPointer.decode(rec.value), k.length);
      }
    }
    final seq = _nextSeq++;
    final ik = internalKey(treeId, startCke, seq, Op.rangeDelete);
    // §2.5: "The value payload holds `uvar end_key_len || end_key`."
    final w = ByteWriter(endCke.length + 4)
      ..uvar(endCke.length)
      ..bytes(endCke);
    _memtableRangeDeletes.add(RangeDelete(
        treeId: treeId,
        start: userKeyPrefix(treeId, startCke),
        end: userKeyPrefix(treeId, endCke),
        seq: seq));
    _memPut(ik, ValueKind.inline, w.takeBytes(), null);
    _batchLogical += startCke.length + endCke.length; // 10 §6.1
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
    // 04 §6.7. F-304: after the value is written. If it cannot be, the old
    // entry stays, and stays counted.
    _accountOverwrite(userKeyPrefix(treeId, cke));
    _memPut(ik, kind, stored, expiryMs);
    if (op != Op.delete) {
      liveKeyBytes += cke.length + (kind == ValueKind.vlog ? 0 : stored.length);
    }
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
    if (!_inMaint && !_committing) {
      checkpoints.dropExpired(nowMs); // 13 §1 (F-296)
      _waitForSpace(); // 10 §6, F-258
    }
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
    // Sealing belongs at close, and at open for a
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

  /// F-280: drops the running jobs when the manifest they were planned
  /// against is replaced (restore, repair).
  void abandonRunning() => _Maintain(this)._abandonRunning();

  /// 10 §10 steps 1–4, without releasing the handle: what [close] does
  /// before it lets go, and what 13 §5 rotation runs after its sync commit.
  void closeSteps({bool flushMemtable = true}) {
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
      ];

  /// §6's normative curve. An implementation MUST expose the delay and the
  /// bound that caused it (`13-operations.md` §6).
  Backpressure get backpressure => Backpressure.compute(bounds);

  /// Turns the memtable into an L0 segment, §2.3, and publishes it.
  void _flushS() {
    if (_memtable.isEmpty) return;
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

  /// `01-container.md` §6's `shrink()`: relocate live extents downward and
  /// truncate, as Rust `relocate_and_truncate`. An ordinary sequence of
  /// commits. Returns the pages cut off the file.
  ///
  /// ponytail: no hop over a hole below the highest extent (Rust's `hop`);
  /// add it if a settled file still ends above its live data.
  int relocateAndTruncate() {
    sessionPublish();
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

  int _bytesOf(List<SegmentRef> refs) =>
      refs.fold(0, (n, r) => n + r.pages * pageSize);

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
        out.addAll(segment(ref).rangeDeletesIn(prefix, prefix));
      }
    }
    for (final rd in _memtableRangeDeletes) {
      if (rd.covers(prefix)) out.add(rd);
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
    // A list, not a scan of the memtable — see [_memtableRangeDeletes] —
    // and for the segments, the flag [_candidateRefs] computes on the walk it
    // already does. This runs on **every point read**, and walking every level
    // of the manifest to answer it was the un-cached half of that walk.
    if (_memtableRangeDeletes.isNotEmpty) return true;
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

  /// Every range delete in [treeId] that reaches into `[lower, upper)`,
  /// gathered once.
  ///
  /// A scan hoists this: recomputing it per row would make a scan cost
  /// O(rows × segments) for a mechanism that is normally not in use at all.
  List<RangeDelete> _rangeDeletesIn(
      int treeId, Uint8List lower, Uint8List? upper) {
    if (!hasAnyRangeDeletes) return const [];
    bool reaches(RangeDelete rd) =>
        rd.treeId == treeId &&
        compareKeys(rd.end, lower) > 0 &&
        (upper == null || compareKeys(rd.start, upper) < 0);
    final out = <RangeDelete>[];
    for (var l = 0; l <= lastLevel; l++) {
      for (final ref in refsAt(l)) {
        if (!ref.hasRangeDeletes) continue;
        out.addAll(
            segment(ref).rangeDeletesIn(lower, upper).where(reaches));
      }
    }
    out.addAll(_memtableRangeDeletes.where(reaches));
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
  /// [ranges] false: the caller knows no range delete hides the key.
  SegRecord? _winnerAt(Uint8List prefix, int? ceiling,
      {bool expiry = true, bool ranges = true}) {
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
    Segment? asked;
    for (final ref in memHit ? const <SegmentRef>[] : _candidateRefs()) {
      if (hitLevel != null && (hitLevel == 0 || ref.level > hitLevel)) {
        stop = true;
      }
      if (!ref.covers(prefix)) continue;
      final s = asked = segment(ref, check: false);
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
    if (asked != null) _evict(asked);
    segmentsProbed.add(probed);

    // §4: `rd` is the greatest RANGE_DELETE seq covering this key at or below
    // the snapshot. A delete newer than the winning entry hides it.
    final rd = ranges ? _rangeDeleteSeq(prefix, ceiling) : 0;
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
    for (final p in _memtable.entries(lo)) {
      final k = p.internalKey;
      if (k.length != prefix.length + 9) break;
      var match = true;
      for (var i = 0; i < prefix.length; i++) {
        if (k[i] != prefix[i]) {
          match = false;
          break;
        }
      }
      if (!match) break;
      if (ceiling == null || parseInternalKey(k).seq <= ceiling) {
        final rec = SegRecord(k, p.valueKind, p.value, p.expiryMs);
        if (best == null || rec.seq > best.seq) best = rec;
      }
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
    final rows = _scanRows(treeId, range, at, keysOnly);
    if (keysOnly) {
      yield* rows.map((r) => (cke: r.cke, value: r.value));
      return;
    }
    // F-313, 04 §8.1: value-log reads sorted and coalesced over a window.
    final tails = <(int, int), Uint8List>{};
    final it = rows.iterator;
    for (var more = true; more;) {
      final window = <({Uint8List cke, int kind, Uint8List value})>[];
      do {
        more = it.moveNext();
        if (more) window.add(it.current);
      } while (more && window.length < readaheadWindow);
      _checkSlot();
      final values = vlog.readWindow([
        for (final r in window)
          if (r.kind == ValueKind.vlog) VlogPointer.decode(r.value),
      ], tails);
      var v = 0;
      for (final r in window) {
        _checkSlot();
        yield (
          cke: r.cke,
          value: r.kind == ValueKind.vlog
              ? values[v++]
              : _resolveKind(r.kind, r.value),
        );
      }
    }
  }

  void _checkSlot() => multiproc
    ?..beatIfDue()
    ..checkSlot();

  /// [scanTree]'s rows with their values as the index holds them.
  Iterable<({Uint8List cke, int kind, Uint8List value})> _scanRows(
      int treeId, KeyRange? range, Snapshot? at, bool keysOnly) sync* {
    _checkReader();
    final ceiling = at?.seq;
    final lower = userKeyPrefix(treeId, range?.lower ?? Uint8List(0));
    final upperKey = range?.upper;
    final upper = upperKey == null ? null : userKeyPrefix(treeId, upperKey);
    final rangeDeletes = RangeSweep(_rangeDeletesIn(treeId, lower, upper)
        .where((rd) => ceiling == null || rd.seq <= ceiling));

    // The memtable is ordered, so filtering preserves the order and no sort
    // is needed here any more.
    // F-192: seek to `lower` and stop at the first key out of range (the merge
    // below stops there too). Filtering every memtable key made each bounded
    // scan O(memtable): 0.5 ms per full-text write lookup, 24x Java's build.
    final pending = _memtable
        .entries(lower)
        .takeWhile((e) => _inRange(e.internalKey, treeId, lower, upper))
        .toList();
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
          if ((r.maxKey.isEmpty || compareKeys(r.maxKey, lower) >= 0) &&
              (treeEnd == null ||
                  r.minKey.isEmpty ||
                  compareKeys(_userLow(r.minKey), treeEnd) < 0))
            // F-184: a whole-tree scan reads every page once, uncached, as
            // `verify` (F-158). Through the cache it decoded every node into
            // the segment's node cache, pinned until the scan ended (the budget
            // is only checked per `segment()` call): +300 MB at 10^7.
            (quarantined.containsKey(r.segmentId)
                // 13 §4 step 4: never a silently incomplete answer.
                ? throw UnavailableRangeException(
                    'the scan overlaps quarantined segment ${r.segmentId}',
                    segmentId: r.segmentId,
                    treeIds: r.trees)
                : range == null ? segmentStream(r) : segment(r)).cursor()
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
        bestKey = pending[pi].internalKey;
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
        final p = pending[pi];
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
      if (rangeDeletes.seqAt(userKey) > entrySeq) continue;
      if (keysOnly) {
        // 04 §6.7 range-delete accounting: expired entries still count.
        yield (
          cke: Uint8List.sublistView(userKey, 4),
          kind: ValueKind.inline,
          value: Uint8List(0),
        );
        continue;
      }
      if (expiry != null && expiry <= nowMs) continue;
      yield (
        cke: Uint8List.sublistView(userKey, 4),
        kind: valueKind,
        value: value,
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
    required this.liveVlogSegments,
    required this.spaceAmplification,
  });

  final int rows;
  final int bytes;
  final int keyPageReads;
  final int valuePageReads;
  final int valueReads;

  /// The number of value-log segments a key-ordered scan interleaves. One is
  /// a scan in one pass.
  final int liveVlogSegments;

  final double spaceAmplification;

  int get totalPageReads => keyPageReads + valuePageReads;

  /// The metric `spec/13-operations.md` §6 calls "the number that predicts
  /// scan decay", and that P8 bounds at 0.3.
  double get valueReadsPerScannedRow => rows == 0 ? 0 : valuePageReads / rows;

  @override
  String toString() => 'rows $rows, key pages $keyPageReads, '
      'value pages $valuePageReads, '
      'v/row ${valueReadsPerScannedRow.toStringAsFixed(3)}';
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

/// M9.2: the synchronous write path, for this package's own code (catalog,
/// indexes, file operations, the maintenance steps). Not exported: the
/// public API is [Engine]'s async methods.
extension EngineSync on Engine {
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
