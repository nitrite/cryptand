//! The engine: memtables, L0 flush, the level policy of `04-segments.md` §3.1,
//! read resolution (§4), compaction (§5), the value log (§6) and cursors (§8),
//! over the container of `01-container.md` and the commit protocol of
//! `10-transactions.md`.
//!
//! Everything structural lives here; `store.rs` layers the concurrent write
//! path of `10-transactions.md` §2 on top without duplicating any of it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use crate::catalog::{tree_id, Attributes, Catalog};
use crate::cke;
use crate::codec;
use crate::container::{
    feature, page_flags, page_type, Durability, PageHeader, Profile, Superblock, PAGE_HEADER_BYTES,
};
use crate::cow::CowTree;
use crate::cve;
use crate::multiproc;
use crate::error::{corrupt, invalid, Error, Result};
use crate::manifest::{Manifest, SegmentRef};
use crate::pager::{FreeExtent, Pager};
use crate::profile::ProfileConstants;
use crate::security::KeyRing;
use crate::segment::{
    encode_range_delete_payload, internal_key, op, parse_internal_key, user_part, user_prefix,
    value_kind, RangeDelete, RangeSweep, SegEntry, SegRecord, Segment, SegmentBuilder,
};
use crate::value::{NumType, Value};
use crate::vlog::{
    self, Stream, VlogHead, VlogPointer, VlogRecord, VlogStats, DATA_OFFSET,
};

/// One memtable entry, before it becomes a segment cell.
#[derive(Clone, Debug)]
pub struct MemEntry {
    pub value_kind: u8,
    pub value: Vec<u8>,
    pub expiry_ms: Option<u64>,
}

/// A `BuildHasher` for the engine's `u64`-keyed maps.
///
/// `segments` and `quarantined` are keyed on a segment id and
/// probed on **every candidate of every point read**; the default hasher is
/// SipHash-1-3, which is a keyed cryptographic hash chosen to make
/// user-supplied keys safe against collision attacks. A segment id is issued
/// by this engine, not supplied by anyone, so that protection buys nothing
/// here. The multiply-and-shift below is the standard 64-bit finaliser: it
/// spreads sequential ids across both the bucket index and hashbrown's control
/// byte, which plain identity hashing would not.
#[derive(Clone, Copy, Default)]
pub struct IdHasher(u64);

impl std::hash::Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(b as u64);
        }
    }
    fn write_u64(&mut self, v: u64) {
        let mut h = (self.0 ^ v).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= h >> 32;
        self.0 = h;
    }
}

type IdBuild = std::hash::BuildHasherDefault<IdHasher>;
type IdMap<V> = HashMap<u64, V, IdBuild>;

/// A value read **without copying it out of the engine**.
///
/// A segment's extent is resident and held in an `Arc`, so an inline value can
/// be handed back as a borrow of it: the `Arc` keeps the extent alive for
/// exactly as long as the caller holds the value. This is what
/// [`Engine::get_ref`] returns, and it is the difference between a point read
/// that allocates and copies a whole document and one that does neither.
///
/// `Owned` is the honest fallback for the two cases with nothing stable to
/// borrow: a hit in the memtable, whose entry the engine may mutate, and a
/// value resolved out of the value log, which is read into a fresh buffer.
pub enum ValueRef {
    Segment(Arc<Segment>, std::ops::Range<usize>),
    Owned(Vec<u8>),
}

impl std::ops::Deref for ValueRef {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            ValueRef::Segment(s, r) => s.bytes(r.clone()),
            ValueRef::Owned(v) => v,
        }
    }
}

impl AsRef<[u8]> for ValueRef {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl ValueRef {
    pub fn into_vec(self) -> Vec<u8> {
        match self {
            ValueRef::Owned(v) => v,
            other => other.to_vec(),
        }
    }
}

/// Where a point read's winning version came from, kept unresolved until §4's
/// range-delete, tombstone and expiry tests have all passed. A version that
/// loses to a newer one is discarded without its value ever being touched.
enum ReadSource {
    Mem(SegRecord),
    Seg(Arc<Segment>, crate::segment::RecordRef),
}

struct ReadWinner {
    seq: u64,
    op: u8,
    src: ReadSource,
}

/// `10-transactions.md` §1 — a sequence number plus **all nine** superblock
/// roots. A snapshot that omits one is not a consistent view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Snapshot {
    pub seq: u64,
    pub commit_id: u64,
    pub catalog_root: u64,
    pub freelist_root: u64,
    pub attributes_root: u64,
    pub manifest_root: u64,
    pub vlog_stats_root: u64,
    pub checkpoint_root: u64,
    pub changefeed_root: u64,
    /// F-128: the nonces of the seven roots above, as `Superblock::root_nonces`.
    pub root_nonces: [u64; 7],
    pub created_ms: i64,
}

/// `10-transactions.md` §9.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreEvent {
    Opened,
    Commit { commit_id: u64, visible_seq: u64 },
    Flushed { segment_id: u64, entries: u64 },
    Compacted { from: u8, to: u8, bytes: u64 },
    /// 04 §6.8: a value-log segment freed by collection.
    Collected { segment_id: u64 },
    Backpressure { delay_ms: u64, bound: String },
    Closing,
    Closed,
}

/// §3.1's policy. A conforming reader MUST NOT depend on it
/// (`11-conformance.md` §1.3); it is recorded here because a writer needs one.
#[derive(Clone, Copy, Debug)]
pub struct LevelPolicy {
    pub l0_trigger: u8,
    pub tier_width: u8,
    pub overlap_bound: u8,
    pub level_count: u8,
    pub fanout: u8,
}

impl LevelPolicy {
    pub fn last_level(&self) -> u8 {
        self.level_count.saturating_sub(1)
    }
    /// **Plain tiering is this policy with `overlap_bound = tier_width`** — the
    /// control is one superblock field.
    pub fn plain_tiered(self) -> LevelPolicy {
        LevelPolicy { overlap_bound: self.tier_width, ..self }
    }
}

/// §5.2 — a compaction job, decomposable into steps of at most
/// `compaction_step_bytes`, between which it can yield.
/// F-315: the extent of an output still being built. Its size is not known yet,
/// so this is a reservation; what the output leaves over is given back.
struct OutputSpace {
    start: u64,
    pages: u32,
    /// Pages written, the head's place included.
    written: u32,
}

pub struct CompactionJob {
    /// 01 §6 (ceff981): the S its outputs began under. Named after a later
    /// synced superblock, they must be named by a synced one.
    begun_s: u64,
    pub inputs: Vec<SegmentRef>,
    pub target_level: u8,
    pub target_group: u8,
    runs: Vec<RunCursor>,
    reaches_last: bool,
    min_retained: u64,
    range_tombstones: RangeSweep,
    last_user: Option<Vec<u8>>,
    newer_visible_seq: Option<u64>,
    /// Whether this key already passed its newest version with
    /// `seq <= min_retained` -- the one every snapshot resolves to.
    floor_seen: bool,
    builder: Option<SegmentBuilder>,
    /// The extent `builder` is written into as it fills (F-315).
    space: Option<OutputSpace>,
    /// F-147: placed as each one fills; only the ref is kept, not the bytes.
    pub(crate) outputs: Vec<SegmentRef>,
    cap_bytes: u64,
    pub bytes_written: u64,
    /// F-050: BLOB pointers of dropped entries, freed when the job publishes.
    dead_blobs: Vec<Vec<u8>>,
    /// 04 §5.4: segment ids reserved at pick time, used in order.
    pub ids: Vec<u64>,
    next_id: usize,
    /// 10 §6.2: every input consumed and the last output placed.
    pub done: bool,
}

/// F-147: disjoint input segments merged as one source, read one segment at
/// a time, so a compaction holds a segment per run rather than every input
/// (a 10^7 build peaked near 2 GB RSS merging the last level).
struct RunCursor {
    refs: Vec<SegmentRef>,
    next: usize,
    buf: std::collections::VecDeque<SegRecord>,
    stream: Option<crate::segment::SegmentStream>,
}

impl RunCursor {
    /// Interval partitioning: segments sorted by `min_key`, each appended to
    /// the first run it follows strictly. Overlapping segments get their own.
    fn of(refs: &[SegmentRef]) -> Vec<RunCursor> {
        let mut sorted = refs.to_vec();
        sorted.sort_by(|a, b| a.min_key.cmp(&b.min_key));
        let mut runs: Vec<Vec<SegmentRef>> = Vec::new();
        for r in sorted {
            match runs.iter_mut().find(|run| run.last().unwrap().max_key < r.min_key) {
                Some(run) => run.push(r),
                None => runs.push(vec![r]),
            }
        }
        runs.into_iter().map(|refs| RunCursor { refs, next: 0, buf: Default::default(), stream: None }).collect()
    }

    /// Whether the run has a record left, loading its next segment if needed.
    fn fill(&mut self, engine: &mut Engine) -> Result<bool> {
        // F-157: a batch at a time, from a segment the cache never holds.
        while self.buf.is_empty() {
            if self.stream.is_none() {
                if self.next == self.refs.len() {
                    break;
                }
                let seg = engine.segment_uncached(&self.refs[self.next])?;
                self.next += 1;
                self.stream = Some(crate::segment::SegmentStream::new(seg));
            }
            self.stream.as_mut().unwrap().next_batch(256, &mut self.buf)?;
            if self.buf.is_empty() {
                self.stream = None;
            }
        }
        Ok(!self.buf.is_empty())
    }
}

impl CompactionJob {
    pub fn input_ids(&self) -> HashSet<u64> {
        self.inputs.iter().map(|r| r.segment_id).collect()
    }
}

/// The engine's measured counters. `13-operations.md` §6 forbids a fabricated
/// value, so a counter that is not measured is simply absent here.
#[derive(Clone, Debug, Default)]
pub struct Counters {
    /// Times a writer waited at `space_bound` (04 §6.7, 10 §6).
    pub space_waits: u64,
    pub bytes_written_logical: u64,
    pub bytes_written_device: u64,
    pub write_amp_value: u64,
    pub write_amp_key_index: u64,
    pub write_amp_gc: u64,
    pub stall_events: u64,
    pub stall_total_ms: u64,
    pub page_cache_hits: u64,
    pub page_cache_misses: u64,
    /// Segments dropped to stay inside `12-profiles.md` §1's budget.
    pub page_cache_evictions: u64,
    pub segments_probed: crate::metrics::SmallHistogram,
    pub filter_probes: u64,
    pub filter_false_positives: u64,
    pub value_reads: u64,
    pub scanned_rows: u64,
    pub pinned_by_snapshots: u64,
    pub pinned_by_checkpoints: u64,
    pub nonces_allocated: u64,
    pub unencrypted_pages: u64,
    pub encrypted_pages: u64,
}

pub struct Engine {
    /// Spatial and vector indexes opened on this engine (F-195/F-196): each
    /// holds copied pages in memory, so every commit writes them back and
    /// republishes their descriptors before the catalog is published, as
    /// Java's commit hooks do. A commit without them would free pages the
    /// published descriptor still names.
    pub spatial_indexes: Vec<crate::rtree::SpatialIndex>,
    pub vector_indexes: Vec<crate::vector::VectorIndex>,
    pub text_indexes: Vec<crate::text::TextIndex>,
    /// Records the bounded scans have examined. See
    /// [`Engine::scan_records_examined`] for why this counter exists.
    pub scan_examined: u64,
    pub pager: Pager,
    pub sb: Superblock,
    pub manifest: Manifest,
    pub catalog: Catalog,
    pub attributes: Attributes,
    /// Tree 1.
    pub freelist: CowTree,
    /// Tree 7 (`04-segments.md` §6.7).
    pub vlog_stats_tree: CowTree,
    /// Tree 8 (`13-operations.md` §1).
    pub checkpoints: CowTree,
    /// Tree 9 (`13-operations.md` §7).
    pub changefeed: CowTree,

    /// §2 step 5's shards: writers to different shards never meet.
    memtable: Vec<crate::memtable::Shard>,
    pub(crate) memtable_bytes: usize,
    /// Nonces `arm` reserves per unit of work ([`Engine::NONCE_HEADROOM`]);
    /// tests lower it to make one unit outrun it (F-172).
    #[doc(hidden)]
    pub nonce_headroom: u64,

    pub policy: LevelPolicy,
    pub profile: ProfileConstants,
    /// Whether a lookup stops at the first candidate that holds the key. §4
    /// permits it only under the level-discipline proof, which this policy
    /// satisfies; it is a switch because §4.1's bound belongs to the early exit.
    pub early_exit: bool,
    pub filters: bool,

    /// Open segment extents, cached by `segment_id`.
    ///
    /// Bounded by `12-profiles.md` §1's page cache budget — see
    /// [`Engine::admit`]. It used to be unbounded, which made the budget row a
    /// decoration: at 150 000 documents on `mobile` it held 70 MB against a
    /// stated 4 MiB, and grew linearly with the data touched.
    segments: IdMap<Arc<Segment>>,
    /// F-307: filter layouts of evicted segments, as Dart: working one out
    /// reads every filter page. Dropped with the segment's extent.
    filter_layouts: IdMap<crate::segment::FilterLayout>,
    /// Last-use ticks for the eviction order, parallel to `segments`.
    lru_clock: u64,
    /// Decoded tree 6 by level, valid for `manifest_cache_epoch`.
    /// When set, this handle may not write, and it performed no write when it
    /// opened. See [`Engine::open_read_only`].
    pub(crate) read_only: bool,
    /// `13-operations.md` §8: this handle's side of the lock sidecar.
    mp: Option<crate::multiproc::Attached>,
    /// Range deletes currently in the memtable. See `insert_mem`.
    memtable_range_deletes: Vec<RangeDelete>,
    manifest_cache: HashMap<u8, Vec<SegmentRef>>,
    /// The whole of tree 6, for `all_refs`, on the same epoch.
    manifest_all_cache: Option<Arc<Vec<SegmentRef>>>,
    /// §4's candidate order, flattened across levels and already sorted, on the
    /// same epoch. A point read used to rebuild and re-sort this per level per
    /// lookup: `last_level() + 1` vector clones and sorts to answer one `get`.
    /// An `Arc` so the read path can take it while still holding `&mut self`
    /// for `segment()`.
    manifest_candidates: Option<Arc<Vec<SegmentRef>>>,
    /// Whether **any** segment in the manifest carries a range delete, on the
    /// same epoch. `range_delete_seq` runs on every point read; when this is
    /// false and the memtable counter is zero there is provably nothing to
    /// find, and the whole-manifest walk it would otherwise do is skipped.
    manifest_any_range_deletes: bool,
    manifest_cache_epoch: (u64, u64),
    /// Reused by every point read to build `u32be(tree_id) || CKE(key)`, so a
    /// steady stream of reads allocates nothing for the key.
    key_scratch: Vec<u8>,
    /// `13-operations.md` §4 — segments a checksum failure has taken out of
    /// service, and the key range each covered.
    pub quarantined: IdMap<SegmentRef>,
    /// F-283, 13 §4: why background compaction and collection stopped, if a
    /// damaged input did it; commits and flushes go on. Merging around the
    /// damage is not safe: a tombstone could sink past an older row the damaged
    /// segment holds. ponytail: all maintenance stops, not one key range, until
    /// the segment is dropped or repaired and the file reopened.
    pub maintenance_stopped: Option<String>,
    /// `live_key_bytes` of entries only in the memtable (as [`VlogStats::unflushed`]).
    pub(crate) unflushed_key_bytes: i64,
    /// `live_key_bytes` as the last commit wrote it: a nonce raise republishes
    /// that commit's roots, so its counters too (F-299).
    pub(crate) written_key_bytes: u64,

    /// Value-log segments: the open one per stream, and every one's stats.
    pub vlog_open: Option<u64>,
    pub vlog_survivor_open: Option<u64>,
    pub vlog_stats: BTreeMap<u64, VlogStats>,
    vlog_tail: BTreeMap<u64, u64>,
    /// Head byte 39 per value-log segment (04 §6.2), read once. A reader
    /// decides per segment, never from `cipher` (14 §5.2, F-073).
    pub(crate) vlog_enc: HashMap<u64, bool>,
    /// Head byte 38 (`codec`) per value-log segment, read once.
    vlog_codec: HashMap<u64, u8>,
    vlog_seed: HashMap<u64, u64>,
    /// Value-log segments whose tree-7 entry has changed since the last commit.
    /// `10-transactions.md` §2.3 invariant 2 puts the durable `bytes`
    /// watermark in tree 7 precisely so advancing it is an ordinary
    /// transactional write, not a rewrite of a write-once head page.
    pub(crate) vlog_dirty: HashSet<u64>,

    /// §9's wall clock, injectable so a backwards jump can be tested.
    pub now_ms: Option<u64>,

    pub visible_seq: u64,
    /// 10 §1: the last seq a step-D flush reached — the superblock's
    /// `visible_seq`, which lags the in-process one under none/os.
    pub flushed_seq: u64,
    pub next_seq: u64,
    pub(crate) live_snapshots: Vec<Snapshot>,
    written_at: HashMap<Vec<u8>, u64>,
    /// Transactions that have begun and not yet committed or rolled back.
    ///
    /// [`Self::written_at`] exists for one caller — §3's conflict detection,
    /// which asks whether a key was written after a transaction's snapshot. A
    /// write made while no transaction is open cannot conflict with one that
    /// begins later, because that transaction's snapshot is taken after the
    /// write and the test is `seq > snapshot.seq`. So the map only has to be
    /// maintained while a transaction is live, and every other write is spared
    /// a `Vec` allocation and a hash insert. The Dart implementation carries
    /// the same counter, where the saving is larger because its map key is a
    /// hex string.
    live_transactions: usize,
    committing: bool,
    pub events: Vec<StoreEvent>,
    pub durability_achieved: Durability,
    /// 10 §7: the mode the last outer commit asked for. Commits the loop
    /// makes (publishes, collection batches, moves) use it.
    pub(crate) loop_durability: Durability,
    pub counters: Counters,
    pub keys: Option<KeyRing>,
    /// The rings decrypts dropped, kept while a snapshot may still read a
    /// retired encrypted value-log segment. Never used to write.
    // ponytail: held until the engine is dropped; release it once no retired
    // segment remains if key lifetime after decrypt matters.
    pub(crate) read_only_keys: Vec<KeyRing>,
    /// 14 §8.3 conversion phase, and a finish waiting for pinned segments.
    pub(crate) conv_phase: u8,
    pub(crate) conv_pending: bool,
    /// `(min seq, min commit_id)` over tree 8, cached; see
    /// [`Engine::refresh_checkpoint_floors`].
    checkpoint_floor: (Option<u64>, Option<u64>),
    /// The earliest `expires` in tree 8, cached with the floors (F-296).
    checkpoint_expiry: Option<i64>,
    /// A restore put older roots back: the next `verify` sets `live_key_bytes`.
    pub(crate) recount_key_bytes: bool,
    /// Tree 1's root and the list it records, as last written or loaded.
    persisted_free: (u64, Vec<FreeExtent>),
    /// `11-conformance.md` §5 — trees whose `params.change_feed` is true.
    pub changefeed_trees: HashSet<u32>,
    /// 10 §6.1: maintenance credit, never persisted (0 at create/open).
    pub(crate) credit: i128,
    /// Logical bytes of the batch since the last commit (10 §6.1).
    pub(crate) batch_logical: u64,
    /// 10 §6.2: the running set, in pick order.
    pub(crate) running: crate::maint::Running,
    pub(crate) in_maint: bool,
    /// `space_bound` as last computed: the writer's O(1) gate (maint.rs).
    pub(crate) space_bound_cache: u64,
    /// 01 §6: the next superblock first names an extent written across S.
    pub(crate) next_sb_synced: bool,
    /// 01 §6: `page_count` was lowered; truncate once a superblock names it.
    tail_cut: bool,
    /// 04 §6.8: `job.entries`, reused across collection jobs (G3).
    pub(crate) gc_buf: Vec<crate::maint::GcEntry>,
    /// 01 §6 (CFF 2.0): placed, unpublished job outputs: start -> (pages,
    /// tree-1 tag, 0 until the first commit persists it as free).
    pub(crate) held_outputs: std::collections::BTreeMap<u64, (u32, u64)>,
    closed: bool,
    /// `14-security.md` §4.1 — the session's nonce allocation cursor and
    /// the published floor it must not reach. Equal means "publish first".
    nonce_next: u64,
    nonce_limit: u64,
    /// F-226, F-315: a compaction output's 1 MiB of pages and its key hashes,
    /// reused: macOS malloc keeps large blocks resident after a free.
    extent_buf: (Vec<u8>, Vec<u64>),
    /// The flush's write buffer. Kept: each one freed stayed resident (F-307).
    flush_buf: Vec<u8>,
}

/// Bench counter (F-186): segments opened by scan cursors.
pub static SCAN_SEGMENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Engine {
    // ---------------------------------------------------------------
    // Creation, open, close
    // ---------------------------------------------------------------

    pub fn create_in_memory(profile: Profile) -> Result<Engine> {
        let pc = ProfileConstants::of(profile);
        let pager = Pager::in_memory(pc.page_size);
        Engine::bootstrap(pager, pc, None)
    }

    pub fn create(path: &Path, profile: Profile) -> Result<Engine> {
        let pc = ProfileConstants::of(profile);
        let pager = Pager::create(path, pc.page_size)?;
        Engine::bootstrap(pager, pc, None)
    }

    /// Creates a database that is encrypted from its **first** page.
    ///
    /// Without this there is no way to get one: turning `cipher` on after
    /// `create` is `14-security.md` §8.3's *conversion*, which leaves every
    /// page written before the switch in the clear — correct, reported by
    /// `unencrypted_pages`, and not what someone asking for an encrypted
    /// database means. `kdf = 0` takes a key the host already holds (§3.3);
    /// `kdf = 1` derives it with Argon2id at `t_cost`/`m_cost_kib`/`lanes`.
    pub fn create_encrypted(
        path: &Path,
        profile: Profile,
        credential: &[u8],
        kdf: u8,
        t_cost: u32,
        m_cost_kib: u32,
        lanes: u32,
    ) -> Result<Engine> {
        let pc = ProfileConstants::of(profile);
        let pager = Pager::create(path, pc.page_size)?;
        Engine::bootstrap(pager, pc, Some((credential, kdf, t_cost, m_cost_kib, lanes)))
    }

    pub fn create_encrypted_in_memory(
        profile: Profile,
        credential: &[u8],
        kdf: u8,
        t_cost: u32,
        m_cost_kib: u32,
        lanes: u32,
    ) -> Result<Engine> {
        let pc = ProfileConstants::of(profile);
        let pager = Pager::in_memory(pc.page_size);
        Engine::bootstrap(pager, pc, Some((credential, kdf, t_cost, m_cost_kib, lanes)))
    }

    fn bootstrap(
        pager: Pager,
        pc: ProfileConstants,
        key: Option<(&[u8], u8, u32, u32, u32)>,
    ) -> Result<Engine> {
        let mut sb = Superblock {
            page_size_log2: pc.page_size.trailing_zeros() as u16,
            profile: pc.profile.code(),
            inline_max: pc.inline_max,
            blob_threshold: pc.blob_threshold,
            vlog_segment_bytes: pc.vlog_segment_bytes,
            space_budget_pct: pc.space_budget_pct,
            maint_pace: pc.maint_pace,
            l0_trigger: pc.l0_trigger,
            tier_width: pc.tier_width,
            overlap_bound: pc.overlap_bound,
            fanout: pc.fanout,
            level_count: pc.level_count,
            memtable_shards: pc.memtable_shards,
            page_codec: pc.page_codec,
            // 01 §2 offset 221: 0 when encrypted (14 §7).
            value_codec: if key.is_some() { codec::NONE } else { pc.value_codec },
            compaction_jobs: pc.compaction_jobs,
            filter_bits_upper: pc.filter_bits_upper,
            filter_bits_last: pc.filter_bits_last,
            readahead_window: pc.readahead_window,
            segment_target_bytes: pc.segment_target_bytes,
            created_utc_ms: now_millis(),
            modified_utc_ms: now_millis(),
            writer_id: format!("cryptand-rust/{}", env!("CARGO_PKG_VERSION")),
            ..Default::default()
        };
        crate::limits::check_inline_max(sb.inline_max, pc.page_size)?;
        sb.database_uuid = random_uuid_v4();
        sb.set_feature(feature::CORE, true);
        let shards = pc.memtable_shards.max(1) as usize;
        let mut e = Engine {
            scan_examined: 0,
            pager,
            manifest: Manifest::new((0, 0)),
            catalog: Catalog::new((0, 0), tree_id::FIRST_USER_TREE as u64),
            attributes: Attributes::new((0, 0)),
            freelist: CowTree::new(tree_id::FREE_SPACE, 0, 0),
            vlog_stats_tree: CowTree { deferred: true, ..CowTree::new(tree_id::VLOG_STATS, 0, 0) },
            checkpoints: CowTree::new(tree_id::CHECKPOINTS, 0, 0),
            changefeed: CowTree::new(tree_id::CHANGE_FEED, 0, 0),
            memtable: (0..shards).map(|_| Default::default()).collect(),
            memtable_bytes: 0,
            spatial_indexes: Vec::new(),
            text_indexes: Vec::new(),
            vector_indexes: Vec::new(),
            nonce_headroom: Engine::NONCE_HEADROOM,
            policy: LevelPolicy {
                l0_trigger: sb.l0_trigger,
                tier_width: sb.tier_width,
                overlap_bound: sb.overlap_bound,
                level_count: sb.level_count,
                fanout: sb.fanout,
            },
            profile: pc,
            early_exit: true,
            filters: true,
            segments: IdMap::default(),
            filter_layouts: IdMap::default(),
            lru_clock: 0,
            read_only: false,
            mp: None,
            memtable_range_deletes: Vec::new(),
            manifest_cache: HashMap::new(),
            manifest_all_cache: None,
            manifest_candidates: None,
            manifest_any_range_deletes: false,
            manifest_cache_epoch: (u64::MAX, u64::MAX),
            key_scratch: Vec::with_capacity(64),
            quarantined: IdMap::default(),
            maintenance_stopped: None,
            unflushed_key_bytes: 0,
            written_key_bytes: sb.live_key_bytes,
            vlog_open: None,
            vlog_survivor_open: None,
            vlog_stats: BTreeMap::new(),
            vlog_tail: BTreeMap::new(),
            vlog_enc: HashMap::new(),
            vlog_codec: HashMap::new(),
            vlog_seed: HashMap::new(),
            vlog_dirty: HashSet::new(),
            now_ms: None,
            visible_seq: 0,
            flushed_seq: 0,
            next_seq: 1,
            live_snapshots: Vec::new(),
            written_at: HashMap::new(),
            live_transactions: 0,
            committing: false,
            events: Vec::new(),
            durability_achieved: Durability::None,
            loop_durability: Durability::None,
            counters: Counters::default(),
            extent_buf: Default::default(),
            flush_buf: Vec::new(),
            keys: None,
            read_only_keys: Vec::new(),
            conv_phase: 0,
            conv_pending: false,
            checkpoint_floor: (None, None),
            checkpoint_expiry: None,
            recount_key_bytes: false,
            persisted_free: (0, Vec::new()),
            changefeed_trees: HashSet::new(),
            credit: 0,
            batch_logical: 0,
            running: Default::default(),
            in_maint: false,
            space_bound_cache: 0,
            next_sb_synced: false,
            tail_cut: false,
            gc_buf: Vec::new(),
            held_outputs: Default::default(),
            closed: false,
            nonce_next: 0,
            nonce_limit: 0,
            sb,
        };
        e.events.push(StoreEvent::Opened);
        // `01-container.md` §7 — the profile's codec becomes the file's
        // default before the first page is written.
        e.pager.page_codec = e.sb.page_codec;
        if let Some((cred, kdf, t_cost, m_cost_kib, lanes)) = key {
            let master = crate::security::random_bytes::<32>();
            let slot = crate::security::make_keyslot(
                &master,
                &e.sb.database_uuid,
                0,
                cred,
                kdf,
                t_cost,
                m_cost_kib,
                lanes,
                "keyslot 0",
            )?;
            e.sb.keyslots[..crate::security::keyslot::SIZE].copy_from_slice(&slot.encode());
            e.sb.cipher = 1;
            e.sb.value_codec = codec::NONE;
            e.sb.set_feature(feature::CIPHER, true);
            e.keys = Some(KeyRing::from_master(master, e.sb.database_uuid, 0));
            // Before `write_store_metadata`, which is the first page write.
            e.arm()?;
        }
        e.attach_writer();
        e.write_store_metadata()?;
        e.commit(Durability::Sync)?;
        Ok(e)
    }

    /// `01-container.md` §2.1 and `10-transactions.md` §4 — no log replay.
    pub fn open(path: &Path, key: Option<&[u8]>) -> Result<Engine> {
        Engine::open_with(path, key, false, None)
    }

    /// Opens a handle that **writes nothing**, at open or afterwards.
    ///
    /// `11-conformance.md` §3's reader matrix requires this mode outright — a
    /// file whose `write_version_minor` exceeds what the implementation
    /// supports MUST be opened read-only rather than refused — and it is what
    /// any reader of a file it does not own needs: a golden fixture, a shared
    /// database, a file under forensic examination.
    ///
    /// Writes are refused at [`Engine::arm`], which every write path calls, so
    /// the guarantee is one check rather than a list.
    pub fn open_read_only(path: &Path, key: Option<&[u8]>) -> Result<Engine> {
        Engine::open_with(path, key, true, None)
    }

    /// `fixed`: open at exactly this superblock, read-only, with no sidecar
    /// — the two handles 01 §2.2's check compares.
    fn open_with(path: &Path, key: Option<&[u8]>, read_only: bool, fixed: Option<Superblock>) -> Result<Engine> {
        let checked = fixed.is_some();
        let read_only = read_only || checked;
        let mut sb = match fixed {
            Some(sb) => sb,
            None => choose_superblock(path, key)?,
        };
        // `13-operations.md` §8: a reader pins its superblock in the sidecar
        // before it reads a single page of it.
        let mp = if read_only && !checked {
            let (a, pinned) = attach_reader(path, sb, key)?;
            sb = pinned;
            Some(a)
        } else {
            None
        };
        sb.check_features()?;
        crate::limits::check_inline_max(sb.inline_max, sb.page_size())?;

        // `14-security.md` §6.1 — the downgrade, and it has to be checked
        // *before* the `cipher != 0` branch below, not inside it.
        //
        // Turning `cipher` off is one byte, and the whole of §6.2's argument
        // for `sb_mac` is that otherwise "anyone can set `cipher = 0` or weaken
        // Argon2id cost". A reader that only verifies the MAC when the file
        // says it is encrypted has made the MAC conditional on the field the
        // MAC exists to protect.
        //
        // What it looked like before: the shared conformance corpus's
        // `v1.0-security-tamper-sb.cryptand` was reported as **corruption**,
        // because the reader believed the file was plaintext, read a page of
        // ciphertext as a B+tree, and found the cell pointers overrunning the
        // payload. That is the wrong class and the difference is not cosmetic:
        // `13-operations.md` §3 lets a repair pass run over corruption and
        // forbids it over tampering, so the wrong class here invites a rebuild
        // driven by bytes an attacker chose.
        //
        // An occupied keyslot on a `cipher = 0` file is the signature, and it
        // is one an attacker cannot erase without also destroying the thing
        // they want to read.
        if sb.cipher == 0 {
            for i in 0..crate::security::keyslot::COUNT {
                let at = i * crate::security::keyslot::SIZE;
                if sb.keyslots[at + crate::security::keyslot::STATE] != 0 {
                    return Err(Error::Tamper(format!(
                        "the superblock says cipher = 0 and keyslot {i} is occupied: \
                         14-security.md §6.1's downgrade"
                    )));
                }
            }
            // F-137, 14 §6.1: a caller who supplies a key believes the file is
            // encrypted; opening it as plaintext would hide the downgrade.
            if key.is_some() {
                return Err(Error::Invalid(
                    "a key was supplied but the file is not encrypted".into(),
                ));
            }
        }

        // Step 4: unwrap and verify `sb_mac` before acting on any other field.
        let keys = if sb.cipher != 0 {
            let Some(k) = key else { return Err(Error::CannotUnlock) };
            let ring = KeyRing::unlock(&sb, k)?;
            ring.verify_superblock(&sb)?;
            Some(ring)
        } else {
            None
        };

        // A read-only handle takes **no writer lock**. `01-container.md` §10 is
        // "one writing *process* per database"; a handle that cannot write is
        // not a writer, and `13-operations.md` §8's coordinating readers depend
        // on several of them holding the file at once. Taking the exclusive
        // lock here made two readers of the same file refuse each other — which
        // is how a parallel run of this repository's Rust and Java suites
        // failed against the shared conformance corpus, each reporting the
        // other's read as "open for writing by another process".
        let pager = if read_only {
            Pager::open_shared(path, sb.page_size(), sb.page_count)?
        } else {
            Pager::open(path, sb.page_size(), sb.page_count)?
        };
        let mut pager = pager;
        for which in 0..2usize {
            if let Some(s) = pager.read_slot(which as u8).ok().and_then(|raw| Superblock::parse(&raw).ok()) {
                pager.slot_pages[which] = s.page_count;
                pager.slot_ids[which] = s.commit_id;
                pager.slot_synced[which] = s.durability_achieved >= Durability::Sync as u8;
                if s.commit_id == sb.commit_id {
                    pager.last_slot = which;
                }
            }
        }
        let pc = ProfileConstants::from_superblock(&sb);
        let shards = sb.memtable_shards.max(1) as usize;
        let mut e = Engine {
            scan_examined: 0,
            pager,
            manifest: Manifest::new((sb.manifest_root, sb.root_nonces[3])),
            catalog: Catalog::new((sb.catalog_root, sb.root_nonces[0]), sb.next_tree_id),
            attributes: Attributes::new((sb.attributes_root, sb.root_nonces[2])),
            freelist: CowTree::new(tree_id::FREE_SPACE, sb.freelist_root, sb.root_nonces[1]),
            vlog_stats_tree: CowTree { deferred: true, ..CowTree::new(tree_id::VLOG_STATS, sb.vlog_stats_root, sb.root_nonces[4]) },
            checkpoints: CowTree::new(tree_id::CHECKPOINTS, sb.checkpoint_root, sb.root_nonces[5]),
            changefeed: CowTree::new(tree_id::CHANGE_FEED, sb.changefeed_root, sb.root_nonces[6]),
            memtable: (0..shards).map(|_| Default::default()).collect(),
            memtable_bytes: 0,
            spatial_indexes: Vec::new(),
            text_indexes: Vec::new(),
            vector_indexes: Vec::new(),
            nonce_headroom: Engine::NONCE_HEADROOM,
            policy: LevelPolicy {
                l0_trigger: sb.l0_trigger,
                tier_width: sb.tier_width,
                overlap_bound: sb.overlap_bound,
                level_count: sb.level_count,
                fanout: sb.fanout,
            },
            profile: pc,
            early_exit: true,
            filters: true,
            segments: IdMap::default(),
            filter_layouts: IdMap::default(),
            lru_clock: 0,
            read_only,
            mp,
            memtable_range_deletes: Vec::new(),
            manifest_cache: HashMap::new(),
            manifest_all_cache: None,
            manifest_candidates: None,
            manifest_any_range_deletes: false,
            manifest_cache_epoch: (u64::MAX, u64::MAX),
            key_scratch: Vec::with_capacity(64),
            quarantined: IdMap::default(),
            maintenance_stopped: None,
            unflushed_key_bytes: 0,
            written_key_bytes: sb.live_key_bytes,
            vlog_open: None,
            vlog_survivor_open: None,
            vlog_stats: BTreeMap::new(),
            vlog_tail: BTreeMap::new(),
            vlog_enc: HashMap::new(),
            vlog_codec: HashMap::new(),
            vlog_seed: HashMap::new(),
            vlog_dirty: HashSet::new(),
            now_ms: None,
            visible_seq: sb.visible_seq,
            flushed_seq: sb.visible_seq,
            next_seq: sb.next_seq,
            live_snapshots: Vec::new(),
            written_at: HashMap::new(),
            live_transactions: 0,
            committing: false,
            events: Vec::new(),
            durability_achieved: Durability::from_code(sb.durability_achieved),
            loop_durability: Durability::from_code(sb.durability_achieved),
            counters: Counters::default(),
            extent_buf: Default::default(),
            flush_buf: Vec::new(),
            keys,
            read_only_keys: Vec::new(),
            conv_phase: 0,
            conv_pending: false,
            checkpoint_floor: (None, None),
            checkpoint_expiry: None,
            recount_key_bytes: false,
            persisted_free: (0, Vec::new()),
            changefeed_trees: HashSet::new(),
            credit: 0,
            batch_logical: 0,
            running: Default::default(),
            in_maint: false,
            space_bound_cache: 0,
            next_sb_synced: false,
            tail_cut: false,
            gc_buf: Vec::new(),
            held_outputs: Default::default(),
            closed: false,
            nonce_next: 0,
            nonce_limit: 0,
            sb,
        };
        e.pager.set_floor(e.sb.min_retained_commit);
        if read_only {
            e.pager.read_ceiling = e.sb.commit_id;
        }
        // `01-container.md` §7 — the codec is a *default* for newly written
        // pages and comes from the file, not from this build's profile, so a
        // desktop that opens a phone's database keeps writing the codec the
        // phone chose.
        e.pager.page_codec = e.sb.page_codec;
        // `14-security.md` §5.2 — the page cipher goes in before the first
        // read. Every `reload_*` below walks copy-on-write pages, and a pager
        // without the ring hands back ciphertext that parses as a corrupt node.
        if let Some(k) = &e.keys {
            let ring = k.clone();
            e.pager.crypto = Some(crate::pager::PageCrypto { ring, next: 0, limit: 0 });
        }
        e.refresh_strict();
        e.reload_freelist()?;
        e.reload_vlog_stats()?;
        e.reload_tree_index()?;
        e.reload_changefeed_trees()?;
        e.refresh_checkpoint_floors()?;
        // `01-container.md` §2.1 step 8 and `14-security.md` §4.1 and §4.3.
        //
        // Both of these **write**, and a read-only handle does neither. §4.1's
        // rule is that a floor is published before nonces are *allocated*; a
        // handle that cannot write allocates none, so it needs no floor, and
        // sealing a value-log segment is a repair a reader has no business
        // performing. Doing them unconditionally meant opening any encrypted
        // database modified it — including one about to be rejected as
        // tampered, and including the shared conformance corpus, whose files
        // this changed on every run.
        if !read_only {
            e.attach_writer();
            e.session_publish()?;
            e.seal_unsealed_vlog_segments()?;
        }
        e.events.push(StoreEvent::Opened);
        Ok(e)
    }

    /// §2: "Every other tree's root is in its catalog descriptor — including
    /// tree 3's, which is bootstrapped by scanning the catalog if its
    /// descriptor is missing."
    ///
    /// The descriptor has to be *written*, not only read: without it every open
    /// rebuilds tree 3 from scratch, and the pages of the tree it replaces are
    /// reachable from nothing and recorded in no free tree — a leak per open,
    /// which `01-container.md` §9 step 7 finds and which nothing else would.
    pub const TREE_INDEX_DESCRIPTOR: &'static str = "$tree_index";

    fn reload_tree_index(&mut self) -> Result<()> {
        let (root, nonce) = match self.catalog.get(&mut self.pager, Engine::TREE_INDEX_DESCRIPTOR)? {
            Some(d) => (d.root().unwrap_or(0), d.root_nonce()),
            None => (0, 0),
        };
        self.catalog.by_id.discard_pending();
        self.catalog.by_id.root = root;
        self.catalog.by_id.root_nonce = nonce;
        // F-148: a read-only handle writes nothing, so it leaves tree 3 empty
        // and `Catalog::name_of` scans the catalog instead.
        if root == 0 && !self.read_only {
            self.catalog.rebuild_tree_index(&mut self.pager)?;
        }
        Ok(())
    }

    /// F-211: writes the catalog, tree index, attributes and (F-316: a flush
    /// dirties nearly every entry) value-log stats edits held in memory, stamped with this commit (01 §3; F-221: they carried 0).
    /// Runs before anything reads those trees' pages or roots.
    pub(crate) fn flush_reserved(&mut self) -> Result<()> {
        // 01 §3: the commit that publishes it (§2.2 needs S < commit_id).
        let c = self.sb.commit_id + 1;
        for t in [&mut self.catalog.tree, &mut self.catalog.by_id, &mut self.attributes.tree, &mut self.vlog_stats_tree] {
            t.commit_id = c;
            t.flush(&mut self.pager)?;
        }
        Ok(())
    }

    fn publish_tree_index_root(&mut self) -> Result<()> {
        let root = (self.catalog.by_id.root, self.catalog.by_id.root_nonce);
        if root.0 == 0 {
            return Ok(());
        }
        let mut cat = std::mem::replace(&mut self.catalog, Catalog::new((0, 0), 16));
        let existing = cat.get(&mut self.pager, Engine::TREE_INDEX_DESCRIPTOR)?;
        let d = match existing {
            Some(d) if d.root() == Some(root.0) && d.root_nonce() == root.1 => {
                self.catalog = cat;
                return Ok(());
            }
            Some(d) => d.with_root(root),
            None => crate::catalog::TreeDescriptor::create(
                tree_id::TREE_INDEX,
                crate::catalog::kind::INTERNAL,
                None,
                None,
                Some("u32"),
                0,
                vec![],
                now_millis(),
            )
            .with_root(root)
            .with(vec![("levelled", Some(Value::Bool(false)))]),
        };
        // Straight into the catalog tree: `create` would allocate a fresh
        // `tree_id`, and tree 3's is reserved (§2).
        let r = cat.tree.put(
            &mut self.pager,
            &crate::catalog::name_key(Engine::TREE_INDEX_DESCRIPTOR),
            &d.encode(),
        );
        self.catalog = cat;
        r
    }

    fn reload_changefeed_trees(&mut self) -> Result<()> {
        self.changefeed_trees.clear();
        for (_, d) in self.catalog.all(&mut self.pager)? {
            if d.param_bool("change_feed") {
                self.changefeed_trees.insert(d.tree_id());
            }
        }
        Ok(())
    }

    fn reload_freelist(&mut self) -> Result<()> {
        let mut extents = Vec::new();
        for (k, v) in self.freelist.scan(&mut self.pager, None, None)? {
            let key = cke::decode_all(&k)?;
            let Value::Array(items) = key else { continue };
            // F-118: a short key is skipped like a non-ARRAY one, not indexed into a panic.
            if items.len() < 2 {
                continue;
            }
            let num = |v: &Value| match v {
                Value::Int { mag, .. } => *mag as u64,
                _ => 0,
            };
            let pages = match cve::decode_all(&v, &|_| None)?.field("pages") {
                Some(Value::Int { mag, .. }) => *mag as u32,
                _ => 0,
            };
            extents.push(FreeExtent {
                commit_id: num(&items[0]),
                start_page: num(&items[1]),
                pages,
            });
        }
        self.pager.set_free_list(extents);
        self.persisted_free = (self.freelist.root, self.pager.free_list());
        Ok(())
    }

    fn reload_vlog_stats(&mut self) -> Result<()> {
        self.vlog_stats.clear();
        for (k, v) in self.vlog_stats_tree.scan(&mut self.pager, None, None)? {
            let id = match cke::decode_all(&k)? {
                Value::Int { mag, .. } => mag as u64,
                _ => continue,
            };
            self.vlog_stats.insert(id, decode_vlog_stats(id, &v)?);
        }
        Ok(())
    }

    /// 13 §1: what an open reads, for the roots a restore just put back, and
    /// a free list that fits them (F-281). A page freed since the checkpoint
    /// at `commit` may be live again; a page written since belongs to nobody.
    // ponytail: finds them with a full `verify`, so a restore reads the whole
    // file; walk page references alone if restores of large files are slow.
    pub(crate) fn reload_after_restore(&mut self, commit: u64) -> Result<()> {
        use crate::verify::{Class, EngineVerify};
        self.vlog_dirty.clear();
        self.vlog_open = None;
        self.vlog_survivor_open = None;
        let old = std::mem::take(&mut self.vlog_stats);
        self.reload_vlog_stats()?;
        // A segment open at the checkpoint was sealed since, and its unused tail
        // freed as commit 0 and reused (04 §6.2): seal it here, tail unclaimed.
        let (ps, next_seq) = (self.pager.page_size as u64, self.next_seq);
        for (&id, s) in self.vlog_stats.iter_mut().filter(|(_, s)| !s.sealed) {
            s.sealed = true;
            s.sealed_seq = next_seq;
            s.pages = s.pages.min((DATA_OFFSET as u64 + s.bytes).div_ceil(ps) as u32);
            self.vlog_dirty.insert(id);
        }
        // A live snapshot still reads segments the checkpoint does not name.
        for (id, mut s) in old {
            if !self.vlog_stats.contains_key(&id) {
                s.last_gc_seq = s.last_gc_seq.max(self.next_seq);
                s.sealed = true; // or a later seal frees its tail twice
                self.vlog_stats.insert(id, s);
            }
        }
        self.reload_tree_index()?;
        self.reload_changefeed_trees()?;
        for t in [
            &mut self.catalog.tree,
            &mut self.catalog.by_id,
            &mut self.attributes.tree,
            &mut self.manifest.tree,
            &mut self.vlog_stats_tree,
            &mut self.checkpoints,
            &mut self.changefeed,
            &mut self.freelist,
        ] {
            t.freed.clear();
        }
        let kept = self.pager.free_list().into_iter().filter(|e| e.commit_id < commit).collect::<Vec<_>>();
        self.pager.set_free_list(kept);
        self.recount_key_bytes = true;
        let r = self.verify()?;
        self.recount_key_bytes = false;
        // Damage hides pages from the walk: leave them leaked, never free them.
        if r.of(Class::Corruption).is_empty() && r.of(Class::Tampering).is_empty() {
            for (start, end) in r.leaks {
                for p in (start..end).step_by(u32::MAX as usize) {
                    self.pager.free_extent(p, (end - p).min(u32::MAX as u64) as u32, self.sb.commit_id);
                }
            }
        }
        Ok(())
    }

    /// `14-security.md` §4.3 and `10-transactions.md` §4: on open, every
    /// unsealed value-log segment is sealed at its durable watermark and a
    /// fresh segment is opened for new writes. Unencrypted this is harmless
    /// housekeeping; encrypted, re-appending would reuse a nonce.
    pub(crate) fn seal_unsealed_vlog_segments(&mut self) -> Result<()> {
        let ids: Vec<u64> =
            self.vlog_stats.iter().filter(|(_, s)| !s.sealed).map(|(&id, _)| id).collect();
        for id in ids {
            self.seal_vlog(id)?;
        }
        self.vlog_open = None;
        self.vlog_survivor_open = None;
        Ok(())
    }

    /// `14-security.md` §4.1 rules 1 and 3 — durably publish
    /// `persisted_next_nonce + 2^20` and allocate from the persisted value
    /// upward, never reaching what was published.
    ///
    /// The session's allocation cursor is held here rather than derived from
    /// `sb.next_nonce - NONCE_GAP`: the derivation is only correct if rule 1
    /// has already run, and encryption can be switched on *after* open
    /// (§8.3's conversion), which is a writer that never passed through the
    /// open-time publish. Deriving it there underflows on the first allocation
    /// of a converting database and, where the subtraction wraps rather than
    /// panics, hands out nonces from a floor that was never published — which
    /// is precisely the crash-reuse hole §4.1 exists to close.
    fn publish_nonce_floor(&mut self) -> Result<()> {
        self.publish_floor(false)
    }

    /// 01 §2.2 the session publish (ceff981): before a writer session writes
    /// anything else, a synced superblock whose commit_id is the greatest of
    /// either valid slot plus 2^32 — ids of a lost session's leftovers can
    /// then never be reissued. On an encrypted file it is also 14 §4.1's
    /// nonce raise: one write for both.
    fn session_publish(&mut self) -> Result<()> {
        self.publish_floor(true)
    }

    fn publish_floor(&mut self, session: bool) -> Result<()> {
        let durable = (self.sb.next_nonce, self.sb.commit_id, self.nonce_next, self.nonce_limit);
        let crypto = self.pager.crypto.as_ref().map(|c| (c.next, c.limit));
        if self.sb.cipher != 0 {
            // 14 §4.1: the persisted value is the greatest of either slot.
            self.nonce_next = self.sb.next_nonce;
            self.sb.next_nonce = self.sb.next_nonce.saturating_add(crate::security::NONCE_GAP);
            self.nonce_limit = self.sb.next_nonce;
            if let Some(c) = &mut self.pager.crypto {
                c.next = self.nonce_next;
                c.limit = self.nonce_limit;
            }
        }
        if session {
            let top = self.pager.slot_ids.iter().copied().max().unwrap_or(0).max(self.sb.commit_id);
            self.sb.commit_id = top.saturating_add(1 << 32) - 1;
        }
        // F-074: an empty commit — the last commit's roots and `page_count`,
        // the new floor, the *next* commit_id. With the same commit_id it
        // overwrote the live slot (a torn write fell back to a commit whose
        // freed pages may be reused), and with the pager's `page_count` it
        // published, without referencing them, every page allocated since.
        let before = self.sb.commit_id;
        self.sb.commit_id += 1;
        let published = self.sb.page_count;
        let r = self.write_superblock_at(Durability::Sync, published);
        if r.is_ok() && !session {
            // F-266: a raise inside a unit of work. What it already freed is
            // still named by this superblock, and the pages it already wrote
            // carry an id at or below this one, so its commit is synced (no
            // unsynced U could pass 01 §2.2 with them).
            self.pager.restamp_free(before, self.sb.commit_id);
            self.next_sb_synced = true;
        }
        if r.is_err() {
            // F-095: an unpublished floor is no floor. Left raised, the next
            // `arm` allocated above what a crash would reissue; and a skipped
            // commit_id overwrites the last durable slot.
            (self.sb.next_nonce, self.sb.commit_id, self.nonce_next, self.nonce_limit) = durable;
            if let (Some(c), Some((next, limit))) = (&mut self.pager.crypto, crypto) {
                c.next = next;
                c.limit = limit;
            }
        }
        r
    }

    /// Reserves `n` nonce values without handing any out, so a page-write loop
    /// that cannot stop halfway does not have to publish mid-extent.
    /// Test hook: leaves `left` nonces in the window, so the next raise comes
    /// inside the work that follows (F-266).
    #[cfg(feature = "faults")]
    pub fn narrow_nonce_window(&mut self, left: u64) {
        if let Some(c) = &self.pager.crypto {
            self.nonce_next = c.next;
        }
        self.nonce_limit = self.nonce_next + left;
        if let Some(c) = &mut self.pager.crypto {
            c.limit = self.nonce_limit;
        }
    }

    pub fn ensure_nonces(&mut self, n: u64) -> Result<()> {
        if self.sb.cipher == 0 || self.keys.is_none() {
            return Ok(());
        }
        if self.pager.crypto.is_none() {
            let ring = self.keys.as_ref().unwrap().clone();
            self.pager.crypto = Some(crate::pager::PageCrypto { ring, next: 0, limit: 0 });
            self.nonce_next = 0;
            self.nonce_limit = 0;
        }
        // F-172: pages advance the pager's cursor, not this one; only value-log
        // records went through `allocate_nonce`, so inline-only writes never
        // re-published and the pager ran out at the first gap.
        if let Some(c) = &self.pager.crypto {
            self.nonce_next = c.next;
        }
        let fits = |e: &Engine| e.nonce_next.checked_add(n).is_some_and(|end| end <= e.nonce_limit);
        if !fits(self) {
            self.publish_nonce_floor()?;
            // M4.4: the watermark saturates at 2^64 - 1, so a publish there
            // widens nothing. Running out is an error, never a wrap.
            if !fits(self) {
                return crate::error::invalid("the 64-bit nonce space of this database is exhausted");
            }
        }
        Ok(())
    }

    /// Headroom armed at the start of every unit of work. A flush writes one
    /// memtable's worth of pages and a compaction step is byte-budgeted, so
    /// neither comes near 2^16 pages between two of these calls; running out
    /// anyway is an error from [`crate::pager::PageCrypto`], never a reuse.
    const NONCE_HEADROOM: u64 = 1 << 16;

    /// Installs the page cipher (idempotent) and arms the nonce window.
    /// Encryption can be switched on after open — `14-security.md` §8.3's
    /// conversion — so this cannot live in `open` alone.
    /// F-127: the read rule follows the MAC'd superblock, never the pages.
    pub(crate) fn refresh_strict(&mut self) {
        self.pager.strict = self.sb.cipher != 0
            && self.sb.features_optional & feature::bit(feature::CONVERTING) == 0;
    }

    /// §8 for the writer: publish this process in the sidecar and heartbeat
    /// it. A sidecar that cannot be opened leaves readers volatile (they
    /// report why) and `MULTIPROC_READ` unset: no coordination is claimed that
    /// was not achieved.
    fn attach_writer(&mut self) {
        let Some(path) = self.pager.path.clone() else { return };
        if let Ok(sc) = multiproc::Sidecar::open_writer(&path, multiproc::DEFAULT_READER_HEARTBEAT_MS) {
            self.mp = Some(multiproc::Attached::writer(sc));
            self.sb.set_feature(feature::MULTIPROC_READ, false);
        }
    }

    /// §8 rules 2 and 3 at a commit: reclaim stale slots, refresh our own
    /// heartbeat, and return the lowest commit a live reader pins.
    fn reader_pins(&mut self) -> Result<(Option<u64>, Option<multiproc::ClaimGuard>)> {
        let Some(multiproc::Attached::Writer { sidecar, .. }) = &self.mp else { return Ok((None, None)) };
        let now = multiproc::now_ms();
        sidecar.refresh_writer(now)?;
        let (pinned, guard) = sidecar.reclaim_and_hold(now)?;
        Ok((pinned, Some(guard)))
    }

    /// §8 for this handle's other processes: `None` when it has no sidecar.
    pub fn multiproc(&self) -> Option<&multiproc::Attached> {
        self.mp.as_ref()
    }

    /// Rule 3: a reader whose slot was reclaimed MUST reopen.
    fn check_slot(&self) -> Result<()> {
        if self.mp.as_ref().is_some_and(|m| m.slot_lost()) {
            return Err(Error::Unavailable("this reader's sidecar slot was reclaimed (13 §8 rule 3): reopen".into()));
        }
        Ok(())
    }

    /// Before each read operation: rule 3's check, and rule 4's revalidation
    /// for a volatile reader. Its snapshot is still intact while the writer's
    /// published floor is below it -- an extent live at commit C is freed at
    /// C+1 or later and reusable only once the floor reaches it.
    fn check_reader(&mut self) -> Result<()> {
        self.check_slot()?;
        if self.mp.as_ref().and_then(|m| m.reader_mode()).is_some_and(|m| m.is_volatile()) {
            if let Some(path) = self.pager.path.clone() {
                if read_superblock(&path)?.min_retained_commit > self.sb.commit_id {
                    return Err(Error::Unavailable(
                        "volatile reader: the writer reclaimed past this snapshot (13 §8 rule 4): reopen".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn arm(&mut self) -> Result<()> {
        // Every write path passes through here, so refusing here is exhaustive.
        if self.read_only {
            return Err(Error::Invalid(
                "this handle was opened read-only and may not write".into(),
            ));
        }
        self.ensure_nonces(self.nonce_headroom)
    }

    /// 10 §10's durable steps of a close, also run by `rotate_master_key`
    /// (13 §5, 5c5515e) before it re-encrypts.
    pub(crate) fn close_steps(&mut self, flush_memtable: bool) -> Result<()> {
        // 10 §9 step 1: running jobs are abandoned; their outputs are debris.
        self.running.clear();
        self.seal_unsealed_vlog_segments()?;
        // Whatever the flag says: the synced commit below always forced step D.
        let _ = flush_memtable;
        self.flush()?;
        // F-308, 10 §10 step 4: the closing superblocks run no step D, credit
        // or maintain(). The second depends on page counts, so a loop run by it
        // made the layout depend on them.
        let was = std::mem::replace(&mut self.in_maint, true);
        let r = (|| {
            self.commit(Durability::Sync)?;
            // 10 §10 step 4 (bd033b0): the other slot may still name pages past
            // this page_count (01 §6's two-slot minimum); a second synced
            // superblock frees them for the cut below.
            if self.pager.slot_pages.iter().any(|&p| p > self.pager.page_count) {
                self.commit(Durability::Sync)?;
            }
            Ok(())
        })();
        self.in_maint = was;
        r
    }

    pub fn close(&mut self, flush_memtable: bool) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.events.push(StoreEvent::Closing);
        self.close_steps(flush_memtable)?;
        // `Pager::grow` preallocates in chunks (`01-container.md` §6 MAY), and
        // that tail is past `page_count`, so it is debris to every reader. Left
        // on a closed file it is up to `grow_chunk_pages - 1` pages of nothing
        // that the other two implementations never write.
        self.pager.truncate_to_page_count()?;
        if let Some(k) = &mut self.keys {
            k.zeroize();
        }
        if let Some(c) = &mut self.pager.crypto {
            c.ring.zeroize();
        }
        self.pager.crypto = None;
        self.closed = true;
        // §8 rule 5: `writer_pid` 0 before the writer lock goes.
        self.mp = None;
        // §10: the exclusive advisory lock is held for the writing lifetime,
        // and this is the end of it.
        self.pager.release();
        self.events.push(StoreEvent::Closed);
        Ok(())
    }

    fn write_store_metadata(&mut self) -> Result<()> {
        // §7 — replaces `$nitrite_store_info`.
        let writers = Value::Array(vec![Value::Str(self.sb.writer_id.clone())]);
        let fields = vec![
            ("created".to_string(), Value::Timestamp(self.sb.created_utc_ms)),
            ("format_version".to_string(), Value::Str("1.0".into())),
            ("nitrite_version".to_string(), Value::Str(env!("CARGO_PKG_VERSION").into())),
            (
                "schema_version".to_string(),
                Value::Int { w: NumType::U32, neg: false, mag: 1 },
            ),
            ("writers".to_string(), writers),
        ];
        let mut attrs = std::mem::replace(&mut self.attributes, Attributes::new((0, 0)));
        let r = attrs.put(&mut self.pager, crate::catalog::STORE_ATTRIBUTES_KEY, fields);
        self.attributes = attrs;
        r
    }

    // ---------------------------------------------------------------
    // §2 — sequencing and the write path
    // ---------------------------------------------------------------

    /// §2 step 5: "insert into memtable shard **h(key) % shards**".
    ///
    /// `key` is the **user** key — `u32be(tree_id) || CKE(key)` — and not the
    /// internal key. The difference is not cosmetic: hashing the internal key
    /// includes `seq`, which scatters the versions of one key across every
    /// shard, and a point read then has to probe all of them because any of
    /// them might hold the newest version. `store.rs` already routed by
    /// `user_part(&ik)`; this one did not, so a `desktop` read paid eight
    /// `BTreeMap` seeks and eight bound allocations where one would do.
    fn shard_of(&self, user_key: &[u8]) -> usize {
        let h = crate::hash::cfh64(user_key);
        (h % self.memtable.len() as u64) as usize
    }

    pub fn allocate_seq(&mut self, n: u64) -> u64 {
        let base = self.next_seq;
        self.next_seq += n;
        base
    }

    pub fn put(&mut self, tree: u32, key: &Value, value: &[u8]) -> Result<u64> {
        self.write(tree, key, op::PUT, value, None)
    }

    pub fn put_with_expiry(&mut self, tree: u32, key: &Value, value: &[u8], expiry_ms: u64) -> Result<u64> {
        self.arm()?;
        self.write(tree, key, op::PUT, value, Some(expiry_ms))
    }

    pub fn remove(&mut self, tree: u32, key: &Value) -> Result<u64> {
        self.write(tree, key, op::DELETE, &[], None)
    }

    /// An index entry: `06-indexes.md` §1's `value = EMPTY`.
    pub fn put_empty(&mut self, tree: u32, key: &Value) -> Result<u64> {
        let cke_key = cke::encode(key)?;
        crate::limits::check_key_len(&cke_key, self.pager.page_size)?;
        self.supersede(&user_prefix(tree, &cke_key))?;
        self.add_live_key(cke_key.len(), value_kind::EMPTY, 0);
        self.batch_logical += cke_key.len() as u64;
        let seq = self.allocate_seq(1);
        let ik = internal_key(tree, &cke_key, seq, op::PUT);
        self.insert_mem(ik, MemEntry { value_kind: value_kind::EMPTY, value: Vec::new(), expiry_ms: None });
        self.feed(tree, seq, "insert", &cke_key)?;
        Ok(seq)
    }

    /// §2.5 — `[start, end)` deleted at one seq. This is what makes `clear()`,
    /// `drop()` and rollback of a bulk insert O(1) writes rather than O(n)
    /// tombstones.
    pub fn remove_range(&mut self, tree: u32, start: &Value, end: &Value) -> Result<u64> {
        self.arm()?;
        let s = user_prefix(tree, &cke::encode(start)?);
        let e = user_prefix(tree, &cke::encode(end)?);
        if e <= s {
            return invalid("a range delete needs end > start");
        }
        // 04 §6.7: every covered key that is live now leaves the counters.
        self.supersede_range(tree, &s[4..], &e[4..])?;
        self.batch_logical += (s.len() - 4 + e.len() - 4) as u64;
        let seq = self.allocate_seq(1);
        let ik = internal_key(tree, &cke::encode(start)?, seq, op::RANGE_DELETE);
        self.insert_mem(
            ik,
            MemEntry {
                value_kind: value_kind::INLINE,
                value: encode_range_delete_payload(&e[4..]),
                expiry_ms: None,
            },
        );
        Ok(seq)
    }

    fn write(&mut self, tree: u32, key: &Value, op_code: u8, value: &[u8], expiry_ms: Option<u64>) -> Result<u64> {
        if self.closed {
            return invalid("the database is closed");
        }
        // Checked here as well as in `arm`, because these two are not the same
        // set: `put_with_expiry` arms and `put` does not, so `arm` alone let a
        // read-only handle accept a `put`. It would not have reached the device
        // — the flush refuses — but it would have been visible to this handle's
        // own `get`, which is a read-only view returning data that is not in
        // the file.
        if self.read_only {
            return invalid("this handle was opened read-only and may not write");
        }
        // The internal key is built once, in place: `u32be(tree_id) ||
        // CKE(key) || u64be(~seq) || u8 op`. Encoding the CKE into its own
        // vector and copying it into a second one charged an allocation and a
        // free to every write.
        let mut ik = Vec::with_capacity(4 + 24 + 9);
        ik.extend_from_slice(&tree.to_be_bytes());
        cke::encode_into(key, &mut ik)?;
        let cke_len = ik.len() - 4;
        crate::limits::check_key_len(&ik[4..], self.pager.page_size)?;
        let seq = self.allocate_seq(1);
        ik.extend_from_slice(&(seq ^ u64::MAX).to_be_bytes());
        ik.push(op_code);
        self.counters.bytes_written_logical += (cke_len + value.len()) as u64;
        // 10 §2 step A' (single committer, seq order): the key's current
        // entry leaves the counters before this write applies (04 §6.7).
        let uk = ik[..4 + cke_len].to_vec();
        let cke_key = &ik[4..4 + cke_len];
        // F-304: the value first. If it cannot be written the old entry stays, and stays counted.
        let placed = if op_code != op::DELETE && vlog::separate(value.len(), self.sb.inline_max, self.inline_values(tree)) {
            Some(self.append_value(tree, seq, cke_key, value)?)
        } else {
            None
        };
        self.supersede(&uk)?;
        let entry = if op_code == op::DELETE {
            self.batch_logical += cke_len as u64;
            MemEntry { value_kind: value_kind::EMPTY, value: Vec::new(), expiry_ms }
        } else if let Some(p) = placed {
            self.batch_logical += (cke_len + value.len()) as u64;
            self.count_live(&p, (cke_len + value.len()) as u64);
            self.add_live_key(cke_len, value_kind::VLOG, 0);
            MemEntry { value_kind: value_kind::VLOG, value: p.encode().to_vec(), expiry_ms }
        } else {
            self.batch_logical += (cke_len + value.len()) as u64;
            self.add_live_key(cke_len, value_kind::INLINE, value.len());
            MemEntry { value_kind: value_kind::INLINE, value: value.to_vec(), expiry_ms }
        };
        if expiry_ms.is_some() {
            self.sb.set_feature(feature::TTL, true);
        }
        // `insert_mem` takes `ik` by value and `feed` needs the CKE inside it,
        // so the CKE is copied out first -- but only when this tree actually
        // has a change feed, which is the condition `feed` itself opens with.
        let feed_key = if self.changefeed_trees.contains(&tree) {
            Some(cke_key.to_vec())
        } else {
            None
        };
        self.insert_mem(ik, entry);
        let feed_op = if op_code == op::DELETE { "delete" } else { "insert" };
        if let Some(k) = feed_key {
            self.feed(tree, seq, feed_op, &k)?;
        }
        Ok(seq)
    }

    fn inline_values(&self, _tree: u32) -> bool {
        false
    }

    /// Takes one already-sequenced row from a concurrent writer's shard
    /// (`store.rs`). The seq was allocated by the shared counter, so the
    /// engine adopts it rather than issuing a new one.
    pub fn adopt_entry(&mut self, ik: Vec<u8>, e: MemEntry) {
        self.insert_mem(ik, e);
    }

    pub(crate) fn insert_mem(&mut self, ik: Vec<u8>, e: MemEntry) {
        // 10 §6.1: memtable bytes = Σ len(internal key) + len(cell).
        self.memtable_bytes += ik.len() + crate::maint::cell_len(&e);
        let parsed = parse_internal_key(&ik).ok();
        let seq = parsed.as_ref().map(|p| p.seq).unwrap_or(0);
        // Every memtable write funnels through here, so collecting range
        // deletes at this one point is exhaustive. `range_deletes_for` runs on
        // **every point read** and would otherwise iterate every shard.
        if let Some(p) = parsed.as_ref().filter(|p| p.op == op::RANGE_DELETE) {
            self.memtable_range_deletes.push(RangeDelete {
                tree_id: p.tree_id,
                start: user_part(&ik).to_vec(),
                end: crate::segment::decode_range_delete_payload(p.tree_id, &e.value)
                    .expect("a range delete this process encoded"),
                seq,
            });
        }
        if self.live_transactions > 0 {
            self.written_at.insert(user_part(&ik).to_vec(), seq);
        }
        let s = self.shard_of(user_part(&ik));
        self.memtable[s].insert(&ik, &e);
    }

    #[doc(hidden)]
    pub fn memtable_len(&self) -> usize {
        self.memtable.iter().map(|m| m.len()).sum()
    }

    /// `13-operations.md` §7 — appended in the same batch as the mutation, so
    /// the feed is exactly consistent with the data.
    fn feed(&mut self, tree: u32, seq: u64, op_name: &str, cke_key: &[u8]) -> Result<()> {
        if !self.changefeed_trees.contains(&tree) {
            return Ok(());
        }
        let key = cke::encode(&Value::Array(vec![
            Value::Int { w: NumType::U32, neg: false, mag: tree as u128 },
            Value::Int { w: NumType::U64, neg: false, mag: seq as u128 },
        ]))?;
        let v = cve::encode(&Value::Doc(vec![
            ("op".into(), Value::Str(op_name.into())),
            ("key".into(), Value::Bytes(cke_key.to_vec())),
        ]));
        let mut t = std::mem::replace(&mut self.changefeed, CowTree::new(tree_id::CHANGE_FEED, 0, 0));
        t.commit_id = self.sb.commit_id + 1;
        let r = t.put(&mut self.pager, &key, &v);
        self.changefeed = t;
        self.sb.set_feature(feature::CHANGEFEED, false);
        r
    }

    // ---------------------------------------------------------------
    // §6 — the value log
    // ---------------------------------------------------------------

    /// 04 §6.2 (CFF 2.0): a fresh segment on `stream` . `extent_pages =
    /// ceil(vlog_segment_bytes / page_size)`, or enough for one record of
    /// `need` bytes if that is larger (a record is never split).
    fn open_vlog_segment(&mut self, stream: Stream, need: u64) -> Result<u64> {
        let page_size = self.pager.page_size as u64;
        let mut pages = (self.sb.vlog_segment_bytes as u64).div_ceil(page_size).max(1);
        if pages * page_size < DATA_OFFSET as u64 + need {
            pages = (DATA_OFFSET as u64 + need).div_ceil(page_size);
        }
        let pages = pages as u32;
        let id = self.sb.next_vlog_segment_id;
        if id > u32::MAX as u64 {
            return invalid("value-log segment ids are used up (04 §6.4)");
        }
        let start = self.pager.alloc_extent(pages)?;
        self.sb.next_vlog_segment_id += 1;
        let capacity = pages as u64 * page_size - DATA_OFFSET as u64;
        // The write mode, which `decrypt()` turns off while `cipher` stays 1.
        let sealed = self.sb.cipher != 0 && !self.pager.write_clear;
        // F-305: a segment that never came to be owns nothing: give its extent back.
        let nonce_base = match if sealed { self.allocate_nonce() } else { Ok(0) } {
            Ok(n) => n,
            Err(x) => {
                self.pager.free_extent(start, pages, self.sb.commit_id);
                return Err(x);
            }
        };
        let head = VlogHead {
            segment_id: id,
            created_seq: self.next_seq,
            capacity,
            data_offset: DATA_OFFSET,
            stream,
            // 04 §6.2: an encrypted segment holds no compressed record.
            codec: if sealed { codec::NONE } else { self.sb.value_codec },
            encrypted: sealed,
            nonce_base,
            crc_seed: self.sb.commit_id + 1,
        };
        let page = head.encode(self.pager.page_size, pages);
        // §5.1: a value-log segment's head page stays in the clear — its
        // records are appended into its tail and encrypted one by one (§5.3).
        if let Err(x) = self.pager.write_page_clear(start, &page) {
            self.pager.free_extent(start, pages, self.sb.commit_id);
            return Err(x);
        }
        self.vlog_seed.insert(id, head.crc_seed);
        self.vlog_enc.insert(id, head.encrypted);
        self.vlog_codec.insert(id, head.codec);
        self.vlog_stats.insert(
            id,
            VlogStats {
                segment_id: id,
                start_page: start,
                pages,
                stream: stream as u8,
                created_seq: self.next_seq,
                ..Default::default()
            },
        );
        self.vlog_tail.insert(id, 0);
        self.vlog_dirty.insert(id);
        match stream {
            Stream::Write => self.vlog_open = Some(id),
            Stream::Survivor => self.vlog_survivor_open = Some(id),
        }
        Ok(id)
    }

    /// The write path's append (§6.1 stream WRITE). Counters are not touched:
    /// the caller counts the record live when the write that points at it
    /// applies (04 §6.7).
    pub fn append_value(&mut self, tree: u32, seq: u64, cke_key: &[u8], value: &[u8]) -> Result<VlogPointer> {
        let was = std::mem::replace(&mut self.pager.write_kind, crate::pager::WK_VLOG);
        let r = self.append_value_untagged(tree, seq, cke_key, value);
        self.pager.write_kind = was;
        r
    }

    fn append_value_untagged(&mut self, tree: u32, seq: u64, cke_key: &[u8], value: &[u8]) -> Result<VlogPointer> {
        if value.len() > u32::MAX as usize {
            return invalid("a value may not exceed 4 GiB (04 §6.4)");
        }
        let codec = self.sb.value_codec;
        let (rflags, stored) = if self.sb.cipher != 0 { (0, value.to_vec()) } else { vlog::store_value(codec, value) };
        self.append_into(Stream::Write, tree, seq, rflags, cke_key, &stored)
    }

    /// §6.2's append of one record already in stored form onto `tier`'s open
    /// segment, sealing it and opening the next when the record does not fit.
    pub(crate) fn append_into(&mut self, stream: Stream, tree: u32, seq: u64, rflags: u8, cke_key: &[u8], stored: &[u8]) -> Result<VlogPointer> {
        // A moved compressed record whose new home cannot hold one (encrypted,
        // or `value_codec` 0: 04 §6.2) goes back to raw form.
        let raw;
        let (rflags, stored) = if rflags & vlog::RFLAG_COMPRESSED != 0
            && ((self.sb.cipher != 0 && !self.pager.write_clear) || self.sb.value_codec == codec::NONE)
        {
            raw = vlog::raw_value(rflags, codec::LZ4, stored.to_vec())?;
            (0, &raw[..])
        } else {
            (rflags, stored)
        };
        // The record's length does not depend on where it lands, so the
        // segment is settled before an encrypted record binds (segment, offset).
        let uv = |v: u64| crate::varint::uvar_len(v) as u64;
        let body = 13 + uv(cke_key.len() as u64) + cke_key.len() as u64 + uv(stored.len() as u64) + stored.len() as u64 + 4;
        let plain_len = uv(body) + body;
        // Encrypted: + nonce (8) + tag (16) in the body.
        let enc_len = uv(body + 24) + body + 24;
        let want = if self.sb.cipher != 0 && !self.pager.write_clear { enc_len } else { plain_len };
        let mut seg = self.current_vlog(stream, want)?;
        let record = loop {
            let encrypted = self.vlog_encrypted(seg)?;
            let seed = self.vlog_seed_of(seg)?;
            let s = &self.vlog_stats[&seg];
            let room = s.pages as u64 * self.pager.page_size as u64 - DATA_OFFSET as u64;
            let len = if encrypted { enc_len } else { plain_len };
            if s.bytes + len > room {
                self.seal_vlog(seg)?;
                seg = self.open_vlog_segment(stream, len)?;
                continue;
            }
            break if encrypted {
                let counter = self.allocate_nonce()?;
                let offset = *self.vlog_tail.get(&seg).unwrap();
                let ring = self.keys.as_ref().unwrap();
                let ct = ring.encrypt_vlog(seg, DATA_OFFSET as u64 + offset, tree, seq, rflags, counter, cke_key, stored)?;
                vlog::encode_record_encrypted(seed, tree, counter, seq, rflags, &ct)
            } else {
                vlog::encode_record(seed, tree, seq, rflags, cke_key, stored)
            };
        };
        let raw_len = if rflags & vlog::RFLAG_COMPRESSED != 0 { crate::varint::get_uvar(stored)?.0 } else { stored.len() as u64 };
        let p = self.append_raw(seg, &record)?;
        Ok(VlogPointer { raw_len: raw_len as u32, ..p })
    }

    /// Writes one framed record at `seg`'s tail and advances its watermark.
    fn append_raw(&mut self, seg: u64, record: &[u8]) -> Result<VlogPointer> {
        let stats = self.vlog_stats.get(&seg).unwrap();
        let start_page = stats.start_page;
        let offset = *self.vlog_tail.get(&seg).unwrap();
        let at = start_page * self.pager.page_size as u64 + DATA_OFFSET as u64 + offset;
        self.pager.append_at(at, record)?;
        self.vlog_tail.insert(seg, offset + record.len() as u64);
        let s = self.vlog_stats.get_mut(&seg).unwrap();
        // The watermark advances only over a contiguous prefix of completed
        // reservations (§6.2); this writer completes each before returning.
        s.bytes = offset + record.len() as u64;
        s.records += 1;
        self.vlog_dirty.insert(seg);
        self.counters.write_amp_value += record.len() as u64;
        Ok(VlogPointer { segment_id: seg, offset: DATA_OFFSET + offset as u32, len: record.len() as u32, raw_len: 0 })
    }

    /// 04 §6.7: a record becomes live (`raw` = uncompressed key + value bytes).
    pub(crate) fn count_live(&mut self, p: &VlogPointer, raw: u64) {
        if let Some(s) = self.vlog_stats.get_mut(&p.segment_id) {
            s.live_bytes += p.len as u64;
            s.live_raw += raw;
            s.live_records += 1;
            let u = &mut s.unflushed;
            *u = (u.0 + p.len as i64, u.1 + raw as i64, u.2 + 1);
            self.vlog_dirty.insert(p.segment_id);
        }
    }

    /// 04 §6.7: a record stops being live, exactly once.
    pub(crate) fn count_dead(&mut self, p: &VlogPointer, raw: u64) {
        if let Some(s) = self.vlog_stats.get_mut(&p.segment_id) {
            s.live_bytes = s.live_bytes.saturating_sub(p.len as u64);
            s.live_raw = s.live_raw.saturating_sub(raw);
            s.live_records = s.live_records.saturating_sub(1);
            let u = &mut s.unflushed;
            *u = (u.0 - p.len as i64, u.1 - raw as i64, u.2 - 1);
            self.vlog_dirty.insert(p.segment_id);
        }
    }

    fn current_vlog(&mut self, stream: Stream, need: u64) -> Result<u64> {
        let existing = match stream {
            Stream::Write => self.vlog_open,
            Stream::Survivor => self.vlog_survivor_open,
        };
        match existing {
            Some(id) => Ok(id),
            None => self.open_vlog_segment(stream, need),
        }
    }

    pub fn seal_vlog(&mut self, id: u64) -> Result<()> {
        let next_seq = self.next_seq;
        let ps = self.pager.page_size as u64;
        let mut tail = None;
        if let Some(s) = self.vlog_stats.get_mut(&id) {
            if !s.sealed {
                s.sealed = true;
                s.sealed_seq = next_seq;
                // 04 §6.2: sealing frees the whole pages past data_offset + bytes.
                let used = (DATA_OFFSET as u64 + s.bytes).div_ceil(ps) as u32;
                if used < s.pages {
                    tail = Some((s.start_page + used as u64, s.pages - used));
                    s.pages = used;
                }
            }
        }
        if let Some((start, n)) = tail {
            // 04 §6.2, 01 §6: the trimmed tail held only debris, so it is
            // reclaimable at once; at the end of the file it is cut first.
            self.pager.free_extent(start, n, 0);
            if start + n as u64 == self.pager.page_count {
                self.pager.cut_at(start);
            }
        }
        // Tree 7 is written once, by the commit that publishes the seal.
        self.vlog_dirty.insert(id);
        if self.vlog_survivor_open == Some(id) {
            self.vlog_survivor_open = None;
        }
        if self.vlog_open == Some(id) {
            self.vlog_open = None;
        }
        Ok(())
    }

    /// The memtable is empty: every count is about an entry in a segment.
    fn settle_counts(&mut self) {
        self.unflushed_key_bytes = 0;
        for (id, s) in self.vlog_stats.iter_mut().filter(|(_, s)| s.unflushed != (0, 0, 0)) {
            s.unflushed = (0, 0, 0);
            self.vlog_dirty.insert(*id);
        }
    }

    fn write_vlog_stats(&mut self, id: u64) -> Result<()> {
        let Some(mut s) = self.vlog_stats.get(&id).cloned() else { return Ok(()) };
        s.live_bytes = s.live_bytes.saturating_add_signed(-s.unflushed.0);
        s.live_raw = s.live_raw.saturating_add_signed(-s.unflushed.1);
        s.live_records = s.live_records.saturating_add_signed(-s.unflushed.2);
        let key = cke::encode(&Value::Int { w: NumType::U64, neg: false, mag: id as u128 })?;
        let mut t = std::mem::replace(&mut self.vlog_stats_tree, CowTree::new(tree_id::VLOG_STATS, 0, 0));
        t.commit_id = self.sb.commit_id + 1;
        // F-043: a retired segment's extent is free, so tree 7 must not name it
        // (04 §11 invariant 8b: once reused, the head says another segment).
        // The in-memory entry stays for snapshots older than the collection.
        let r = if s.retired() {
            t.remove(&mut self.pager, &key).map(drop)
        } else {
            t.put(&mut self.pager, &key, &encode_vlog_stats(&s))
        };
        self.vlog_stats_tree = t;
        r
    }

    pub fn read_vlog(&mut self, p: &VlogPointer) -> Result<Vec<u8>> {
        self.counters.value_reads += 1;
        self.pager.page_reads += 1;
        let at = self.vlog_extent(p)?.0 + p.offset as u64;
        let raw = self.pager.read_at(at, p.len as usize)?;
        self.vlog_value(p, &raw)
    }

    /// Where the segment `p` names starts in the file and how many of its
    /// bytes are written, with `p` checked to lie inside them.
    fn vlog_extent(&self, p: &VlogPointer) -> Result<(u64, u64)> {
        let Some(stats) = self.vlog_stats.get(&p.segment_id) else {
            return corrupt(format!("VLOG pointer names unknown segment {}", p.segment_id));
        };
        vlog::check_pointer_in_bounds(p, stats, DATA_OFFSET)?;
        Ok((stats.start_page * self.pager.page_size as u64, DATA_OFFSET as u64 + stats.bytes))
    }

    /// The value in `raw`, the record `p` names.
    fn vlog_value(&mut self, p: &VlogPointer, raw: &[u8]) -> Result<Vec<u8>> {
        let encrypted = self.vlog_encrypted(p.segment_id)?;
        let rec = vlog::decode_record(self.vlog_seed_of(p.segment_id)?, raw, encrypted)?;
        let value = if encrypted {
            let open = |ring: &KeyRing| {
                ring.decrypt_vlog(p.segment_id, p.offset as u64, rec.tree_id, rec.nonce.unwrap_or(0), raw)
            };
            // Re-encrypted after a decrypt that a snapshot outlived: the
            // segment may be sealed under a retained ring. The tag decides,
            // so trying each is safe.
            let mut rings = self.keys.iter().chain(self.read_only_keys.iter());
            let Some(first) = rings.next() else { return Err(Error::CannotUnlock) };
            let r = rings.fold(open(first), |r, k| match r {
                Err(Error::Tamper(_)) => open(k),
                r => r,
            });
            r?.1
        } else {
            let codec = self.vlog_codec_of(p.segment_id)?;
            vlog::raw_value(rec.rflags, codec, rec.value)?
        };
        if value.len() != p.raw_len as usize {
            return corrupt(format!("VLOG pointer says {} value bytes, the record holds {} (04 §6.4)", p.raw_len, value.len()));
        }
        Ok(value)
    }

    /// `S.commit_id`, the newest synced superblock (01 §1); 0 if none.
    pub fn s_id(&self) -> u64 {
        self.pager.s_slot().map_or(0, |i| self.pager.slot_ids[i])
    }

    /// Value-log segment `id`'s `crc_seed` (head offset 48), read once.
    pub fn vlog_seed_of(&mut self, id: u64) -> Result<u64> {
        if let Some(&c) = self.vlog_seed.get(&id) {
            return Ok(c);
        }
        let Some(start) = self.vlog_stats.get(&id).map(|s| s.start_page) else {
            return corrupt(format!("unknown value-log segment {id}"));
        };
        let c = vlog::VlogHead::parse(&self.pager.read_page_clear(start)?)?.crc_seed;
        self.vlog_seed.insert(id, c);
        Ok(c)
    }

    /// Head byte 38 of value-log segment `id`, read once.
    pub fn vlog_codec_of(&mut self, id: u64) -> Result<u8> {
        if let Some(&c) = self.vlog_codec.get(&id) {
            return Ok(c);
        }
        let Some(start) = self.vlog_stats.get(&id).map(|s| s.start_page) else {
            return corrupt(format!("unknown value-log segment {id}"));
        };
        let c = vlog::VlogHead::parse(&self.pager.read_page_clear(start)?)?.codec;
        self.vlog_codec.insert(id, c);
        Ok(c)
    }

    pub fn read_vlog_record(&mut self, p: &VlogPointer) -> Result<VlogRecord> {
        let Some(stats) = self.vlog_stats.get(&p.segment_id).cloned() else {
            return corrupt(format!("VLOG pointer names unknown segment {}", p.segment_id));
        };
        let at = stats.start_page * self.pager.page_size as u64 + p.offset as u64;
        let raw = self.pager.read_at(at, p.len as usize)?;
        let encrypted = self.vlog_encrypted(p.segment_id)?;
        vlog::decode_record(self.vlog_seed_of(p.segment_id)?, &raw, encrypted)
    }

    /// Whether value-log segment `id` is encrypted: head byte 39 (F-073).
    pub fn vlog_encrypted(&mut self, id: u64) -> Result<bool> {
        if let Some(&e) = self.vlog_enc.get(&id) {
            return Ok(e);
        }
        // F-127: no plaintext segment in a strict file, whatever byte 39 says;
        // the AEAD tag then rejects a forged one.
        if self.pager.strict {
            return Ok(true);
        }
        let Some(start) = self.vlog_stats.get(&id).map(|s| s.start_page) else {
            return corrupt(format!("unknown value-log segment {id}"));
        };
        let vh = vlog::VlogHead::parse(&self.pager.read_page_clear(start)?)?;
        let mut e = vh.encrypted;
        if !e && self.keys.is_some() {
            // ponytail: F-076, Dart (and the frozen `v1.0-encrypted` golden
            // file) write byte 39 = 0 over encrypted records. A segment never
            // mixes framings, so with a key in hand its first record decides:
            // a clear CRC that fails means encrypted, and the AEAD tag stays
            // the authority on every read. Drop once Dart writes the byte (M5).
            let bytes = self.vlog_stats.get(&id).map(|s| s.bytes).unwrap_or(0);
            if bytes > 0 {
                let base = start * self.pager.page_size as u64 + DATA_OFFSET as u64;
                let head = self.pager.read_at(base, (bytes as usize).min(10))?;
                if let Ok((len, n)) = crate::varint::get_uvar(&head) {
                    if len <= bytes - n as u64 {
                        let total = n + len as usize;
                        let raw = self.pager.read_at(base, total)?;
                        e = vlog::decode_record(vh.crc_seed, &raw, false).is_err();
                    }
                }
            }
        }
        self.vlog_enc.insert(id, e);
        Ok(e)
    }

    pub fn allocate_nonce(&mut self) -> Result<u64> {
        // §4.1 rules 2 and 3: allocate from the persisted watermark upward and
        // never reach the published value; on reaching it, publish another gap
        // and only then continue. One cursor serves both pages and value-log
        // records — two would be two chances to hand the same value out twice.
        self.ensure_nonces(1)?;
        let n = match &mut self.pager.crypto {
            Some(c) => {
                let n = c.next;
                if n >= c.limit {
                    return crate::error::invalid("the published nonce window is exhausted");
                }
                c.next += 1;
                n
            }
            None => {
                let n = self.nonce_next;
                self.nonce_next += 1;
                n
            }
        };
        self.nonce_next = n + 1;
        self.counters.nonces_allocated += 1;
        Ok(n)
    }

    // ---------------------------------------------------------------
    // §2 step D — the flush, and the level policy of §3.1
    // ---------------------------------------------------------------

    pub fn filter_bits_at(&self, level: u8) -> u16 {
        if !self.filters {
            return 0;
        }
        if level == self.policy.last_level() {
            self.sb.filter_bits_last as u16
        } else {
            self.sb.filter_bits_upper as u16
        }
    }

    /// §2 step D. `10-transactions.md` §8: `visible_seq` advances whenever a
    /// batch's records become durable, which for a single writer is this
    /// flush — an engine whose watermark never advances retains every
    /// superseded version forever.
    pub fn flush(&mut self) -> Result<()> {
        let was = std::mem::replace(&mut self.pager.write_kind, crate::pager::WK_FLUSH);
        let r = self.flush_untagged();
        self.pager.write_kind = was;
        r
    }

    fn flush_untagged(&mut self) -> Result<()> {
        self.arm()?;
        if self.memtable_len() == 0 {
            self.settle_counts();
            self.flushed_seq = self.next_seq.saturating_sub(1);
            self.visible_seq = self.flushed_seq;
            return Ok(());
        }
        let shards: Vec<_> = self.memtable.iter_mut().map(std::mem::take).collect();
        // 10 §2 step D (CFF 2.0): every memtable version is written;
        // collapsing versions is compaction's job (04 §5).
        let mut heads: Vec<_> = shards.iter().map(|s| s.iter().peekable()).collect();
        let mut built = Vec::new();
        let mut r = Ok(());
        while r.is_ok() && heads.iter_mut().any(|h| h.peek().is_some()) {
            r = self.flush_segment(&mut heads).map(|s| built.push(s));
        }
        drop(heads);
        let (refs, counts): (Vec<SegmentRef>, Vec<u64>) = built.into_iter().unzip();
        if let Err(e) = r.and_then(|_| self.edit_manifest(&[], &refs)) {
            // F-321: a full disk, say. The rows stay for the next flush, and
            // nothing names what this one wrote.
            self.memtable = shards;
            for s in &refs {
                self.pager.free_extent(s.start_page, s.pages, 0);
            }
            return Err(e);
        }
        self.memtable_bytes = 0;
        self.memtable_range_deletes.clear();
        drop(shards);
        for (s, entries) in refs.iter().zip(counts) {
            self.events.push(StoreEvent::Flushed { segment_id: s.segment_id, entries });
        }
        self.settle_counts();
        // A flush also advances the in-process value, as Dart's does: what a
        // published segment holds is visible, and compact()'s merge (10 §6)
        // floors at it (asked the parent: 10 §1 names only step G).
        self.flushed_seq = self.next_seq.saturating_sub(1);
        self.visible_seq = self.flushed_seq;
        Ok(())
    }

    /// Takes `gone` out of the manifest and adds `new`, or changes nothing.
    ///
    /// M2.3: an edit can fail (ENOSPC writing a tree page) with some already
    /// made; the next commit then published the loss. Copy-on-write leaves the
    /// old root intact, so a failure restores it.
    fn edit_manifest(&mut self, gone: &[SegmentRef], new: &[SegmentRef]) -> Result<()> {
        let mut m = std::mem::replace(&mut self.manifest, Manifest::new((0, 0)));
        m.tree.commit_id = self.sb.commit_id + 1;
        let (root, freed) = ((m.tree.root, m.tree.root_nonce), m.tree.freed.len());
        self.pager.alloc_log = Some(Vec::new());
        // Out before in: a compaction whose output shares a `min_internal_key`
        // with one of its own inputs, the normal case for a last-level merge,
        // would otherwise collide with itself in the manifest key space.
        let r = gone
            .iter()
            .try_for_each(|r| m.remove(&mut self.pager, r).map(|_| ()))
            .and_then(|_| new.iter().try_for_each(|r| m.add(&mut self.pager, r)));
        let taken = self.pager.alloc_log.take().unwrap_or_default();
        if r.is_err() {
            // Path copies the failed edits wrote: never published.
            for (start, pages) in taken {
                self.pager.free_extent(start, pages, 0);
            }
            let mut back = Manifest::new(root);
            back.tree.commit_id = m.tree.commit_id;
            m.tree.freed.truncate(freed);
            back.tree.freed = std::mem::take(&mut m.tree.freed);
            m = back;
        }
        self.manifest = m;
        r
    }

    fn flush_builder(&self, segment_id: u64) -> Result<SegmentBuilder> {
        let mut b = SegmentBuilder::with_reserve(
            self.pager.page_size,
            self.pager.tag_reserve(),
            segment_id,
            0,
            0,
            self.filter_bits_at(0),
        )?;
        b.commit_id = self.sb.commit_id + 1;
        Ok(b)
    }

    /// One L0 segment from the front of `heads`. F-307: read twice, first to
    /// learn the extent's size and header, then to write it 1 MiB at a time,
    /// so a flush holds no copy of its output beside the memtable and a
    /// running compaction's.
    fn flush_segment<'a, I>(&mut self, heads: &mut [std::iter::Peekable<I>]) -> Result<(SegmentRef, u64)>
    where
        I: Iterator<Item = crate::memtable::MemRef<'a>> + Clone,
    {
        let segment_id = self.sb.next_segment_id;
        self.sb.next_segment_id += 1;
        let mut b = self.flush_builder(segment_id)?;
        b.measure = true;
        let mut ahead = heads.to_vec();
        while let Some(e) = least(&mut ahead) {
            // F-207: more trees than one head page can list go to another segment.
            if b.entry_count() > 0 && b.tree_span_full(e.key) {
                break;
            }
            b.add(e.into())?;
        }
        let header = b.finish()?;
        let (entries, pages) = (b.entry_count(), b.page_count() as u32);
        let distinct = b.distinct;
        drop((b, ahead));

        let start = self.pager.alloc_extent(pages)?;
        let mut b = self.flush_builder(segment_id)?;
        b.reuse(std::mem::take(&mut self.flush_buf), (1 << 20) + header.len());
        if distinct > 0 {
            let bits = b.filter_bits_per_key as u32;
            b.filter = Some(crate::filter::BlockedBloom::build_from_hashes(&[], bits, distinct));
        }
        let (mut at, mut nonce) = (start, 0);
        let pager = &mut self.pager;
        let mut write = |out: &mut [u8]| -> Result<()> {
            if at == start {
                out[..header.len()].copy_from_slice(&header);
            }
            pager.write_extent(at, out)?;
            if at == start {
                nonce = pager.written_nonce; // F-128: the manifest records the head's
            }
            at += (out.len() / header.len()) as u64;
            Ok(())
        };
        let r = (|| {
            for _ in 0..entries {
                b.add(least(heads).expect("the entries just measured").into())?;
                b.take_pages(false, &mut write)?;
            }
            if b.finish()? != header || b.page_count() != pages as usize {
                return invalid("a flush laid out its segment differently the second time");
            }
            b.take_pages(true, &mut write)
        })();
        if let Err(e) = r {
            self.pager.free_extent(start, pages, 0);
            return Err(e);
        }
        self.flush_buf = b.into_bufs().0;

        self.counters.write_amp_key_index += pages as u64 * self.pager.page_size as u64;
        // Not cached here: a copy of every page only pushed pages in use out
        // of the cache (F-307). Reads fetch the pages they need.
        let h = crate::segment::SegmentHeader::parse(&header)?;
        let r = SegmentRef::of_header(&h, pages, 0, 0, start, nonce);
        Ok((r, entries))
    }

    /// Bytes of segment extent currently held in memory.
    ///
    /// `12-profiles.md` §1 gives a per-profile page cache budget and
    /// `design/performance-model.md` P7 predicts resident set bounded by it, so
    /// the bound needs a counter to be checkable from outside rather than an
    /// assurance.
    pub fn page_cache_resident_bytes(&self) -> usize {
        self.segments.values().map(|s| s.resident_bytes() as usize).sum()
    }

    /// How many segment extents are resident.
    pub fn page_cache_segments(&self) -> usize {
        self.segments.len()
    }

    /// Records a use of `seg` for the eviction order in [`Self::admit`].
    ///
    /// The stamp is stored **on the segment**, not in a map beside the cache.
    /// This runs on every segment fetch of every point read, and a hash plus a
    /// map insert to record a number the segment could hold itself was one of
    /// the last per-read costs left over a plain B-tree lookup.
    #[inline]
    fn touch(&mut self, seg: &Segment) {
        self.lru_clock += 1;
        seg.last_used.store(self.lru_clock, std::sync::atomic::Ordering::Relaxed);
    }

    /// Caches `seg` and evicts until the resident set is inside
    /// `12-profiles.md` §1's page cache budget.
    ///
    /// The cache is safe to evict from because **every segment is written
    /// through the pager before it is cached** — `flush_segment` and
    /// `rotate_output` both `write_extent` first — so a miss is always
    /// re-readable, and [`Self::segment`] reloads it.
    ///
    /// The most-recently-touched entry is never the victim, so the segment a
    /// caller just asked for survives its own admission even when it alone
    /// exceeds the budget: a budget is a target for the *set*, and refusing to
    /// hold the one segment being read would make a read impossible rather
    /// than merely uncached.
    ///
    /// ponytail: victim search is a linear scan of the resident set, which is
    /// tens of segments at the sizes `12-profiles.md` targets (75 at 150 000
    /// documents on `mobile`). If a profile ever holds thousands, replace the
    /// scan with an intrusive LRU list; the accounting above does not change.
    fn admit(&mut self, id: u64, seg: Arc<Segment>) {
        self.touch(&seg);
        self.segments.insert(id, seg);
        self.evict_over_budget(id);
    }

    /// F-151: segments fill page by page after they are admitted, so a hit
    /// can push the cache over its budget too. ponytail: sums every cached
    /// segment per fetch; a running total if the cache ever holds thousands.
    pub(crate) fn evict_over_budget(&mut self, id: u64) {
        let budget = self.profile.page_cache_bytes;
        while self.segments.len() > 1 && self.page_cache_resident_bytes() > budget {
            let victim = self
                .segments
                .iter()
                .filter(|(k, _)| **k != id)
                .min_by_key(|(_, s)| (s.leafless(), s.last_used.load(std::sync::atomic::Ordering::Relaxed)))
                .map(|(k, _)| *k);
            let Some(v) = victim else { break };
            self.counters.page_cache_evictions += 1;
            // F-307: leaves go first: a lookup needs the filter and inner
            // pages of every segment on its path, and one leaf.
            if self.segments.get_mut(&v).and_then(Arc::get_mut).is_some_and(Segment::release_leaves) {
                continue;
            }
            if let Some(mut s) = self.segments.remove(&v) {
                if let Some(Some(l)) = Arc::get_mut(&mut s).and_then(|s| s.filter_layout.take()) {
                    self.filter_layouts.insert(v, l);
                }
            }
        }
    }

    pub(crate) fn segment_uncached(&mut self, r: &SegmentRef) -> Result<Segment> {
        let seg = match self.pager.segment_pages(r.start_page, r.pages, r.nonce)? {
            Some((head, pages)) => Segment::lazy(head, pages, r.pages, self.pager.page_size),
            None => Segment::open(self.pager.read_segment(r.start_page, r.pages, r.nonce)?, self.pager.page_size),
        }?;
        // F-220: the extent at `start_page` is the segment the manifest names,
        // not another one moved into pages reused under a reader.
        if seg.header.segment_id != r.segment_id {
            return corrupt(format!(
                "page {} holds segment {}, the manifest names {}",
                r.start_page, seg.header.segment_id, r.segment_id
            ));
        }
        Ok(seg)
    }

    pub fn segment(&mut self, r: &SegmentRef) -> Result<Arc<Segment>> {
        let s = self.segment_hit(r);
        if s.is_some() {
            self.evict_over_budget(r.segment_id);
        }
        match s {
            Some(s) => Ok(s),
            None => self.segment_miss(r),
        }
    }

    /// [`Self::segment`] without the budget check on a hit, for a lookup that
    /// asks many segments and checks once after the last (F-310).
    pub(crate) fn segment_unchecked(&mut self, r: &SegmentRef) -> Result<Arc<Segment>> {
        match self.segment_hit(r) {
            Some(s) => Ok(s),
            None => self.segment_miss(r),
        }
    }

    /// A cache hit without the budget check: [`Self::evict_over_budget`] sums
    /// every cached segment, so a scan opening S sources paid O(S x cached)
    /// per probe. `scan_cursor` checks once after opening them all.
    fn segment_hit(&mut self, r: &SegmentRef) -> Option<Arc<Segment>> {
        let s = self.segments.get(&r.segment_id)?.clone();
        self.counters.page_cache_hits += 1;
        self.touch(&s);
        Some(s)
    }

    fn segment_miss(&mut self, r: &SegmentRef) -> Result<Arc<Segment>> {
        self.counters.page_cache_misses += 1;
        let s = self.segment_uncached(r)?;
        if let Some(l) = self.filter_layouts.remove(&r.segment_id) {
            let _ = s.filter_layout.set(Some(l));
        }
        let s = Arc::new(s);
        self.admit(r.segment_id, s.clone());
        Ok(s)
    }

    /// Every manifest entry at `level`, **quarantined ones included**.
    ///
    /// `13-operations.md` §4 step 4 is why: a read that lands inside a
    /// quarantined range MUST fail with a specific corruption error naming the
    /// range, "never with a wrong or empty answer". Dropping the entry here
    /// would make the read silently resolve against whatever survives lower
    /// down, which is exactly the wrong answer that rule forbids.
    /// What the manifest cache is valid for: the mutation epoch **and** the
    /// root page.
    ///
    /// The epoch alone is not enough. `checkpoint.rs`'s restore rolls the
    /// manifest back by assigning `manifest.tree.root` directly, which edits
    /// tree 6 without going through `add` or `remove`, so the epoch does not
    /// move and a cache keyed on it alone serves the pre-restore manifest. The
    /// engine's own operations test caught exactly that.
    ///
    /// Root alone is not enough either — a copy-on-write root page can be
    /// freed and reallocated — so the stamp is both. Together they are
    /// complete: an edit through the mutators moves the epoch, and any other
    /// way of changing the tree's contents has to move the root.
    pub(crate) fn manifest_stamp(&self) -> (u64, u64) {
        (self.manifest.epoch(), self.manifest.root())
    }

    fn invalidate_manifest_cache(&mut self, epoch: (u64, u64)) {
        self.manifest_cache.clear();
        self.manifest_all_cache = None;
        self.manifest_candidates = None;
        self.manifest_cache_epoch = epoch;
    }

    pub fn refs_at(&mut self, level: u8) -> Result<Vec<SegmentRef>> {
        // Tree 6 is read on **every point read, once per level**, and it is
        // written only when a segment is published or retired. Before this
        // cache a `get` re-walked the manifest B-tree through the pager for
        // each level: measured at 20 000 documents on `desktop`, 5 of the 6
        // page reads a point read cost were this walk, and the sixth was the
        // value it actually wanted.
        //
        // The cache is keyed on `Manifest::epoch`, which every mutator bumps,
        // so it cannot serve a stale level.
        let epoch = self.manifest_stamp();
        if self.manifest_cache_epoch != epoch {
            self.invalidate_manifest_cache(epoch);
        }
        if let Some(hit) = self.manifest_cache.get(&level) {
            return Ok(hit.clone());
        }
        let m = std::mem::replace(&mut self.manifest, Manifest::new((0, 0)));
        let r = m.level(&mut self.pager, level);
        self.manifest = m;
        let refs = r?;
        self.manifest_cache.insert(level, refs.clone());
        Ok(refs)
    }

    /// The subset a compaction may read.
    pub fn healthy_refs_at(&mut self, level: u8) -> Result<Vec<SegmentRef>> {
        Ok(self
            .refs_at(level)?
            .into_iter()
            .filter(|s| !self.quarantined.contains_key(&s.segment_id))
            .collect())
    }

    pub fn all_refs(&mut self) -> Result<Vec<SegmentRef>> {
        Ok(self.all_refs_shared()?.as_ref().clone())
    }

    /// [`Engine::all_refs`] without the copy: a scan and `range_deletes_for`
    /// run per index probe, and cloning every ref's key bounds twice per
    /// probe made a 10^7 unique-index probe 30 us (Java 7).
    pub(crate) fn all_refs_shared(&mut self) -> Result<Arc<Vec<SegmentRef>>> {
        // Cached for the same reason and on the same epoch as `refs_at`:
        // `range_deletes_for` calls this on **every point read**, so an
        // uncached whole-manifest scan is a per-lookup cost that grows with the
        // number of segments.
        let epoch = self.manifest_stamp();
        if self.manifest_cache_epoch != epoch {
            self.invalidate_manifest_cache(epoch);
        }
        if let Some(hit) = &self.manifest_all_cache {
            return Ok(hit.clone());
        }
        let m = std::mem::replace(&mut self.manifest, Manifest::new((0, 0)));
        let r = m.all(&mut self.pager);
        self.manifest = m;
        let refs = r?;
        let refs = Arc::new(refs);
        self.manifest_all_cache = Some(refs.clone());
        Ok(refs)
    }

    // ---------------------------------------------------------------
    // §4 — read resolution
    // ---------------------------------------------------------------

    /// §4's candidate order: L0 newest-flush-first, then strictly increasing
    /// level; within a level, **descending `segment_id`** is newest-first,
    /// because `segment_id` is globally unique and never reused. (`max_seq`
    /// cannot serve: §4 disqualifies it as a per-segment aggregate.)
    pub fn candidates_for(&mut self, user_key_prefix: &[u8]) -> Result<Vec<SegmentRef>> {
        let order = self.candidate_order()?;
        Ok(order.iter().filter(|r| r.covers(user_key_prefix)).cloned().collect())
    }

    /// Every segment in §4's candidate order, whatever the key. The order does
    /// not depend on the key -- only the `covers` filter does -- so it is built
    /// once per manifest epoch and the read path filters the shared slice.
    ///
    /// `manifest_any_range_deletes` is computed on the same walk, because it is
    /// the same question asked of the same entries.
    pub(crate) fn candidate_order(&mut self) -> Result<Arc<Vec<SegmentRef>>> {
        let epoch = self.manifest_stamp();
        if self.manifest_cache_epoch != epoch {
            self.invalidate_manifest_cache(epoch);
        }
        if let Some(hit) = &self.manifest_candidates {
            return Ok(hit.clone());
        }
        let mut out = Vec::new();
        for level in 0..=self.policy.last_level() {
            let mut refs = self.refs_at(level)?;
            refs.sort_by(|a, b| b.segment_id.cmp(&a.segment_id));
            out.append(&mut refs);
        }
        self.manifest_any_range_deletes = out.iter().any(|r| r.has_range_deletes);
        let arc = Arc::new(out);
        self.manifest_candidates = Some(arc.clone());
        Ok(arc)
    }

    pub fn get(&mut self, tree: u32, key: &Value) -> Result<Option<Vec<u8>>> {
        Ok(self.get_ref_at(tree, key, None)?.map(ValueRef::into_vec))
    }

    /// [`Engine::get`] handing back a **borrow** of the segment the value lives
    /// in rather than a copy of it.
    ///
    /// The value is valid for as long as the returned [`ValueRef`] is held; the
    /// `Arc` inside it keeps the segment extent alive even if the page cache
    /// evicts the segment in the meantime. A caller that only reads the bytes
    /// -- decoding a document, comparing, writing them out -- should use this;
    /// `get` exists for callers that want to own them.
    ///
    /// This is the read path. `get` is a thin wrapper that copies at the end,
    /// so there is one implementation and not two that can disagree.
    pub fn get_ref(&mut self, tree: u32, key: &Value) -> Result<Option<ValueRef>> {
        self.get_ref_at(tree, key, None)
    }

    pub fn get_at(&mut self, tree: u32, key: &Value, at: Option<&Snapshot>) -> Result<Option<Vec<u8>>> {
        Ok(self.get_ref_at(tree, key, at)?.map(ValueRef::into_vec))
    }

    /// §4's read resolution, resolving to a [`ValueRef`].
    ///
    /// The key prefix is built in a buffer the engine keeps and hands back, so
    /// a steady stream of reads allocates nothing for it; the winning record is
    /// carried as `(seq, op, source)` rather than as a materialised
    /// `SegRecord`, so a version that loses to a newer one costs no copy at
    /// all.
    pub fn get_ref_at(
        &mut self,
        tree: u32,
        key: &Value,
        at: Option<&Snapshot>,
    ) -> Result<Option<ValueRef>> {
        self.check_reader()?;
        let mut prefix = std::mem::take(&mut self.key_scratch);
        prefix.clear();
        prefix.extend_from_slice(&tree.to_be_bytes());
        let r = match cke::encode_into(key, &mut prefix) {
            Ok(()) => self.resolve_read(tree, &prefix, at),
            Err(e) => Err(e),
        };
        self.key_scratch = prefix;
        r
    }

    fn resolve_read(
        &mut self,
        tree: u32,
        prefix: &[u8],
        at: Option<&Snapshot>,
    ) -> Result<Option<ValueRef>> {
        let ceiling = at.map(|s| s.seq);
        let mut probes = 0u32;

        // The memtable holds every write since the last flush; a point read
        // that skipped it would not see them.
        let mut best: Option<ReadWinner> = self
            .memtable_lookup(prefix, ceiling)
            .map(|rec| ReadWinner { seq: rec.seq(), op: rec.op(), src: ReadSource::Mem(rec) });

        // The shared, already-ordered candidate list; `covers` is the only part
        // of the selection that depends on the key, so it is applied here
        // rather than into a per-read vector.
        let cands = self.candidate_order()?;
        // One hash for every candidate's filter and point index.
        let hash = crate::hash::cfh64(prefix);
        // F-029 (found here as F-053): a hit at L1+ proves nothing about the
        // level's *other* range-partition groups, which hold disjoint runs of
        // any age, so the early exit waits for the level boundary. L0 is in
        // flush order, so its first hit is its newest.
        let mut hit_level: Option<u8> = None;
        let mut asked = None;
        for r in cands.iter() {
            if hit_level.is_some_and(|l| l == 0 || r.level > l) {
                break;
            }
            if !r.covers(prefix) {
                continue;
            }
            // `is_empty` first: quarantine is the exceptional state, and the
            // hash lookup ran on every candidate of every point read to say so.
            if !self.quarantined.is_empty() && self.quarantined.contains_key(&r.segment_id) {
                return Err(Error::Unavailable(format!(
                    "segment {} is quarantined and covers this key",
                    r.segment_id
                )));
            }
            let seg = self.segment_unchecked(r)?;
            asked = Some(r.segment_id);
            if self.filters && !r.has_range_deletes {
                self.counters.filter_probes += 1;
                if !seg.may_contain_hash(hash) {
                    continue;
                }
            }
            probes += 1;
            if let Some(rec) = seg.lookup_ref_hashed(prefix, hash, ceiling)? {
                if best.as_ref().map_or(true, |b| rec.seq > b.seq) {
                    // `seg` is **moved** into the winner: it is not needed
                    // again in this iteration, and cloning the `Arc` here cost
                    // a second atomic increment-and-decrement pair per
                    // candidate on every point read.
                    best = Some(ReadWinner { seq: rec.seq, op: rec.op, src: ReadSource::Seg(seg, rec) });
                }
                // §4: an implementation MAY stop early only when it can prove
                // no unexamined candidate can hold a newer version of *this*
                // key. Level discipline is that proof, and `candidate_order`
                // emits candidates in exactly that order.
                if self.early_exit {
                    hit_level = Some(r.level);
                }
            } else {
                self.counters.filter_false_positives += 1;
            }
        }
        if let Some(id) = asked {
            self.evict_over_budget(id);
        }
        self.counters.segments_probed.record(probes);

        // §4: a segment that may hold a covering RANGE_DELETE MUST NOT be
        // pruned by its filter, because the filter holds point keys only.
        let rd = self.range_delete_seq(tree, prefix, ceiling)?;
        let Some(best) = best else { return Ok(None) };
        if rd > best.seq {
            return Ok(None);
        }
        if best.op == op::DELETE {
            return Ok(None);
        }
        // §9: expiry is evaluated at read time, so it is exact regardless of
        // when compaction runs; a backwards clock jump resurrects entries.
        let expiry = match &best.src {
            ReadSource::Mem(r) => r.expiry_ms,
            ReadSource::Seg(_, r) => r.expiry_ms,
        };
        if matches!(expiry, Some(x) if x <= self.now()) {
            return Ok(None);
        }
        match best.src {
            ReadSource::Mem(rec) => self.take_value(rec).map(|v| Some(ValueRef::Owned(v))),
            ReadSource::Seg(seg, rec) => {
                if rec.value_kind == value_kind::VLOG {
                    let p = VlogPointer::parse(seg.bytes(rec.value.clone()))?;
                    return self.read_vlog(&p).map(|v| Some(ValueRef::Owned(v)));
                }
                if rec.value_kind == value_kind::BLOB {
                    let ptr = seg.bytes(rec.value.clone()).to_vec();
                    return self.read_blob(&ptr).map(|v| Some(ValueRef::Owned(v)));
                }
                Ok(Some(ValueRef::Segment(seg, rec.value)))
            }
        }
    }

    /// F-208: `now_ms` is a test clock; unset (the default) reads the wall clock.
    fn now(&self) -> u64 {
        self.now_ms.unwrap_or_else(|| now_millis() as u64)
    }

    fn expired(&self, rec: &SegRecord) -> bool {
        // §9: expiry is evaluated at read time, so it is exact regardless of
        // when compaction runs; a backwards clock jump resurrects entries.
        matches!(rec.expiry_ms, Some(x) if x <= self.now())
    }

    pub fn resolve_value(&mut self, rec: &SegRecord) -> Result<Vec<u8>> {
        match rec.value_kind {
            value_kind::VLOG => {
                let p = VlogPointer::parse(&rec.value)?;
                self.read_vlog(&p)
            }
            value_kind::BLOB => self.read_blob(&rec.value),
            _ => Ok(rec.value.clone()),
        }
    }

    /// F-044: `01-container.md` §5's BLOB, which Java writes for a value at or
    /// above `blob_threshold` (this implementation never does). Pointer
    /// `u64 start_page || u32 byte_len || u32 crc32c`; the payload follows the
    /// head page's 40-byte header and runs on through header-less interior
    /// pages, or, encrypted, one `14-security.md` §5.4 chunk per page.
    /// Pages a blob of `len` bytes occupies (see [`Engine::read_blob`]).
    fn blob_pages(&mut self, start: u64, len: u64) -> u64 {
        let ps = self.pager.page_size as u64;
        let chunk = if self.blob_encrypted(start) { ps - 24 } else { ps };
        1 + len.saturating_sub(chunk - crate::container::PAGE_HEADER_BYTES as u64).div_ceil(chunk)
    }

    /// A blob is chunked per its own head page's `flags.ENCRYPTED`, never
    /// per `cipher` or the key in hand (14 §5.2, F-073).
    fn blob_encrypted(&mut self, start: u64) -> bool {
        self.pager.strict || self.pager
            .read_page_clear(start)
            .and_then(|b| PageHeader::parse(&b))
            .map_or(self.pager.crypto.is_some(), |h| h.encrypted())
    }

    pub fn read_blob(&mut self, ptr: &[u8]) -> Result<Vec<u8>> {
        if ptr.len() != 16 {
            return corrupt(format!("a BLOB pointer is 16 bytes, got {}", ptr.len()));
        }
        let start = u64::from_le_bytes(ptr[0..8].try_into().unwrap());
        let len = u32::from_le_bytes(ptr[8..12].try_into().unwrap()) as usize;
        let crc = u32::from_le_bytes(ptr[12..16].try_into().unwrap());
        let ps = self.pager.page_size;
        let encrypted = self.blob_encrypted(start);
        // F-215: the flag is the file's word; a key may not be in hand.
        if encrypted && self.pager.crypto.is_none() {
            return Err(crate::error::Error::CannotUnlock);
        }
        let chunk = if encrypted { ps - 24 } else { ps };
        // F-112: `len` is the file's word; its pages must exist before the buffer does.
        let pages = (len as u64 + crate::container::PAGE_HEADER_BYTES as u64).div_ceil(chunk as u64);
        match start.checked_mul(ps as u64) {
            Some(at) => self.pager.ensure_within(at, pages * ps as u64)?,
            None => return corrupt(format!("blob at page {start} is past any file")),
        }
        let mut out = Vec::with_capacity(len);
        let mut i = 0u64;
        while out.len() < len {
            let at = if i == 0 { crate::container::PAGE_HEADER_BYTES } else { 0 };
            let n = (len - out.len()).min(chunk - at);
            let off = (start + i) * ps as u64 + at as u64;
            if encrypted {
                let raw = self.pager.read_at(off, 8 + n + 16)?;
                let counter = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let ring = &self.pager.crypto.as_ref().unwrap().ring;
                out.extend_from_slice(&ring.decrypt_chunk(start, counter, i, &raw[8..])?);
            } else {
                out.extend_from_slice(&self.pager.read_at(off, n)?);
            }
            i += 1;
        }
        if crate::hash::crc32c(&out) != crc {
            return corrupt(format!("blob checksum mismatch at page {start}"));
        }
        Ok(out)
    }

    /// `resolve_value` for a record the caller owns and is finished with. An
    /// inlined value is **moved** out rather than copied: the borrowing form
    /// charged a whole-document `memcpy` and allocation to every point read
    /// that resolved to an inline value, which on the `desktop` profile is
    /// every read of a document below `inline_max`.
    pub fn take_value(&mut self, rec: SegRecord) -> Result<Vec<u8>> {
        match rec.value_kind {
            value_kind::VLOG => {
                let p = VlogPointer::parse(&rec.value)?;
                self.read_vlog(&p)
            }
            value_kind::BLOB => self.read_blob(&rec.value),
            _ => Ok(rec.value),
        }
    }

    /// The value-log pointers of unflushed entries: user key, seq, pointer.
    /// Every memtable entry's (user key, seq, `live_key_bytes` share).
    /// 04 §6.7, from the index: every value-log segment's (live_bytes,
    /// live_raw, live_records), and `live_key_bytes`. F-310: one merge of every
    /// run and the memtable, newest version of a key first. Looking each row up
    /// asked every L0 segment, and an aged file has hundreds.
    pub(crate) fn live_totals(&mut self) -> Result<(HashMap<u64, (u64, u64, u64)>, u64)> {
        use std::cmp::Reverse;
        let refs = self.all_refs()?;
        let mut rds = self.memtable_range_deletes.clone();
        for r in refs.iter().filter(|r| r.has_range_deletes) {
            rds.extend(self.segment(r)?.range_deletes()?.iter().cloned());
        }
        let mut rds = RangeSweep::new(rds);
        let mut runs = RunCursor::of(&refs);
        // The memtable is one more run, already in `buf`.
        let mut mem: Vec<SegRecord> = self
            .memtable
            .iter()
            .flat_map(|s| s.iter())
            .map(|e| SegRecord {
                internal_key: e.key.to_vec(),
                value_kind: e.value_kind,
                value: e.value.to_vec(),
                expiry_ms: None,
            })
            .collect();
        mem.sort_by(|a, b| a.internal_key.cmp(&b.internal_key));
        runs.push(RunCursor { refs: Vec::new(), next: 0, buf: mem.into(), stream: None });

        let mut heap = std::collections::BinaryHeap::new();
        for i in 0..runs.len() {
            if runs[i].fill(self)? {
                let r = runs[i].buf.pop_front().unwrap();
                heap.push(Reverse((r.internal_key, i, r.value_kind, r.value)));
            }
        }
        let mut live: HashMap<u64, (u64, u64, u64)> = HashMap::new();
        let mut key_bytes = 0u64;
        let mut last: Vec<u8> = Vec::new();
        while let Some(Reverse((ik, i, kind, value))) = heap.pop() {
            if runs[i].fill(self)? {
                let r = runs[i].buf.pop_front().unwrap();
                heap.push(Reverse((r.internal_key, i, r.value_kind, r.value)));
            }
            let (uk, p) = (user_part(&ik), parse_internal_key(&ik)?);
            // 04 §5: a RANGE_DELETE is not a version of its start key.
            if p.op == op::RANGE_DELETE || last == uk {
                continue;
            }
            last.clear();
            last.extend_from_slice(uk);
            if p.op != op::PUT || rds.seq_at(uk) > p.seq {
                continue;
            }
            let cke = uk.len() as u64 - 4;
            key_bytes += cke + if kind == value_kind::INLINE { value.len() as u64 } else { 0 };
            if kind == value_kind::VLOG {
                let p = VlogPointer::parse(&value)?;
                let t = live.entry(p.segment_id).or_default();
                *t = (t.0 + p.len as u64, t.1 + cke + p.raw_len as u64, t.2 + 1);
            }
        }
        Ok((live, key_bytes))
    }

    pub(crate) fn memtable_lookup(&self, prefix: &[u8], ceiling: Option<u64>) -> Option<SegRecord> {
        // One shard, not all of them — see `shard_of`. The range is taken over
        // the borrowed prefix: `Vec<u8>: Borrow<[u8]>`, so no bound is built at
        // all, where this used to allocate one per point read.
        //
        // The winner is tracked as a **borrow** and copied out once. Cloning
        // the internal key and the value on every candidate charged a document
        // copy per superseded version, which is what a read of a
        // recently-updated key hits.
        let mut best: Option<(crate::memtable::MemRef, u64)> = None;
        let shard = &self.memtable[self.shard_of(prefix)];
        for e in shard.from(prefix) {
            let ik = e.key;
            if !ik.starts_with(prefix) || ik.len() != prefix.len() + 9 {
                break;
            }
            let Ok(parsed) = parse_internal_key(ik) else { continue };
            // As in `Segment::lookup`: a RANGE_DELETE shares the internal
            // key shape of a point key and is resolved separately.
            if parsed.op == op::RANGE_DELETE {
                continue;
            }
            let seq = parsed.seq;
            if let Some(c) = ceiling {
                if seq > c {
                    continue;
                }
            }
            if best.map_or(true, |(_, b)| seq > b) {
                best = Some((e, seq));
            }
        }
        best.map(|(e, _)| SegRecord {
            internal_key: e.key.to_vec(),
            value_kind: e.value_kind,
            value: e.value.to_vec(),
            expiry_ms: e.expiry_ms,
        })
    }

    /// Every range delete of `tree` that reaches into `[lo, hi]` (user keys;
    /// no `hi`: to the end of the tree), hoisted once per scan rather than per
    /// row — a per-row lookup makes a scan O(rows x segments).
    pub fn range_deletes_for(&mut self, tree: u32, lo: &[u8], hi: Option<&[u8]>) -> Result<Vec<RangeDelete>> {
        let reaches = |rd: &&RangeDelete| rd.tree_id == tree && rd.end[..] > *lo && hi.is_none_or(|h| rd.start[..] <= *h);
        let mut out: Vec<RangeDelete> = self.memtable_range_deletes.iter().filter(reaches).cloned().collect();
        let refs = self.all_refs_shared()?;
        for r in refs.iter() {
            if !r.has_range_deletes {
                continue;
            }
            let seg = self.segment(r)?;
            out.extend(seg.range_deletes_in(lo, hi)?.filter(|rd| rd.tree_id == tree).cloned());
        }
        Ok(out)
    }

    pub(crate) fn range_delete_seq(&mut self, tree: u32, prefix: &[u8], ceiling: Option<u64>) -> Result<u64> {
        // Provably nothing to find: the memtable's list is maintained at the
        // one point every memtable write passes through, and
        // `manifest_any_range_deletes` is computed from the manifest entries on
        // the epoch this read is already using. Without this, every point read
        // on a database that has never seen a range delete walked the whole
        // manifest and allocated a vector to report that fact.
        if self.memtable_range_deletes.is_empty() {
            // `candidate_order` is what computes the flag, and it is only
            // called here for readers that have not already gone through it.
            if self.manifest_candidates.is_none() {
                self.candidate_order()?;
            }
            if !self.manifest_any_range_deletes {
                return Ok(0);
            }
        }
        let mut best = 0u64;
        for rd in self.range_deletes_for(tree, prefix, Some(prefix))? {
            if !rd.covers(prefix) {
                continue;
            }
            if let Some(c) = ceiling {
                if rd.seq > c {
                    continue;
                }
            }
            best = best.max(rd.seq);
        }
        Ok(best)
    }

    // ---------------------------------------------------------------
    // §8 — scans
    // ---------------------------------------------------------------

    /// Every live entry of one tree, in key order, at `at` (or the current
    /// snapshot). `value()` is lazy in the cursor sense: a key-only scan never
    /// touches the value log, so `values` selects that.
    /// Records a bounded scan actually examined, since the engine was opened.
    ///
    /// This exists because the answers a scan returns are identical whether the
    /// bounds were pushed into the segment walk or applied to the result, and
    /// the page-read counter is identical too once the segments are cached. So
    /// neither the tests nor the interop gate could see that this
    /// implementation materialised the whole tree for a one-row lookup, while
    /// the Dart and Java ones seeked. Only a counter over *records examined*
    /// distinguishes them.
    pub fn scan_records_examined(&self) -> u64 {
        self.scan_examined
    }

    pub fn reset_scan_counters(&mut self) {
        self.scan_examined = 0;
    }

    /// [`Engine::scan_cursor`] collected: every live row of `tree` in
    /// `[lower, upper)`. Memory is O(rows returned); use the cursor to stream.
    pub fn scan_tree(
        &mut self,
        tree: u32,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        at: Option<&Snapshot>,
        values: bool,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut c = self.scan_cursor(tree, lower, upper, at, values)?;
        let mut out = Vec::new();
        while let Some(row) = c.next(self)? {
            out.push(row);
        }
        Ok(out)
    }

    /// `04-segments.md` §8: a streaming cursor over `tree` in `[lower, upper)`,
    /// both CKE keys. F-170: `scan_tree` collected every version in range into
    /// a map before returning, so a scan's memory was O(range) (+84 MB for 100k
    /// rows at 10^8; a full scan of a large tree could not run). The cursor
    /// holds one batch per source and one §8.1 readahead window.
    ///
    /// The bounds are pushed down as **user keys** -- `u32be(tree_id) ||
    /// CKE(key)`, the order a segment is laid out in (§1) -- and a segment
    /// whose manifest `[min_key, max_key]` misses them is never opened. Each
    /// source seeks to the lower bound, or to this **tree's own prefix** when
    /// there is none -- never to the first cell: a segment holds every tree an
    /// L0 flush covered, so cell 0 lands in whichever tree sorts first (an
    /// unbounded index-tree scan once returned zero rows that way).
    pub fn scan_cursor(
        &mut self,
        tree: u32,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        at: Option<&Snapshot>,
        values: bool,
    ) -> Result<ScanCursor> {
        self.check_reader()?;
        let with_tree = |k: &[u8]| {
            let mut v = tree.to_be_bytes().to_vec();
            v.extend_from_slice(k);
            v
        };
        let lower_uk = lower.map(with_tree);
        let upper_uk = upper.map(with_tree);
        let start = lower_uk.clone().unwrap_or_else(|| tree.to_be_bytes().to_vec());
        let tree_end = tree.checked_add(1).map(|t| t.to_be_bytes().to_vec());
        let refs = self.all_refs_shared()?;
        let mut sources = Vec::with_capacity(self.memtable.len() + refs.len());
        // The memtable is bounded (`memtable_bytes`), so its part of the
        // range is copied once: the cursor then sees one point in time.
        for shard in &self.memtable {
            let mut buf = std::collections::VecDeque::new();
            for e in shard.from(&start) {
                let ik = e.key;
                let uk = &ik[..ik.len().saturating_sub(9)];
                if !ScanCursor::in_tree(tree, upper_uk.as_deref(), uk) {
                    break;
                }
                buf.push_back(SegRecord {
                    internal_key: ik.to_vec(),
                    value_kind: e.value_kind,
                    value: e.value.to_vec(),
                    expiry_ms: e.expiry_ms,
                });
            }
            sources.push(ScanSource { seg: None, batches: 0, buf, resume: Vec::new(), done: true });
        }
        for r in refs.iter() {
            // F-171: unbounded still means this tree only. Opening a dozen-row
            // name dictionary opened every segment of the file (228 MB at 10^8).
            if let Some(u) = upper_uk.as_deref().or(tree_end.as_deref()) {
                if !r.min_key.is_empty() && r.min_key.as_slice() >= u {
                    continue;
                }
            }
            if !r.max_key.is_empty() && r.max_key.as_slice() < start.as_slice() {
                continue;
            }
            // 13 §4 step 4: never a silently incomplete answer.
            if self.quarantined.contains_key(&r.segment_id) {
                return Err(Error::Unavailable(format!("segment {} is quarantined and overlaps this scan", r.segment_id)));
            }
            let seg = match self.segment_hit(r) {
                Some(s) => s,
                None => self.segment_miss(r)?,
            };
            SCAN_SEGMENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            sources.push(ScanSource {
                seg: Some(ScanSeg::Cached(seg, r.clone())),
                batches: 0,
                buf: Default::default(),
                resume: start.clone(),
                done: false,
            });
        }
        self.evict_over_budget(u64::MAX);
        let ceiling = at.map(|s| s.seq).unwrap_or(u64::MAX);
        let mut rds = self.range_deletes_for(tree, &start, upper_uk.as_deref())?;
        rds.retain(|d| d.seq <= ceiling);
        Ok(ScanCursor {
            tree,
            upper_uk,
            ceiling,
            rds: RangeSweep::new(rds),
            values,
            window: self.sb.readahead_window.max(1) as usize,
            sources,
            last_uk: None,
            ready: Default::default(),
            tails: Default::default(),
        })
    }

    /// §8.1 — sort the window by `(vlog_segment_id, offset)` and **coalesce
    /// reads of records that fall in the same page**. The coalescing is what
    /// `value_reads_per_scanned_row` measures: over a SURVIVOR segment
    /// the scattered reads become strictly sequential, and the metric falls
    /// from ~1 per row to ~1 per page of rows.
    ///
    /// F-311: `tails` keeps the page each record of the window ended in. The
    /// next window goes on from there in every key-sorted run of values, and an
    /// aged store has many.
    fn drain_readahead(
        &mut self,
        pending: &mut Vec<(usize, VlogPointer)>,
        rows: &mut [(Vec<u8>, Option<Vec<u8>>)],
        tails: &mut VlogTails,
    ) -> Result<()> {
        pending.sort_by_key(|(_, p)| (p.segment_id, p.offset));
        let page_size = self.pager.page_size as u64;
        let mut old = std::mem::take(tails);
        for (i, p) in pending.drain(..) {
            let (start, written) = self.vlog_extent(&p)?;
            let (from, to) = (p.offset as u64, p.offset as u64 + p.len as u64);
            let (first, last) = (from / page_size, to.max(1).div_ceil(page_size) - 1);
            let key = (p.segment_id, first);
            // Whole pages from the record's first one, as far as they are known.
            let mut buf = tails.remove(&key).or_else(|| old.remove(&key)).unwrap_or_default();
            let have = first * page_size + buf.len() as u64;
            if have < to {
                let end = ((last + 1) * page_size).min(written);
                buf.extend(self.pager.read_at(start + have, (end - have) as usize)?);
                self.counters.value_reads += 1;
                self.pager.page_reads += last + 1 - have / page_size;
            }
            let at = (from - first * page_size) as usize;
            rows[i].1 = Some(self.vlog_value(&p, &buf[at..at + p.len as usize])?);
            buf.drain(..((last - first) * page_size) as usize);
            tails.insert((p.segment_id, last), buf);
        }
        Ok(())
    }

    // ---------------------------------------------------------------
    // §5 — compaction
    // ---------------------------------------------------------------

    pub fn groups_at(&mut self, level: u8) -> Result<Vec<u8>> {
        let mut g: Vec<u8> = self.refs_at(level)?.into_iter().map(|r| r.group).collect();
        g.sort_unstable();
        g.dedup();
        Ok(g)
    }

    /// Picks the level with the worst overshoot and starts a job, or returns
    /// `None`.
    ///
    /// The picker is an implementation choice (`11-conformance.md` §1.3), but
    /// *which* level it picks is not free of consequences: always draining L0
    /// first lets a deeper level accumulate segments without bound, and §4.1's
    /// read-tail bound is stated over `overlap_bound` segments per level. So
    /// the deepest level over its bound wins ties.
    pub fn pick_compaction(&mut self) -> Result<Option<CompactionJob>> {
        let last = self.policy.last_level();
        let mut best: Option<(f64, u8, Vec<SegmentRef>)> = None;
        for level in 0..last {
            let refs = self.healthy_refs_at(level)?;
            let bound = self.policy.l0_trigger.max(1) as usize;
            // F-150: a run as small as one segment fills a group alone, so
            // `overlap_bound` runs fill the level while `refs.len()` stays
            // under `tier_width`; the next run then merges into a used group
            // and the level grows forever, never cascading to the last level
            // where superseded versions are dropped. Every group used is the
            // level holding its `overlap_bound` runs (§3.1): it is due.
            let full = level > 0 && self.groups_at(level)?.len() >= self.policy.overlap_bound.max(1) as usize;
            // §3.1 (F-161): a tiered level counts runs, not segments; its
            // outputs are capped in bytes, so one run may be many segments.
            if (level == 0 && refs.len() < bound) || (level > 0 && !full) {
                continue;
            }
            let score = if level == 0 { refs.len() as f64 / bound as f64 } else { 1.0 };
            let better = match &best {
                None => true,
                Some((s, l, _)) => score > *s || (score == *s && level > *l),
            };
            if better {
                best = Some((score, level, refs));
            }
        }
        match best {
            Some((_, 0, refs)) => self.begin_compaction(refs, 1.min(last)),
            Some((_, level, refs)) => {
                // F-189: a full tiered level moves down only once it holds
                // `1 / fanout` of the next level's bytes; until then its runs
                // merge into one run in place. Pushing every full level down
                // rewrote the whole last level each time L(max-1) filled
                // (32 GB compacted for a 6.2 GB file at 10^7 index rows),
                // because uniformly spread keys overlap every Lmax segment.
                let next = (level + 1).min(last);
                let here = self.level_bytes(&refs);
                let below = self.healthy_refs_at(next)?;
                let below = self.level_bytes(&below);
                // One run has nothing to merge with in place: it moves down.
                let one_run = self.groups_at(level)?.len() <= 1;
                let target = if one_run || here * self.policy.fanout.max(1) as u64 >= below { next } else { level };
                self.begin_compaction(refs, target)
            }
            None => Ok(None),
        }
    }

    fn level_bytes(&self, refs: &[SegmentRef]) -> u64 {
        refs.iter().map(|r| r.pages as u64 * self.pager.page_size as u64).sum()
    }

    /// §5 — merges inputs by internal key, drops what is unreachable, and
    /// writes new output segments. The outcome is normative, the mechanism is
    /// not: after a compaction every `get` at every live snapshot returns
    /// exactly what it returned before.
    pub fn begin_compaction(&mut self, inputs: Vec<SegmentRef>, target: u8) -> Result<Option<CompactionJob>> {
        if inputs.is_empty() {
            return Ok(None);
        }
        let target = target.min(self.policy.last_level());
        let last = self.policy.last_level();
        // §3.1.1 — the last level is **levelled**: its segments partition the
        // user key space with no overlap. A compaction into it must therefore
        // take every last-level segment whose user-key range overlaps the
        // inputs, or the level quietly stops being disjoint and §4's early exit
        // starts returning stale versions while every checksum stays valid.
        let mut inputs = inputs;
        if target == last {
            let have: HashSet<u64> = inputs.iter().map(|r| r.segment_id).collect();
            let mut have = have;
            let lo = inputs.iter().map(|r| user_part(&r.min_key).to_vec()).min().unwrap_or_default();
            let mut hi = inputs.iter().map(|r| user_part(&r.max_key).to_vec()).max().unwrap_or_default();
            // F-018: a range delete reaches past its segment's `max_key` to its
            // `end`. Every last-level segment under that reach joins too, or
            // the tombstone is dropped below while the rows it hides survive.
            // Repeated until no input widens the span.
            let mut scanned: HashSet<u64> = HashSet::new();
            loop {
                let fresh: Vec<SegmentRef> =
                    inputs.iter().filter(|r| r.has_range_deletes && scanned.insert(r.segment_id)).cloned().collect();
                for r in &fresh {
                    for rd in self.segment(r)?.range_deletes()? {
                        if rd.end > hi {
                            hi = rd.end.clone();
                        }
                    }
                }
                let before = inputs.len();
                for r in self.healthy_refs_at(last)? {
                    if have.contains(&r.segment_id) {
                        continue;
                    }
                    if user_part(&r.max_key) >= &lo[..] && user_part(&r.min_key) <= &hi[..] {
                        have.insert(r.segment_id);
                        inputs.push(r);
                    }
                }
                if inputs.len() == before {
                    break;
                }
            }
            // §3.1 (F-161): an undersized neighbour joins, or sequential keys
            // leave a trail of tiny last-level segments that nothing merges.
            let small = self.sb.segment_target_bytes as u64 / 4;
            let page = self.pager.page_size as u64;
            let mut before: Option<SegmentRef> = None;
            let mut after: Option<SegmentRef> = None;
            for r in self.healthy_refs_at(last)? {
                if have.contains(&r.segment_id) {
                    continue;
                }
                if user_part(&r.max_key) < &lo[..] && before.as_ref().map_or(true, |b| r.max_key > b.max_key) {
                    before = Some(r.clone());
                }
                if user_part(&r.min_key) > &hi[..] && after.as_ref().map_or(true, |a| r.min_key < a.min_key) {
                    after = Some(r);
                }
            }
            for r in [before, after].into_iter().flatten() {
                if r.pages as u64 * page < small {
                    inputs.push(r);
                }
            }
        }
        // §3.1: a tiered level's group is mutually disjoint. With no group
        // free, the output joins a used one, so that group's segments under
        // the inputs' span join the inputs. Rust's own runs never get here --
        // two of them fill `tier_width` and the level compacts down first --
        // but a file another writer sized differently does: the F-080 hop
        // found Dart's one-segment L1 runs, a third run put into group 0 over
        // its segment, and verify calling the overlap corruption. Group
        // segments are disjoint, so nothing left in the group meets the span.
        let group = if target == last { 0 } else { self.free_group(target)? };
        if target != last && self.groups_at(target)?.contains(&group) {
            let have: HashSet<u64> = inputs.iter().map(|r| r.segment_id).collect();
            let lo = inputs.iter().map(|r| user_part(&r.min_key).to_vec()).min().unwrap_or_default();
            let hi = inputs.iter().map(|r| user_part(&r.max_key).to_vec()).max().unwrap_or_default();
            let (mut have, mut lo, mut hi) = (have, lo, hi);
            // 04 §5.4: repeat until stable.
            loop {
                let before = inputs.len();
                for r in self.healthy_refs_at(target)? {
                    if r.group == group
                        && !have.contains(&r.segment_id)
                        && user_part(&r.max_key) >= &lo[..]
                        && user_part(&r.min_key) <= &hi[..]
                    {
                        lo = lo.min(user_part(&r.min_key).to_vec());
                        hi = hi.max(user_part(&r.max_key).to_vec());
                        have.insert(r.segment_id);
                        inputs.push(r);
                    }
                }
                if inputs.len() == before {
                    break;
                }
            }
            // 04 §5.4: then a group-0 neighbour on each side joins if it is
            // < target/4 and <= bytes(inputs), measured before either joins.
            let page = self.pager.page_size as u64;
            let small = self.sb.segment_target_bytes as u64 / 4;
            let in_bytes: u64 = inputs.iter().map(|r| r.pages as u64 * page).sum();
            let mut before: Option<SegmentRef> = None;
            let mut after: Option<SegmentRef> = None;
            for r in self.healthy_refs_at(target)? {
                if r.group != group || have.contains(&r.segment_id) {
                    continue;
                }
                if user_part(&r.max_key) < &lo[..] && before.as_ref().map_or(true, |b| r.max_key > b.max_key) {
                    before = Some(r.clone());
                }
                if user_part(&r.min_key) > &hi[..] && after.as_ref().map_or(true, |a| r.min_key < a.min_key) {
                    after = Some(r);
                }
            }
            for r in [before, after].into_iter().flatten() {
                let b = r.pages as u64 * page;
                if b < small && b <= in_bytes {
                    inputs.push(r);
                }
            }
        }
        // §5 condition 3: the compaction must include every segment that could
        // hold an older version, i.e. it reaches the last level, or no lower
        // level overlaps the key.
        let reaches_last = target == last;
        let min_retained = self.min_retained_seq();

        // F-018: range tombstones every snapshot already sees. A record they
        // cover (with an older seq) is dropped in the same pass that may drop
        // the tombstone itself; otherwise it outlives what hid it.
        let mut range_tombstones: Vec<RangeDelete> = Vec::new();
        if reaches_last {
            for r in &inputs {
                range_tombstones.extend(self.segment(r)?.range_deletes()?.iter().filter(|rd| rd.seq <= min_retained).cloned());
            }
        }

        // §3.1 (F-161): outputs are capped in bytes, so a builder holds at
        // most one target's worth whatever the level or database size.
        let cap_bytes = self.sb.segment_target_bytes as u64;
        let runs = RunCursor::of(&inputs);
        Ok(Some(CompactionJob {
            begun_s: self.s_id(),
            inputs,
            target_level: target,
            target_group: group,
            runs,
            reaches_last,
            min_retained,
            range_tombstones: RangeSweep::new(range_tombstones),
            last_user: None,
            newer_visible_seq: None,
            floor_seen: false,
            builder: None,
            space: None,
            outputs: Vec::new(),
            cap_bytes,
            bytes_written: 0,
            dead_blobs: Vec::new(),
            ids: Vec::new(),
            next_id: 0,
            done: false,
        }))
    }

    /// F-147: the next record of the merge, newest version of a key first
    /// (§1's inverted seq makes that the natural order). Each run holds one
    /// segment resident, not the whole input.
    fn next_merged(&mut self, job: &mut CompactionJob) -> Result<Option<SegRecord>> {
        let mut pick: Option<usize> = None;
        for i in 0..job.runs.len() {
            if !job.runs[i].fill(self)? {
                continue;
            }
            let key = |j: usize| job.runs[j].buf.front().unwrap().internal_key.as_slice();
            if pick.map_or(true, |p| key(i) < key(p)) {
                pick = Some(i);
            }
        }
        Ok(pick.and_then(|i| job.runs[i].buf.pop_front()))
    }

    /// §5's drop conditions for one merged record; `None` if it is dropped.
    fn compaction_keep(&mut self, job: &mut CompactionJob, rec: SegRecord) -> Result<Option<SegEntry>> {
        let (reaches_last, min_retained) = (job.reaches_last, job.min_retained);
        let uk = user_part(&rec.internal_key);
        let same_key = job.last_user.as_deref() == Some(uk);
        if !same_key {
            let last = job.last_user.get_or_insert_with(Vec::new);
            last.clear();
            last.extend_from_slice(uk);
            job.newer_visible_seq = None;
            job.floor_seen = false;
        }
        let seq = rec.seq();
        // Conditions 1 and 2: a newer version exists in this compaction
        // and its seq is <= the oldest live snapshot's. F-021: *any* newer
        // version, not only the newest -- with the newest above the floor,
        // the version under a dropped tombstone used to survive and the
        // oldest snapshot read it.
        // F-150: condition 3 only for a RANGE_DELETE, which is not a version of
        // its start key; any other older version is shadowed at every level.
        let drop_it = same_key && job.floor_seen && (reaches_last || rec.op() != op::RANGE_DELETE);
        // 04 §5: a RANGE_DELETE is keyed at its start but is not a version of
        // that key, so it shadows nothing older there.
        if rec.op() != op::RANGE_DELETE {
            if seq <= min_retained {
                job.floor_seen = true;
            }
            if job.newer_visible_seq.is_none() {
                job.newer_visible_seq = Some(seq);
            }
        }
        // 04 §5: covered by a RANGE_DELETE in this compaction, only at the
        // last level and only once the range delete is visible to every snapshot.
        let drop_it = drop_it
            || (reaches_last
                && rec.op() != op::RANGE_DELETE
                && job.range_tombstones.seq_at(uk) > seq);
        if drop_it {
            // 04 §6.7: compaction never moves the counters; the write that
            // superseded this version already did.
            if rec.value_kind == value_kind::BLOB {
                job.dead_blobs.push(rec.value.clone());
            }
            return Ok(None);
        }
        if !same_key && matches!(job.newer_visible_seq, Some(ns) if ns > min_retained) {
            // Kept solely because condition 2 was not met — that is what
            // `pinned_by_snapshots` accumulates (`13-operations.md` §6).
            self.counters.pinned_by_snapshots += (rec.internal_key.len() + rec.value.len()) as u64;
        }
        // An expired entry may be dropped when condition 3 holds and its
        // deadline is older than the oldest live snapshot's wall clock.
        if reaches_last {
            if let Some(x) = rec.expiry_ms {
                // 04 §5: older than the oldest live snapshot's wall-clock floor.
                let floor = self.live_snapshots.iter().map(|s| s.created_ms.max(0) as u64).fold(self.now(), u64::min);
                if x <= floor && seq <= min_retained {
                    // 04 §6.7's one exception: an expired entry dropped while
                    // it is still its key's newest version was never
                    // superseded, so it leaves the counters now.
                    if !same_key && self.current_entry(uk)?.is_some_and(|c| c.internal_key == rec.internal_key) {
                        // The entry is in a segment, so its count is no memtable's.
                        let key_bytes = self.unflushed_key_bytes;
                        let p = if rec.value_kind == value_kind::VLOG { Some(VlogPointer::parse(&rec.value)?) } else { None };
                        let stats = |e: &Engine| p.and_then(|p| e.vlog_stats.get(&p.segment_id)).map(|s| s.unflushed);
                        let was = stats(self);
                        self.drop_live(uk, &rec)?;
                        self.unflushed_key_bytes = key_bytes;
                        if let (Some(p), Some(was)) = (p, was) {
                            self.vlog_stats.get_mut(&p.segment_id).unwrap().unflushed = was;
                        }
                    }
                    if rec.value_kind == value_kind::BLOB {
                        job.dead_blobs.push(rec.value.clone());
                    }
                    return Ok(None);
                }
            }
            // A tombstone may be dropped only when its own seq is <= the
            // oldest live snapshot's; dropping it earlier resurrects the
            // versions it hides.
            if (rec.op() == op::DELETE || rec.op() == op::RANGE_DELETE) && seq <= min_retained {
                if rec.value_kind == value_kind::BLOB {
                    job.dead_blobs.push(rec.value.clone());
                }
                return Ok(None);
            }
        }
        Ok(Some(SegEntry {
            internal_key: rec.internal_key,
            value_kind: rec.value_kind,
            value: rec.value,
            expiry_ms: rec.expiry_ms,
        }))
    }

    fn free_group(&mut self, level: u8) -> Result<u8> {
        let used = self.groups_at(level)?;
        let bound = self.policy.overlap_bound.max(1);
        for g in 0..bound {
            if !used.contains(&g) {
                return Ok(g);
            }
        }
        Ok(0) // 04 §5.4: every group holds a run
    }

    /// §5.2 — one step, bounded by `compaction_step_bytes`. A step boundary is
    /// any point between two output leaf pages; the partially built output is
    /// just a prefix, so abandoning it costs the work done and nothing else.
    pub fn step_compaction(&mut self, job: &mut CompactionJob, budget_bytes: Option<u64>) -> Result<bool> {
        let budget = budget_bytes.unwrap_or(self.profile.compaction_step_bytes as u64);
        self.compaction_step(job, budget)?;
        Ok(!job.done)
    }

    /// One step (10 §6.1): `n` = input record bytes read + output record
    /// bytes written, ending once `n >= budget`.
    pub(crate) fn compaction_step(&mut self, job: &mut CompactionJob, budget: u64) -> Result<u64> {
        let was = std::mem::replace(&mut self.pager.write_kind, crate::pager::WK_COMPACT);
        let r = self.compaction_step_untagged(job, budget);
        self.pager.write_kind = was;
        r
    }

    fn compaction_step_untagged(&mut self, job: &mut CompactionJob, budget: u64) -> Result<u64> {
        self.arm()?;
        let mut n = 0u64;
        while let Some(rec) = self.next_merged(job)? {
            n += crate::maint::record_bytes(&rec);
            if let Some(e) = self.compaction_keep(job, rec)? {
                // §3.1.1: split only between user keys, or two segments of one
                // group (or of the last level) overlap on a user key.
                let split = job.builder.as_ref().is_some_and(|b| {
                    (b.bytes() >= job.cap_bytes && b.last_user_key() != Some(user_part(&e.internal_key)))
                        || b.tree_span_full(&e.internal_key)
                });
                if split {
                    self.rotate_output(job)?;
                }
                if job.builder.is_none() {
                    self.arm()?;
                    let id = if job.next_id < job.ids.len() {
                        job.next_id += 1;
                        job.ids[job.next_id - 1]
                    } else if job.ids.is_empty() {
                        self.sb.next_segment_id += 1;
                        self.sb.next_segment_id - 1
                    } else {
                        return invalid("a compaction ran out of its reserved segment ids");
                    };
                    let mut b = SegmentBuilder::with_reserve(
                        self.pager.page_size,
                        self.pager.tag_reserve(),
                        id,
                        job.target_level,
                        job.target_group,
                        self.filter_bits_at(job.target_level),
                    )?;
                    b.commit_id = self.sb.commit_id + 1;
                    let ps = self.pager.page_size as u64;
                    // Filter and inner pages come on top of the leaves. Full outputs of a
                    // level come out the same size: one page more than that, and the gap
                    // a retired one left does not fit (F-323).
                    let (cap, most) = (job.cap_bytes / ps, (job.cap_bytes + job.cap_bytes / 8).div_ceil(ps) + 8);
                    let level = self.refs_at(job.target_level)?;
                    let full = level.iter().chain(&job.outputs).map(|r| r.pages as u64).filter(|n| (cap + 1..most).contains(n)).max();
                    let inputs: u64 = job.inputs.iter().map(|r| r.pages as u64).sum();
                    let done: u64 = job.outputs.iter().map(|r| r.pages as u64).sum();
                    let expect = full.unwrap_or(most).min(inputs.saturating_sub(done) + 8);
                    let (pages, hashes) = std::mem::take(&mut self.extent_buf);
                    b.reuse(pages, (1 << 20) + ps as usize);
                    b.reuse_hashes(hashes, (expect * ps / 32) as usize); // about the smallest cell
                    let start = self.pager.alloc_extent(expect as u32)?;
                    self.held_outputs.insert(start, (expect as u32, 0));
                    job.space = Some(OutputSpace { start, pages: expect as u32, written: 0 });
                    job.builder = Some(b);
                }
                let bytes = (e.internal_key.len()
                    + crate::maint::cell_len_of(e.value_kind, e.value.len(), e.expiry_ms.is_some()))
                    as u64;
                job.builder.as_mut().unwrap().add(e)?;
                self.write_pages(job, false)?;
                n += bytes;
                job.bytes_written += bytes;
            }
            if n >= budget {
                return Ok(n);
            }
        }
        self.rotate_output(job)?;
        job.done = true;
        Ok(n)
    }

    /// Writes the output's finished pages, once there is 1 MiB of them or `all`.
    fn write_pages(&mut self, job: &mut CompactionJob, all: bool) -> Result<()> {
        let (Some(b), Some(space)) = (job.builder.as_mut(), job.space.as_mut()) else { return Ok(()) };
        let ps = self.pager.page_size;
        b.take_pages(all, |out| {
            let n = (out.len() / ps) as u32;
            if space.written + n > space.pages {
                // Many versions of one key can pass the split size by any amount.
                let pages = (space.written + n) * 2;
                let start = self.pager.alloc_extent(pages)?;
                self.held_outputs.insert(start, (pages, 0));
                let old = std::mem::replace(space, OutputSpace { start, pages, written: space.written });
                let copied = (1..old.written as u64).try_for_each(|i| {
                    let page = self.pager.read_page(old.start + i)?;
                    self.pager.write_extent(start + i, &page)
                });
                self.held_outputs.remove(&old.start);
                self.pager.free_extent(old.start, old.pages, self.sb.commit_id);
                copied?;
            }
            // The head is written last: it says what the others hold.
            let skip = usize::from(space.written == 0);
            self.pager.write_extent(space.start + space.written as u64 + skip as u64, &out[skip * ps..])?;
            space.written += n;
            Ok(())
        })
    }

    /// Finishes the output being built and gives back what it did not fill.
    fn rotate_output(&mut self, job: &mut CompactionJob) -> Result<()> {
        let Some(b) = job.builder.as_mut() else { return Ok(()) };
        let head = b.finish()?;
        self.write_pages(job, true)?;
        let space = job.space.as_ref().expect("a builder has its space");
        let (start, pages) = (space.start, space.written);
        self.pager.write_extent(start, &head)?;
        let r = SegmentRef::of_header(
            &crate::segment::SegmentHeader::parse(&head)?,
            pages,
            job.target_level,
            job.target_group,
            start,
            self.pager.written_nonce,
        );
        let reserved = job.space.take().unwrap().pages;
        self.held_outputs.get_mut(&start).expect("held since it was reserved").0 = pages;
        self.pager.trim_extent(start, reserved, pages);
        self.counters.write_amp_key_index += pages as u64 * self.pager.page_size as u64;
        job.outputs.push(r);
        self.extent_buf = job.builder.take().unwrap().into_bufs();
        Ok(())
    }

    /// Gives back a failed job's outputs: never published, so no reader holds
    /// them, and dropped with the job they leaked (M2.3).
    fn abandon_compaction(&mut self, job: CompactionJob) {
        if let Some(o) = &job.space {
            self.held_outputs.remove(&o.start);
            self.pager.free_extent(o.start, o.pages, self.sb.commit_id);
        }
        for r in &job.outputs {
            self.held_outputs.remove(&r.start_page);
            self.pager.free_extent(r.start_page, r.pages, 0);
        }
    }

    /// F-280: a restore abandons every write the checkpoint does not hold.
    pub(crate) fn clear_memtable(&mut self) {
        self.memtable.iter_mut().for_each(crate::memtable::Shard::clear);
        self.memtable_bytes = 0;
        self.memtable_range_deletes.clear();
    }

    /// F-280: drops the running jobs when the manifest they were planned
    /// against is replaced (restore, repair).
    pub(crate) fn abandon_running(&mut self) {
        for job in std::mem::take(&mut self.running) {
            if let crate::maint::MaintJob::Compact(j) = job {
                self.abandon_compaction(*j);
            }
        }
    }

    /// `10-transactions.md` §5 — publishing the manifest edit is the only
    /// place concurrent compactions serialize, and it is microseconds.
    pub fn finish_compaction(&mut self, mut job: CompactionJob) -> Result<()> {
        self.arm()?;
        if job.begun_s != self.s_id() && !job.outputs.is_empty() {
            self.next_sb_synced = true;
        }
        // CFF 2.0: the maintenance loop publishes each job itself (10 §6.2).
        if let Err(e) = self.rotate_output(&mut job) {
            self.abandon_compaction(job);
            return Err(e);
        }
        // 01 §6: the publish takes its outputs out of tree 1 in this commit.
        for r in &job.outputs {
            self.held_outputs.remove(&r.start_page);
        }
        let outputs = std::mem::take(&mut job.outputs);
        if let Err(e) = self.edit_manifest(&job.inputs, &outputs) {
            // Never published, so no reader holds them.
            for r in &outputs {
                self.pager.free_extent(r.start_page, r.pages, 0);
            }
            return Err(e);
        }
        // Input segments removed from the manifest are added to the free tree
        // at the publishing commit_id (`01-container.md` §6).
        for r in &job.inputs {
            self.pager.free_extent(r.start_page, r.pages, self.sb.commit_id);
            self.segments.remove(&r.segment_id);
            self.filter_layouts.remove(&r.segment_id);
        }
        // F-050: 01 §5, "a very large value is reclaimed on its own".
        for b in std::mem::take(&mut job.dead_blobs) {
            if b.len() == 16 {
                let start = u64::from_le_bytes(b[0..8].try_into().unwrap());
                let len = u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64;
                let pages = self.blob_pages(start, len);
                self.pager.free_extent(start, pages as u32, self.sb.commit_id);
            }
        }
        self.events.push(StoreEvent::Compacted {
            from: job.inputs[0].level,
            to: job.target_level,
            bytes: job.bytes_written,
        });
        // F-233: levels by size. With a fixed `level_count` the level above the
        // last must grow to last/fanout in place, rewriting itself at every
        // fill, and the last level grows with the database (inline P2 at 40 GB:
        // steady WA 12.8). Once the last level holds more than
        // `l0_trigger x segment_target_bytes x fanout^last`, a new empty last level opens
        // below it; the old one, disjoint, is a valid one-group tiered level.
        // 00 §: `level_count` is "levels currently in use", 1..16.
        let last = self.policy.last_level();
        if job.target_level == last && self.policy.level_count < 16 {
            let base = self.policy.l0_trigger.max(1) as u64 * self.profile.segment_target_bytes as u64;
            let cap = (0..last).fold(base, |b, _| b.saturating_mul(self.policy.fanout.max(2) as u64));
            let refs = self.healthy_refs_at(last)?;
            if self.level_bytes(&refs) > cap {
                self.policy.level_count += 1;
                self.sb.level_count = self.policy.level_count;
                self.profile.level_count = self.policy.level_count;
            }
        }
        Ok(())
    }

    /// Whether a running compaction has placed outputs the manifest does not
    /// name yet.
    pub fn unpublished_outputs(&self) -> bool {
        self.running.iter().any(|j| matches!(j, crate::maint::MaintJob::Compact(c) if !c.outputs.is_empty()))
    }

    /// `13-operations.md` §5's `shrink()`: relocate live extents downward and
    /// truncate, as "an ordinary sequence of commits" (`01-container.md` §6).
    ///
    /// A full compaction writes its output past its inputs, so the file ends
    /// with the live segments above a run of free pages the size of the old
    /// data: 820 of 3 366 pages on the cross-language CRUD matrix, where the
    /// Dart file, which places segments only when it saves, held the same data
    /// in 2 576. Truncating alone could not reach any of it.
    ///
    /// Segment extents hold no page numbers and value-log pointers name a
    /// segment id, so a move is a copy and one reference edit; a key-index
    /// page is re-sealed at its new page id. Blobs and vector regions, whose
    /// nonces bind their head page, are not written by this engine.
    pub fn relocate_and_truncate(&mut self) -> Result<u64> {
        self.arm()?;
        // Running outputs are written but not yet named by the manifest, so
        // nothing below would know to keep them.
        self.drain_running()?;
        // 13 §5: shrink() seals the open value-log segments first.
        self.seal_unsealed_vlog_segments()?;
        let before = self.pager.page_count;
        // 01 §6 step 2 (1769917): one ordinary sync commit, even when nothing
        // will move — step D, credit and maintain() as any user commit — and
        // the jobs it leaves running are finished.
        self.commit(Durability::Sync)?;
        self.drain_running()?;
        // Step 3: moves and the cut are maintenance publishes, synced (they
        // take `loop_durability`, Sync from the commit above): no step D,
        // no credit, no maintain(), so their number cannot reach the trace.
        let was = std::mem::replace(&mut self.in_maint, true);
        let r = (|| -> Result<()> {
            self.pager.low_first = true;
            let moved = self.relocate_all();
            self.pager.low_first = false;
            moved?;
            self.cut_tail()?;
            // 01 §6: the file follows the cut only when neither slot names
            // pages past it; one more synced superblock fills the other slot.
            if self.pager.slot_pages.iter().any(|&p| p > self.pager.page_count) {
                self.commit(Durability::Sync)?;
                self.pager.truncate_to_page_count()?;
            }
            Ok(())
        })();
        self.in_maint = was;
        r?;
        Ok(before.saturating_sub(self.pager.page_count))
    }

    /// Two passes of [`Engine::relocate_down`], with every copy-on-write tree
    /// rewritten before and after, which the low-first allocator places as low
    /// as it can.
    ///
    /// The first pass also *hops* an extent that no lower hole fits but that
    /// sits right on top of one, to the end of the file; the second brings it
    /// down into that hole grown by its own old place. Sliding it down in one
    /// step would overwrite pages the live superblock names. The matrix needs
    /// exactly this: its whole last level is one 1 678-page segment standing
    /// on the 820 pages its inputs left.
    ///
    /// ponytail: it hops whatever stands on a hole, however small; weigh the
    /// gain against the two copies if shrink time ever matters.
    fn relocate_all(&mut self) -> Result<()> {
        // The trees go first as well as last: one page of the manifest left
        // between a hole and the extent above it is enough to hide the hole.
        self.relocate_trees()?;
        // A pinned commit keeps the hopped extent's old place from being
        // reused, and the file would end one extent longer.
        let mut hop = self.live_snapshots.is_empty() && self.checkpoint_commits().is_empty();
        for _ in 0..2 {
            self.pager.coalesce_reclaimable();
            self.relocate_down(hop)?;
            self.commit(self.loop_durability)?;
            hop = false;
        }
        self.relocate_trees()
    }

    pub(crate) fn relocate_trees(&mut self) -> Result<()> {
        self.arm()?;
        self.flush_reserved()?;
        let commit_id = self.sb.commit_id + 1; // 01 §3: the publishing commit
        for t in [
            &mut self.catalog.tree,
            &mut self.catalog.by_id,
            &mut self.attributes.tree,
            &mut self.manifest.tree,
            &mut self.vlog_stats_tree,
            &mut self.checkpoints,
            &mut self.changefeed,
        ] {
            t.commit_id = commit_id;
            t.relocate(&mut self.pager)?;
        }
        self.commit(self.loop_durability).map(|_| ())
    }

    /// Highest extent first, each into the lowest free extent below it that
    /// fits.
    fn relocate_down(&mut self, hop: bool) -> Result<()> {
        enum Extent {
            Segment(SegmentRef),
            Vlog(u64),
        }
        let mut all: Vec<(u64, u32, Extent)> = Vec::new();
        for r in self.all_refs()? {
            if !self.quarantined.contains_key(&r.segment_id) {
                all.push((r.start_page, r.pages, Extent::Segment(r)));
            }
        }
        for v in self.vlog_stats.values().filter(|v| !v.retired()) {
            all.push((v.start_page, v.pages, Extent::Vlog(v.segment_id)));
        }
        all.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let ps = self.pager.page_size as u64;
        for (start, pages, what) in all {
            let to = match self.pager.alloc_below(pages, start) {
                Some(to) => to,
                None if hop && self.pager.free_ends_at(start) => self.pager.alloc_fresh(pages)?,
                None => continue,
            };
            match what {
                Extent::Segment(r) => {
                    // F-173: per extent; a shrink moves the whole file.
                    self.arm()?;
                    self.pager.move_segment(start, to, pages, r.nonce)?;
                    let mut m = std::mem::replace(&mut self.manifest, Manifest::new((0, 0)));
                    m.tree.commit_id = self.sb.commit_id + 1;
                    let moved = SegmentRef { start_page: to, nonce: self.pager.written_nonce, ..r.clone() };
                    let res = m.remove(&mut self.pager, &r).and_then(|_| m.add(&mut self.pager, &moved));
                    self.manifest = m;
                    res?;
                    // F-156: a cached segment reads its pages lazily (F-151)
                    // from where it stood, which is freed below and reused.
                    self.segments.remove(&r.segment_id);
                    self.filter_layouts.remove(&r.segment_id);
                }
                Extent::Vlog(id) => {
                    // Head page in the clear and records sealed by segment id
                    // and offset (`14-security.md` §5.3), so the bytes move as
                    // they are. In slices: a `server` segment is 256 MiB.
                    let mut done = 0u32;
                    while done < pages {
                        let n = (pages - done).min(256);
                        let raw = self.pager.read_extent_clear(start + done as u64, n)?;
                        self.pager.write_at((to + done as u64) * ps, &raw)?;
                        done += n;
                    }
                    self.vlog_stats.get_mut(&id).unwrap().start_page = to;
                    self.write_vlog_stats(id)?;
                }
            }
            self.pager.free_extent(start, pages, self.sb.commit_id);
        }
        Ok(())
    }

    /// Ends the file at its highest live page. The commit rewrites tree 1 at
    /// that page while the live superblock still names the old tree 1, so the
    /// cut is skipped when the two could overlap.
    fn cut_tail(&mut self) -> Result<()> {
        self.flush_reserved()?;
        let mut high = 2u64;
        for r in self.all_refs()? {
            high = high.max(r.start_page + r.pages as u64);
        }
        for v in self.vlog_stats.values().filter(|v| !v.retired()) {
            high = high.max(v.start_page + v.pages as u64);
        }
        let mut pages = Vec::new();
        for t in [
            &self.catalog.tree,
            &self.catalog.by_id,
            &self.attributes.tree,
            &self.manifest.tree,
            &self.vlog_stats_tree,
            &self.checkpoints,
            &self.changefeed,
        ] {
            t.reachable(&mut self.pager, &mut pages)?;
        }
        for p in pages {
            high = high.max(p + 1);
        }
        // A retained snapshot or checkpoint can still read what it freed.
        for e in self.pager.free_list() {
            if e.commit_id > self.pager.min_retained_commit {
                high = high.max(e.start_page + e.pages as u64);
            }
        }
        let mut old = Vec::new();
        self.freelist.reachable(&mut self.pager, &mut old)?;
        // F-054: and never below a page that is neither free nor the free
        // tree's own. The owners above are the ones this implementation writes;
        // Java's BLOB extents are not among them, and a cut through one
        // truncated a live value.
        {
            // Keyed by end page: O(extents), not O(pages) (F-167).
            let mut start_by_end: HashMap<u64, u64> = old.iter().map(|&p| (p + 1, p)).collect();
            for e in self.pager.free_list() {
                start_by_end.insert(e.start_page + e.pages as u64, e.start_page);
            }
            let mut top = self.pager.page_count;
            while top > high {
                match start_by_end.get(&top) {
                    Some(&start) => top = start.max(high),
                    None => break,
                }
            }
            high = high.max(top);
        }
        let room = old.len() as u64 + 8;
        // F-179: the low-first commit after a relocation writes the free tree
        // at the first free page, which is `high` itself; cut above it, and
        // its pages become a hole below the new end.
        if old.iter().any(|&p| p >= high && p < high + room) {
            high = high.max(old.iter().max().unwrap() + 1);
        }
        if high + room >= self.pager.page_count || old.iter().any(|&p| p >= high && p < high + room) {
            return Ok(());
        }
        self.pager.cut_at(high);
        // Released here rather than by the commit, which would read it back
        // from past the new end; the pages at or past it are simply dropped.
        for p in old {
            self.pager.free_extent(p, 1, self.sb.commit_id);
        }
        self.freelist.root = 0;
        self.commit(Durability::Sync)?;
        // Only now: until that superblock, the old one named pages past it.
        self.pager.truncate_to_page_count()
    }

    // ---------------------------------------------------------------
    // §6.8, §6.9 — garbage collection and the locality bound
    // ---------------------------------------------------------------

    pub fn root_nonces(&self) -> [u64; 7] {
        [
            self.catalog.tree.root_nonce,
            self.freelist.root_nonce,
            self.attributes.tree.root_nonce,
            self.manifest.tree.root_nonce,
            self.vlog_stats_tree.root_nonce,
            self.checkpoints.root_nonce,
            self.changefeed.root_nonce,
        ]
    }

    pub fn snapshot(&mut self) -> Result<Snapshot> {
        // F-211: the roots must include the edits held in memory.
        self.flush_reserved()?;
        // F-203: the snapshot names the in-memory roots, published or not, so
        // nothing allocated so far may be reused as if no one named it.
        self.pager.published();
        let s = Snapshot {
            seq: self.visible_seq,
            commit_id: self.sb.commit_id,
            catalog_root: self.catalog.tree.root,
            freelist_root: self.freelist.root,
            attributes_root: self.attributes.tree.root,
            manifest_root: self.manifest.root(),
            vlog_stats_root: self.vlog_stats_tree.root,
            checkpoint_root: self.checkpoints.root,
            changefeed_root: self.changefeed.root,
            root_nonces: self.root_nonces(),
            // 04 §5: the expiry floor; the engine clock (a test clock if set).
            created_ms: self.now() as i64,
        };
        self.live_snapshots.push(s);
        Ok(s)
    }

    pub fn release(&mut self, s: &Snapshot) {
        if let Some(i) = self.live_snapshots.iter().position(|x| x == s) {
            self.live_snapshots.remove(i);
        }
    }

    /// §8 — both floor at `visible_seq`, and that watermark has to keep moving
    /// or retention is unbounded.
    pub fn min_retained_seq(&self) -> u64 {
        self.live_snapshots
            .iter()
            .map(|s| s.seq)
            .chain(self.checkpoint_seqs())
            .min()
            .unwrap_or(self.visible_seq)
            .min(self.visible_seq)
    }

    pub fn min_retained_commit(&self) -> u64 {
        self.live_snapshots
            .iter()
            .map(|s| s.commit_id)
            .chain(self.checkpoint_commits())
            .min()
            .unwrap_or(self.sb.commit_id)
            .min(self.sb.commit_id)
            .saturating_sub(1)
    }

    /// `13-operations.md` §1 — "A checkpoint holds `min_retained_commit` and
    /// `min_retained_seq` down to its own values, exactly as a live reader
    /// does. It therefore **pins space**." Without this, the pages its roots
    /// name are reclaimed and a restore reads whatever was written over them.
    ///
    /// Cached rather than scanned: retention is consulted on every commit, and
    /// tree 8 only changes when a checkpoint is created, dropped or restored.
    pub fn refresh_checkpoint_floors(&mut self) -> Result<()> {
        let tree = CowTree::new(tree_id::CHECKPOINTS, self.checkpoints.root, self.checkpoints.root_nonce);
        let rows = tree.scan(&mut self.pager, None, None)?;
        let (mut seq, mut commit) = (None, None);
        self.checkpoint_expiry = None;
        for (_, v) in rows {
            let Ok(d) = cve::decode_all(&v, &|_| None) else { continue };
            let u = |f: &str| match d.field(f) {
                Some(Value::Int { mag, .. }) => Some(*mag as u64),
                _ => None,
            };
            if let Some(&Value::Timestamp(x)) = d.field("expires") {
                self.checkpoint_expiry = Some(self.checkpoint_expiry.map_or(x, |m| m.min(x)));
            }
            if let Some(s) = u("seq") {
                seq = Some(seq.map_or(s, |m: u64| m.min(s)));
            }
            if let Some(c) = u("commit_id") {
                commit = Some(commit.map_or(c, |m: u64| m.min(c)));
            }
        }
        self.checkpoint_floor = (seq, commit);
        Ok(())
    }

    fn checkpoint_seqs(&self) -> Vec<u64> {
        self.checkpoint_floor.0.into_iter().collect()
    }

    pub(crate) fn checkpoint_commits(&self) -> Vec<u64> {
        self.checkpoint_floor.1.into_iter().collect()
    }
 pub fn oldest_snapshot_age_ms(&self) -> Option<i64> {
        self.live_snapshots.iter().map(|s| self.now() as i64 - s.created_ms).max()
    }

    pub fn live_snapshot_count(&self) -> usize {
        self.live_snapshots.len()
    }

    // ---------------------------------------------------------------
    // §2 steps F and G — the commit
    // ---------------------------------------------------------------

    pub fn commit(&mut self, durability: Durability) -> Result<u64> {
        // 13 §1 (F-296): first, so what the checkpoint pinned can make room.
        if !self.in_maint && self.checkpoint_expiry.is_some_and(|x| x <= self.now() as i64) {
            use crate::checkpoint::Checkpoints;
            self.drop_expired_checkpoints(self.now() as i64)?;
        }
        self.wait_for_space()?; // 04 §6.7: before the batch is written
        // 10 §2: sync and full force step D; none and os never do.
        // ponytail: not for the loop's own publishes (asked the parent).
        if !self.in_maint && matches!(durability, Durability::Sync | Durability::Full) {
            self.flush()?;
        }
        if !self.in_maint {
            self.loop_durability = durability;
        }
        self.committing = true;
        let r = self.commit_inner(durability);
        self.committing = false;
        let id = r?;
        // 10 §1 (ceff981): step G advances the in-process visible_seq in
        // every mode — a snapshot taken now sees this commit, memtable
        // included, and min_retained_seq floors at it.
        self.visible_seq = self.next_seq.saturating_sub(1);
        // 01 §6: the tail cut in commit_inner is named by the superblock just
        // written; the file follows it (SHOULD) only once that superblock is
        // durable. Until then the older slot, which a torn write falls back
        // to, may still name pages past the cut, so they stay in the file.
        if self.tail_cut && matches!(self.durability_achieved, Durability::Sync | Durability::Full) {
            self.pager.truncate_to_page_count()?;
            // The other slot may still name the old length, which bounds the
            // cut: it stays pending until a later synced superblock lifts that.
            self.tail_cut = self.pager.slot_pages.iter().any(|&p| p > self.pager.page_count);
        }
        // 10 §6.1–§6.2: after step G the batch earns credit and the committer
        // runs the maintenance loop. A commit the loop itself makes (a flush,
        // a publish, a collection batch) does neither.
        if !self.in_maint {
            self.earn_credit();
            self.maintain()?;
            if self.conv_pending && !self.retired_old_mode()? {
                self.conv_pending = false;
                use crate::convert::ConvertApi;
                while self.convert_step()? == crate::spaceapi::Step::More {}
            }
        }
        Ok(id)
    }

    /// Writes every open spatial and vector index back and republishes its
    /// descriptor, in this commit.
    pub(crate) fn commit_indexes(&mut self) -> Result<()> {
        let mut sp = std::mem::take(&mut self.spatial_indexes);
        let mut vx = std::mem::take(&mut self.vector_indexes);
        let r = (|| {
            for i in sp.iter_mut() {
                i.commit(self)?;
            }
            for i in vx.iter_mut() {
                i.commit(self)?;
            }
            Ok(())
        })();
        self.spatial_indexes = sp;
        self.vector_indexes = vx;
        r
    }

    fn commit_inner(&mut self, durability: Durability) -> Result<u64> {
        self.arm()?;
        // ponytail: a running compaction's placed outputs are off the free
        // list and not yet in the manifest; a crash before its publish leaks
        // them (repairable, 01 §9). Persist them as free if that matters.
        self.commit_indexes()?;
        self.flush_reserved()?;
        self.publish_tree_index_root()?;
        // §2.3 invariant 2 — the value-log watermark is published here, through
        // the ordinary commit path, because tree 7 is the authority for it and
        // the head page (written once) is not.
        for id in std::mem::take(&mut self.vlog_dirty) {
            self.write_vlog_stats(id)?;
        }
        self.flush_reserved()?;
        // 01 §6 tail truncation: what the last commit left free and
        // reclaimable at the end leaves `page_count` before tree 1 and the
        // superblock are written, so both agree with the file.
        self.tail_cut |= self.pager.cut_free_tail();
        // Trees the commit itself edits, published as roots below.
        self.persist_freelist()?;
        // F-222: no claim lands between this read and the superblock below.
        let (pinned, _claims) = self.reader_pins()?;
        let durable = (self.sb.commit_id, self.sb.min_retained_commit, self.pager.min_retained_commit);
        let new_commit = self.sb.commit_id + 1;
        self.sb.commit_id = new_commit;
        // 10 §1: the superblock's visible_seq is what its roots reach.
        self.sb.visible_seq = self.flushed_seq;
        self.sb.next_seq = self.next_seq;
        self.sb.next_tree_id = self.catalog.next_tree_id;
        self.sb.catalog_root = self.catalog.tree.root;
        self.sb.freelist_root = self.freelist.root;
        self.sb.attributes_root = self.attributes.tree.root;
        self.sb.manifest_root = self.manifest.root();
        self.sb.vlog_stats_root = self.vlog_stats_tree.root;
        self.sb.checkpoint_root = self.checkpoints.root;
        self.sb.changefeed_root = self.changefeed.root;
        self.sb.root_nonces = self.root_nonces();
        // §8 rule 2: other processes' live slots pin like our own snapshots.
        self.sb.min_retained_commit = pinned.map_or(self.min_retained_commit(), |c| self.min_retained_commit().min(c.saturating_sub(1)));
        self.sb.min_retained_seq = self.min_retained_seq().min(self.flushed_seq);
        self.sb.modified_utc_ms = now_millis();
        self.pager.set_floor(self.sb.min_retained_commit);
        if let Err(e) = self.write_superblock(durability) {
            // F-095: not a commit. Left numbered, the retry skipped an id and,
            // slots alternating by id, overwrote the last durable superblock;
            // the raised floor let this commit's frees be reused early.
            (self.sb.commit_id, self.sb.min_retained_commit, self.pager.min_retained_commit) = durable;
            return Err(e);
        }
        self.pager.published();
        self.prune_written_at();
        self.events.push(StoreEvent::Commit {
            commit_id: new_commit,
            visible_seq: self.next_seq.saturating_sub(1),
        });
        Ok(new_commit)
    }

    /// §6's free tree, written through the ordinary commit path.
    ///
    /// **The free tree is the one tree whose own churn it cannot record by
    /// editing itself**: writing an entry copies a root-to-leaf path, which
    /// orphans pages, which are new entries, which orphan more pages. This used
    /// to edit it one entry at a time and call the result "a bounded one-commit
    /// lag". It was not bounded: each entry's path copy fed the next commit
    /// several more, and a compact-and-update loop took the list from 3
    /// extents to 5 205 in thirteen commits, the file from 3 789 pages to
    /// 21 750, and a commit from 0.1 ms to 606 ms.
    ///
    /// So it is rebuilt whole, in the order the Java implementation already
    /// used: release the tree's current pages into the list at this commit,
    /// snapshot the list, then write the snapshot with file-extending
    /// allocations only (see [`CowTree::rebuild_fresh`]). Its own churn is then
    /// its page count per commit, whatever changed, and a commit where nothing
    /// changed writes nothing.
    ///
    /// F-080: written fresh, that churn grew the file by tree 1's size every
    /// commit, and tree 1 grew with the single-page fragments it left: 1000
    /// one-put sync commits made 50 252 pages. Now the reclaimable list is
    /// coalesced and tree 1 goes into a reclaimable extent taken out of the
    /// list *before* the snapshot, when the page count holds; fresh otherwise.
    fn persist_freelist(&mut self) -> Result<()> {
        let mut freed: Vec<u64> = Vec::new();
        for t in [
            &mut self.catalog.tree,
            &mut self.catalog.by_id,
            &mut self.attributes.tree,
            &mut self.manifest.tree,
            &mut self.vlog_stats_tree,
            &mut self.checkpoints,
            &mut self.changefeed,
            &mut self.freelist,
        ] {
            freed.append(&mut t.freed);
        }
        for p in &freed {
            self.pager.free_extent(*p, 1, self.sb.commit_id);
        }
        // Tree 1 must be the free list, not a log of everything that was ever
        // freed. An earlier version only ever *inserted*, on the reasoning that
        // "a commit writes only what is new" — but an extent leaves the free
        // list when it is reclaimed (§6), and a best-fit allocation that takes
        // part of one moves the remainder to a different key. Neither was ever
        // removed, so the persisted tree was a strict superset of the truth.
        //
        // That is invisible to the implementation that wrote it, which keeps
        // its own list in memory and never reads tree 1 back within a session.
        // It is fatal to any *other* implementation: it allocates a page tree 1
        // calls free, the live superblock still names it, and the catalog it
        // overwrites is gone. Found by the round-trip gate the moment the Dart
        // side started reading tree 1 at all — which is what a second
        // implementation is for.
        //
        // The root is compared too: a checkpoint restore points tree 1 at a
        // tree that holds something else.
        // 01 §6: held job outputs are persisted as free, tagged by the first
        // commit after placement; the allocator never sees them.
        let commit_id = self.sb.commit_id;
        for v in self.held_outputs.values_mut() {
            if v.1 == 0 {
                v.1 = commit_id;
            }
        }
        if self.freelist.root == self.persisted_free.0 && self.persisted_list() == self.persisted_free.1 {
            return Ok(());
        }
        let mut old = Vec::new();
        self.freelist.reachable(&mut self.pager, &mut old)?;
        for p in old {
            self.pager.free_extent(p, 1, self.sb.commit_id);
        }
        self.pager.coalesce_reclaimable();
        self.freelist.commit_id = self.sb.commit_id + 1;
        let entries = free_entries(&self.persisted_list())?;
        let need = self.freelist.pages_needed(&mut self.pager, entries)?;
        if let Some(taken) = if need == 0 { None } else { self.pager.take_for_free_tree(need) } {
            let extents = self.persisted_list();
            let entries = free_entries(&extents)?;
            if self.freelist.pages_needed(&mut self.pager, entries.clone())? == need {
                self.freelist.rebuild_into(&mut self.pager, entries, taken.start_page)?;
                self.persisted_free = (self.freelist.root, extents);
                return Ok(());
            }
            self.pager.give_back(taken, need);
        }
        let extents = self.persisted_list();
        self.freelist.rebuild_fresh(&mut self.pager, free_entries(&extents)?)?;
        self.persisted_free = (self.freelist.root, extents);
        Ok(())
    }

    /// Tree 1's content: the allocator's free list plus the held outputs.
    fn persisted_list(&self) -> Vec<crate::pager::FreeExtent> {
        let mut v = self.pager.free_list();
        v.extend(self.held_outputs.iter().map(|(&start_page, &(pages, commit_id))| crate::pager::FreeExtent {
            commit_id,
            start_page,
            pages,
        }));
        v.sort_by_key(|x| (x.commit_id, x.start_page));
        v
    }

    pub fn write_superblock(&mut self, durability: Durability) -> Result<()> {
        let page_count = self.pager.page_count;
        // F-291: the superblock's counters are tree 7's and the segments', as written.
        let was = (self.sb.live_value_bytes, self.written_key_bytes);
        self.sb.live_value_bytes = self.vlog_stats.values().filter(|s| !s.retired())
            .map(|s| s.live_raw.saturating_add_signed(-s.unflushed.1)).sum();
        self.written_key_bytes = self.sb.live_key_bytes.saturating_add_signed(-self.unflushed_key_bytes);
        let r = self.write_superblock_at(durability, page_count);
        if r.is_err() {
            (self.sb.live_value_bytes, self.written_key_bytes) = was;
        }
        r
    }

    fn write_superblock_at(&mut self, durability: Durability, page_count: u64) -> Result<()> {
        let was = std::mem::replace(&mut self.pager.write_kind, crate::pager::WK_SB);
        let r = self.write_superblock_at_untagged(durability, page_count);
        self.pager.write_kind = was;
        r
    }

    fn write_superblock_at_untagged(&mut self, durability: Durability, page_count: u64) -> Result<()> {
        // 10 §7 sync window (w read here, after the commit's own tree pages),
        // 01 §6's spanning extents and 09 §6's vector regions: a none or os
        // superblock is written as sync — barriers only, no step D.
        let durability = if durability < Durability::Sync
            && (self.next_sb_synced
                || self.pager.region_written
                || self.pager.written_since_s >= self.sb.vlog_segment_bytes as u64)
        {
            Durability::Sync
        } else {
            durability
        };
        self.sb.page_count = page_count;
        self.sb.durability_achieved = self.durability_achieved as u8;
        // §2's alternate-slot rule: a crash during a superblock write leaves
        // the previous superblock intact.
        let slot = self.pager.write_slot();
        let offset = self.pager.slot_offset_of(slot);
        // C then E then G: barrier over the data before the superblock, and
        // again after it.
        let achieved = self.pager.sync(durability)?;
        // 01 §1: the field says whether *this* superblock is synced — open
        // reads it to find S.
        self.sb.durability_achieved = achieved as u8;
        let live_key_bytes = std::mem::replace(&mut self.sb.live_key_bytes, self.written_key_bytes);
        let mut image = self.sb.encode();
        self.sb.live_key_bytes = live_key_bytes;
        if let Some(ring) = &self.keys {
            ring.seal_superblock(&mut image);
            // The MAC just written is now the file's, so it has to be the
            // in-memory superblock's too. Without this, `verify_superblock`
            // recomputes over the *current* fields and compares against the
            // MAC parsed at open — which described the fields as they were
            // *before* this write. Every encrypted file therefore failed §9
            // step 8 as **tampering** the moment anything wrote a superblock,
            // and `14-security.md` §4.1's open-time nonce publish is a
            // superblock write, so it was every encrypted file after every
            // open. Invisible here because the only verifier that checked was
            // the other implementation's.
            self.sb.sb_mac.copy_from_slice(
                &image[crate::container::sb::SB_MAC..crate::container::sb::SB_MAC + 32],
            );
        }
        // The slot no longer holds what it did, whatever the sync below does.
        (self.pager.slot_pages[slot], self.pager.slot_ids[slot], self.pager.slot_synced[slot]) = (page_count, self.sb.commit_id, false);
        self.pager.last_slot = slot;
        self.pager.write_at(offset, &image)?;
        let achieved2 = self.pager.sync(durability)?;
        self.durability_achieved = achieved.min(achieved2);
        // A failed flush makes no new S (01 §1): `?` above leaves it unsynced.
        self.pager.slot_synced[slot] = self.durability_achieved >= Durability::Sync;
        let synced = self.pager.slot_synced[slot] as u64;
        if let Some(t) = self.pager.events.as_mut() {
            t.push((b's', self.sb.commit_id, synced));
        }
        if self.pager.slot_synced[slot] {
            self.pager.synced_superblocks += 1;
            self.pager.written_since_s = 0;
            self.pager.region_written = false;
            self.next_sb_synced = false;
        }
        let floor = self.pager.floor_asked();
        self.pager.set_floor(floor);
        self.sb.durability_achieved = self.durability_achieved as u8;
        Ok(())
    }

    fn prune_written_at(&mut self) {
        let floor = self.min_retained_seq();
        self.written_at.retain(|_, seq| *seq >= floor);
    }

    /// `10-transactions.md` §3 — conflict detection compares a transaction's
    /// written key set against keys written by batches sequenced in between.
    /// Called by `Transaction::begin`; see [`Self::live_transactions`].
    pub fn transaction_began(&mut self) {
        self.live_transactions += 1;
    }

    /// Called when a transaction commits or rolls back.
    pub fn transaction_finished(&mut self) {
        self.live_transactions = self.live_transactions.saturating_sub(1);
        if self.live_transactions == 0 {
            self.written_at.clear();
        }
    }

    pub fn conflicts(&self, keys: &[Vec<u8>], start_seq: u64) -> bool {
        keys.iter().any(|k| matches!(self.written_at.get(k), Some(&s) if s > start_seq))
    }

    // ---------------------------------------------------------------
    // `13-operations.md` §4 — corruption containment
    // ---------------------------------------------------------------

    /// Takes a segment out of service after a checksum failure, steps 1–2.
    /// The affected key range is knowable without touching the damaged extent
    /// at all, which is what makes containment cheap.
    pub fn quarantine(&mut self, segment_id: u64) -> Result<Option<SegmentRef>> {
        if let Some(r) = self.quarantined.get(&segment_id) {
            return Ok(Some(r.clone()));
        }
        for r in self.all_refs()? {
            if r.segment_id == segment_id {
                self.quarantined.insert(segment_id, r.clone());
                self.segments.remove(&segment_id);
                self.filter_layouts.remove(&segment_id);
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    pub fn affected_trees(&self) -> HashSet<u32> {
        self.quarantined.values().flat_map(|r| r.trees.iter().copied()).collect()
    }

    pub fn page_size(&self) -> usize {
        self.pager.page_size
    }
}

/// 04 §6.7 (CFF 2.0): tree 7's value, exactly the spec's fields.
pub fn encode_vlog_stats(s: &VlogStats) -> Vec<u8> {
    let u = |v: u64| Value::Int { w: NumType::U64, neg: false, mag: v as u128 };
    cve::encode(&Value::Doc(vec![
        ("bytes".to_string(), u(s.bytes)),
        ("records".to_string(), u(s.records)),
        ("sealed".to_string(), Value::Bool(s.sealed)),
        ("sealed_seq".to_string(), u(s.sealed_seq)),
        ("stream".to_string(), Value::Int { w: NumType::U8, neg: false, mag: s.stream as u128 }),
        ("start_page".to_string(), u(s.start_page)),
        ("pages".to_string(), Value::Int { w: NumType::U32, neg: false, mag: s.pages as u128 }),
        ("live_bytes".to_string(), u(s.live_bytes)),
        ("live_raw".to_string(), u(s.live_raw)),
        ("live_records".to_string(), u(s.live_records)),
    ]))
}

pub fn decode_vlog_stats(id: u64, v: &[u8]) -> Result<VlogStats> {
    let d = cve::decode_all(v, &|_| None)?;
    let u = |f: &str| -> u64 {
        match d.field(f) {
            Some(Value::Int { mag, .. }) => *mag as u64,
            _ => 0,
        }
    };
    Ok(VlogStats {
        segment_id: id,
        bytes: u("bytes"),
        records: u("records"),
        sealed: matches!(d.field("sealed"), Some(Value::Bool(true))),
        sealed_seq: u("sealed_seq"),
        stream: u("stream") as u8,
        start_page: u("start_page"),
        pages: u("pages") as u32,
        live_bytes: u("live_bytes"),
        live_raw: u("live_raw"),
        live_records: u("live_records"),
        ..Default::default()
    })
}

pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// RFC 4122 v4, from the OS entropy the AEAD already needs.
pub fn random_uuid_v4() -> [u8; 16] {
    let mut b = crate::security::random_bytes::<16>();
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    b
}

/// A convenience for the page-level codec path, kept here because it is the
/// only place `01-container.md` §7's order (compress, then encrypt) and §8's
/// read order (verify checksum, decrypt, then decompress) both apply.
pub fn encode_data_page(
    page_size: usize,
    page_type_id: u8,
    tree: u32,
    commit_id: u64,
    payload: &[u8],
    page_codec: u8,
) -> Result<Vec<u8>> {
    let mut page = vec![0u8; page_size];
    let cap = page_size - PAGE_HEADER_BYTES;
    let (body, flags, codec_id) = match codec::compress(page_codec, payload)? {
        Some(c) if c.len() <= cap => (c, page_flags::COMPRESSED, page_codec as u16),
        _ => (payload.to_vec(), 0u8, 0u16),
    };
    if body.len() > cap {
        return invalid("page payload does not fit");
    }
    page[PAGE_HEADER_BYTES..PAGE_HEADER_BYTES + body.len()].copy_from_slice(&body);
    PageHeader {
        page_type: page_type_id,
        flags,
        codec: codec_id,
        tree_id: tree,
        extent_pages: 1,
        commit_id,
        payload_len: payload.len() as u32,
        ..Default::default()
    }
    .write_into(&mut page);
    Ok(page)
}

pub fn decode_data_page(page: &[u8], page_id: u64) -> Result<Vec<u8>> {
    let h = PageHeader::verify(page, page_id)?;
    let body = &page[PAGE_HEADER_BYTES..];
    if h.compressed() {
        codec::decompress(h.codec as u8, body, h.payload_len as usize)
    } else {
        Ok(body[..(h.payload_len as usize).min(body.len())].to_vec())
    }
}

pub const _PAGE_TYPES: [u8; 3] =
    [page_type::BTREE_LEAF, page_type::BTREE_INTERNAL, page_type::OVERFLOW];

/// Tree 1's entries for `extents` (`01-container.md` §6).
fn free_entries(extents: &[FreeExtent]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut entries = Vec::with_capacity(extents.len());
    for e in extents {
        let k = cke::encode(&Value::Array(vec![
            Value::Int { w: NumType::U64, neg: false, mag: e.commit_id as u128 },
            Value::Int { w: NumType::U64, neg: false, mag: e.start_page as u128 },
        ]))?;
        let v = cve::encode(&Value::Doc(vec![(
            "pages".into(),
            Value::Int { w: NumType::U32, neg: false, mag: e.pages as u128 },
        )]));
        entries.push((k, v));
    }
    // CKE preserves the numeric order the list is kept in; sorted anyway,
    // because the build requires it and the sort is the proof.
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Takes the entry with the least key off `heads`.
/// ponytail: a linear pass; a heap if a profile ever has more than 32 shards.
fn least<'a, I: Iterator<Item = crate::memtable::MemRef<'a>>>(
    heads: &mut [std::iter::Peekable<I>],
) -> Option<crate::memtable::MemRef<'a>> {
    heads
        .iter_mut()
        .filter_map(|h| h.peek().map(|e| e.key).map(|k| (k, h)))
        .min_by(|a, b| crate::compare::cmp_bytes(a.0, b.0))
        .and_then(|(_, h)| h.next())
}

/// One merge input of a [`ScanCursor`]: a segment it re-seeks into per batch
/// (a held `SegmentCursor` would borrow the segment across `&mut Engine`
/// calls), or the memtable's copied range (`seg: None`, filled up front).
struct ScanSource {
    seg: Option<ScanSeg>,
    batches: u32,
    buf: std::collections::VecDeque<SegRecord>,
    /// Seek target of the next batch: just past the last internal key taken.
    resume: Vec<u8>,
    done: bool,
}

/// Records a source takes per re-seek.
const SCAN_BATCH: usize = 64;

/// Batches a source reads through the shared page cache before it streams.
const SCAN_CACHED_BATCHES: u32 = 4;

/// A scan source's segment. A cached lazy segment keeps every page it reads
/// until the whole segment is evicted, and never while a scan holds it: a long
/// scan pinned every page it passed (F-170, +60 MB for 100k rows at 10^8). So a
/// source starts on the cache (short scans and index lookups hit it) and moves
/// to its own copy, emptied after each batch, as compaction streams (F-157).
enum ScanSeg {
    Cached(Arc<Segment>, SegmentRef),
    Owned(Segment),
}

/// `04-segments.md` §8's cursor, from [`Engine::scan_cursor`]. It borrows no
/// engine state, so each step takes the engine: values are read through it.
///
/// ponytail: the merge picks the least head by a linear pass over sources;
/// §8's bound keeps them few (`l0_trigger + overlap_bound x (levels - 2) + 1`
/// plus memtable shards). A heap if that bound ever grows.
pub struct ScanCursor {
    tree: u32,
    upper_uk: Option<Vec<u8>>,
    ceiling: u64,
    rds: RangeSweep,
    values: bool,
    window: usize,
    sources: Vec<ScanSource>,
    /// The user key last decided: older versions of it are skipped.
    last_uk: Option<Vec<u8>>,
    ready: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    tails: VlogTails,
}

/// `(value-log segment, page of its extent)` to the page's written bytes.
type VlogTails = std::collections::HashMap<(u64, u64), Vec<u8>>;


/// `01-container.md` §2.1 steps 1-3: the valid superblock slot with the
/// greater `commit_id`.
/// Both slots, `(A, B)`, each `None` when invalid.
fn read_slots(path: &Path) -> Result<(Option<Superblock>, Option<Superblock>)> {
        // Read both slots without knowing the page size yet: slot A is always
        // at offset 0 and is exactly 4096 bytes.
        let mut probe = Pager::open_shared(path, 4096, u64::MAX)?;
        let a = Superblock::parse(&probe.read_at(0, 4096)?).ok();
        // F-069: with slot A invalid the page size is unknown, and slot B sits
        // at offset `page_size`. Try every legal size (`page_size_log2`
        // 12..=16) and accept a slot only where its own page size names the
        // offset it was found at. Assuming 4096 lost every other file whose
        // slot A was bad, including any crashed before its first close.
        let sizes: Vec<usize> = match &a {
            Some(sb) => vec![sb.page_size()],
            None => (12..=16).map(|l| 1usize << l).collect(),
        };
        let mut b: Option<Superblock> = None;
        for page_size in sizes {
            let mut probe = Pager::open_shared(path, page_size, u64::MAX)?;
            let Ok(raw) = probe.read_at(page_size as u64, 4096) else { continue };
            if let Ok(sb) = Superblock::parse(&raw) {
                if sb.page_size() == page_size && b.as_ref().is_none_or(|x| sb.commit_id > x.commit_id) {
                    b = Some(sb);
                }
            }
        }
        Ok((a, b))
}

fn read_superblock(path: &Path) -> Result<Superblock> {
    match read_slots(path)? {
        (Some(x), Some(y)) => Ok(if x.commit_id >= y.commit_id { x } else { y }),
        (Some(x), None) | (None, Some(x)) => Ok(x),
        (None, None) => corrupt("neither superblock slot is valid: not a Cryptand database"),
    }
}

/// 01 §2.1 step 3 with §2.2: the valid slot with the greater commit_id; if it
/// is unsynced and the other is a valid synced `S`, it is used only if what
/// was written since `S` checks out, else `S` is.
fn choose_superblock(path: &Path, key: Option<&[u8]>) -> Result<Superblock> {
    let (a, b) = read_slots(path)?;
    let (u, s) = match (a, b) {
        (Some(x), Some(y)) => if x.commit_id >= y.commit_id { (x, Some(y)) } else { (y, Some(x)) },
        (Some(x), None) | (None, Some(x)) => (x, None),
        (None, None) => return corrupt("neither superblock slot is valid: not a Cryptand database"),
    };
    let synced = |sb: &Superblock| sb.durability_achieved >= Durability::Sync as u8;
    let Some(s) = s.filter(|s| !synced(&u) && synced(s)) else { return Ok(u) };
    // ponytail: a reader joining a live writer runs the check too; a race
    // with that writer can only fall back to S, never misread (13 §8).
    let ok = (|| -> Result<()> {
        let since = crate::unsynced::SinceS::of(&Engine::open_with(path, key, true, Some(s.clone()))?);
        Engine::open_with(path, key, true, Some(u.clone()))?.check_since(&since)
    })();
    Ok(if ok.is_ok() { u } else { s })
}

/// `13-operations.md` §8, a read-only open: claim a slot for `sb`, then
/// re-read the superblock and re-pin until the claim covers the current one
/// (the writer may have computed a floor between our read and the claim).
/// No slot means volatile mode, with its reason.
fn attach_reader(path: &Path, mut sb: Superblock, key: Option<&[u8]>) -> Result<(multiproc::Attached, Superblock)> {
    use multiproc::{Attached, ReaderMode, Sidecar, VolatileReason};
    let Some(sc) = Sidecar::open_reader(path, multiproc::DEFAULT_READER_HEARTBEAT_MS)? else {
        return Ok((Attached::reader(None, ReaderMode::Volatile(VolatileReason::SidecarReadOnly)), sb));
    };
    let Some(mut slot) = sc.claim(sb.commit_id, multiproc::now_ms())? else {
        let why = if sc.is_read_only() { VolatileReason::SidecarReadOnly } else { VolatileReason::SidecarFull };
        return Ok((Attached::reader(Some(sc), ReaderMode::Volatile(why)), sb));
    };
    loop {
        let cur = choose_superblock(path, key)?;
        if cur.commit_id == slot.commit_id {
            return Ok((Attached::reader(Some(sc), ReaderMode::Slotted(slot)), sb));
        }
        if !sc.repin(&mut slot, cur.commit_id, multiproc::now_ms())? {
            return Err(Error::Unavailable("reader slot reclaimed during open (13 §8 rule 3)".into()));
        }
        sb = cur;
    }
}

impl ScanCursor {
    fn in_tree(tree: u32, upper_uk: Option<&[u8]>, uk: &[u8]) -> bool {
        uk.len() >= 4 && uk[..4] == tree.to_be_bytes() && upper_uk.is_none_or(|u| uk < u)
    }

    /// Records and rows the cursor holds right now: F-170's bound is one
    /// readahead window plus one batch per source, whatever the range.
    pub fn held(&self) -> usize {
        self.ready.len() + self.sources.iter().map(|s| s.buf.len()).sum::<usize>()
    }

    /// The next live row `(cke_key, value)`, or `None` at the end. `value` is
    /// empty when the cursor was opened without values.
    pub fn next(&mut self, e: &mut Engine) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        e.check_slot()?;
        if self.ready.is_empty() {
            self.fill(e)?;
        }
        Ok(self.ready.pop_front())
    }

    fn refill(&mut self, i: usize, e: &mut Engine) -> Result<()> {
        let s = &mut self.sources[i];
        if s.done || !s.buf.is_empty() {
            return Ok(());
        }
        if let Some(ScanSeg::Cached(_, r)) = &s.seg {
            if s.batches >= SCAN_CACHED_BATCHES {
                let r = r.clone();
                s.seg = Some(ScanSeg::Owned(e.segment_uncached(&r)?));
            }
        }
        s.batches += 1;
        let seg: &Segment = match &s.seg {
            None => return Ok(()),
            Some(ScanSeg::Cached(seg, _)) => seg,
            Some(ScanSeg::Owned(seg)) => seg,
        };
        let mut cur = seg.seek(&s.resume)?;
        let mut examined = 0u64;
        while s.buf.len() < SCAN_BATCH {
            let Some(rec) = cur.record()? else {
                s.done = true;
                break;
            };
            examined += 1;
            if !Self::in_tree(self.tree, self.upper_uk.as_deref(), rec.user_key()) {
                s.done = true;
                break;
            }
            s.resume.clear();
            s.resume.extend_from_slice(&rec.internal_key);
            s.resume.push(0); // the least key after it
            s.buf.push_back(rec);
            cur.next()?;
        }
        let path = cur.path_pages();
        if let Some(ScanSeg::Owned(seg)) = &mut s.seg {
            seg.release_pages(&path);
        }
        e.scan_examined += examined;
        Ok(())
    }

    /// The least internal key across sources, newest version first (§1's
    /// inverted seq), popped.
    fn pop_least(&mut self, e: &mut Engine) -> Result<Option<SegRecord>> {
        let mut best: Option<usize> = None;
        for i in 0..self.sources.len() {
            self.refill(i, e)?;
            let Some(head) = self.sources[i].buf.front() else { continue };
            if best.is_none_or(|b| head.internal_key < self.sources[b].buf[0].internal_key) {
                best = Some(i);
            }
        }
        Ok(best.and_then(|b| self.sources[b].buf.pop_front()))
    }

    /// The next key's current entry in range at the cursor's snapshot, as a
    /// record, with tombstones and range-deleted keys skipped but **expired
    /// entries kept** (04 §6.7 accounting: expiry does not end liveness).
    pub(crate) fn next_record(&mut self, e: &mut Engine) -> Result<Option<SegRecord>> {
        while let Some(rec) = self.pop_least(e)? {
            if rec.op() == op::RANGE_DELETE || rec.seq() > self.ceiling {
                continue;
            }
            let uk = rec.user_key();
            if self.last_uk.as_deref() == Some(uk) {
                continue;
            }
            self.last_uk = Some(uk.to_vec());
            let rd = self.rds.seq_at(uk);
            if rd > rec.seq() || rec.op() == op::DELETE {
                continue;
            }
            return Ok(Some(rec));
        }
        Ok(None)
    }

    /// Up to one §8.1 window of live rows into `ready`, value-log reads sorted
    /// and coalesced by [`Engine::drain_readahead`].
    fn fill(&mut self, e: &mut Engine) -> Result<()> {
        let mut pending: Vec<(usize, VlogPointer)> = Vec::new();
        let mut rows: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        while rows.len() < self.window {
            let Some(rec) = self.pop_least(e)? else { break };
            if rec.op() == op::RANGE_DELETE || rec.seq() > self.ceiling {
                continue;
            }
            let uk = rec.user_key();
            if self.last_uk.as_deref() == Some(uk) {
                continue; // an older version of a key already decided
            }
            self.last_uk = Some(uk.to_vec());
            let rd = self.rds.seq_at(uk);
            if rd > rec.seq() || rec.op() == op::DELETE || e.expired(&rec) {
                continue;
            }
            e.counters.scanned_rows += 1;
            let cke_key = uk[4..].to_vec();
            if !self.values {
                rows.push((cke_key, None));
            } else if rec.value_kind == value_kind::VLOG {
                pending.push((rows.len(), VlogPointer::parse(&rec.value)?));
                rows.push((cke_key, None));
            } else if rec.value_kind == value_kind::BLOB {
                let v = e.read_blob(&rec.value)?;
                rows.push((cke_key, Some(v)));
            } else {
                rows.push((cke_key, Some(rec.value)));
            }
        }
        e.drain_readahead(&mut pending, &mut rows, &mut self.tails)?;
        self.ready.extend(rows.into_iter().map(|(k, v)| (k, v.unwrap_or_default())));
        Ok(())
    }
}
