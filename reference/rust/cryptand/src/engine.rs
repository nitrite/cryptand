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
    value_kind, RangeDelete, SegEntry, SegRecord, Segment, SegmentBuilder,
};
use crate::value::{NumType, Value};
use crate::vlog::{
    self, encode_record, Heat, Tier, VlogHead, VlogPointer, VlogRecord, VlogStats, DATA_OFFSET,
};

/// One memtable entry, before it becomes a segment cell.
/// F-096: a heat class's first hot segment; each next one doubles, up to `vlog_segment_bytes`.
const FIRST_HOT_BYTES: u64 = 256 << 10;
/// F-236: a debt pass merges at most this many cold runs ...
const DEBT_PASS_RUNS: usize = 16;
/// ... holding at most this many `vlog_segment_bytes` of live data.
const DEBT_PASS_SEGMENTS: u64 = 1;
/// F-236: a value-log walk reads its segment in pieces of this size.
const VLOG_WALK_CHUNK: u64 = 256 << 10;

/// F-236: a sequential reader over one value-log segment (`Engine::walk_next`).
struct VlogWalk {
    id: u64,
    base: u64,
    end: u64,
    pos: u64,
    buf: Vec<u8>,
    buf_at: u64,
    encrypted: bool,
}

/// A value-log segment being moved into the cold tier (§6.3, §6.8).
struct MoveJob {
    id: u64,
    walk: VlogWalk,
    scanned: bool,
    /// Live records as `(u32be(tree) || CKE(key), value, pointer)`.
    survivors: Vec<(Vec<u8>, Vec<u8>, VlogPointer)>,
    next: usize,
    written: Vec<u64>,
}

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
pub struct CompactionJob {
    pub inputs: Vec<SegmentRef>,
    pub target_level: u8,
    pub target_group: u8,
    runs: Vec<RunCursor>,
    reaches_last: bool,
    min_retained: u64,
    range_tombstones: Vec<RangeDelete>,
    last_user: Option<Vec<u8>>,
    newer_visible_seq: Option<u64>,
    /// Whether this key already passed its newest version with
    /// `seq <= min_retained` -- the one every snapshot resolves to.
    floor_seen: bool,
    builder: Option<SegmentBuilder>,
    /// F-147: placed as each one fills; only the ref is kept, not the bytes.
    outputs: Vec<SegmentRef>,
    cap_bytes: u64,
    pub bytes_written: u64,
    /// F-050: BLOB pointers of dropped entries, freed when the job publishes.
    dead_blobs: Vec<Vec<u8>>,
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
    memtable: Vec<BTreeMap<crate::compare::MemKey, MemEntry>>,
    memtable_bytes: usize,
    pub memtable_entry_limit: usize,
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
    /// Whether `compact()` drives `locality_debt` back under its bound when it
    /// finishes. On by default because §6.8 makes collection half of §6.9's
    /// bound rather than optional maintenance; off is the control that shows
    /// what promotion alone buys.
    pub auto_collect: bool,

    /// Open segment extents, cached by `segment_id`.
    ///
    /// Bounded by `12-profiles.md` §1's page cache budget — see
    /// [`Engine::admit`]. It used to be unbounded, which made the budget row a
    /// decoration: at 150 000 documents on `mobile` it held 70 MB against a
    /// stated 4 MiB, and grew linearly with the data touched.
    segments: IdMap<Arc<Segment>>,
    /// Last-use ticks for the eviction order, parallel to `segments`.
    lru_clock: u64,
    /// Decoded tree 6 by level, valid for `manifest_cache_epoch`.
    /// When set, this handle may not write, and it performed no write when it
    /// opened. See [`Engine::open_read_only`].
    read_only: bool,
    /// `13-operations.md` §8: this handle's side of the lock sidecar.
    mp: Option<crate::multiproc::Attached>,
    /// Range deletes currently in the memtable. See `insert_mem`.
    memtable_range_deletes: u64,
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

    /// Value-log segments: open ones by heat class, and every one's stats.
    pub vlog_open: BTreeMap<u8, u64>,
    pub vlog_cold_open: Option<u64>,
    /// F-096: bytes the next fresh hot segment of each heat class asks for.
    next_hot_bytes: BTreeMap<u8, u64>,
    /// F-094: record bytes the next fresh cold segment is sized for; 0 is a full extent.
    next_cold_bytes: u64,
    pub vlog_stats: BTreeMap<u64, VlogStats>,
    vlog_tail: BTreeMap<u64, u64>,
    /// Head byte 39 per value-log segment (04 §6.2), read once. A reader
    /// decides per segment, never from `cipher` (14 §5.2, F-073).
    vlog_enc: HashMap<u64, bool>,
    /// Value-log segments whose tree-7 entry has changed since the last commit.
    /// `10-transactions.md` §2.3 invariant 2 puts the durable `bytes`
    /// watermark in tree 7 precisely so advancing it is an ordinary
    /// transactional write, not a rewrite of a write-once head page.
    vlog_dirty: HashSet<u64>,

    /// §9's wall clock, injectable so a backwards jump can be tested.
    pub now_ms: Option<u64>,

    pub visible_seq: u64,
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
    /// F-194: a compaction finished outside a commit; see [`Self::publish_if_due`].
    publish_due: bool,
    committing: bool,
    pub events: Vec<StoreEvent>,
    pub durability_achieved: Durability,
    pub counters: Counters,
    pub keys: Option<KeyRing>,
    /// The rings decrypts dropped, kept while a snapshot may still read a
    /// retired encrypted value-log segment. Never used to write.
    // ponytail: held until the engine is dropped; release it once no retired
    // segment remains if key lifetime after decrypt matters.
    pub(crate) read_only_keys: Vec<KeyRing>,
    /// `(min seq, min commit_id)` over tree 8, cached; see
    /// [`Engine::refresh_checkpoint_floors`].
    checkpoint_floor: (Option<u64>, Option<u64>),
    /// Tree 1's root and the list it records, as last written or loaded.
    persisted_free: (u64, Vec<FreeExtent>),
    /// `11-conformance.md` §5 — trees whose `params.change_feed` is true.
    pub changefeed_trees: HashSet<u32>,
    job: Option<CompactionJob>,
    /// §6.3 (F-237): sealed hot segments a last-level compaction has passed,
    /// promoted one at a time by `promote_step`.
    promote_due: Vec<u64>,
    /// The promotion in progress, resumed by each `promote_step`.
    promoting: Option<MoveJob>,
    /// F-241: victims of the queued space-target pass, least live last
    /// (popped first), run by `space_step`.
    space_due: Vec<u64>,
    /// F-241: the space-target victim being moved.
    spacing: Option<MoveJob>,
    /// F-241: live bytes the space-target pass in progress has taken.
    space_moved: u64,
    /// F-152: bytes put since the last paced compaction step.
    paced_bytes: u64,
    /// F-152: compaction rate over the write rate, 4 raised to 64 by §6's x².
    pace: f64,
    closed: bool,
    /// `14-security.md` §4.1 — the session's nonce allocation cursor and
    /// the published floor it must not reach. Equal means "publish first".
    nonce_next: u64,
    nonce_limit: u64,
    /// F-226: one compaction output buffer, reused. A fresh ~33 MB Vec per
    /// output, freed after the write, was kept resident by macOS malloc's
    /// large-block cache: soak RSS reached 1.3 GB on a ~200 MB live heap.
    extent_buf: Vec<u8>,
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
            vlog_min: pc.vlog_min,
            blob_threshold: pc.blob_threshold,
            vlog_segment_bytes: pc.vlog_segment_bytes,
            vlog_space_target_pct: pc.vlog_space_target_pct,
            locality_debt_pct: pc.locality_debt_pct,
            l0_trigger: pc.l0_trigger,
            tier_width: pc.tier_width,
            overlap_bound: pc.overlap_bound,
            fanout: pc.fanout,
            level_count: pc.level_count,
            memtable_shards: pc.memtable_shards,
            page_codec: pc.page_codec,
            filter_bits_upper: pc.filter_bits_upper,
            filter_bits_last: pc.filter_bits_last,
            readahead_window: pc.readahead_window,
            segment_target_bytes: pc.segment_target_bytes,
            created_utc_ms: now_millis(),
            modified_utc_ms: now_millis(),
            writer_id: format!("cryptand-rust/{}", env!("CARGO_PKG_VERSION")),
            ..Default::default()
        };
        crate::limits::check_vlog_min(sb.vlog_min, pc.page_size)?;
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
            vlog_stats_tree: CowTree::new(tree_id::VLOG_STATS, 0, 0),
            checkpoints: CowTree::new(tree_id::CHECKPOINTS, 0, 0),
            changefeed: CowTree::new(tree_id::CHANGE_FEED, 0, 0),
            memtable: (0..shards).map(|_| BTreeMap::new()).collect(),
            memtable_bytes: 0,
            memtable_entry_limit: pc.memtable_entries,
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
            auto_collect: true,
            segments: IdMap::default(),
            lru_clock: 0,
            read_only: false,
            mp: None,
            memtable_range_deletes: 0,
            manifest_cache: HashMap::new(),
            manifest_all_cache: None,
            manifest_candidates: None,
            manifest_any_range_deletes: false,
            manifest_cache_epoch: (u64::MAX, u64::MAX),
            key_scratch: Vec::with_capacity(64),
            quarantined: IdMap::default(),
            vlog_open: BTreeMap::new(),
            vlog_cold_open: None,
            next_hot_bytes: BTreeMap::new(),
            next_cold_bytes: 0,
            vlog_stats: BTreeMap::new(),
            vlog_tail: BTreeMap::new(),
            vlog_enc: HashMap::new(),
            vlog_dirty: HashSet::new(),
            now_ms: None,
            visible_seq: 0,
            next_seq: 1,
            live_snapshots: Vec::new(),
            written_at: HashMap::new(),
            live_transactions: 0,
            publish_due: false,
            committing: false,
            events: Vec::new(),
            durability_achieved: Durability::None,
            counters: Counters::default(),
            extent_buf: Vec::new(),
            keys: None,
            read_only_keys: Vec::new(),
            checkpoint_floor: (None, None),
            persisted_free: (0, Vec::new()),
            changefeed_trees: HashSet::new(),
            job: None,
            promote_due: Vec::new(),
            promoting: None,
            space_due: Vec::new(),
            spacing: None,
            space_moved: 0,
            paced_bytes: 0,
            pace: 4.0,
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
        Engine::open_with(path, key, false)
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
        Engine::open_with(path, key, true)
    }

    fn open_with(path: &Path, key: Option<&[u8]>, read_only: bool) -> Result<Engine> {
        let mut sb = read_superblock(path)?;
        // `13-operations.md` §8: a reader pins its superblock in the sidecar
        // before it reads a single page of it.
        let mp = if read_only {
            let (a, pinned) = attach_reader(path, sb)?;
            sb = pinned;
            Some(a)
        } else {
            None
        };
        sb.check_features()?;
        crate::limits::check_vlog_min(sb.vlog_min, sb.page_size())?;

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
        let pc = ProfileConstants::from_superblock(&sb);
        let shards = sb.memtable_shards.max(1) as usize;
        let mut e = Engine {
            scan_examined: 0,
            pager,
            manifest: Manifest::new((sb.manifest_root, sb.root_nonces[3])),
            catalog: Catalog::new((sb.catalog_root, sb.root_nonces[0]), sb.next_tree_id),
            attributes: Attributes::new((sb.attributes_root, sb.root_nonces[2])),
            freelist: CowTree::new(tree_id::FREE_SPACE, sb.freelist_root, sb.root_nonces[1]),
            vlog_stats_tree: CowTree::new(tree_id::VLOG_STATS, sb.vlog_stats_root, sb.root_nonces[4]),
            checkpoints: CowTree::new(tree_id::CHECKPOINTS, sb.checkpoint_root, sb.root_nonces[5]),
            changefeed: CowTree::new(tree_id::CHANGE_FEED, sb.changefeed_root, sb.root_nonces[6]),
            memtable: (0..shards).map(|_| BTreeMap::new()).collect(),
            memtable_bytes: 0,
            memtable_entry_limit: pc.memtable_entries,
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
            auto_collect: true,
            segments: IdMap::default(),
            lru_clock: 0,
            read_only,
            mp,
            memtable_range_deletes: 0,
            manifest_cache: HashMap::new(),
            manifest_all_cache: None,
            manifest_candidates: None,
            manifest_any_range_deletes: false,
            manifest_cache_epoch: (u64::MAX, u64::MAX),
            key_scratch: Vec::with_capacity(64),
            quarantined: IdMap::default(),
            vlog_open: BTreeMap::new(),
            vlog_cold_open: None,
            next_hot_bytes: BTreeMap::new(),
            next_cold_bytes: 0,
            vlog_stats: BTreeMap::new(),
            vlog_tail: BTreeMap::new(),
            vlog_enc: HashMap::new(),
            vlog_dirty: HashSet::new(),
            now_ms: None,
            visible_seq: sb.visible_seq,
            next_seq: sb.next_seq,
            live_snapshots: Vec::new(),
            written_at: HashMap::new(),
            live_transactions: 0,
            publish_due: false,
            committing: false,
            events: Vec::new(),
            durability_achieved: Durability::from_code(sb.durability_achieved),
            counters: Counters::default(),
            extent_buf: Vec::new(),
            keys,
            read_only_keys: Vec::new(),
            checkpoint_floor: (None, None),
            persisted_free: (0, Vec::new()),
            changefeed_trees: HashSet::new(),
            job: None,
            promote_due: Vec::new(),
            promoting: None,
            space_due: Vec::new(),
            spacing: None,
            space_moved: 0,
            paced_bytes: 0,
            pace: 4.0,
            closed: false,
            nonce_next: 0,
            nonce_limit: 0,
            sb,
        };
        e.pager.min_retained_commit = e.sb.min_retained_commit;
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
            if e.sb.cipher != 0 {
                e.publish_nonce_floor()?;
            }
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

    /// F-211: writes the catalog, tree index and attributes edits held in
    /// memory, stamped with this commit (01 §3; F-221: they carried 0).
    /// Runs before anything reads those trees' pages or roots.
    pub(crate) fn flush_reserved(&mut self) -> Result<()> {
        let c = self.sb.commit_id;
        for t in [&mut self.catalog.tree, &mut self.catalog.by_id, &mut self.attributes.tree] {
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

    /// `14-security.md` §4.3 and `10-transactions.md` §4: on open, every
    /// unsealed value-log segment is sealed at its durable watermark and a
    /// fresh segment is opened for new writes. Unencrypted this is harmless
    /// housekeeping; encrypted, re-appending would reuse a nonce.
    pub(crate) fn seal_unsealed_vlog_segments(&mut self) -> Result<()> {
        let ids: Vec<u64> =
            self.vlog_stats.iter().filter(|(_, s)| !s.sealed).map(|(&id, _)| id).collect();
        for id in ids {
            if let Some(s) = self.vlog_stats.get_mut(&id) {
                s.sealed = true;
            }
            self.write_vlog_stats(id)?;
        }
        self.vlog_open.clear();
        self.vlog_cold_open = None;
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
        let durable = (self.sb.next_nonce, self.sb.commit_id, self.nonce_next, self.nonce_limit);
        let crypto = self.pager.crypto.as_ref().map(|c| (c.next, c.limit));
        self.nonce_next = self.sb.next_nonce;
        self.sb.next_nonce = self.sb.next_nonce.saturating_add(crate::security::NONCE_GAP);
        self.nonce_limit = self.sb.next_nonce;
        if let Some(c) = &mut self.pager.crypto {
            c.next = self.nonce_next;
            c.limit = self.nonce_limit;
        }
        // F-074: an empty commit — the last commit's roots and `page_count`,
        // the new floor, the *next* commit_id. With the same commit_id it
        // overwrote the live slot (a torn write fell back to a commit whose
        // freed pages may be reused), and with the pager's `page_count` it
        // published, without referencing them, every page allocated since.
        self.sb.commit_id += 1;
        let published = self.sb.page_count;
        let r = self.write_superblock_at(Durability::Sync, published);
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

    pub fn close(&mut self, flush_memtable: bool) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.events.push(StoreEvent::Closing);
        if flush_memtable {
            self.flush()?;
        }
        self.seal_unsealed_vlog_segments()?;
        self.commit(Durability::Sync)?;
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
        // Borrowed out of `ik`, so the separate copy is gone from here too.
        // `append_value` and `feed` both take it by reference.
        let cke_key = &ik[4..4 + cke_len];
        self.counters.bytes_written_logical += (cke_len + value.len()) as u64;

        let entry = if op_code == op::DELETE {
            MemEntry { value_kind: value_kind::EMPTY, value: Vec::new(), expiry_ms }
        } else if vlog::separate(value.len(), self.sb.vlog_min, self.inline_values(tree)) {
            let p = self.append_value(tree, cke_key, value, Heat::First)?;
            MemEntry { value_kind: value_kind::VLOG, value: p.encode().to_vec(), expiry_ms }
        } else {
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
        // F-153, 10 §6: the memtable is bounded between commits, as Dart's
        // `_write`; flushing only at commit held a whole commit in memory.
        if self.memtable_len() >= self.memtable_entry_limit {
            self.flush()?;
        }
        // F-152, 10 §6.1: compaction paced at 4x the write rate, "raised while
        // a bound is in overshoot" to 64x at the hard bound, one bounded step
        // (12 §4) at a time. One step per commit let a bulk load run L0 past
        // its hard bound. A compaction error is not this put's error, as in
        // `Database::commit`.
        self.paced_bytes += (cke_len + value.len()) as u64;
        if self.paced_bytes as f64 * self.pace >= self.profile.compaction_step_bytes as f64 {
            self.paced_bytes = 0;
            let _ = self.maybe_compact(None);
            let x2 = crate::txn::bounds_of(self)
                .map(|b| crate::txn::Backpressure::compute(&b).delay_ms / crate::txn::MAX_DELAY_MS)
                .unwrap_or(0.0);
            self.pace = 4.0 + 60.0 * x2;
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

    fn insert_mem(&mut self, ik: Vec<u8>, e: MemEntry) {
        self.memtable_bytes += ik.len() + e.value.len() + 16;
        let parsed = parse_internal_key(&ik).ok();
        let seq = parsed.as_ref().map(|p| p.seq).unwrap_or(0);
        // Every memtable write funnels through here, so counting range deletes
        // at this one point is exhaustive. `range_deletes_for` runs on **every
        // point read** and its memtable half is a full iteration of every
        // shard; the count lets that half be skipped when there is nothing to
        // find, which is the overwhelmingly common case.
        if parsed.as_ref().map(|p| p.op) == Some(op::RANGE_DELETE) {
            self.memtable_range_deletes += 1;
        }
        if self.live_transactions > 0 {
            self.written_at.insert(user_part(&ik).to_vec(), seq);
        }
        let s = self.shard_of(user_part(&ik));
        self.memtable[s].insert(crate::compare::MemKey(ik), e);
    }

    fn memtable_len(&self) -> usize {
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
        t.commit_id = self.sb.commit_id;
        let r = t.put(&mut self.pager, &key, &v);
        self.changefeed = t;
        self.sb.set_feature(feature::CHANGEFEED, false);
        r
    }

    // ---------------------------------------------------------------
    // §6 — the value log
    // ---------------------------------------------------------------

    fn open_vlog_segment(&mut self, tier: Tier, heat: Heat, need: u64) -> Result<u64> {
        let page_size = self.pager.page_size as u64;
        let full = self.sb.vlog_segment_bytes as u64;
        let mut want = full;
        if tier == Tier::Hot {
            // F-096: a full extent per new hot segment made every encrypt,
            // decrypt and compaction of a small database cost 64 MiB per heat
            // class. Grow geometrically instead, from 256 KiB, starting over
            // at open. `capacity` is per segment (04 §6.2).
            let next = *self.next_hot_bytes.get(&(heat as u8)).unwrap_or(&FIRST_HOT_BYTES);
            want = want.min(next.max(DATA_OFFSET as u64 + need));
            self.next_hot_bytes.insert(heat as u8, full.min(2 * next));
        } else if self.next_cold_bytes > 0 {
            // F-094: sized for what the promotion or merge will move; too
            // small just rolls over into a full one.
            want = want.min(DATA_OFFSET as u64 + self.next_cold_bytes.max(need));
            // A rollover doubles (F-150); a merge sizes exactly and never rolls.
            self.next_cold_bytes = full.min(2 * want);
        }
        let pages = (want + DATA_OFFSET as u64).div_ceil(page_size).max(2) as u32;
        let start = self.pager.alloc_extent(pages)?;
        let id = self.sb.next_vlog_segment_id;
        self.sb.next_vlog_segment_id += 1;
        let capacity = pages as u64 * page_size - DATA_OFFSET as u64;
        // The write mode, which `decrypt()` turns off while `cipher` stays 1.
        let sealed = self.sb.cipher != 0 && !self.pager.write_clear;
        let nonce_base = if sealed { self.allocate_nonce()? } else { 0 };
        let head = VlogHead {
            segment_id: id,
            created_seq: self.next_seq,
            capacity,
            data_offset: DATA_OFFSET,
            tier,
            heat,
            codec: codec::NONE,
            encrypted: sealed,
            nonce_base,
        };
        self.vlog_enc.insert(id, head.encrypted);
        let page = head.encode(self.pager.page_size, pages);
        // §5.1: a value-log segment's head page stays in the clear — its
        // records are appended into its tail and encrypted one by one (§5.3).
        self.pager.write_page_clear(start, &page)?;
        self.vlog_stats.insert(
            id,
            VlogStats {
                segment_id: id,
                bytes: 0,
                records: 0,
                sealed: false,
                clustered: tier == Tier::Cold,
                min_key: None,
                max_key: None,
                start_page: start,
                pages,
                live_bytes: 0,
                live_records: 0,
                tier: tier as u8,
                heat: heat as u8,
                created_seq: self.next_seq,
                last_gc_seq: 0,
            },
        );
        self.vlog_tail.insert(id, 0);
        match tier {
            Tier::Hot => {
                self.vlog_open.insert(heat as u8, id);
            }
            Tier::Cold => self.vlog_cold_open = Some(id),
        }
        Ok(id)
    }

    /// §6.2's reserve-then-write append. The number of open segments is
    /// bounded by the number of **heat classes**, not by the number of
    /// writers, so write-path memory is O(1) in concurrency.
    pub fn append_value(&mut self, tree: u32, cke_key: &[u8], value: &[u8], heat: Heat) -> Result<VlogPointer> {
        self.append_into(Tier::Hot, heat, tree, cke_key, value)
    }

    /// §6.3 — promotion writes into the COLD tier, in key order, so the cold
    /// log is key-clustered by construction.
    pub fn append_cold(&mut self, tree: u32, cke_key: &[u8], value: &[u8]) -> Result<VlogPointer> {
        self.append_into(Tier::Cold, Heat::First, tree, cke_key, value)
    }

    fn append_into(&mut self, tier: Tier, heat: Heat, tree: u32, cke_key: &[u8], value: &[u8]) -> Result<VlogPointer> {
        // The segment is settled before the record is sealed: an encrypted
        // record's tag binds (segment, offset), and sealing first then rolling
        // over wrote it into the next segment under the old binding -- every
        // record that crossed a segment boundary was unreadable (M2.3, mobile's
        // 4 MiB segments). A record's length does not depend on where it lands.
        let mut seg = self.current_vlog(tier, heat)?;
        let record = loop {
            let record = if self.vlog_encrypted(seg)? {
                let counter = self.allocate_nonce()?;
                let offset = *self.vlog_tail.get(&seg).unwrap();
                let ring = self.keys.as_ref().unwrap();
                let ct = ring.encrypt_vlog(seg, DATA_OFFSET as u64 + offset, tree, counter, cke_key, value)?;
                vlog::encode_record_encrypted(tree, counter, &ct)
            } else {
                encode_record(tree, cke_key, value)
            };
            let s = &self.vlog_stats[&seg];
            let room = s.pages as u64 * self.pager.page_size as u64 - DATA_OFFSET as u64;
            if s.bytes + record.len() as u64 <= room {
                break record;
            }
            self.seal_vlog(seg)?;
            seg = self.open_vlog_segment(tier, heat, record.len() as u64)?;
        };
        let stats = self.vlog_stats.get(&seg).unwrap();
        let start_page = stats.start_page;
        let offset = *self.vlog_tail.get(&seg).unwrap();
        let at = start_page * self.pager.page_size as u64 + DATA_OFFSET as u64 + offset;
        self.pager.write_at(at, &record)?;
        self.vlog_tail.insert(seg, offset + record.len() as u64);
        {
            let s = self.vlog_stats.get_mut(&seg).unwrap();
            // The watermark advances only over a contiguous prefix of
            // completed reservations (§6.2, `10-transactions.md` §2.3); this
            // writer completes each reservation before returning, so the
            // prefix is the tail.
            s.bytes = offset + record.len() as u64;
            s.records += 1;
            s.live_bytes += record.len() as u64;
            s.live_records += 1;
            if s.min_key.is_none() || s.min_key.as_deref() > Some(cke_key) {
                s.min_key = Some(cke_key.to_vec());
            }
            // §6.3: the implementation MUST set `clustered` only when the
            // ordering actually holds. A cold segment is written in key order
            // by promotion and by a sorted bulk write, so it starts clustered
            // and an out-of-order append clears the flag.
            if s.tier == Tier::Cold as u8 && s.max_key.as_deref() > Some(cke_key) {
                s.clustered = false;
            }
            if s.max_key.as_deref() < Some(cke_key) {
                s.max_key = Some(cke_key.to_vec());
            }
        }
        self.vlog_dirty.insert(seg);
        self.counters.write_amp_value += record.len() as u64;
        Ok(VlogPointer {
            segment_id: seg,
            offset: DATA_OFFSET + offset as u32,
            len: record.len() as u32,
        })
    }

    fn current_vlog(&mut self, tier: Tier, heat: Heat) -> Result<u64> {
        let existing = match tier {
            Tier::Hot => self.vlog_open.get(&(heat as u8)).copied(),
            Tier::Cold => self.vlog_cold_open,
        };
        match existing {
            Some(id) => Ok(id),
            None => self.open_vlog_segment(tier, heat, 0),
        }
    }

    pub fn seal_vlog(&mut self, id: u64) -> Result<()> {
        if let Some(s) = self.vlog_stats.get_mut(&id) {
            s.sealed = true;
        }
        self.write_vlog_stats(id)?;
        if self.vlog_cold_open == Some(id) {
            self.vlog_cold_open = None;
        }
        self.vlog_open.retain(|_, v| *v != id);
        Ok(())
    }

    pub fn mark_clustered(&mut self, id: u64, clustered: bool) -> Result<()> {
        if let Some(s) = self.vlog_stats.get_mut(&id) {
            s.clustered = clustered;
        }
        self.write_vlog_stats(id)
    }

    fn write_vlog_stats(&mut self, id: u64) -> Result<()> {
        let Some(s) = self.vlog_stats.get(&id).cloned() else { return Ok(()) };
        let key = cke::encode(&Value::Int { w: NumType::U64, neg: false, mag: id as u128 })?;
        let mut t = std::mem::replace(&mut self.vlog_stats_tree, CowTree::new(tree_id::VLOG_STATS, 0, 0));
        t.commit_id = self.sb.commit_id;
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
        self.read_vlog_uncounted(p)
    }

    /// The same read without the metric, for the coalescing path that counts
    /// I/Os rather than dereferences.
    pub fn read_vlog_uncounted(&mut self, p: &VlogPointer) -> Result<Vec<u8>> {
        let Some(stats) = self.vlog_stats.get(&p.segment_id).cloned() else {
            return corrupt(format!("VLOG pointer names unknown segment {}", p.segment_id));
        };
        vlog::check_pointer_in_bounds(p, &stats, DATA_OFFSET)?;
        let at = stats.start_page * self.pager.page_size as u64 + p.offset as u64;
        let raw = self.pager.read_at(at, p.len as usize)?;
        let encrypted = self.vlog_encrypted(p.segment_id)?;
        let rec = vlog::decode_record(&raw, encrypted)?;
        if encrypted {
            let open = |ring: &KeyRing| {
                ring.decrypt_vlog(p.segment_id, p.offset as u64, rec.tree_id, rec.nonce.unwrap_or(0), &raw)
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
            Ok(r?.1)
        } else {
            Ok(rec.value)
        }
    }

    pub fn read_vlog_record(&mut self, p: &VlogPointer) -> Result<VlogRecord> {
        let Some(stats) = self.vlog_stats.get(&p.segment_id).cloned() else {
            return corrupt(format!("VLOG pointer names unknown segment {}", p.segment_id));
        };
        let at = stats.start_page * self.pager.page_size as u64 + p.offset as u64;
        let raw = self.pager.read_at(at, p.len as usize)?;
        let encrypted = self.vlog_encrypted(p.segment_id)?;
        vlog::decode_record(&raw, encrypted)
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
        let mut e = vlog::VlogHead::parse(&self.pager.read_page_clear(start)?)?.encrypted;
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
                        e = vlog::decode_record(&raw, false).is_err();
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
        self.arm()?;
        if self.memtable_len() == 0 {
            self.visible_seq = self.next_seq.saturating_sub(1);
            return Ok(());
        }
        let mut all: Vec<(Vec<u8>, MemEntry)> = Vec::with_capacity(self.memtable_len());
        for shard in &mut self.memtable {
            all.extend(std::mem::take(shard).into_iter().map(|(k, v)| (k.0, v)));
        }
        all.sort_by(|a, b| crate::compare::cmp_bytes(&a.0, &b.0));
        self.memtable_bytes = 0;
        self.memtable_range_deletes = 0;

        let mut b = self.flush_builder()?;
        // F-193, §5 at flush: a version with a newer one of its key here and a
        // seq above `visible_seq` is unreadable (every snapshot and checkpoint
        // took its seq from `visible_seq`), so it is not written. RANGE_DELETE
        // is never dropped nor counts as newer (F-033).
        let mut last_user: Option<Vec<u8>> = None;
        let mut newer = false;
        for (ik, e) in all {
            let k = crate::segment::parse_internal_key(&ik)?;
            let (seq, op) = (k.seq, k.op);
            let user = crate::segment::user_part(&ik);
            if last_user.as_deref() != Some(user) {
                last_user = Some(user.to_vec());
                newer = false;
            }
            if op != op::RANGE_DELETE {
                if newer && seq > self.visible_seq {
                    if e.value_kind == value_kind::VLOG {
                        if let Ok(p) = VlogPointer::parse(&e.value) {
                            self.release_vlog(&p);
                        }
                    }
                    continue;
                }
                newer = true;
            }
            // F-207: more trees than one head page can list go to another segment.
            if b.tree_span_full(&ik) {
                let full = std::mem::replace(&mut b, self.flush_builder()?);
                self.publish_flushed(full)?;
            }
            b.add(SegEntry { internal_key: ik, value_kind: e.value_kind, value: e.value, expiry_ms: e.expiry_ms })?;
        }
        self.publish_flushed(b)?;
        self.visible_seq = self.next_seq.saturating_sub(1);
        Ok(())
    }

    fn flush_builder(&mut self) -> Result<SegmentBuilder> {
        let mut b = SegmentBuilder::with_reserve(
            self.pager.page_size,
            self.pager.tag_reserve(),
            self.sb.next_segment_id,
            0,
            0,
            self.filter_bits_at(0),
        )?;
        b.commit_id = self.sb.commit_id;
        self.sb.next_segment_id += 1;
        Ok(b)
    }

    fn publish_flushed(&mut self, b: SegmentBuilder) -> Result<()> {
        let (entries, segment_id) = (b.entry_count(), b.segment_id);
        self.publish_segment(b, 0, 0)?;
        self.events.push(StoreEvent::Flushed { segment_id, entries });
        Ok(())
    }

    fn publish_segment(&mut self, b: SegmentBuilder, level: u8, group: u8) -> Result<SegmentRef> {
        let extent = b.build()?;
        let pages = (extent.len() / self.pager.page_size) as u32;
        let start = self.pager.alloc_extent(pages)?;
        self.pager.write_extent(start, &extent)?;
        let nonce = self.pager.written_nonce;
        self.counters.write_amp_key_index += extent.len() as u64;
        let seg = Segment::open(extent, self.pager.page_size)?;
        let r = SegmentRef::of(&seg, level, group, start, nonce);
        self.admit(r.segment_id, Arc::new(seg));
        let mut m = std::mem::replace(&mut self.manifest, Manifest::new((0, 0)));
        m.tree.commit_id = self.sb.commit_id;
        let res = m.add(&mut self.pager, &r);
        self.manifest = m;
        res?;
        Ok(r)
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
    /// through the pager before it is cached** — `publish_segment` and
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
    fn evict_over_budget(&mut self, id: u64) {
        let budget = self.profile.page_cache_bytes;
        while self.segments.len() > 1 && self.page_cache_resident_bytes() > budget {
            let victim = self
                .segments
                .iter()
                .filter(|(k, _)| **k != id)
                .min_by_key(|(_, s)| s.last_used.load(std::sync::atomic::Ordering::Relaxed))
                .map(|(k, _)| *k);
            let Some(v) = victim else { break };
            self.segments.remove(&v);
            self.counters.page_cache_evictions += 1;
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
        let s = Arc::new(self.segment_uncached(r)?);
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
    fn manifest_stamp(&self) -> (u64, u64) {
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
    fn all_refs_shared(&mut self) -> Result<Arc<Vec<SegmentRef>>> {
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
    fn candidate_order(&mut self) -> Result<Arc<Vec<SegmentRef>>> {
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
            let seg = self.segment(r)?;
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
    /// every read of a document below `vlog_min`.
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

    fn memtable_lookup(&self, prefix: &[u8], ceiling: Option<u64>) -> Option<SegRecord> {
        // One shard, not all of them — see `shard_of`. The range is taken over
        // the borrowed prefix: `Vec<u8>: Borrow<[u8]>`, so no bound is built at
        // all, where this used to allocate one per point read.
        //
        // The winner is tracked as a **borrow** and copied out once. Cloning
        // the internal key and the value on every candidate charged a document
        // copy per superseded version, which is what a read of a
        // recently-updated key hits.
        let mut best: Option<(&crate::compare::MemKey, &MemEntry, u64)> = None;
        let shard = &self.memtable[self.shard_of(prefix)];
        let bounds = (
            std::ops::Bound::Included(crate::compare::MemSlice::new(prefix)),
            std::ops::Bound::Unbounded,
        );
        for (ik, e) in shard.range::<crate::compare::MemSlice, _>(bounds) {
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
            if best.map_or(true, |(_, _, b)| seq > b) {
                best = Some((ik, e, seq));
            }
        }
        best.map(|(ik, e, _)| SegRecord {
            internal_key: ik.0.clone(),
            value_kind: e.value_kind,
            value: e.value.clone(),
            expiry_ms: e.expiry_ms,
        })
    }

    /// Every range delete over `tree`, hoisted once per scan rather than per
    /// row — a per-row lookup makes a scan O(rows x segments).
    pub fn range_deletes_for(&mut self, tree: u32) -> Result<Vec<RangeDelete>> {
        let mut out = Vec::new();
        // Skipped, not sampled: the counter is maintained at the single point
        // every memtable write passes through, so zero means there is provably
        // nothing here to find.
        if self.memtable_range_deletes > 0 {
            for shard in &self.memtable {
                for (ik, e) in shard.iter() {
                    let p = parse_internal_key(ik)?;
                    if p.op != op::RANGE_DELETE || p.tree_id != tree {
                        continue;
                    }
                    out.push(RangeDelete {
                        tree_id: tree,
                        start: user_part(ik).to_vec(),
                        end: crate::segment::decode_range_delete_payload(tree, &e.value)?,
                        seq: p.seq,
                    });
                }
            }
        }
        let refs = self.all_refs_shared()?;
        for r in refs.iter() {
            if !r.has_range_deletes {
                continue;
            }
            let seg = self.segment(r)?;
            for rd in seg.range_deletes()? {
                if rd.tree_id == tree {
                    out.push(rd);
                }
            }
        }
        Ok(out)
    }

    fn range_delete_seq(&mut self, tree: u32, prefix: &[u8], ceiling: Option<u64>) -> Result<u64> {
        // Provably nothing to find: the memtable counter is maintained at the
        // one point every memtable write passes through, and
        // `manifest_any_range_deletes` is computed from the manifest entries on
        // the epoch this read is already using. Without this, every point read
        // on a database that has never seen a range delete walked the whole
        // manifest and allocated a vector to report that fact.
        if self.memtable_range_deletes == 0 {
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
        for rd in self.range_deletes_for(tree)? {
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
        // The memtable is bounded (`memtable_entry_limit`), so its part of the
        // range is copied once: the cursor then sees one point in time.
        for shard in &self.memtable {
            let bounds = (
                std::ops::Bound::Included(crate::compare::MemSlice::new(&start)),
                std::ops::Bound::Unbounded,
            );
            let mut buf = std::collections::VecDeque::new();
            for (ik, e) in shard.range::<crate::compare::MemSlice, _>(bounds) {
                let uk = &ik[..ik.len().saturating_sub(9)];
                if !ScanCursor::in_tree(tree, upper_uk.as_deref(), uk) {
                    break;
                }
                buf.push_back(SegRecord {
                    internal_key: ik.0.clone(),
                    value_kind: e.value_kind,
                    value: e.value.clone(),
                    expiry_ms: e.expiry_ms,
                });
            }
            sources.push(ScanSource { seg: None, batches: 0, buf, resume: Vec::new(), done: true });
        }
        for r in refs.iter() {
            if self.quarantined.contains_key(&r.segment_id) {
                continue;
            }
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
        Ok(ScanCursor {
            tree,
            upper_uk,
            ceiling: at.map(|s| s.seq).unwrap_or(u64::MAX),
            rds: self.range_deletes_for(tree)?,
            values,
            window: self.sb.readahead_window.max(1) as usize,
            sources,
            last_uk: None,
            ready: Default::default(),
        })
    }

    /// §8.1 — sort the window by `(vlog_segment_id, offset)` and **coalesce
    /// reads of records that fall in the same page**. The coalescing is what
    /// `value_reads_per_scanned_row` measures: over a `clustered` cold segment
    /// the scattered reads become strictly sequential, and the metric falls
    /// from ~1 per row to ~1 per page of rows.
    fn drain_readahead(
        &mut self,
        pending: &mut Vec<(usize, VlogPointer)>,
        rows: &mut [(Vec<u8>, Option<Vec<u8>>)],
    ) -> Result<()> {
        pending.sort_by_key(|(_, p)| (p.segment_id, p.offset));
        let page_size = self.pager.page_size as u64;
        let mut last: Option<(u64, u64)> = None; // (segment, page index in extent)
        for (i, p) in pending.drain(..) {
            let page = p.offset as u64 / page_size;
            let same_page = last == Some((p.segment_id, page));
            let v = self.read_vlog_uncounted(&p)?;
            if !same_page {
                self.counters.value_reads += 1;
                self.pager.page_reads += 1;
                last = Some((p.segment_id, page));
            }
            rows[i].1 = Some(v);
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
                            hi = rd.end;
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
            let small = self.profile.segment_target_bytes as u64 / 4;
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
            for r in self.healthy_refs_at(target)? {
                if r.group == group
                    && !have.contains(&r.segment_id)
                    && user_part(&r.max_key) >= &lo[..]
                    && user_part(&r.min_key) <= &hi[..]
                {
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
                range_tombstones.extend(self.segment(r)?.range_deletes()?.into_iter().filter(|rd| rd.seq <= min_retained));
            }
        }

        // §3.1 (F-161): outputs are capped in bytes, so a builder holds at
        // most one target's worth whatever the level or database size.
        let cap_bytes = self.profile.segment_target_bytes as u64;
        let runs = RunCursor::of(&inputs);
        Ok(Some(CompactionJob {
            inputs,
            target_level: target,
            target_group: group,
            runs,
            reaches_last,
            min_retained,
            range_tombstones,
            last_user: None,
            newer_visible_seq: None,
            floor_seen: false,
            builder: None,
            outputs: Vec::new(),
            cap_bytes,
            bytes_written: 0,
            dead_blobs: Vec::new(),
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
        let uk = user_part(&rec.internal_key).to_vec();
        let same_key = job.last_user.as_deref() == Some(uk.as_slice());
        if !same_key {
            job.last_user = Some(uk.clone());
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
        if seq <= min_retained {
            job.floor_seen = true;
        }
        if job.newer_visible_seq.is_none() {
            job.newer_visible_seq = Some(seq);
        }
        let drop_it = drop_it
            || (rec.op() != op::RANGE_DELETE
                && job.range_tombstones.iter().any(|rd| rd.seq > seq && rd.covers(&uk)));
        if drop_it {
            // §6.7 — `live_bytes` is decremented when a compaction observes
            // a record superseded or deleted. Without this the hot tier's
            // liveness never falls, so `locality_debt` reads ~100 % on a
            // database whose values have all been promoted or superseded,
            // and collection never fires.
            self.release_if_vlog(&rec);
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
                if x <= self.now() && seq <= min_retained {
                    self.release_if_vlog(&rec);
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
                self.release_if_vlog(&rec);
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
        Ok(used.first().copied().unwrap_or(0))
    }

    /// §5.2 — one step, bounded by `compaction_step_bytes`. A step boundary is
    /// any point between two output leaf pages; the partially built output is
    /// just a prefix, so abandoning it costs the work done and nothing else.
    pub fn step_compaction(&mut self, job: &mut CompactionJob, budget_bytes: Option<u64>) -> Result<bool> {
        self.arm()?;
        let budget = budget_bytes.unwrap_or(self.profile.compaction_step_bytes as u64);
        let mut spent = 0u64;
        while let Some(rec) = self.next_merged(job)? {
            let Some(e) = self.compaction_keep(job, rec)? else { continue };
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
                // F-173: per output segment (byte-capped, well under the
                // headroom); an unbounded step writes the whole merge.
                self.arm()?;
                let mut b = SegmentBuilder::with_reserve(
                    self.pager.page_size,
                    self.pager.tag_reserve(),
                    self.sb.next_segment_id,
                    job.target_level,
                    job.target_group,
                    self.filter_bits_at(job.target_level),
                )?;
                b.commit_id = self.sb.commit_id;
                self.sb.next_segment_id += 1;
                job.builder = Some(b);
            }
            let bytes = e.internal_key.len() + e.value.len() + 16;
            job.builder.as_mut().unwrap().add(e)?;
            spent += bytes as u64;
            job.bytes_written += bytes as u64;
            if spent >= budget {
                return Ok(true);
            }
        }
        self.rotate_output(job)?;
        Ok(false)
    }

    fn rotate_output(&mut self, job: &mut CompactionJob) -> Result<()> {
        let Some(b) = job.builder.take() else { return Ok(()) };
        if b.entry_count() == 0 {
            return Ok(());
        }
        let mut extent = std::mem::take(&mut self.extent_buf);
        let r = self.write_output(job, b, &mut extent);
        self.extent_buf = extent;
        r
    }

    fn write_output(&mut self, job: &mut CompactionJob, b: SegmentBuilder, extent: &mut Vec<u8>) -> Result<()> {
        b.build_into(extent)?;
        let pages = (extent.len() / self.pager.page_size) as u32;
        let start = self.pager.alloc_extent(pages)?;
        if let Err(e) = self.pager.write_extent(start, extent) {
            self.pager.free_extent(start, pages, 0); // ENOSPC (M2.3): owned by nothing
            return Err(e);
        }
        self.counters.write_amp_key_index += extent.len() as u64;
        match Segment::open_bytes(extent, self.pager.page_size) {
            Ok(seg) => job.outputs.push(SegmentRef::of(
                &seg,
                job.target_level,
                job.target_group,
                start,
                self.pager.written_nonce,
            )),
            Err(e) => {
                self.pager.free_extent(start, pages, 0);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Gives back a failed job's outputs: never published, so no reader holds
    /// them, and dropped with the job they leaked (M2.3).
    fn abandon_compaction(&mut self, job: CompactionJob) {
        for r in &job.outputs {
            self.pager.free_extent(r.start_page, r.pages, 0);
        }
    }

    /// `10-transactions.md` §5 — publishing the manifest edit is the only
    /// place concurrent compactions serialize, and it is microseconds.
    pub fn finish_compaction(&mut self, mut job: CompactionJob) -> Result<()> {
        self.arm()?;
        if !self.committing {
            self.publish_due = true;
        }
        if let Err(e) = self.rotate_output(&mut job) {
            self.abandon_compaction(job);
            return Err(e);
        }
        let mut m = std::mem::replace(&mut self.manifest, Manifest::new((0, 0)));
        m.tree.commit_id = self.sb.commit_id;
        // M2.3: an edit below can fail (ENOSPC writing a tree page) with the
        // inputs already removed; the manifest then named neither inputs nor
        // outputs and the next commit published the loss. Copy-on-write leaves
        // the old root intact, so a failure restores it.
        let (root, freed) = ((m.tree.root, m.tree.root_nonce), m.tree.freed.len());
        self.pager.alloc_log = Some(Vec::new());
        let mut err = None;
        // Inputs are removed **before** outputs are added: a compaction whose
        // output shares a `min_internal_key` with one of its own inputs — which
        // is the normal case for a last-level merge — would otherwise collide
        // with itself in the manifest key space.
        for r in &job.inputs {
            if let Err(e) = m.remove(&mut self.pager, r) {
                err = Some(e);
                break;
            }
        }
        let outputs = std::mem::take(&mut job.outputs);
        if err.is_none() {
            for r in &outputs {
                if let Err(e) = m.add(&mut self.pager, r) {
                    err = Some(e);
                    break;
                }
            }
        }
        let taken = self.pager.alloc_log.take().unwrap_or_default();
        if let Some(e) = err {
            // Path copies the failed edits wrote: never published.
            for (start, pages) in taken {
                self.pager.free_extent(start, pages, 0);
            }
            let mut back = Manifest::new(root);
            back.tree.commit_id = m.tree.commit_id;
            m.tree.freed.truncate(freed);
            back.tree.freed = std::mem::take(&mut m.tree.freed);
            self.manifest = back;
            // Never published, so no reader holds them.
            for r in &outputs {
                self.pager.free_extent(r.start_page, r.pages, 0);
            }
            return Err(e);
        }
        self.manifest = m;
        // Input segments removed from the manifest are added to the free tree
        // at the publishing commit_id (`01-container.md` §6).
        for r in &job.inputs {
            self.pager.free_extent(r.start_page, r.pages, self.sb.commit_id);
            self.segments.remove(&r.segment_id);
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

    /// Runs the whole cascade. `12-profiles.md` §4 exempts an explicitly
    /// requested bulk operation from the foreground stall budget, and this is
    /// one; `step_compaction` is the bounded path.
    pub fn drain_compaction(&mut self) -> Result<()> {
        for _ in 0..64 {
            let Some(mut job) = self.pick_compaction()? else { break };
            while self.step_compaction(&mut job, Some(u64::MAX))? {}
            self.finish_compaction(job)?;
        }
        Ok(())
    }

    /// Whether a paced compaction job has placed outputs the manifest does
    /// not name yet.
    pub fn unpublished_outputs(&self) -> bool {
        self.job.as_ref().is_some_and(|j| !j.outputs.is_empty())
    }

    /// One bounded unit of compaction work, for the foreground path.
    pub fn maybe_compact(&mut self, budget_bytes: Option<u64>) -> Result<()> {
        if self.job.is_none() {
            self.job = self.pick_compaction()?;
        }
        if let Some(mut job) = self.job.take() {
            if self.step_compaction(&mut job, budget_bytes)? {
                self.job = Some(job);
            } else {
                let reached_last = job.reaches_last;
                self.finish_compaction(job)?;
                if reached_last {
                    self.queue_hot_promotion();
                }
                if self.auto_collect {
                    self.queue_space_pass();
                }
            }
        }
        self.promote_step()?;
        // F-241: the space pass steps at the same pace as promotion.
        self.space_step(self.profile.compaction_step_bytes as u64)
    }

    /// §5's full compaction to the last level.
    ///
    /// It ends by **publishing**: `01-container.md` §1 says a compaction
    /// publishes with "one small copy-on-write path plus one superblock", and
    /// `10-transactions.md` §5 frees the inputs "at the publishing
    /// `commit_id`". Without that commit the inputs stay named by the live
    /// superblock, so nothing written before the caller's next commit can
    /// reuse them. The cross-language CRUD matrix measured it: the update
    /// phase's flush after a full compaction appended 425 pages next to 1 679
    /// free ones, and the file ended at 3 789 pages where 3 364 held the same
    /// data. The Java engine already publishes each compaction it runs.
    pub fn compact(&mut self) -> Result<()> {
        self.flush()?;
        let mut compacted = false;
        loop {
            // F-233: a compaction into the last level can open a new one.
            let last = self.policy.last_level();
            let mut all: Vec<SegmentRef> = Vec::new();
            for level in 0..=last {
                all.extend(self.healthy_refs_at(level)?);
            }
            let above: Vec<SegmentRef> = all.iter().filter(|r| r.level < last).cloned().collect();
            if above.is_empty() {
                break;
            }
            let Some(mut job) = self.begin_compaction(all, last)? else { break };
            loop {
                match self.step_compaction(&mut job, Some(u64::MAX)) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        self.abandon_compaction(job);
                        return Err(e);
                    }
                }
            }
            self.finish_compaction(job)?;
            compacted = true;
        }
        // §6.3: the explicit full compaction promotes the write path's tail
        // too, as the merge used to.
        if compacted {
            for id in self.vlog_open.values().copied().collect::<Vec<_>>() {
                self.seal_vlog(id)?;
            }
            self.queue_hot_promotion();
        }
        // F-241: a space pass in progress holds promotion off; finish it.
        self.space_step(u64::MAX)?;
        while !self.promote_due.is_empty() || self.promoting.is_some() {
            self.promote_step()?;
        }
        if self.auto_collect {
            self.collect_while_over_debt(4)?;
            self.collect_over_space_target()?;
        }
        if compacted {
            // At the durability the caller last asked for: a compaction adds
            // no data, so it has no business promising more or less than that.
            self.commit(self.durability_achieved)?;
        }
        Ok(())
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
        if let Some(mut job) = self.job.take() {
            // Its outputs are written but not yet named by the manifest, so
            // nothing below would know to keep them.
            while self.step_compaction(&mut job, Some(u64::MAX))? {}
            self.finish_compaction(job)?;
        }
        let before = self.pager.page_count;
        // What was freed since the last commit is reusable from the next. Every
        // commit but the one the truncate follows is at the durability the
        // caller last asked for, as in `compact()`.
        self.commit(self.durability_achieved)?;
        self.pager.low_first = true;
        let moved = self.relocate_all();
        self.pager.low_first = false;
        moved?;
        self.cut_tail()?;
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
            self.commit(self.durability_achieved)?;
            hop = false;
        }
        self.relocate_trees()
    }

    pub(crate) fn relocate_trees(&mut self) -> Result<()> {
        self.arm()?;
        self.flush_reserved()?;
        let commit_id = self.sb.commit_id;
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
        self.commit(self.durability_achieved).map(|_| ())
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
                    m.tree.commit_id = self.sb.commit_id;
                    let moved = SegmentRef { start_page: to, nonce: self.pager.written_nonce, ..r.clone() };
                    let res = m.remove(&mut self.pager, &r).and_then(|_| m.add(&mut self.pager, &moved));
                    self.manifest = m;
                    res?;
                    // F-156: a cached segment reads its pages lazily (F-151)
                    // from where it stood, which is freed below and reused.
                    self.segments.remove(&r.segment_id);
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

    fn release_if_vlog(&mut self, rec: &SegRecord) {
        if rec.value_kind == value_kind::VLOG {
            if let Ok(p) = VlogPointer::parse(&rec.value) {
                self.release_vlog(&p);
            }
        }
    }

    fn release_vlog(&mut self, p: &VlogPointer) {
        if let Some(s) = self.vlog_stats.get_mut(&p.segment_id) {
            s.live_bytes = s.live_bytes.saturating_sub(p.len as u64);
            s.live_records = s.live_records.saturating_sub(1);
            self.vlog_dirty.insert(p.segment_id);
        }
    }

    pub fn locality_debt(&self) -> f64 {
        let stats: Vec<VlogStats> = self.vlog_stats.values().cloned().collect();
        vlog::locality_debt(&stats, self.sb.vlog_segment_bytes as u64)
    }

    /// §6.8 — a collection MUST be triggered by `locality_debt` as well as by
    /// `vlog_space_target_pct`. A space-only trigger left an aged scan at
    /// 1.58x where a debt trigger held it at 1.00x.
    ///
    /// F-236: one pass merges the least-live cold runs, at most
    /// `DEBT_PASS_RUNS` of them and `DEBT_PASS_SEGMENTS` segments of live
    /// bytes, as a streaming k-way merge: each run is read sequentially and
    /// every pointer is rewritten as its record moves, so memory is one read
    /// chunk per run. Merging every cold run at once held each survivor in
    /// memory and stalled the writer for a pass over the whole cold tier.
    /// §6.9 asks for the bound when the database is not under write pressure;
    /// `collect_while_over_debt` and `cluster()` repeat passes until it holds.
    pub fn collect(&mut self) -> Result<()> {
        self.arm()?;
        let cold: Vec<VlogStats> = self
            .vlog_stats
            .values()
            .filter(|s| s.live_bytes > 0 && s.tier == Tier::Cold as u8 && !s.retired())
            .cloned()
            .collect();
        if cold.len() < 2 {
            return Ok(());
        }
        // A cold run that is not key-ordered cannot take part in a merge; one
        // sealed segment at a time, sorted, it becomes one (§6.8's last MUST).
        let unsorted: Vec<u64> = cold.iter().filter(|s| !s.clustered && s.sealed).map(|s| s.segment_id).collect();
        if !unsorted.is_empty() {
            for id in unsorted {
                self.collect_segment(id)?;
            }
            return Ok(());
        }
        let mut runs: Vec<&VlogStats> = cold.iter().filter(|s| s.sealed).collect();
        runs.sort_by_key(|s| s.live_bytes);
        let cap = DEBT_PASS_SEGMENTS * self.sb.vlog_segment_bytes as u64;
        let mut victims: Vec<u64> = Vec::new();
        let mut moved = 0u64;
        for s in runs {
            if victims.len() >= DEBT_PASS_RUNS || (victims.len() >= 2 && moved + s.live_bytes > cap) {
                break;
            }
            moved += s.live_bytes;
            victims.push(s.segment_id);
        }
        if victims.len() < 2 {
            return Ok(());
        }
        self.flush()?; // F-081
        let mut walks = Vec::with_capacity(victims.len());
        for &id in &victims {
            walks.push(self.vlog_walk(id)?);
        }
        let mut heads = Vec::with_capacity(walks.len());
        for w in walks.iter_mut() {
            heads.push(self.walk_next(w)?);
        }
        self.next_cold_bytes = moved; // F-094
        if let Some(open) = self.vlog_cold_open {
            self.seal_vlog(open)?;
        }
        let mut written: Vec<u64> = Vec::new();
        let mut last_uk: Option<Vec<u8>> = None;
        let mut sorted = true;
        loop {
            let mut pick: Option<usize> = None;
            for (i, h) in heads.iter().enumerate() {
                if let Some((uk, _, _)) = h {
                    if pick.map_or(true, |p| uk < &heads[p].as_ref().unwrap().0) {
                        pick = Some(i);
                    }
                }
            }
            let Some(i) = pick else { break };
            let (uk, value, here) = heads[i].take().unwrap();
            heads[i] = self.walk_next(&mut walks[i])?;
            let Some((cur, expiry)) = self.current_pointer(&uk)? else { continue };
            if cur != here {
                continue;
            }
            sorted &= last_uk.as_ref().map_or(true, |l| l <= &uk);
            let tree = u32::from_be_bytes(uk[0..4].try_into().unwrap());
            let np = self.append_into(Tier::Cold, Heat::First, tree, &uk[4..], &value)?;
            self.counters.write_amp_gc += np.len as u64;
            if written.last() != Some(&np.segment_id) {
                written.push(np.segment_id);
            }
            // Only this key's later duplicates see the rewrite, and they are
            // dead already: a key has one live record.
            self.rewrite_pointer(&uk, np, expiry)?;
            last_uk = Some(uk);
        }
        if let Some(open) = self.vlog_cold_open {
            self.seal_vlog(open)?;
        }
        for id in written {
            self.mark_clustered(id, sorted)?;
        }
        self.flush()?;
        for v in victims {
            self.retire_vlog(v)?;
        }
        Ok(())
    }

    /// The pointer a reader would resolve for `user_key` now, and its expiry;
    /// `None` when the current version is not a live VLOG record.
    fn current_pointer(&mut self, user_key: &[u8]) -> Result<Option<(VlogPointer, Option<u64>)>> {
        let tree = u32::from_be_bytes(user_key[0..4].try_into().unwrap());
        let key = cke::decode_all(&user_key[4..])?;
        let _ = tree;
        let _ = key;
        // Resolve by the ordinary read path so the liveness test uses exactly
        // the entry a reader would see.
        let cands = self.candidates_for(user_key)?;
        let mut best: Option<SegRecord> = self.memtable_lookup(user_key, None);
        for r in &cands {
            let seg = self.segment(r)?;
            if let Some(rec) = seg.lookup(user_key, None)? {
                if best.as_ref().map_or(true, |b| rec.seq() > b.seq()) {
                    best = Some(rec);
                }
            }
        }
        // F-019: point lookups do not see range deletes; a covering one newer
        // than the record hides it exactly as it does for a reader. Expiry
        // does NOT make it dead here (F-060): the cell still exists, and a
        // backwards clock resurrects it (04 §9), so its value is copied with
        // its expiry. It dies when compaction drops the cell.
        if let Some(rec) = &best {
            if self.range_delete_seq(tree, user_key, None)? > rec.seq() {
                return Ok(None);
            }
        }
        match best {
            Some(rec) if rec.value_kind == value_kind::VLOG => {
                Ok(Some((VlogPointer::parse(&rec.value)?, rec.expiry_ms)))
            }
            _ => Ok(None),
        }
    }

    fn rewrite_pointer(&mut self, user_key: &[u8], np: VlogPointer, expiry_ms: Option<u64>) -> Result<()> {
        let tree = u32::from_be_bytes(user_key[0..4].try_into().unwrap());
        let cke_key = &user_key[4..];
        let seq = self.allocate_seq(1);
        let ik = internal_key(tree, cke_key, seq, op::PUT);
        self.insert_mem(
            ik,
            // F-020: the copy keeps the original's expiry.
            MemEntry { value_kind: value_kind::VLOG, value: np.encode().to_vec(), expiry_ms },
        );
        Ok(())
    }

    /// F-150, §6.8: collection MUST also be triggered by
    /// `vlog_space_target_pct`. Without it a database that overwrites its
    /// values never got a byte back: 30 rewrites of 1 MB left a 56 MB file.
    /// Space is the extent, not the watermark: a promotion sizes its cold
    /// extent for every hot live byte (F-094), an overstatement while tiered
    /// levels keep superseded versions, and 1 MB of values sat in 18 MB of
    /// pages. Victims are sealed segments at most half live; a fully dead
    /// one is retired without a rewrite.
    ///
    /// Runs a whole pass: the explicit path. The write path queues it
    /// (`queue_space_pass`) and runs it a step at a time (`space_step`).
    pub fn collect_over_space_target(&mut self) -> Result<()> {
        self.queue_space_pass();
        self.space_step(u64::MAX)
    }

    /// F-241: queues one space-target pass, unless one is in progress. Run
    /// whole after a paced compaction, a pass read every victim in full on the
    /// writer's thread: the cap is on live bytes moved, not bytes read.
    fn queue_space_pass(&mut self) {
        if self.spacing.is_some() || !self.space_due.is_empty() {
            return;
        }
        let page = self.pager.page_size as u64;
        let (mut space, mut live) = (0u64, 0u64);
        for s in self.vlog_stats.values().filter(|s| !s.retired()) {
            space += s.pages as u64 * page;
            live += s.live_bytes;
        }
        if space * 100 <= live * self.sb.vlog_space_target_pct as u64 {
            return;
        }
        let victims: Vec<u64> = self
            .vlog_stats
            .values()
            .filter(|s| s.sealed && !s.retired() && s.live_bytes * 2 <= s.pages as u64 * page)
            .map(|s| s.segment_id)
            .collect();
        if victims.is_empty() {
            return;
        }
        // F-236: least live first, until one segment's worth of live bytes
        // has moved. Taking every half-dead segment at once held all their
        // survivors in memory (7.8 GB at P2) and stalled the writer for the
        // whole pass; a dead segment costs nothing and is always taken.
        let mut victims = victims;
        victims.sort_by_key(|id| {
            let s = &self.vlog_stats[id];
            s.live_bytes * 1000 / (s.pages as u64 * page).max(1)
        });
        victims.reverse();
        self.space_due = victims;
        self.space_moved = 0;
    }

    /// F-241: about `budget` bytes of the queued space pass read or written,
    /// as promotion (F-239); `u64::MAX` runs the rest of it. A dead victim is
    /// retired without being read.
    fn space_step(&mut self, budget: u64) -> Result<()> {
        if self.promoting.is_some() {
            return Ok(()); // F-241: one move job at a time
        }
        let cap = self.profile.vlog_segment_bytes as u64;
        loop {
            let mut job = match self.spacing.take() {
                Some(j) => j,
                None => {
                    let Some(id) = self.space_due.pop() else { return Ok(()) };
                    let Some(s) = self.vlog_stats.get(&id) else { continue };
                    if s.retired() || self.promoting.as_ref().is_some_and(|j| j.id == id) {
                        continue;
                    }
                    let live = s.live_bytes;
                    if live > 0 && self.space_moved > 0 && self.space_moved + live > cap {
                        self.space_due.clear();
                        return Ok(());
                    }
                    self.space_moved += live;
                    if live == 0 {
                        self.flush()?; // F-081, as `start_move`
                        self.retire_vlog(id)?;
                        continue;
                    }
                    match self.start_move(id)? {
                        Some(j) => j,
                        None => continue,
                    }
                }
            };
            if !self.move_step(&mut job, budget)? {
                self.spacing = Some(job);
                return Ok(());
            }
            if budget != u64::MAX {
                return Ok(());
            }
        }
    }

    /// F-236: moves the live records of one sealed segment into the cold tier,
    /// sorted by key so the output is a clustered run (§6.8). Walks the segment
    /// itself, sequentially, so memory and work are bounded by
    /// `vlog_segment_bytes`, not by the database: liveness is §6.8's invariant
    /// 1, the current entry for the record's key naming this exact
    /// `(segment, offset)`.
    pub(crate) fn collect_segment(&mut self, id: u64) -> Result<()> {
        if let Some(mut j) = self.start_move(id)? {
            while !self.move_step(&mut j, u64::MAX)? {}
        }
        Ok(())
    }

    fn start_move(&mut self, id: u64) -> Result<Option<MoveJob>> {
        self.flush()?; // F-081
        if !self.vlog_stats.contains_key(&id) {
            return Ok(None);
        }
        let walk = self.vlog_walk(id)?;
        Ok(Some(MoveJob { id, walk, scanned: false, survivors: Vec::new(), next: 0, written: Vec::new() }))
    }

    /// One step of `j`, about `budget` bytes read or written; true when done.
    /// F-239 (resumable promotion): the scan keeps only live records, the
    /// write rechecks each one (§6.8 invariant 1), since a step boundary lets
    /// writes, compaction and collection run in between.
    /// ponytail: survivors stay in memory across steps (at most one
    /// `vlog_segment_bytes`, as the one-shot move held); spill if that matters.
    fn move_step(&mut self, j: &mut MoveJob, budget: u64) -> Result<bool> {
        // Collected meanwhile: its extent is free, so stop reading it.
        if self.vlog_stats.get(&j.id).map_or(true, |s| s.retired()) {
            return Ok(true);
        }
        let mut spent = 0u64;
        while !j.scanned {
            if spent >= budget {
                return Ok(false);
            }
            match self.walk_next(&mut j.walk)? {
                Some((uk, value, here)) => {
                    spent += here.len as u64;
                    if self.current_pointer(&uk)?.is_some_and(|(cur, _)| cur == here) {
                        j.survivors.push((uk, value, here));
                    }
                }
                None => {
                    j.scanned = true;
                    j.survivors.sort_by(|a, b| a.0.cmp(&b.0));
                    self.next_cold_bytes = j.survivors.iter().map(|(_, v, _)| v.len() as u64 + 32).sum(); // F-094
                    if let Some(open) = self.vlog_cold_open {
                        self.seal_vlog(open)?;
                    }
                }
            }
        }
        while j.next < j.survivors.len() {
            if spent >= budget {
                return Ok(false);
            }
            let (uk, here) = (j.survivors[j.next].0.clone(), j.survivors[j.next].2);
            let value = std::mem::take(&mut j.survivors[j.next].1);
            j.next += 1;
            let Some((cur, expiry)) = self.current_pointer(&uk)? else { continue };
            if cur != here {
                continue;
            }
            let tree = u32::from_be_bytes(uk[0..4].try_into().unwrap());
            let np = self.append_into(Tier::Cold, Heat::First, tree, &uk[4..], &value)?;
            self.counters.write_amp_gc += np.len as u64;
            spent += np.len as u64;
            if j.written.last() != Some(&np.segment_id) {
                j.written.push(np.segment_id);
            }
            self.rewrite_pointer(&uk, np, expiry)?;
        }
        // Every other cold writer seals before and after itself, so each
        // segment in `written` holds only this run.
        if let Some(open) = self.vlog_cold_open {
            self.seal_vlog(open)?;
        }
        for s in std::mem::take(&mut j.written) {
            self.mark_clustered(s, true)?;
        }
        // Held only in the memtable, the next commit -- `Engine::commit` does
        // not flush -- published the retirement with every on-disk pointer
        // still naming a victim: after a reopen, "VLOG pointer names unknown
        // segment" (M2.2's torture harness).
        self.flush()?;
        self.retire_vlog(j.id)?;
        Ok(true)
    }

    /// §6.8 steps 4-5 for a collected segment: no live bytes left, and its
    /// extent freed once the rewrite commit is durable and no live snapshot
    /// predates it (`min_retained_commit` enforces the second half).
    fn retire_vlog(&mut self, id: u64) -> Result<()> {
        if let Some(s) = self.vlog_stats.get_mut(&id) {
            s.live_bytes = 0;
            s.live_records = 0;
            s.last_gc_seq = self.next_seq;
        }
        self.write_vlog_stats(id)?;
        if let Some(s) = self.vlog_stats.get(&id).cloned() {
            self.pager.free_extent(s.start_page, s.pages, self.sb.commit_id);
        }
        Ok(())
    }

    /// A sequential reader over one value-log segment's records.
    fn vlog_walk(&mut self, id: u64) -> Result<VlogWalk> {
        let Some(s) = self.vlog_stats.get(&id) else {
            return corrupt(format!("unknown value-log segment {id}"));
        };
        let base = s.start_page * self.pager.page_size as u64 + DATA_OFFSET as u64;
        let end = s.bytes;
        let encrypted = self.vlog_encrypted(id)?;
        Ok(VlogWalk { id, base, end, pos: 0, buf: Vec::new(), buf_at: 0, encrypted })
    }

    /// The next record of `w` as `(u32be(tree) || CKE(key), value, pointer)`,
    /// read in `VLOG_WALK_CHUNK` pieces.
    fn walk_next(&mut self, w: &mut VlogWalk) -> Result<Option<(Vec<u8>, Vec<u8>, VlogPointer)>> {
        if w.pos >= w.end {
            return Ok(None);
        }
        let mut refilled = false;
        let total = loop {
            let rel = (w.pos - w.buf_at) as usize;
            let in_buf = w.pos >= w.buf_at && rel <= w.buf.len();
            let want = match in_buf.then(|| crate::varint::get_uvar(&w.buf[rel..])).and_then(|r| r.ok()) {
                Some((len, n)) if n as u64 + len <= (w.buf.len() - rel) as u64 => break n + len as usize,
                Some((len, n)) => n as u64 + len,
                None => 10,
            };
            // A record longer than one chunk takes a second read; one that
            // still does not fit runs past the watermark.
            if refilled && (w.buf.len() as u64 >= want || w.buf_at + w.buf.len() as u64 >= w.end) {
                return corrupt(format!("value-log segment {} has a record past its watermark", w.id));
            }
            let size = want.max(VLOG_WALK_CHUNK).min(w.end - w.pos);
            w.buf = self.pager.read_at(w.base + w.pos, size as usize)?;
            w.buf_at = w.pos;
            refilled = true;
        };
        let rel = (w.pos - w.buf_at) as usize;
        let raw = &w.buf[rel..rel + total];
        let rec = vlog::decode_record(raw, w.encrypted)?;
        let offset = DATA_OFFSET + w.pos as u32;
        let (key, value) = if w.encrypted {
            let open = |ring: &KeyRing| ring.decrypt_vlog(w.id, offset as u64, rec.tree_id, rec.nonce.unwrap_or(0), raw);
            let mut rings = self.keys.iter().chain(self.read_only_keys.iter());
            let Some(first) = rings.next() else { return Err(Error::CannotUnlock) };
            rings.fold(open(first), |r, k| match r {
                Err(Error::Tamper(_)) => open(k),
                r => r,
            })?
        } else {
            (rec.key, rec.value)
        };
        w.pos += total as u64;
        let mut uk = rec.tree_id.to_be_bytes().to_vec();
        uk.extend_from_slice(&key);
        Ok(Some((uk, value, VlogPointer { segment_id: w.id, offset, len: total as u32 })))
    }

    /// §6.3 (F-237): every sealed hot segment holding live values is due for
    /// promotion once a compaction into the last level has finished.
    fn queue_hot_promotion(&mut self) {
        for s in self.vlog_stats.values() {
            if s.tier == Tier::Hot as u8 && s.sealed && !s.retired() && s.live_bytes > 0
                && !self.promote_due.contains(&s.segment_id)
                && self.promoting.as_ref().map_or(true, |j| j.id != s.segment_id)
            {
                self.promote_due.push(s.segment_id);
            }
        }
    }

    /// §6.3 (F-237): one step of promotion: a due hot segment read
    /// sequentially, its survivors sorted by key into a clustered cold run
    /// (`move_step`), about `compaction_step_bytes` per call. Promoting inside
    /// the last-level merge read each value with its own random read in key
    /// order, a ~17 min commit at P2 (F-235).
    fn promote_step(&mut self) -> Result<()> {
        // F-241: one move job writes the cold run at a time; interleaved
        // steps cut each other's runs (and wrote one out of key order).
        if self.spacing.is_some() {
            return Ok(());
        }
        let mut job = match self.promoting.take() {
            Some(j) => j,
            None => loop {
                let Some(id) = self.promote_due.pop() else { return Ok(()) };
                let due = self.vlog_stats.get(&id).is_some_and(|s| s.tier == Tier::Hot as u8 && !s.retired());
                if let Some(j) = if due { self.start_move(id)? } else { None } {
                    break j;
                }
            },
        };
        if !self.move_step(&mut job, self.profile.compaction_step_bytes as u64)? {
            self.promoting = Some(job);
        }
        Ok(())
    }

    /// §6.9's bound, enforced as an outcome. Collection is triggered when a
    /// compaction *starts* over the bound, so a merge that begins inside it
    /// can still end above it — hence the loop.
    pub fn collect_while_over_debt(&mut self, max_passes: usize) -> Result<()> {
        let mut debt = self.locality_debt();
        for _ in 0..max_passes {
            if debt * 100.0 <= self.sb.locality_debt_pct as f64 {
                return Ok(());
            }
            self.collect()?;
            self.flush()?;
            // F-209: a pass that did not lower the debt cannot be helped by
            // another (values too big to pack runs to `vlog_segment_bytes`).
            let after = self.locality_debt();
            if after >= debt {
                return Ok(());
            }
            debt = after;
        }
        Ok(())
    }

    // ---------------------------------------------------------------
    // §8 — snapshots and retention
    // ---------------------------------------------------------------

    /// F-128, 14 §5.5: in `Superblock::root_nonces` order.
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
            created_ms: now_millis(),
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
        for (_, v) in rows {
            let Ok(d) = cve::decode_all(&v, &|_| None) else { continue };
            let u = |f: &str| match d.field(f) {
                Some(Value::Int { mag, .. }) => Some(*mag as u64),
                _ => None,
            };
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
        self.live_snapshots.iter().map(|s| now_millis() - s.created_ms).max()
    }

    pub fn live_snapshot_count(&self) -> usize {
        self.live_snapshots.len()
    }

    // ---------------------------------------------------------------
    // §2 steps F and G — the commit
    // ---------------------------------------------------------------

    pub fn commit(&mut self, durability: Durability) -> Result<u64> {
        self.publish_due = false;
        self.committing = true;
        let r = self.commit_inner(durability);
        self.committing = false;
        r
    }

    /// F-194: commits if a compaction finished since the last commit. A
    /// compaction's frees are reusable only once a superblock names its result
    /// (01 §6), and only a commit writes one, so between a host's commits every
    /// output grew the file. Java publishes at the end of each compaction; here
    /// one can end inside a multi-key write, so callers ([`crate::database`]'s
    /// collection ops) run this once the write is whole. Engine-level callers
    /// keep committing themselves.
    pub fn publish_if_due(&mut self) -> Result<()> {
        if self.publish_due {
            // The whole memtable goes: a flush on a full memtable may have cut
            // the write, and its rest is still here.
            self.flush()?;
            self.commit(Durability::Sync)?;
        }
        Ok(())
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
        // F-182: placed outputs are off the free list and not in the manifest
        // until the job publishes; a commit between the two made them durable
        // leaks. ponytail: finishing the job here can stall a commit for the
        // rest of one job; persist them as free instead if the stall bar bites.
        if self.unpublished_outputs() {
            let mut job = self.job.take().unwrap();
            loop {
                match self.step_compaction(&mut job, Some(u64::MAX)) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        self.abandon_compaction(job);
                        return Err(e);
                    }
                }
            }
            self.finish_compaction(job)?;
        }
        // F-187: compaction only steps per put, so the backlog left at the last
        // commit was never worked off (L0 14 segments at 10^7, trigger 4; 16
        // segments per probe against §8's bound of 9). Java's background thread
        // clears it. ponytail: whole jobs in the commit, like F-182's; bound the
        // work per commit if the stall bar bites.
        let bound = self.policy.l0_trigger.max(1) as usize;
        for _ in 0..64 {
            if self.healthy_refs_at(0)?.len() <= bound {
                break;
            }
            let job = match self.job.take() {
                Some(j) => Some(j),
                None => self.pick_compaction()?,
            };
            let Some(mut job) = job else { break };
            loop {
                match self.step_compaction(&mut job, Some(u64::MAX)) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        self.abandon_compaction(job);
                        return Err(e);
                    }
                }
            }
            self.finish_compaction(job)?;
        }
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
        // Trees the commit itself edits, published as roots below.
        self.persist_freelist()?;
        // F-222: no claim lands between this read and the superblock below.
        let (pinned, _claims) = self.reader_pins()?;
        let durable = (self.sb.commit_id, self.sb.min_retained_commit, self.pager.min_retained_commit);
        let new_commit = self.sb.commit_id + 1;
        self.sb.commit_id = new_commit;
        self.sb.visible_seq = self.visible_seq;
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
        self.sb.min_retained_seq = self.min_retained_seq();
        self.sb.modified_utc_ms = now_millis();
        self.pager.min_retained_commit = self.sb.min_retained_commit;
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
            visible_seq: self.visible_seq,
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
        if self.freelist.root == self.persisted_free.0 && self.pager.free_list() == self.persisted_free.1 {
            return Ok(());
        }
        let mut old = Vec::new();
        self.freelist.reachable(&mut self.pager, &mut old)?;
        for p in old {
            self.pager.free_extent(p, 1, self.sb.commit_id);
        }
        self.pager.coalesce_reclaimable();
        self.freelist.commit_id = self.sb.commit_id;
        let entries = free_entries(&self.pager.free_list())?;
        let need = self.freelist.pages_needed(&mut self.pager, entries)?;
        if let Some(taken) = if need == 0 { None } else { self.pager.take_for_free_tree(need) } {
            let extents = self.pager.free_list();
            let entries = free_entries(&extents)?;
            if self.freelist.pages_needed(&mut self.pager, entries.clone())? == need {
                self.freelist.rebuild_into(&mut self.pager, entries, taken.start_page)?;
                self.persisted_free = (self.freelist.root, extents);
                return Ok(());
            }
            self.pager.give_back(taken, need);
        }
        let extents = self.pager.free_list();
        self.freelist.rebuild_fresh(&mut self.pager, free_entries(&extents)?)?;
        self.persisted_free = (self.freelist.root, extents);
        Ok(())
    }

    pub fn write_superblock(&mut self, durability: Durability) -> Result<()> {
        let page_count = self.pager.page_count;
        self.write_superblock_at(durability, page_count)
    }

    fn write_superblock_at(&mut self, durability: Durability, page_count: u64) -> Result<()> {
        self.sb.page_count = page_count;
        self.sb.durability_achieved = self.durability_achieved as u8;
        // §2's alternate-slot rule: a crash during a superblock write leaves
        // the previous superblock intact.
        let offset = self.pager.slot_offset(self.sb.commit_id);
        // C then E then G: barrier over the data before the superblock, and
        // again after it.
        let achieved = self.pager.sync(durability)?;
        let mut image = self.sb.encode();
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
        self.pager.write_at(offset, &image)?;
        let achieved2 = self.pager.sync(durability)?;
        self.durability_achieved = achieved.min(achieved2);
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
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    pub fn affected_trees(&self) -> HashSet<u32> {
        self.quarantined.values().flat_map(|r| r.trees.iter().copied()).collect()
    }

    pub fn memtable_pressure(&self) -> (usize, usize) {
        (self.memtable_len(), self.memtable_entry_limit)
    }

    pub fn page_size(&self) -> usize {
        self.pager.page_size
    }
}

pub fn encode_vlog_stats(s: &VlogStats) -> Vec<u8> {
    let u = |v: u64| Value::Int { w: NumType::U64, neg: false, mag: v as u128 };
    let mut f = vec![
        ("bytes".to_string(), u(s.bytes)),
        ("records".to_string(), u(s.records)),
        ("sealed".to_string(), Value::Bool(s.sealed)),
        ("clustered".to_string(), Value::Bool(s.clustered)),
        ("start_page".to_string(), u(s.start_page)),
        ("pages".to_string(), Value::Int { w: NumType::U32, neg: false, mag: s.pages as u128 }),
        ("live_bytes".to_string(), u(s.live_bytes)),
        ("live_records".to_string(), u(s.live_records)),
        ("tier".to_string(), Value::Int { w: NumType::U8, neg: false, mag: s.tier as u128 }),
        ("heat".to_string(), Value::Int { w: NumType::U8, neg: false, mag: s.heat as u128 }),
        ("created_seq".to_string(), u(s.created_seq)),
        ("last_gc_seq".to_string(), u(s.last_gc_seq)),
    ];
    // §6.7: `min_key`/`max_key` are present iff clustered.
    if s.clustered {
        if let Some(k) = &s.min_key {
            f.push(("min_key".to_string(), Value::Bytes(k.clone())));
        }
        if let Some(k) = &s.max_key {
            f.push(("max_key".to_string(), Value::Bytes(k.clone())));
        }
    }
    cve::encode(&Value::Doc(f))
}

pub fn decode_vlog_stats(id: u64, v: &[u8]) -> Result<VlogStats> {
    let d = cve::decode_all(v, &|_| None)?;
    let u = |f: &str| -> u64 {
        match d.field(f) {
            Some(Value::Int { mag, .. }) => *mag as u64,
            _ => 0,
        }
    };
    let b = |f: &str| matches!(d.field(f), Some(Value::Bool(true)));
    let by = |f: &str| match d.field(f) {
        Some(Value::Bytes(x)) => Some(x.clone()),
        _ => None,
    };
    Ok(VlogStats {
        segment_id: id,
        bytes: u("bytes"),
        records: u("records"),
        sealed: b("sealed"),
        clustered: b("clustered"),
        min_key: by("min_key"),
        max_key: by("max_key"),
        start_page: u("start_page"),
        pages: u("pages") as u32,
        live_bytes: u("live_bytes"),
        live_records: u("live_records"),
        tier: u("tier") as u8,
        heat: u("heat") as u8,
        created_seq: u("created_seq"),
        last_gc_seq: u("last_gc_seq"),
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
    rds: Vec<RangeDelete>,
    values: bool,
    window: usize,
    sources: Vec<ScanSource>,
    /// The user key last decided: older versions of it are skipped.
    last_uk: Option<Vec<u8>>,
    ready: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
}


/// `01-container.md` §2.1 steps 1-3: the valid superblock slot with the
/// greater `commit_id`.
fn read_superblock(path: &Path) -> Result<Superblock> {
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
        // Step 3: the valid slot with the greater commit_id.
        Ok(match (a, b) {
            (Some(x), Some(y)) => {
                if x.commit_id >= y.commit_id {
                    x
                } else {
                    y
                }
            }
            (Some(x), None) => x,
            (None, Some(y)) => y,
            (None, None) => {
                return corrupt("neither superblock slot is valid: not a Cryptand database")
            }
        })
}

/// `13-operations.md` §8, a read-only open: claim a slot for `sb`, then
/// re-read the superblock and re-pin until the claim covers the current one
/// (the writer may have computed a floor between our read and the claim).
/// No slot means volatile mode, with its reason.
fn attach_reader(path: &Path, mut sb: Superblock) -> Result<(multiproc::Attached, Superblock)> {
    use multiproc::{Attached, ReaderMode, Sidecar, VolatileReason};
    let Some(sc) = Sidecar::open_reader(path, multiproc::DEFAULT_READER_HEARTBEAT_MS)? else {
        return Ok((Attached::reader(None, ReaderMode::Volatile(VolatileReason::SidecarReadOnly)), sb));
    };
    let Some(mut slot) = sc.claim(sb.commit_id, multiproc::now_ms())? else {
        let why = if sc.is_read_only() { VolatileReason::SidecarReadOnly } else { VolatileReason::SidecarFull };
        return Ok((Attached::reader(Some(sc), ReaderMode::Volatile(why)), sb));
    };
    loop {
        let cur = read_superblock(path)?;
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
        drop(cur);
        if let Some(ScanSeg::Owned(seg)) = &mut s.seg {
            seg.release_pages();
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
            let rd = self.rds.iter().filter(|d| d.covers(uk) && d.seq <= self.ceiling).map(|d| d.seq).max().unwrap_or(0);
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
        e.drain_readahead(&mut pending, &mut rows)?;
        self.ready.extend(rows.into_iter().map(|(k, v)| (k, v.unwrap_or_default())));
        Ok(())
    }
}
