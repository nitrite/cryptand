//! CFF 2.0 maintenance, written from the spec's pseudocode:
//! write-time counters (`04-segments.md` §6.7), the compaction pick set
//! (§5.4), collection (§6.8) and the maintenance loop
//! (`10-transactions.md` §6.1–§6.2). Nothing here reads a clock or depends on
//! thread count, so the same operations give the same layout every run.

use std::collections::{BTreeSet, VecDeque};


use crate::error::{corrupt, invalid, Error, Result};
use crate::segment::{internal_key, op, value_kind, SegRecord};
use crate::vlog::{self, Stream, VlogPointer, DATA_OFFSET};

use super::engine::{CompactionJob, Engine, MemEntry, StoreEvent};

/// One entry of the running set (10 §6.2), in pick order.
pub(crate) enum MaintJob {
    Compact(Box<CompactionJob>),
    Collect(Box<CollectionJob>),
}

impl MaintJob {
    fn done(&self) -> bool {
        match self {
            MaintJob::Compact(j) => j.done,
            MaintJob::Collect(j) => j.done,
        }
    }
}

/// 04 §6.8: one collection job over one sealed victim.
pub(crate) struct CollectionJob {
    pub victim: u64,
    /// Extent-relative offset of the next record to scan.
    cursor: u64,
    end: u64,
    entries: Vec<GcEntry>,
    next: usize,
    moving: bool,
    /// F-307: the manifest the scan began under. While it stands, an entry the
    /// scan found current is still current unless the memtable says otherwise.
    stamp: (u64, u64),
    pub done: bool,
}

pub(crate) struct GcEntry {
    /// `u32be(tree_id) || CKE(key)`: sorting these bytes is §6.8's
    /// `(tree_id, CKE(key))` order.
    uk: Vec<u8>,
    seq: u64,
    offset: u32,
    len: u32,
    expiry_ms: Option<u64>,
}

/// A value-log record, decoded: what liveness and moves need.
pub(crate) struct RecordInfo {
    pub tree_id: u32,
    pub key: Vec<u8>,
    pub seq: u64,
    pub rflags: u8,
    /// Stored value bytes (compressed form when `rflags` says so).
    pub stored: Vec<u8>,
    /// 04 §6.7 `live_raw` contribution: uncompressed key + value bytes.
    pub raw: u64,
}

/// The framed length of the value-log record `b` starts with, if `b` holds its varint.
pub(crate) fn record_len(b: &[u8]) -> Option<u64> {
    crate::varint::get_uvar(b).ok().and_then(|(len, n)| len.checked_add(n as u64))
}

/// 10 §6.1: `len(cell)` of the leaf cell a memtable entry becomes (04 §2.2),
/// the key excluded.
pub(crate) fn cell_len(e: &MemEntry) -> usize {
    cell_len_of(e.value_kind, e.value.len(), e.expiry_ms.is_some())
}

pub(crate) fn cell_len_of(kind: u8, value_len: usize, expiry: bool) -> usize {
    let n = 1 + if expiry { 8 } else { 0 };
    n + match kind {
        value_kind::VLOG | value_kind::BLOB => 16,
        value_kind::EMPTY => 0,
        _ => crate::varint::uvar_len(value_len as u64) + value_len,
    }
}

/// 10 §6.1 record bytes: internal key + cell.
pub(crate) fn record_bytes(rec: &SegRecord) -> u64 {
    (rec.internal_key.len() + cell_len_of(rec.value_kind, rec.value.len(), rec.expiry_ms.is_some())) as u64
}

impl Engine {
    // ---------------------------------------------------------------
    // 04 §6.7 — counters at write time
    // ---------------------------------------------------------------

    /// The key's current entry: its newest version, unless that is a
    /// tombstone or a newer range delete covers it. Expiry does not hide it
    /// (04 §6.7: an expired entry is subtracted only when compaction drops it).
    pub(crate) fn current_entry(&mut self, user_key: &[u8]) -> Result<Option<SegRecord>> {
        let tree = u32::from_be_bytes(user_key[0..4].try_into().unwrap());
        let mut best: Option<SegRecord> = self.memtable_lookup(user_key, None);
        // F-307: every overwrite asks this, so it prunes as a point read does
        // (`resolve_read`): nothing in a segment is newer than the memtable's
        // entry, filters, and the early exit at a level boundary. The deepest
        // level's filter is not asked: an overwritten key is there, and the
        // filter page costs the read the leaf would.
        let cands = if best.is_some() { Default::default() } else { self.candidate_order()? };
        let hash = crate::hash::cfh64(user_key);
        let covering = || cands.iter().filter(|r| r.covers(user_key));
        let deepest = covering().next_back().map_or(0, |r| r.level);
        let mut hit_level: Option<u8> = None;
        let mut asked = None;
        for r in covering() {
            if hit_level.is_some_and(|l| l == 0 || r.level > l) {
                break;
            }
            let seg = self.segment_unchecked(r)?;
            asked = Some(r.segment_id);
            if self.filters && !r.has_range_deletes && r.level < deepest && !seg.may_contain_hash(hash) {
                continue;
            }
            if let Some(rec) = seg.lookup(user_key, None)? {
                if best.as_ref().is_none_or(|b| rec.seq() > b.seq()) {
                    best = Some(rec);
                }
                if self.early_exit {
                    hit_level = Some(r.level);
                }
            }
        }
        if let Some(id) = asked {
            self.evict_over_budget(id);
        }
        let Some(rec) = best else { return Ok(None) };
        if rec.op() == op::DELETE || self.range_delete_seq(tree, user_key, None)? > rec.seq() {
            return Ok(None);
        }
        Ok(Some(rec))
    }

    /// Reads and decodes one record, decrypting when the segment is encrypted.
    pub(crate) fn record_info(&mut self, p: &VlogPointer) -> Result<RecordInfo> {
        let Some(stats) = self.vlog_stats.get(&p.segment_id).cloned() else {
            return corrupt(format!("VLOG pointer names unknown segment {}", p.segment_id));
        };
        let at = stats.start_page * self.pager.page_size as u64 + p.offset as u64;
        let raw = self.pager.read_at(at, p.len as usize)?;
        self.record_info_of(p, &raw)
    }

    /// [`Self::record_info`] of a record whose bytes are already read.
    pub(crate) fn record_info_of(&mut self, p: &VlogPointer, raw: &[u8]) -> Result<RecordInfo> {
        let encrypted = self.vlog_encrypted(p.segment_id)?;
        let rec = vlog::decode_record(self.vlog_seed_of(p.segment_id)?, raw, encrypted)?;
        let (key, stored) = if encrypted {
            let Some(ring) = self.keys.as_ref() else { return Err(crate::error::Error::CannotUnlock) };
            ring.decrypt_vlog(p.segment_id, p.offset as u64, rec.tree_id, rec.nonce.unwrap_or(0), raw)?
        } else {
            (rec.key, rec.value)
        };
        let value_raw = if rec.rflags & vlog::RFLAG_COMPRESSED != 0 {
            crate::varint::get_uvar(&stored)?.0
        } else {
            stored.len() as u64
        };
        Ok(RecordInfo {
            tree_id: rec.tree_id,
            raw: key.len() as u64 + value_raw,
            key,
            seq: rec.seq,
            rflags: rec.rflags,
            stored,
        })
    }

    /// 04 §6.7 / 10 §2 step A': a write is about to supersede or delete the
    /// key's current entry; take that entry out of the counters.
    pub(crate) fn supersede(&mut self, user_key: &[u8]) -> Result<()> {
        if let Some(old) = self.current_entry(user_key)? {
            self.drop_live(user_key, &old)?;
        }
        Ok(())
    }

    /// Subtracts one live entry from `live_key_bytes` and, for a VLOG one,
    /// from its segment's counters.
    pub(crate) fn drop_live(&mut self, user_key: &[u8], old: &SegRecord) -> Result<()> {
        if old.op() == op::RANGE_DELETE {
            return Ok(());
        }
        let cke_len = user_key.len() as u64 - 4;
        let inline = if old.value_kind == value_kind::INLINE { old.value.len() as u64 } else { 0 };
        self.sb.live_key_bytes = self.sb.live_key_bytes.saturating_sub(cke_len + inline);
        self.unflushed_key_bytes -= (cke_len + inline) as i64;
        if old.value_kind == value_kind::VLOG {
            let p = VlogPointer::parse(&old.value)?;
            self.count_dead(&p, cke_len + p.raw_len as u64);
        }
        Ok(())
    }

    /// Adds a freshly applied entry to `live_key_bytes` (its VLOG record is
    /// counted by the caller, which knows its raw size).
    pub(crate) fn add_live_key(&mut self, cke_len: usize, kind: u8, value_len: usize) {
        let inline = if kind == value_kind::INLINE { value_len } else { 0 };
        self.sb.live_key_bytes += (cke_len + inline) as u64;
        self.unflushed_key_bytes += (cke_len + inline) as i64;
    }

    /// A range delete is about to apply: every key it covers that is live now
    /// leaves the counters (04 §6.7).
    pub(crate) fn supersede_range(&mut self, tree: u32, start: &[u8], end: &[u8]) -> Result<()> {
        let mut cur = self.scan_cursor(tree, Some(start), Some(end), None, false)?;
        while let Some(rec) = cur.next_record(self)? {
            let uk = rec.user_key().to_vec();
            self.drop_live(&uk, &rec)?;
        }
        Ok(())
    }

    /// A row a concurrent writer already sequenced (and whose value it already
    /// appended) is applied: same counter moves as `write`.
    pub(crate) fn account_adopted(&mut self, ik: &[u8], e: &MemEntry) -> Result<()> {
        let k = crate::segment::parse_internal_key(ik)?;
        let uk = crate::segment::user_part(ik).to_vec();
        let cke_len = uk.len() - 4;
        self.supersede(&uk)?;
        match k.op {
            op::DELETE => self.batch_logical += cke_len as u64,
            _ if e.value_kind == value_kind::VLOG => {
                let p = VlogPointer::parse(&e.value)?;
                let raw = cke_len as u64 + p.raw_len as u64;
                self.batch_logical += raw;
                self.count_live(&p, raw);
                self.add_live_key(cke_len, value_kind::VLOG, 0);
            }
            _ => {
                self.batch_logical += (cke_len + e.value.len()) as u64;
                self.add_live_key(cke_len, e.value_kind, e.value.len());
            }
        }
        Ok(())
    }

    pub fn memtable_cell_bytes(&self) -> u64 {
        self.memtable_bytes as u64
    }

    /// 04 §6.7: `(used, L)` — pages in use less free extents, and live
    /// logical bytes.
    pub fn space_used_and_live(&self) -> (u64, u64) {
        let ps = self.pager.page_size as u64;
        // 04 §6.7: tree 1 lists a running job's outputs as free (01 §6).
        let held: u64 = self.held_outputs.values().map(|v| v.0 as u64).sum();
        let free: u64 = (self.pager.free_pages() + held) * ps;
        let used = (self.pager.page_count * ps).saturating_sub(free);
        let live = self.vlog_stats.values().filter(|s| !s.retired()).map(|s| s.live_raw).sum::<u64>() + self.sb.live_key_bytes;
        (used, live)
    }

    // ---------------------------------------------------------------
    // 10 §6.1 — credit
    // ---------------------------------------------------------------

    /// Called after step G of a commit: the batch's logical bytes buy credit.
    pub(crate) fn earn_credit(&mut self) {
        let b = std::mem::take(&mut self.batch_logical);
        self.credit += self.sb.maint_pace as i128 * b as i128;
    }

    // ---------------------------------------------------------------
    // 10 §6.2 — the loop
    // ---------------------------------------------------------------

    /// 10 §6.1 (99dec05): `V + K > (pct − 10)% × max(L, space_floor)`, V and
    /// K in pages × page_size; an open value-log segment counts its extent.
    fn space_trigger(&mut self) -> Result<bool> {
        let ps = self.pager.page_size as u64;
        let v: u64 = self.vlog_stats.values().filter(|s| !s.retired()).map(|s| s.pages as u64 * ps).sum();
        let k: u64 = self.all_refs_shared()?.iter().map(|r| r.pages as u64 * ps).sum();
        let (_, live) = self.space_used_and_live();
        let floor = 4 * self.sb.vlog_segment_bytes as u128 + 4 * self.sb.segment_target_bytes as u128;
        Ok((v + k) as u128 * 100 > (self.sb.space_budget_pct as u128).saturating_sub(10) * (live as u128).max(floor))
    }

    /// 04 §6.7 (ab1db49): `(trigger, space_bound)` in bytes: `(pct − 10)%`
    /// and `pct% × max(L, space_floor) + 3 × vlog_segment_bytes`.
    pub fn space_levels(&self) -> (u64, u64) {
        let (_, live) = self.space_used_and_live();
        let floor = 4 * self.sb.vlog_segment_bytes as u64 + 4 * self.sb.segment_target_bytes as u64;
        let base = live.max(floor) as u128;
        let pct = self.sb.space_budget_pct as u128;
        let trigger = (pct.saturating_sub(10) * base / 100) as u64;
        (trigger, (pct * base / 100) as u64 + 3 * self.sb.vlog_segment_bytes as u64)
    }

    /// 10 §6.1 `overshoot()`.
    fn overshoot(&mut self) -> Result<bool> {
        if self.healthy_refs_at(0)?.len() > self.policy.l0_trigger as usize {
            return Ok(true);
        }
        if self.memtable_cell_bytes() > self.profile.memtable_bytes as u64 {
            return Ok(true);
        }
        let last = self.policy.last_level();
        for level in 1..last {
            if self.groups_at(level)?.len() > self.policy.tier_width as usize {
                return Ok(true);
            }
        }
        self.space_trigger()
    }

    /// The maintenance loop, run by the committer after step G. `unlimited`
    /// is `compact()`'s mode.
    pub fn maintain(&mut self) -> Result<()> {
        if self.in_maint || self.read_only {
            return Ok(());
        }
        self.in_maint = true;
        let r = self.maintain_inner();
        self.in_maint = false;
        r
    }

    fn maintain_inner(&mut self) -> Result<()> {
        let step = self.profile.compaction_step_bytes as u64;
        let mut spent = 0u64;
        loop {
            if !(self.credit > 0 || (spent < step && self.overshoot()?)) {
                break;
            }
            if self.memtable_cell_bytes() > self.profile.memtable_bytes as u64 {
                // 10 §5 (83b9c5c): a loop publish writes no superblock; the
                // next commit, checkpoint or close carries it.
                self.flush()?;
                continue;
            }
            if self.maintenance_stopped.is_some() || !self.quarantined.is_empty() {
                break;
            }
            if self.running.is_empty() {
                let set = match self.pick_compaction_set() {
                    Err(Error::Corrupt(m)) => {
                        self.stop_maintenance(m);
                        break;
                    }
                    r => r?,
                };
                if !set.is_empty() {
                    self.running = set.into_iter().map(|j| MaintJob::Compact(Box::new(j))).collect();
                } else if self.space_trigger()? {
                    let Some(v) = self.pick_victim() else { break };
                    if self.vlog_stats[&v].live_bytes == 0 {
                        self.finish_collection(v)?;
                        continue;
                    }
                    let job = self.start_collection(v);
                    self.running.push_back(MaintJob::Collect(Box::new(job)));
                } else {
                    break;
                }
            }
            let mut running = std::mem::take(&mut self.running);
            let stepped = running.iter_mut().try_for_each(|job| {
                let n = match job {
                    MaintJob::Compact(j) => self.compaction_step(j, step)?,
                    MaintJob::Collect(j) => self.collection_step(j, step)?,
                };
                self.credit -= n as i128;
                spent += n;
                Ok(())
            });
            match stepped {
                Ok(()) => {}
                Err(Error::Corrupt(m)) => {
                    self.running = running;
                    self.stop_maintenance(m);
                    break;
                }
                Err(e) => return Err(e),
            }
            while running.front().is_some_and(|j| j.done()) {
                match running.pop_front().unwrap() {
                    MaintJob::Compact(j) => self.finish_compaction(*j)?,
                    MaintJob::Collect(j) => self.finish_collection(j.victim)?,
                }
            }
            self.running = running;
        }
        Ok(())
    }

    fn stop_maintenance(&mut self, why: String) {
        self.abandon_running();
        self.maintenance_stopped = Some(why);
    }

    /// 04 §6.7, 10 §6 (16841d6): a commit that finds `used` over
    /// `space_bound` before writing its batch waits for collection. It first
    /// commits the pending loop edits (10 §5 MUST 3), so their frees become
    /// allocatable, finishes any running job (a victim already being collected
    /// included), then collects eligible victims one at a time. With no
    /// eligible victim it proceeds. Pinned free space is not `used`, so a
    /// reader never causes this; a free that leaves `used` no lower ends it.
    pub(crate) fn wait_for_space(&mut self) -> Result<()> {
        // `used` never exceeds the file, so below the cached bound nothing is
        // computed. ponytail: refreshed only here, so a bound that fell
        // (live bytes deleted) is noticed one wait late.
        let file = self.pager.page_count * self.pager.page_size as u64;
        if self.in_maint || self.read_only || self.maintenance_stopped.is_some() || file <= self.space_bound_cache {
            return Ok(());
        }
        let was = std::mem::replace(&mut self.in_maint, true);
        let r = (|| -> Result<()> {
            let mut waited = false;
            loop {
                let (used, _) = self.space_used_and_live();
                let (_, bound) = self.space_levels();
                self.space_bound_cache = bound;
                if used <= bound {
                    return Ok(());
                }
                if !waited {
                    waited = true;
                    self.counters.space_waits += 1;
                    self.publish()?; // 10 §5 MUST 3
                    self.drain_running()?;
                    continue;
                }
                let Some(v) = self.pick_victim() else { return Ok(()) };
                let mut j = self.start_collection(v);
                while !j.done {
                    self.collection_step(&mut j, u64::MAX)?;
                }
                self.finish_collection(v)?;
                self.publish()?;
                if self.space_used_and_live().0 >= used {
                    return Ok(());
                }
            }
        })();
        self.in_maint = was;
        match r {
            Err(Error::Corrupt(m)) => {
                self.stop_maintenance(m);
                Ok(())
            }
            r => r,
        }
    }

    /// A commit for compact()/collect(): each job ends with one (10 §6.2).
    fn publish(&mut self) -> Result<()> {
        let d = self.loop_durability;
        self.commit(d)?;
        Ok(())
    }

    // ---------------------------------------------------------------
    // 04 §5.4 — the pick
    // ---------------------------------------------------------------

    fn pick_compaction_set(&mut self) -> Result<Vec<CompactionJob>> {
        let mut set = Vec::new();
        let mut claimed: BTreeSet<u8> = BTreeSet::new();
        while set.len() < self.sb.compaction_jobs.max(1) as usize {
            let Some(mut j) = self.pick_compaction_excluding(&claimed)? else { break };
            let bytes: u64 = j.inputs.iter().map(|r| r.pages as u64 * self.pager.page_size as u64).sum();
            let n = bytes.div_ceil(self.sb.segment_target_bytes.max(1) as u64) + j.inputs.len() as u64 + 1;
            j.ids = (self.sb.next_segment_id..self.sb.next_segment_id + n).collect();
            self.sb.next_segment_id += n;
            claimed.extend(j.inputs.iter().map(|r| r.level));
            claimed.insert(j.target_level);
            set.push(j);
        }
        Ok(set)
    }

    /// 04 §5.4 `pick_compaction()` with the levels in `claimed` treated as not
    /// due and not available as a target.
    fn pick_compaction_excluding(&mut self, claimed: &BTreeSet<u8>) -> Result<Option<CompactionJob>> {
        let last = self.policy.last_level();
        let mut best: Option<(u64, u64, u8)> = None;
        for level in 0..last {
            if claimed.contains(&level) {
                continue;
            }
            let refs = self.healthy_refs_at(level)?;
            let (num, den) = if level == 0 {
                if refs.len() < self.policy.l0_trigger.max(1) as usize {
                    continue;
                }
                (refs.len() as u64, self.policy.l0_trigger.max(1) as u64)
            } else {
                if self.groups_at(level)?.len() < self.policy.overlap_bound.max(1) as usize {
                    continue;
                }
                (1, 1)
            };
            let better = match best {
                None => true,
                Some((bn, bd, bl)) => num * bd > bn * den || (num * bd == bn * den && level > bl),
            };
            if better {
                best = Some((num, den, level));
            }
        }
        let Some((_, _, level)) = best else { return Ok(None) };
        let refs = self.healthy_refs_at(level)?;
        let target = if level == 0 {
            1.min(last)
        } else {
            let here: u64 = refs.iter().map(|r| r.pages as u64 * self.pager.page_size as u64).sum();
            let below: u64 =
                self.healthy_refs_at(level + 1)?.iter().map(|r| r.pages as u64 * self.pager.page_size as u64).sum();
            if self.groups_at(level)?.len() <= 1 || here * self.policy.fanout as u64 >= below {
                level + 1
            } else {
                level
            }
        };
        if claimed.contains(&target) {
            return Ok(None);
        }
        self.begin_compaction(refs, target)
    }

    // ---------------------------------------------------------------
    // 04 §6.8 — collection
    // ---------------------------------------------------------------

    /// The loop's victim: the greatest `score_num` among eligible sealed
    /// segments (at least 1/8 dead, 04 §6.8), ties to the lowest id.
    pub(crate) fn pick_victim(&self) -> Option<u64> {
        self.pick_victim_where(false)
    }

    /// `dead_only`: `collect()`'s pick, among segments with `live_bytes < bytes`.
    fn pick_victim_where(&self, dead_only: bool) -> Option<u64> {
        let next_seq = self.next_seq as u128;
        let mut best: Option<(u128, u64)> = None;
        for (&id, s) in &self.vlog_stats {
            let eligible = if dead_only { s.live_bytes < s.bytes } else { 8 * (s.bytes - s.live_bytes.min(s.bytes)) >= s.bytes };
            if !s.sealed || s.retired() || s.bytes == 0 || !eligible {
                continue;
            }
            let age = next_seq.saturating_sub(s.sealed_seq as u128);
            let score = (s.bytes - s.live_bytes.min(s.bytes)) as u128 * age * 65536 / (s.bytes as u128 + s.live_bytes as u128);
            if best.is_none_or(|(b, bid)| score > b || (score == b && id < bid)) {
                best = Some((score, id));
            }
        }
        best.map(|(_, id)| id)
    }

    pub(crate) fn start_collection(&mut self, victim: u64) -> CollectionJob {
        let bytes = self.vlog_stats[&victim].bytes;
        let mut entries = std::mem::take(&mut self.gc_buf);
        entries.clear();
        CollectionJob {
            victim,
            cursor: DATA_OFFSET as u64,
            end: DATA_OFFSET as u64 + bytes,
            entries,
            next: 0,
            stamp: self.manifest_stamp(),
            moving: false,
            done: false,
        }
    }

    /// One step: SCAN reads up to `budget` record bytes; MOVE moves up to
    /// `budget` record bytes and commits them. Returns `n` (10 §6.1).
    pub(crate) fn collection_step(&mut self, j: &mut CollectionJob, budget: u64) -> Result<u64> {
        let was = std::mem::replace(&mut self.pager.write_kind, crate::pager::WK_GC);
        let r = self.collection_step_untagged(j, budget);
        self.pager.write_kind = was;
        r
    }

    fn collection_step_untagged(&mut self, j: &mut CollectionJob, budget: u64) -> Result<u64> {
        if j.done {
            return Ok(0);
        }
        if !j.moving {
            return self.scan_step(j, budget);
        }
        self.move_step(j, budget)
    }

    fn scan_step(&mut self, j: &mut CollectionJob, budget: u64) -> Result<u64> {
        let mut left = budget as i128;
        let mut n = 0u64;
        // F-307: the victim is sealed, so its bytes are read in pieces, not
        // twice per record.
        const PIECE: u64 = 256 << 10;
        let base = self.vlog_stats[&j.victim].start_page * self.pager.page_size as u64;
        let (mut buf, mut at) = (Vec::new(), j.cursor);
        while j.cursor < j.end && left > 0 {
            let have = (at + buf.len() as u64).saturating_sub(j.cursor);
            let len = match record_len(&buf[(j.cursor - at) as usize..]) {
                Some(len) if len <= have => len,
                _ => {
                    let len = self.record_len_at(j.victim, j.cursor, j.end)?;
                    at = j.cursor;
                    buf = self.pager.read_at(base + at, len.max(PIECE).min(j.end - at) as usize)?;
                    len
                }
            };
            let mut p = VlogPointer { segment_id: j.victim, offset: j.cursor as u32, len: len as u32, raw_len: 0 };
            let from = (j.cursor - at) as usize;
            let info = self.record_info_of(&p, &buf[from..from + len as usize])?;
            p.raw_len = (info.raw - info.key.len() as u64) as u32;
            let mut uk = info.tree_id.to_be_bytes().to_vec();
            uk.extend_from_slice(&info.key);
            if let Some(cur) = self.current_entry(&uk)? {
                if cur.value_kind == value_kind::VLOG && cur.seq() == info.seq && VlogPointer::parse(&cur.value)? == p {
                    j.entries.push(GcEntry { uk, seq: info.seq, offset: p.offset, len: p.len, expiry_ms: cur.expiry_ms });
                }
            }
            j.cursor += len;
            left -= len as i128;
            n += len;
        }
        if j.cursor >= j.end {
            j.entries.sort_by(|a, b| a.uk.cmp(&b.uk));
            j.moving = true;
        }
        Ok(n)
    }

    pub(crate) fn record_len_at(&mut self, id: u64, at: u64, end: u64) -> Result<u64> {
        let base = self.vlog_stats[&id].start_page * self.pager.page_size as u64;
        let head = self.pager.read_at(base + at, ((end - at) as usize).min(10))?;
        let (len, n) = crate::varint::get_uvar(&head)?;
        let total = n as u64 + len;
        if total > end - at {
            return corrupt(format!("value-log record at {id}+{at} runs past the watermark"));
        }
        Ok(total)
    }

    fn move_step(&mut self, j: &mut CollectionJob, budget: u64) -> Result<u64> {
        let mut left = budget as i128;
        let mut n = 0u64;
        while j.next < j.entries.len() && left > 0 {
            let (offset, len, seq) = (j.entries[j.next].offset, j.entries[j.next].len, j.entries[j.next].seq);
            let uk = std::mem::take(&mut j.entries[j.next].uk);
            let scanned_expiry = j.entries[j.next].expiry_ms;
            j.next += 1;
            let mut old = VlogPointer { segment_id: j.victim, offset, len, raw_len: 0 };
            let info = self.record_info(&old)?;
            old.raw_len = (info.raw - info.key.len() as u64) as u32;
            let s2 = self.allocate_seq(1);
            let np = self.append_into(Stream::Survivor, info.tree_id, s2, info.rflags, &info.key, &info.stored)?;
            self.counters.write_amp_gc += np.len as u64;
            // vlog_move: conditional on the entry still being `expect`.
            let expiry = if j.stamp == self.manifest_stamp() && self.memtable_lookup(&uk, None).is_none() {
                let fast = (self.range_delete_seq(info.tree_id, &uk, None)? <= seq).then_some(scanned_expiry);
                #[cfg(debug_assertions)]
                {
                    let cur = self.current_entry(&uk)?.filter(|c| c.seq() == seq);
                    debug_assert_eq!(fast, cur.map(|c| c.expiry_ms), "F-307: the scan's answer went stale");
                }
                fast
            } else {
                match self.current_entry(&uk)? {
                    Some(cur) if cur.value_kind == value_kind::VLOG && cur.seq() == seq && VlogPointer::parse(&cur.value)? == old => {
                        Some(cur.expiry_ms)
                    }
                    _ => None,
                }
            };
            if let Some(expiry_ms) = expiry {
                let ik = internal_key(info.tree_id, &uk[4..], s2, op::PUT);
                self.insert_mem(ik, MemEntry { value_kind: value_kind::VLOG, value: np.encode().to_vec(), expiry_ms });
                self.count_dead(&old, info.raw);
                self.count_live(&np, info.raw);
            }
            left -= len as i128;
            n += len as u64;
        }
        if j.next >= j.entries.len() {
            j.done = true;
            let mut buf = std::mem::take(&mut j.entries);
            buf.clear();
            self.gc_buf = buf;
        }
        // The batch commits through the ordinary path: no credit, no loop.
        let d = self.loop_durability;
        self.commit(d)?;
        Ok(n)
    }

    /// 04 §6.8 freeing: the extent goes to the free tree at this commit and
    /// tree 7 drops the segment; the in-memory entry stays, retired, for
    /// snapshots older than the free.
    pub(crate) fn free_vlog(&mut self, id: u64) -> Result<()> {
        let commit_id = self.sb.commit_id;
        let next_seq = self.next_seq;
        let Some(s) = self.vlog_stats.get_mut(&id) else { return Ok(()) };
        if s.retired() {
            return Ok(());
        }
        if !s.sealed {
            return invalid(format!("value-log segment {id} is open and cannot be freed"));
        }
        // Its head page may be reused once free: remember its mode (14 §8.3).
        let enc = self.vlog_encrypted(id)?;
        self.vlog_enc.insert(id, enc);
        let s = self.vlog_stats.get_mut(&id).unwrap();
        s.last_gc_seq = next_seq.max(1);
        let (start, pages) = (s.start_page, s.pages);
        self.pager.free_extent(start, pages, commit_id);
        if let Some(t) = self.pager.events.as_mut() {
            t.push((b'f', commit_id + 1, start));
        }
        // 04 §6.8 (fbca8e5): the superblock that carries a collection's free
        // is synced in every mode (barriers only), so the extent is reusable
        // at once instead of after the next sync.
        self.next_sb_synced = true;
        self.vlog_dirty.insert(id);
        self.events.push(StoreEvent::Collected { segment_id: id });
        Ok(())
    }

    /// Collects one segment now, whatever the trigger: conversion uses it.
    pub fn collect_segment(&mut self, id: u64) -> Result<()> {
        if !self.vlog_stats.get(&id).is_some_and(|s| !s.retired()) {
            return Ok(());
        }
        if !self.vlog_stats[&id].sealed {
            self.seal_vlog(id)?;
        }
        let mut j = self.start_collection(id);
        while !j.done {
            self.collection_step(&mut j, u64::MAX)?;
        }
        self.finish_collection(id)?;
        self.publish()
    }

    /// Runs every move of one segment's collection (conversion, 14 §8.3 (c)).
    pub(crate) fn move_segment(&mut self, id: u64) -> Result<()> {
        if !self.vlog_stats.get(&id).is_some_and(|s| !s.retired()) {
            return Ok(());
        }
        if !self.vlog_stats[&id].sealed {
            self.seal_vlog(id)?;
        }
        let mut j = self.start_collection(id);
        while !j.done {
            self.collection_step(&mut j, u64::MAX)?;
        }
        Ok(())
    }

    /// 04 §6.8 Freeing: the publish forces the step-D flush first, so the
    /// moved pointers and the free land in one superblock.
    fn finish_collection(&mut self, victim: u64) -> Result<()> {
        self.flush()?;
        self.free_vlog(victim)
    }

    /// 10 §6.2 `collect()`: seal, then collection jobs one at a time with
    /// unlimited credit, ignoring the trigger, until no sealed segment has
    /// dead bytes. Not the loop.
    pub fn collect(&mut self) -> Result<()> {
        let was = std::mem::replace(&mut self.in_maint, true);
        let r = (|| -> Result<()> {
            self.seal_unsealed_vlog_segments()?;
            while let Some(v) = self.pick_victim_where(true) {
                let mut j = self.start_collection(v);
                while !j.done {
                    self.collection_step(&mut j, u64::MAX)?;
                }
                self.finish_collection(v)?;
                self.publish()?;
            }
            Ok(())
        })();
        self.in_maint = was;
        r
    }

    /// 10 §6.2 `compact()`: seal, forced flush, one job of every segment to the last
    /// level (ids reserved as for a set), then `collect()`.
    pub fn compact(&mut self) -> Result<()> {
        let was = std::mem::replace(&mut self.in_maint, true);
        let r = (|| -> Result<()> {
            self.drain_running()?;
            self.seal_unsealed_vlog_segments()?;
            self.flush()?; // 10 §6.2: forced, so the merge sees every write (F-099)
            if let Some(id) = self.quarantined.keys().next() {
                return Err(Error::Unavailable(format!("segment {id} is quarantined: drop or repair it first")));
            }
            let last = self.policy.last_level();
            let mut all = Vec::new();
            for level in 0..=last {
                all.extend(self.healthy_refs_at(level)?);
            }
            if let Some(mut j) = self.begin_compaction(all, last)? {
                let bytes: u64 = j.inputs.iter().map(|r| r.pages as u64 * self.pager.page_size as u64).sum();
                let n = bytes.div_ceil(self.sb.segment_target_bytes.max(1) as u64) + j.inputs.len() as u64 + 1;
                j.ids = (self.sb.next_segment_id..self.sb.next_segment_id + n).collect();
                self.sb.next_segment_id += n;
                while !j.done {
                    self.compaction_step(&mut j, u64::MAX)?;
                }
                self.finish_compaction(j)?;
                self.publish()?;
            }
            Ok(())
        })();
        self.in_maint = was;
        r?;
        self.collect()
    }

    /// The pending running set, for `close` and `relocate`: run to completion.
    pub(crate) fn drain_running(&mut self) -> Result<()> {
        let step = u64::MAX;
        while let Some(mut job) = self.running.pop_front() {
            while !job.done() {
                let r = match &mut job {
                    MaintJob::Compact(j) => self.compaction_step(j, step),
                    MaintJob::Collect(j) => self.collection_step(j, step),
                };
                if let Err(e) = r {
                    self.running.push_front(job); // its outputs are still to be abandoned
                    return Err(e);
                }
            }
            match job {
                MaintJob::Compact(j) => self.finish_compaction(*j)?,
                MaintJob::Collect(j) => self.finish_collection(j.victim)?,
            }
            self.publish()?;
        }
        Ok(())
    }
}

pub(crate) type Running = VecDeque<MaintJob>;
