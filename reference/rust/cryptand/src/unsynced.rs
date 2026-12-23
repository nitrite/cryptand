//! `01-container.md` §2.2 (CFF 2.0): checking an unsynced superblock `U`
//! against `S`, the last synced one, before using it. Only what was written
//! since `S` is read, so the work is bounded by `sync_window`.

use std::collections::{BTreeMap, HashMap};

use crate::engine::Engine;
use crate::error::{corrupt, Result};
use crate::segment::value_kind;
use crate::vlog::{self, VlogPointer, DATA_OFFSET};

/// What `S` names: everything else is new.
pub struct SinceS {
    pub commit_id: u64,
    pub page_count: u64,
    /// Free extents of `S`'s tree 1, pinned or not: `start -> pages`.
    pub free: BTreeMap<u64, u64>,
    /// Value-log segments in `S`: `id -> (bytes, sealed)`.
    pub vlog: HashMap<u64, (u64, bool)>,
    /// The pages past the watermark of each value-log segment unsealed in
    /// `S`: `first page -> end page`. The open that seals it frees that tail.
    pub vlog_tails: BTreeMap<u64, u64>,
}

impl SinceS {
    pub fn of(e: &Engine) -> SinceS {
        let ps = e.pager.page_size as u64;
        SinceS {
            vlog_tails: e
                .vlog_stats
                .values()
                .filter(|v| !v.retired() && !v.sealed)
                .map(|v| ((v.start_page * ps + DATA_OFFSET as u64 + v.bytes).div_ceil(ps), v.start_page + v.pages as u64))
                .collect(),
            commit_id: e.sb.commit_id,
            page_count: e.sb.page_count,
            free: e.pager.free_list().iter().map(|x| (x.start_page, x.pages as u64)).collect(),
            vlog: e.vlog_stats.iter().filter(|(_, v)| !v.retired()).map(|(&id, v)| (id, (v.bytes, v.sealed))).collect(),
        }
    }

    fn is_new(&self, p: u64) -> bool {
        p >= self.page_count
            || self.free.range(..=p).next_back().is_some_and(|(&s, &n)| p < s + n)
            || self.vlog_tails.range(..=p).next_back().is_some_and(|(_, &end)| p < end)
    }

    /// Where a value-log segment's new bytes start; `None`: nothing is new.
    fn vlog_from(&self, id: u64) -> Option<u64> {
        match self.vlog.get(&id) {
            Some(&(_, true)) => None,
            Some(&(bytes, false)) => Some(bytes),
            None => Some(0),
        }
    }
}

impl Engine {
    /// 01 §2.2 rules 1–4 for this engine's superblock, `U`. `Err` means `U`
    /// must not be used.
    pub fn check_since(&mut self, s: &SinceS) -> Result<()> {
        let (lo, hi) = (s.commit_id, self.sb.commit_id);
        let is_new = |p: u64| s.is_new(p);
        // Rule 1–2: every copy-on-write tree, tree 1 included.
        for t in [
            &self.freelist,
            &self.catalog.tree,
            &self.catalog.by_id,
            &self.attributes.tree,
            &self.manifest.tree,
            &self.vlog_stats_tree,
            &self.checkpoints,
            &self.changefeed,
        ] {
            t.check_new(&mut self.pager, &is_new, lo, hi)?;
        }
        // Rule 1–2 for the trees rooted in catalog descriptors (R-trees,
        // vector graphs). Vector regions need nothing here: a commit that
        // writes one is synced (09 §6).
        // ponytail: reads each such tree whole, not only its new pages; walk
        // from the root like `check_new` if large indexes make opens slow.
        for (name, d) in crate::convert::index_trees(self)? {
            for p in crate::convert::index_tree_pages(&mut self.pager, &d)? {
                if !is_new(p) {
                    continue;
                }
                let (h, _) = self.pager.read_verified(p)?;
                if h.commit_id <= lo || h.commit_id > hi {
                    return corrupt(format!("index tree {name} page {p}: commit {} is not new", h.commit_id));
                }
            }
        }
        // Rule 4: value-log bytes past S's watermark parse, under the
        // segment's crc_seed; a new segment's head is new too.
        let ps = self.pager.page_size as u64;
        let segs: Vec<_> = self.vlog_stats.iter().filter(|(_, v)| !v.retired()).map(|(&id, v)| (id, v.start_page, v.bytes)).collect();
        for (id, start, bytes) in segs {
            let Some(from) = s.vlog_from(id) else { continue };
            if from == 0 {
                let raw = self.pager.read_page_clear(start)?;
                crate::container::PageHeader::verify(&raw, start)?;
                let head = vlog::VlogHead::parse(&raw)?;
                if head.segment_id != id || head.crc_seed <= lo || head.crc_seed > hi {
                    return corrupt(format!("value-log segment {id}: head is not new in ({lo}, {hi}]"));
                }
            }
            let seed = self.vlog_seed_of(id)?;
            let encrypted = self.vlog_encrypted(id)?;
            let mut off = from;
            while off < bytes {
                let at = start * ps + DATA_OFFSET as u64 + off;
                let head = self.pager.read_at(at, ((bytes - off) as usize).min(10))?;
                let (len, n) = crate::varint::get_uvar(&head)?;
                if len > bytes - off - n as u64 {
                    return corrupt(format!("value-log segment {id}: record at {off} runs past the watermark"));
                }
                let raw = self.pager.read_at(at, n + len as usize)?;
                off += vlog::decode_record(seed, &raw, encrypted)?.total_len as u64;
            }
        }
        // Rules 2 and 4: new segments, page by page, and their pointers into
        // new value-log bytes.
        for rf in self.all_refs()? {
            if !is_new(rf.start_page) {
                continue;
            }
            for p in rf.start_page..rf.start_page + rf.pages as u64 {
                let (h, _) = self.pager.read_verified(p)?;
                if h.commit_id <= lo || h.commit_id > hi {
                    return corrupt(format!("segment {} page {p}: commit {} is not new", rf.segment_id, h.commit_id));
                }
            }
            let seg = self.segment(&rf)?;
            for rec in seg.iter() {
                let rec = rec?;
                if rec.value_kind != value_kind::VLOG {
                    continue;
                }
                let p = VlogPointer::parse(&rec.value)?;
                // F-285: a dead record may name a segment collected since; `U`
                // does not name it, so it holds no new bytes.
                if self.vlog_stats.get(&p.segment_id).is_none_or(|v| v.retired()) {
                    continue;
                }
                if s.vlog_from(p.segment_id).is_none_or(|from| (p.offset as u64) < DATA_OFFSET as u64 + from) {
                    continue;
                }
                let vr = self.read_vlog_record(&p)?;
                let want = &crate::segment::user_part(&rec.internal_key)[4..];
                if vr.seq != rec.seq() || (!self.vlog_encrypted(p.segment_id)? && vr.key != want) {
                    return corrupt(format!("VLOG pointer ({}, {}) resolves to another record", p.segment_id, p.offset));
                }
            }
        }
        Ok(())
    }
}
