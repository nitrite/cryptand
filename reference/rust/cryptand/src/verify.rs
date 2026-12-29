//! `01-container.md` §9 and `04-segments.md` §11 — the verification pass.
//!
//! Verification **reports**; `13-operations.md` §3 specifies repair. The three
//! outcome classes are kept apart deliberately: a leak is repairable, a
//! double-allocation is corruption, and **a failed AEAD tag or `sb_mac` is
//! neither** — it is tampering, because "your disk has a bad sector" and
//! "someone edited your database" call for different responses.

use std::collections::HashMap;

use crate::container::PageHeader;
use crate::engine::Engine;
use crate::error::Result;
use crate::maint::record_len;
use crate::segment::{parse_internal_key, user_part};
use crate::vlog::{self, VlogPointer, DATA_OFFSET};

/// The page ids of an extent, refused rather than walked when it runs past the
/// end of the file.
///
/// `start_page` and `pages` come out of the file and are untrusted. Each caller
/// below inserts one map entry per page in the range, so an extent claiming
/// 0xFFFF_FFFF pages is four billion inserts and an allocation failure —
/// `14-security.md` §9.1's "MUST bounds-check ... **before allocating**"
/// applies to the verifier's own working set, not only to its decoders. The
/// leak report at the end of `page_accounting` already caps itself for exactly
/// this reason; these three callers did not.
fn extent_pages(start_page: u64, pages: u64, page_count: u64) -> Option<std::ops::Range<u64>> {
    if pages > page_count || start_page > page_count || start_page + pages > page_count {
        return None;
    }
    Some(start_page..start_page + pages)
}


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    Corruption,
    Tampering,
    Leak,
    Warning,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub class: Class,
    pub what: String,
}

#[derive(Clone, Debug, Default)]
pub struct VerifyReport {
    pub findings: Vec<Finding>,
    pub segments: u64,
    pub entries: u64,
    pub pages_reachable: u64,
    /// The leaked pages as `[start, end)` runs.
    pub leaks: Vec<(u64, u64)>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.findings.is_empty()
    }
    fn add(&mut self, class: Class, what: impl Into<String>) {
        self.findings.push(Finding { class, what: what.into() });
    }
    pub fn of(&self, class: Class) -> Vec<&Finding> {
        self.findings.iter().filter(|f| f.class == class).collect()
    }
}

pub trait EngineVerify {
    fn verify(&mut self) -> Result<VerifyReport>;
}

/// F-310: value-log pointers held back to be checked in file order. Updates
/// scatter the values of neighbouring keys over the file, and one random read
/// per scattered row took minutes on an aged file.
#[derive(Default)]
struct FileOrder {
    /// Where the last pointer into each segment ended. One that starts at or
    /// just after it is part of a run the disk reads ahead: checked at once.
    ends: HashMap<u64, u64>,
    /// `(segment, offset, len, raw_len, hash of the key)`.
    held: Vec<(u32, u32, u32, u32, u64)>,
}

/// Pointers held before they are sorted and read: 12 MB.
const HELD: usize = 1 << 19;
/// Reading through a gap this small beats a second read.
const GAP: u64 = 128 << 10;
/// The most read at once (one record may be longer).
const CHUNK: u64 = 1 << 20;

impl EngineVerify for Engine {
    fn verify(&mut self) -> Result<VerifyReport> {
        if let Some(r) = self.verify_walk(true)? {
            return Ok(r);
        }
        // A held pointer failed: once more in key order, which names the cell.
        Ok(self.verify_walk(false)?.expect("nothing is held in key order"))
    }
}

impl Engine {
    /// Checks and forgets every held pointer; false if one failed.
    fn check_held(&mut self, o: &mut FileOrder) -> Result<bool> {
        o.held.sort_unstable();
        let mut i = 0;
        while i < o.held.len() {
            let (seg, from, ..) = o.held[i];
            let (mut to, mut n) = (from as u64, i);
            while let Some(&(s, at, len, ..)) = o.held.get(n) {
                let end = at as u64 + len as u64;
                if s != seg || at as u64 > to + GAP || (n > i && end > from as u64 + CHUNK) {
                    break;
                }
                (to, n) = (to.max(end), n + 1);
            }
            let start = self.vlog_stats[&(seg as u64)].start_page * self.pager.page_size as u64;
            let Ok(buf) = self.pager.read_at(start + from as u64, (to - from as u64) as usize) else { return Ok(false) };
            for &(_, offset, len, raw_len, hash) in &o.held[i..n] {
                let p = VlogPointer { segment_id: seg as u64, offset, len, raw_len };
                let at = (offset - from) as usize;
                match self.record_info_of(&p, &buf[at..at + len as usize]) {
                    Ok(v) if crate::hash::cfh64(&v.key) == hash && v.raw == v.key.len() as u64 + raw_len as u64 => {}
                    _ => return Ok(false),
                }
            }
            i = n;
        }
        o.held.clear();
        Ok(true)
    }

    /// 01 §9 step 4: every record's CRC, those no index entry names included
    /// (F-318). Needs no key.
    fn check_records(&mut self, id: u64) -> Result<()> {
        let (seed, encrypted) = (self.vlog_seed_of(id)?, self.vlog_encrypted(id)?);
        let s = &self.vlog_stats[&id];
        let base = s.start_page * self.pager.page_size as u64;
        let mut cursor = DATA_OFFSET as u64;
        let end = cursor + s.bytes;
        let (mut buf, mut at) = (Vec::new(), cursor);
        while cursor < end {
            let from = (cursor - at) as usize;
            let len = match record_len(&buf[from..]) {
                Some(len) if len <= (buf.len() - from) as u64 => len,
                _ => {
                    let len = self.record_len_at(id, cursor, end)?;
                    at = cursor;
                    buf = self.pager.read_at(base + at, len.max(CHUNK).min(end - at) as usize)?;
                    len
                }
            };
            let from = (cursor - at) as usize;
            vlog::decode_record(seed, &buf[from..from + len as usize], encrypted)?;
            cursor += len;
        }
        Ok(())
    }

    /// `None`: a pointer checked in `file_order` failed.
    fn verify_walk(&mut self, file_order: bool) -> Result<Option<VerifyReport>> {
        let mut order = FileOrder::default();
        self.flush_reserved()?;
        let mut r = VerifyReport::default();

        // Step 1 — validate both superblocks.
        for slot in 0..2u8 {
            match self.pager.read_slot(slot) {
                Ok(b) => {
                    if let Err(e) = crate::container::Superblock::parse(&b) {
                        // One invalid slot is normal on a fresh file: slots are
                        // written alternately, so slot B is empty until commit 2.
                        // F-070: the open slot is valid by construction, so
                        // this is the fallback, and a power cut during a
                        // superblock write leaves exactly this (01 §2's
                        // alternate-slot rule). The next commit rewrites it.
                        if self.sb.commit_id > 2 {
                            r.add(
                                Class::Warning,
                                format!("superblock slot {slot} (the fallback, rewritten by the next commit): {e}"),
                            );
                        }
                    }
                }
                Err(e) => r.add(Class::Corruption, format!("superblock slot {slot}: {e}")),
            }
        }
        // Step 8 — with a key, `sb_mac` is verified. Without one, steps 1–7
        // still run: that is the point of leaving headers in the clear.
        // F-081: the slot on disk, not `self.sb`: between commits the
        // in-memory copy has moved on and its `sb_mac` is the last commit's.
        if self.keys.is_some() {
            let slot = self.pager.last_slot as u8;
            let on_disk = self.pager.read_slot(slot).and_then(|b| crate::container::Superblock::parse(&b));
            match on_disk {
                Ok(sb) => {
                    if let Err(e) = self.keys.as_ref().unwrap().verify_superblock(&sb) {
                        r.add(Class::Tampering, e.to_string());
                    }
                }
                Err(e) => r.add(Class::Corruption, format!("superblock slot {slot}: {e}")),
            }
        }

        let refs = self.all_refs()?;
        r.segments = refs.len() as u64;
        const BLOB_OWNER: u64 = u64::MAX - 3;
        // F-165: owned runs `(start, end, owner)`, swept once at step 7. A map
        // entry per page cost O(pages): ~8.6M at 10^8 documents.
        let mut reachable: Vec<(u64, u64, u64)> = Vec::new();
        // Pages 0 and 1 are the superblock slots.
        reachable.push((0, 2, u64::MAX));

        for rf in &refs {
            let seg = match self.segment(rf) {
                Ok(s) => s,
                Err(e) => {
                    r.add(Class::Corruption, format!("segment {}: {e}", rf.segment_id));
                    continue;
                }
            };
            // Step 2 — page checksums.
            if let Err(e) = seg.verify_checksums() {
                r.add(Class::Corruption, format!("segment {}: {e}", rf.segment_id));
                continue;
            }
            // §11 invariant 5 — the manifest entry, including `level` and
            // `group`, matches the header. The redundancy has to be *complete*
            // for `13-operations.md` §3's rebuild claim to hold.
            let h = &seg.header;
            if h.level != rf.level || h.group != rf.group || h.segment_id != rf.segment_id {
                r.add(
                    Class::Corruption,
                    format!(
                        "segment {} header says L{}.g{} but the manifest says L{}.g{}",
                        rf.segment_id, h.level, h.group, rf.level, rf.group
                    ),
                );
            }
            if h.min_seq != rf.min_seq || h.max_seq != rf.max_seq || h.entry_count != rf.entries {
                r.add(
                    Class::Corruption,
                    format!("segment {} header and manifest disagree on seq or entry counts", rf.segment_id),
                );
            }

            // §11 invariants 1, 5, 7 and §9 step 4.
            let filter = seg.filter()?;
            let mut prev: Option<Vec<u8>> = None;
            let mut count = 0u64;
            let mut min_seq = u64::MAX;
            let mut max_seq = 0u64;
            for rec in seg.iter() {
                let rec = rec?;
                count += 1;
                if let Some(p) = &prev {
                    if p >= &rec.internal_key {
                        r.add(
                            Class::Corruption,
                            format!("segment {}: internal keys do not strictly increase", rf.segment_id),
                        );
                    }
                }
                prev = Some(rec.internal_key.clone());
                let parsed = parse_internal_key(&rec.internal_key)?;
                min_seq = min_seq.min(parsed.seq);
                max_seq = max_seq.max(parsed.seq);
                // Invariant 7 — every key in a segment passes its filter.
                if let Some(f) = &filter {
                    if !f.may_contain(user_part(&rec.internal_key)) {
                        r.add(
                            Class::Corruption,
                            format!(
                                "segment {}: a key it holds fails its own filter (a false negative)",
                                rf.segment_id
                            ),
                        );
                    }
                }
                // §11 invariant 5 — min_key/max_key *bound* the contents.
                if rec.internal_key < rf.min_key || rec.internal_key > rf.max_key {
                    r.add(
                        Class::Corruption,
                        format!("segment {}: an entry falls outside its declared key bounds", rf.segment_id),
                    );
                }
                // F-048: a BLOB (01 §5, written by Java) owns its own extent.
                // Unclaimed, its pages read as leaks and `repair` freed them.
                if rec.value_kind == crate::segment::value_kind::BLOB && rec.value.len() == 16 {
                    let start = u64::from_le_bytes(rec.value[0..8].try_into().unwrap());
                    let len = u32::from_le_bytes(rec.value[8..12].try_into().unwrap()) as u64;
                    let ps = self.pager.page_size as u64;
                    // The blob's own head page says how it is chunked (F-073).
                    let enc = self
                        .pager
                        .read_page_clear(start)
                        .and_then(|b| crate::container::PageHeader::parse(&b))
                        .map_or(self.sb.cipher != 0, |h| h.encrypted());
                    let chunk = if enc { ps - 24 } else { ps };
                    let head = chunk - crate::container::PAGE_HEADER_BYTES as u64;
                    let pages = 1 + len.saturating_sub(head).div_ceil(chunk);
                    // Versions of one key may share a blob; only a foreign owner collides.
                    reachable.push((start, start.saturating_add(pages), BLOB_OWNER));
                }
                // §9 step 4 and §11 invariant 8.
                if rec.value_kind == crate::segment::value_kind::VLOG {
                    let p = VlogPointer::parse(&rec.value)?;
                    // F-081: a retired segment's stats stay in memory for older
                    // snapshots after its pages are reused; it is as gone as
                    // one whose tree-7 entry was dropped.
                    match self.vlog_stats.get(&p.segment_id).filter(|s| !s.retired()).cloned() {
                        // F-048: GC frees a segment once no reader resolves into it
                        // (§6.8) and F-043 drops its tree-7 entry, so a superseded,
                        // deleted, range-deleted or expired cell may name it. It
                        // is corruption only if a read of the key actually fails.
                        None if {
                            let uk = user_part(&rec.internal_key);
                            let tree = u32::from_be_bytes(uk[0..4].try_into().unwrap());
                            crate::cke::decode_all(&uk[4..]).is_ok_and(|k| self.get(tree, &k).is_ok())
                        } => {}
                        None => r.add(
                            Class::Corruption,
                            format!("VLOG pointer names unknown value-log segment {}", p.segment_id),
                        ),
                        Some(s) => {
                            if let Err(e) = vlog::check_pointer_in_bounds(&p, &s, vlog::DATA_OFFSET) {
                                r.add(Class::Corruption, e.to_string());
                            } else if file_order && {
                                let end = order.ends.insert(p.segment_id, p.offset as u64 + p.len as u64);
                                !end.is_some_and(|e| (e..e + GAP).contains(&(p.offset as u64)))
                            } {
                                let hash = crate::hash::cfh64(&user_part(&rec.internal_key)[4..]);
                                order.held.push((p.segment_id as u32, p.offset, p.len, p.raw_len, hash));
                                if order.held.len() == HELD && !self.check_held(&mut order)? {
                                    return Ok(None);
                                }
                            } else {
                                match self.record_info(&p) {
                                    Err(e) => r.add(Class::Corruption, e.to_string()),
                                    Ok(vr) => {
                                        let want = &user_part(&rec.internal_key)[4..];
                                        if vr.key != want {
                                            r.add(
                                                Class::Corruption,
                                                format!(
                                                    "VLOG record at ({}, {}) stores a different key \
                                                     than the entry pointing at it",
                                                    p.segment_id, p.offset
                                                ),
                                            );
                                        }
                                        // 04 §6.4; `live_totals` counts by it.
                                        if vr.raw != want.len() as u64 + p.raw_len as u64 {
                                            r.add(
                                                Class::Corruption,
                                                format!(
                                                    "VLOG pointer to ({}, {}) says {} value bytes, the record holds {}",
                                                    p.segment_id,
                                                    p.offset,
                                                    p.raw_len,
                                                    vr.raw - vr.key.len() as u64
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            r.entries += count;
            if count != rf.entries {
                r.add(
                    Class::Corruption,
                    format!("segment {}: {count} entries walked, manifest says {}", rf.segment_id, rf.entries),
                );
            }
            if count > 0 && (min_seq != h.min_seq || max_seq != h.max_seq) {
                r.add(
                    Class::Corruption,
                    format!("segment {}: min_seq/max_seq do not match its contents", rf.segment_id),
                );
            }
            match extent_pages(rf.start_page, rf.pages as u64, self.pager.page_count) {
                None => r.add(
                    Class::Corruption,
                    format!(
                        "segment {} claims {} pages from {}, but the file holds {}",
                        rf.segment_id, rf.pages, rf.start_page, self.pager.page_count
                    ),
                ),
                Some(range) => reachable.push((range.start, range.end, rf.segment_id)),
            }
        }

        if !self.check_held(&mut order)? {
            return Ok(None);
        }

        // Step 3 and §3.1.1 — a levelled level's segments MUST NOT overlap **in
        // user keys**, `u32be(tree_id) || CKE(key)`. Testing this on whole
        // internal keys is wrong: they carry `~seq`, so two segments holding
        // different versions of one key test as disjoint while the level has
        // quietly stopped being disjoint and reads return stale versions.
        // §11 invariant 6: "Segments at the last level do not overlap; segments
        // within one tiered level-group do not overlap." **L0 is excluded**,
        // and deliberately: §3.1 makes it the overlapping level, one segment
        // per memtable-shard flush.
        let last = self.policy.last_level();
        for level in 1..=last {
            let mut groups: HashMap<u8, Vec<&crate::manifest::SegmentRef>> = HashMap::new();
            for rf in refs.iter().filter(|r| r.level == level) {
                groups.entry(rf.group).or_default().push(rf);
            }
            for (g, mut list) in groups {
                list.sort_by(|a, b| a.min_key.cmp(&b.min_key));
                for w in list.windows(2) {
                    let a_max = user_part(&w[0].max_key);
                    let b_min = user_part(&w[1].min_key);
                    if a_max >= b_min {
                        r.add(
                            Class::Corruption,
                            format!(
                                "segments {} and {} overlap in user keys at level {level} group {g}",
                                w[0].segment_id, w[1].segment_id
                            ),
                        );
                    }
                }
            }
        }

        // §11 invariants 8b, 9 and 10.
        let sound = !r.findings.iter().any(|f| f.class != Class::Leak && f.class != Class::Warning);
        // Damage hides entries, so nothing below is compared then.
        let (live, key_bytes) = if sound { self.live_totals()? } else { Default::default() };
        if sound && self.recount_key_bytes {
            self.sb.live_key_bytes = key_bytes;
            self.unflushed_key_bytes = 0;
        } else if sound && self.sb.live_key_bytes != key_bytes {
            r.add(
                Class::Corruption,
                format!("live_key_bytes is {}, the index holds {key_bytes}", self.sb.live_key_bytes),
            );
        }
        for (id, s) in self.vlog_stats.clone() {
            if s.pages == 0 || s.retired() {
                continue;
            }
            // Invariant 10 (04 §6.7): exact. Damage above already hides entries.
            let (bytes, raw, records) = live.get(&id).copied().unwrap_or_default();
            if sound && (s.live_bytes, s.live_raw, s.live_records) != (bytes, raw, records) {
                r.add(
                    Class::Corruption,
                    format!(
                        "value-log segment {id}: tree 7 counts live {}/{}/{} (bytes/raw/records), the index holds {bytes}/{raw}/{records}",
                        s.live_bytes, s.live_raw, s.live_records
                    ),
                );
            }
            let head_page = self.pager.read_page(s.start_page)?;
            match crate::vlog::VlogHead::parse(&head_page) {
                Err(e) => r.add(Class::Corruption, format!("value-log segment {id}: {e}")),
                Ok(h) => {
                    if h.segment_id != s.segment_id
                        || h.stream as u8 != s.stream
                    {
                        r.add(
                            Class::Corruption,
                            format!(
                                "value-log segment {id}: head page and tree 7 disagree on immutable identity"
                            ),
                        );
                    }
                }
            }
            if let Err(e) = self.check_records(id) {
                r.add(Class::Corruption, format!("value-log segment {id}: {e}"));
            }
            match extent_pages(s.start_page, s.pages as u64, self.pager.page_count) {
                None => r.add(
                    Class::Corruption,
                    format!(
                        "value-log segment {} claims {} pages from {}, but the file holds {}",
                        s.segment_id, s.pages, s.start_page, self.pager.page_count
                    ),
                ),
                Some(range) => reachable.push((range.start, range.end, u64::MAX - 1)),
            }
        }

        // Step 7 — reconcile reachable pages against the free tree, and report
        // leaks (neither reachable nor free) and double-allocations.
        for t in [
            &self.catalog.tree,
            &self.catalog.by_id,
            &self.attributes.tree,
            &self.manifest.tree,
            &self.vlog_stats_tree,
            &self.checkpoints,
            &self.changefeed,
            &self.freelist,
        ] {
            let mut pages = Vec::new();
            let tree = crate::cow::CowTree::new(t.tree_id, t.root, t.root_nonce);
            tree.reachable(&mut self.pager, &mut pages)?;
            reachable.extend(pages.into_iter().map(|p| (p, p + 1, u64::MAX - 2)));
        }
        // F-079: trees rooted in their descriptors (R-trees, vector graphs,
        // Java's and Dart's trees 4 and 5) and vector regions. Unclaimed, they
        // read as leaks and `repair` freed them.
        let mut claims: Vec<(u64, u64, String)> = Vec::new();
        for (name, d) in crate::convert::index_trees(self)? {
            match crate::convert::index_tree_pages(&mut self.pager, &d) {
                Ok(pages) => claims.extend(pages.into_iter().map(|p| (p, 1, name.clone()))),
                Err(e) => r.add(Class::Corruption, format!("index tree {name}: {e}")),
            }
        }
        for (name, _, start) in crate::convert::vector_regions(self)? {
            match self.pager.read_page_clear(start).and_then(|b| PageHeader::parse(&b)) {
                Ok(h) => claims.push((start, h.extent_pages.max(1) as u64, format!("vector region of {name}"))),
                Err(e) => r.add(Class::Corruption, format!("vector region of {name} at page {start}: {e}")),
            }
        }
        // Each claim is its own owner (tag `CLAIM - i`), so two claims collide.
        const CLAIM: u64 = u64::MAX - 4;
        for (i, (start, pages, what)) in claims.iter().enumerate() {
            match extent_pages(*start, *pages, self.pager.page_count) {
                None => r.add(Class::Corruption, format!("{what} claims {pages} pages from {start}, past the file")),
                Some(range) => reachable.push((range.start, range.end, CLAIM - i as u64)),
            }
        }
        let page_count = self.pager.page_count;
        let mut free: Vec<(u64, u64)> = self
            .pager
            .free_list()
            .into_iter()
            .filter_map(|e| extent_pages(e.start_page, e.pages as u64, page_count))
            .map(|r| (r.start, r.end))
            .collect();
        // 01 §6: a running job's placed outputs are free in tree 1.
        free.extend(self.held_outputs.iter().map(|(&s, &(n, _))| (s, s + n as u64)));
        // Pages an edit since the last commit orphaned, which the next commit
        // moves into the list (`persist_freelist`). Opening a file whose writer
        // left a value-log segment unsealed edits tree 7 (§2.1 step 8), and
        // without these a verify straight after that open reported the old
        // root as a leak -- on every file the Dart implementation saves.
        for t in [
            &self.catalog.tree,
            &self.catalog.by_id,
            &self.attributes.tree,
            &self.manifest.tree,
            &self.vlog_stats_tree,
            &self.checkpoints,
            &self.changefeed,
            &self.freelist,
        ] {
            free.extend(t.freed.iter().map(|&p| (p, p + 1)));
        }
        let name = |tag: u64| match tag {
            u64::MAX => "the superblock".to_string(),
            t if t == u64::MAX - 1 => "the value log".to_string(),
            t if t == u64::MAX - 2 => "a tree".to_string(),
            BLOB_OWNER => "a blob".to_string(),
            t if t <= CLAIM && CLAIM - t < claims.len() as u64 => claims[(CLAIM - t) as usize].2.clone(),
            t => t.to_string(),
        };
        // One sweep in start order. Two owned runs with different owners
        // overlapping is the double-allocation; a page no run covers is a leak.
        reachable.sort_unstable_by_key(|&(s, e, _)| (s, e));
        free.sort_unstable();
        let (mut owned_end, mut owned_by, mut union) = (0u64, u64::MAX, 0u64);
        for &(start, end, owner) in &reachable {
            if start < owned_end && owner != owned_by {
                for p in start..end.min(owned_end) {
                    r.add(
                        Class::Corruption,
                        format!("page {p} is allocated to both {} and {}", name(owned_by), name(owner)),
                    );
                }
            }
            union += end.saturating_sub(start.max(owned_end));
            if end > owned_end {
                (owned_end, owned_by) = (end, owner);
            }
        }
        r.pages_reachable = union;
        // A page both free and in use is handed out again by the next allocation.
        let mut i = 0;
        for &(start, end) in &free {
            while reachable.get(i).is_some_and(|r| r.1 <= start) {
                i += 1;
            }
            for &(s, e, owner) in reachable[i..].iter().take_while(|r| r.0 < end) {
                if e > start {
                    r.add(
                        Class::Corruption,
                        format!("pages {}..{} are both free and in use by {}", s.max(start), e.min(end), name(owner)),
                    );
                }
            }
        }
        let (mut covered, mut i, mut j) = (2u64, 0, 0);
        while covered < page_count {
            // The next run of either kind, by start.
            let next = match (reachable.get(i), free.get(j)) {
                (Some(a), Some(b)) if a.0 <= b.0 => {
                    i += 1;
                    (a.0, a.1)
                }
                (_, Some(b)) => {
                    j += 1;
                    (b.0, b.1)
                }
                (Some(a), None) => {
                    i += 1;
                    (a.0, a.1)
                }
                (None, None) => (page_count, page_count),
            };
            if covered < next.0.min(page_count) {
                r.leaks.push((covered, next.0.min(page_count)));
            }
            for p in covered..next.0.min(page_count) {
                r.add(Class::Leak, format!("page {p} is neither reachable nor free"));
            }
            covered = covered.max(next.1).max(next.0.min(page_count));
        }
        // §9 step 7, 01 §6: a free extent lies inside the file. A cut below
        // the fallback slot's page_count leaves its free tree naming pages
        // the file no longer holds.
        let ps = self.pager.page_size as u64;
        for &(start, end) in &free {
            if self.pager.ensure_within(start * ps, (end - start) * ps).is_err() {
                r.add(Class::Corruption, format!("free extent claims {} pages from {start}, but the file ends before it", end - start));
            }
        }

        // §11 invariant 11 (04 §6.7): used ≤ space_bound, unless no eligible
        // victim exists or the last commit alone carried it over. The file
        // cannot say which, so a warning, never corruption.
        let (used, _) = self.space_used_and_live();
        let (_, bound) = self.space_levels();
        if used > bound && self.pick_victim().is_some() {
            r.add(Class::Warning, format!("used {used} B is over space_bound {bound} B with an eligible victim"));
        }

        Ok(Some(r))
    }
}

/// A single page's checksum, used by containment: a caller that reads a page
/// and gets this error names the segment and quarantines it.
pub fn verify_page(page: &[u8], page_id: u64) -> Result<PageHeader> {
    PageHeader::verify(page, page_id)
}
