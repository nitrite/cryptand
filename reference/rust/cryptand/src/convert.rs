//! `13-operations.md` §5 `encrypt()` and `14-security.md` §8.3/§8.4: turning
//! encryption on in place (F-072).
//!
//! `encrypt()` switches the mode — `cipher = 1`, a keyslot, the open value-log
//! segments sealed — in one commit. From then on every page and every new
//! value-log segment is written encrypted, and a reader decides per page
//! (`flags.ENCRYPTED`), per value-log segment (head byte 39) and per blob
//! (its head page), never from `cipher`. [`ConvertApi::convert_step`] then
//! rewrites what is still plaintext, one kind of object per step; a file
//! interrupted anywhere is a valid file and the next call carries on.
//!
//! A plaintext page may be full to `page_size − 40`, which leaves no room for
//! the 16-byte tag, so pages are re-laid (compaction, tree rebuilds), never
//! re-sealed in place.

use std::collections::HashSet;

use crate::container::{feature, Durability, PageHeader};
use crate::engine::Engine;
use crate::error::{invalid, Result};
use crate::security::{keyslot, make_keyslot, random_bytes, KeyRing};
use crate::spaceapi::Step;
use crate::catalog::TreeDescriptor;
use crate::value::{NumType, Value};
use crate::vector::Region;
use crate::cow::CowTree;
use crate::rtree::{RTreeNode, SpatialEntry};

/// 14 §8.3: "an implementation MUST expose the fraction converted". Counted
/// in objects, each rewritten whole: segments, tree pages, value-log segments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conversion {
    pub converted: u64,
    pub remaining: u64,
}

impl Conversion {
    pub fn done(&self) -> bool {
        self.remaining == 0
    }
    pub fn fraction(&self) -> f64 {
        let all = self.converted + self.remaining;
        if all == 0 { 1.0 } else { self.converted as f64 / all as f64 }
    }
}

/// The explicit confirmation `decrypt()` requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmDecrypt {
    No,
    RemoveEncryption,
}

pub trait ConvertApi {
    /// Turns encryption on: `kdf` 0 is a raw 32-byte key, 1 Argon2id.
    fn encrypt(&mut self, credential: &[u8], kdf: u8, t_cost: u32, m_cost_kib: u32, lanes: u32) -> Result<()>;
    /// 14 §8.3's mirror, which "MUST make the user confirm it, because it is a
    /// silent downgrade of everything": refused unless `confirm` is
    /// [`ConfirmDecrypt::RemoveEncryption`]. Switches the write mode to
    /// plaintext; `cipher` and the keyslots stay until [`ConvertApi::convert_step`]
    /// has rewritten every encrypted object, then one step clears them.
    /// Not persisted: after a reopen, call it again to carry on.
    fn decrypt(&mut self, confirm: ConfirmDecrypt) -> Result<()>;
    /// Rewrites one kind of object not yet in the target mode, then commits.
    fn convert_step(&mut self) -> Result<Step>;
    /// What is converted and what is not, read from the objects themselves.
    fn conversion(&mut self) -> Result<Conversion>;
    /// True only when the file is encrypted and nothing plaintext remains
    /// (14 §8.3: never a reassuring answer while plaintext remains).
    fn fully_encrypted(&mut self) -> Result<bool>;
}

struct Census {
    /// Objects not yet in the target mode (`plain_*` when encrypting).
    plain_segments: Vec<crate::manifest::SegmentRef>,
    plain_tree_pages: u64,
    plain_vlog: Vec<u64>,
    /// Vector regions (F-072 g), by the descriptor that names them.
    plain_regions: Vec<(String, TreeDescriptor, u64)>,
    plain_index_trees: Vec<(String, TreeDescriptor)>,
    converted: u64,
}

/// Every index tree: a descriptor with a root that is not levelled (an R-tree,
/// a vector graph, Java's and Dart's trees 4 and 5). Tree 3 is the engine's
/// own `catalog.by_id`, handled with the superblock's trees (F-079).
pub(crate) fn index_trees(e: &mut Engine) -> Result<Vec<(String, TreeDescriptor)>> {
    Ok(e.catalog
        .all(&mut e.pager)?
        .into_iter()
        .filter(|(_, d)| d.root().unwrap_or(0) != 0 && !d.levelled() && d.tree_id() != crate::catalog::tree_id::TREE_INDEX)
        .collect())
}

fn spatial_dims(d: &TreeDescriptor) -> u8 {
    d.param_u64("dimensions").unwrap_or(2) as u8
}

fn is_spatial(d: &TreeDescriptor) -> bool {
    d.param_str("index_type") == Some(crate::catalog::index_type::SPATIAL)
}

/// One R-tree's pages and its leaf rows, walked from the root.
/// `keep_rows` false collects pages only: verify at 10^7 rows held ~800 MB of
/// leaf entries it never read (F-202).
fn rtree_walk(pager: &mut crate::pager::Pager, d: &TreeDescriptor, keep_rows: bool) -> Result<(Vec<u64>, Vec<SpatialEntry>)> {
    let (mut pages, mut rows, mut stack) = (Vec::new(), Vec::new(), vec![(d.root().unwrap_or(0), d.root_nonce())]);
    while let Some((p, nonce)) = stack.pop() {
        let (_h, raw) = pager.read_bound(p, nonce)?;
        let n = RTreeNode::parse(&raw, spatial_dims(d))?;
        pages.push(p);
        for x in n.entries {
            if n.is_leaf {
                if keep_rows {
                    rows.push(SpatialEntry { bbox: x.bbox, id: x.payload });
                }
            } else {
                stack.push((x.payload as u64, x.child_nonce));
            }
        }
    }
    Ok((pages, rows))
}

/// The pages of one index tree, walked in its own format.
pub(crate) fn index_tree_pages(pager: &mut crate::pager::Pager, d: &TreeDescriptor) -> Result<Vec<u64>> {
    if is_spatial(d) {
        return Ok(rtree_walk(pager, d, false)?.0);
    }
    let mut out = Vec::new();
    CowTree::new(d.tree_id(), d.root().unwrap_or(0), d.root_nonce()).reachable(pager, &mut out)?;
    Ok(out)
}

/// An open index named `name` re-lays itself in this step; false if none is open.
fn relay_open_index(e: &mut Engine, name: &str) -> Result<bool> {
    if let Some(ix) = e.spatial_indexes.iter_mut().find(|i| i.name == name) {
        ix.mark_dirty();
    } else if e.vector_indexes.iter().any(|i| i.name == name) {
        let mut vx = std::mem::take(&mut e.vector_indexes);
        let r = vx.iter_mut().find(|i| i.name == name).unwrap().convert_in_place(e);
        e.vector_indexes = vx;
        r?;
    } else {
        return Ok(false);
    }
    e.commit_indexes()?;
    Ok(true)
}

/// Every vector region in the file, found through the descriptors that name
/// them (`09-vector.md` §5's `params.vector_region`): the engine keeps no list.
pub(crate) fn vector_regions(e: &mut Engine) -> Result<Vec<(String, TreeDescriptor, u64)>> {
    Ok(e.catalog
        .all(&mut e.pager)?
        .into_iter()
        .filter_map(|(name, d)| d.param_u64("vector_region").filter(|&p| p != 0).map(|p| (name, d, p)))
        .collect())
}

fn census(e: &mut Engine) -> Result<Census> {
    e.flush_reserved()?;
    // The target: encrypted, unless `decrypt()` is under way.
    let want = !e.pager.write_clear;
    let mut c = Census {
        plain_segments: Vec::new(),
        plain_tree_pages: 0,
        plain_vlog: Vec::new(),
        plain_regions: Vec::new(),
        plain_index_trees: Vec::new(),
        converted: 0,
    };
    for r in e.all_refs()? {
        if page_encrypted(e, r.start_page)? == want {
            c.converted += 1;
        } else {
            c.plain_segments.push(r);
        }
    }
    let mut pages = Vec::new();
    for t in [
        &e.catalog.tree,
        &e.catalog.by_id,
        &e.attributes.tree,
        &e.manifest.tree,
        &e.vlog_stats_tree,
        &e.checkpoints,
        &e.changefeed,
    ] {
        t.reachable(&mut e.pager, &mut pages)?;
    }
    for p in pages.into_iter().collect::<HashSet<_>>() {
        if page_encrypted(e, p)? == want {
            c.converted += 1;
        } else {
            c.plain_tree_pages += 1;
        }
    }
    let ids: Vec<u64> = e.vlog_stats.values().filter(|s| !s.retired() && s.pages > 0).map(|s| s.segment_id).collect();
    for id in ids {
        if e.vlog_encrypted(id)? == want {
            c.converted += 1;
        } else {
            c.plain_vlog.push(id);
        }
    }
    for r in vector_regions(e)? {
        if page_encrypted(e, r.2)? == want {
            c.converted += 1;
        } else {
            c.plain_regions.push(r);
        }
    }
    for (name, d) in index_trees(e)? {
        let mut plain = false;
        for p in index_tree_pages(&mut e.pager, &d)? {
            if page_encrypted(e, p)? == want {
                c.converted += 1;
            } else {
                plain = true;
            }
        }
        if plain {
            c.plain_index_trees.push((name, d));
        }
    }
    Ok(c)
}

fn page_encrypted(e: &mut Engine, page: u64) -> Result<bool> {
    Ok(PageHeader::parse(&e.pager.read_page_clear(page)?)?.encrypted())
}

impl ConvertApi for Engine {
    fn encrypt(&mut self, credential: &[u8], kdf: u8, t_cost: u32, m_cost_kib: u32, lanes: u32) -> Result<()> {
        if self.conv_pending && self.pager.write_clear && self.keys.is_some() {
            // 14 §8.3: a decrypt still waiting for a snapshot's pinned
            // segments has its keys and cipher; encrypting converts back.
            self.conv_pending = false;
            self.conv_phase = 0;
            self.pager.write_clear = false;
            self.commit(Durability::Sync)?;
            return Ok(());
        }
        if self.sb.cipher != 0 {
            return invalid("the file is already encrypted");
        }
        self.conv_pending = false;
        self.conv_phase = 0;
        // 14 §8.3 (49665d3), as shrink() starts: one ordinary sync commit in
        // the old mode, then the running jobs finish (their pages were laid
        // out for the old tag reserve) before the seal.
        self.commit(Durability::Sync)?;
        self.drain_running()?;
        // Their records would be the wrong kind for an encrypted tail.
        self.seal_unsealed_vlog_segments()?;
        let master = random_bytes::<32>();
        let slot = make_keyslot(&master, &self.sb.database_uuid, 0, credential, kdf, t_cost, m_cost_kib, lanes, "keyslot 0")?;
        self.sb.keyslots[..keyslot::SIZE].copy_from_slice(&slot.encode());
        self.sb.cipher = 1;
        self.sb.value_codec = crate::codec::NONE;
        self.sb.set_feature(feature::CIPHER, true);
        self.sb.set_feature(feature::CONVERTING, false);
        self.refresh_strict();
        self.keys = Some(KeyRing::from_master(master, self.sb.database_uuid, 0));
        self.commit(Durability::Sync)?;
        Ok(())
    }

    fn decrypt(&mut self, confirm: ConfirmDecrypt) -> Result<()> {
        if confirm != ConfirmDecrypt::RemoveEncryption {
            return invalid("decrypt() removes encryption from the whole file; it needs ConfirmDecrypt::RemoveEncryption");
        }
        if self.sb.cipher == 0 || self.keys.is_none() {
            return invalid("the file is not encrypted, or is not unlocked");
        }
        self.conv_pending = false;
        self.conv_phase = 0;
        // 14 §8.3 (49665d3): as encrypt() above.
        self.commit(Durability::Sync)?;
        self.drain_running()?;
        self.seal_unsealed_vlog_segments()?;
        self.arm()?; // the cipher stays installed: encrypted pages must still read
        self.pager.write_clear = true;
        self.sb.set_feature(feature::CONVERTING, false);
        self.refresh_strict();
        self.commit(Durability::Sync)?;
        Ok(())
    }

    // ponytail: one step is one whole kind of object (all plaintext segments,
    // all tree pages, all plaintext value-log segments), not a slice bounded by
    // `max_foreground_stall_ms` (12 §4). Slice each phase if a large file's
    // conversion stalls a foreground caller.
    fn convert_step(&mut self) -> Result<Step> {
        if self.sb.cipher == 0 || self.keys.is_none() {
            return invalid("the file is not encrypted, or is not unlocked; call encrypt() first");
        }
        // F-195/F-196: an open index holds copied pages and its own root; it
        // re-lays itself (Java's registerOwner) rather than being rebuilt
        // under it. Written back first, so the census sees what it holds.
        self.commit_indexes()?;
        // 14 §8.3: phase 0 = (a)-(d) value log, 1 = (e) all segments, 2 = finish.
        match self.conv_phase {
            0 => {
                let want = !self.pager.write_clear;
                self.convert_value_log(want)?;
                self.conv_phase = 1;
                return Ok(Step::More);
            }
            1 => {
                self.convert_segments()?;
                self.conv_phase = 2;
                return Ok(Step::More);
            }
            _ => {}
        }
        let c = census(self)?;
        if !c.plain_segments.is_empty() || c.plain_tree_pages > 0 || !c.plain_vlog.is_empty() {
            self.conv_phase = 0; // written in the old mode since: go round again
            return Ok(Step::More);
        } else if !c.plain_regions.is_empty() {
            // Re-laid, never re-sealed in place: the chunk size differs.
            for (name, d, start) in c.plain_regions {
                if relay_open_index(self, &name)? {
                    continue;
                }
                let old = Region::open(&mut self.pager, start)?;
                let new = old.relocate(&mut self.pager)?;
                self.pager.free_extent(old.start_page, old.pages, self.sb.commit_id);
                let d = d.with_param("vector_region", Some(Value::int(NumType::U64, new.start_page as i128)));
                self.catalog.put(&mut self.pager, &name, &d)?;
            }
        } else if !c.plain_index_trees.is_empty() {
            // Rebuilt, never re-sealed in place: a full plaintext page has no
            // room for the tag.
            let commit_id = self.sb.commit_id;
            for (name, d) in c.plain_index_trees {
                if relay_open_index(self, &name)? {
                    continue;
                }
                let root = if is_spatial(&d) {
                    let (old, rows) = rtree_walk(&mut self.pager, &d, true)?;
                    for p in old {
                        self.pager.free_extent(p, 1, commit_id);
                    }
                    let dims = spatial_dims(&d);
                    let leaf = (self.pager.payload_cap() - 16) / crate::rtree::entry_stride(dims, false);
                    let mut t = crate::rtree::RTree::new(d.tree_id(), dims, leaf);
                    t.build(&mut self.pager, rows)?;
                    (t.root, t.root_nonce)
                } else {
                    let mut t = CowTree::new(d.tree_id(), d.root().unwrap_or(0), d.root_nonce());
                    t.commit_id = commit_id;
                    t.relocate(&mut self.pager)?;
                    for p in std::mem::take(&mut t.freed) {
                        self.pager.free_extent(p, 1, commit_id);
                    }
                    (t.root, t.root_nonce)
                };
                let d = d.with_root(root);
                self.catalog.put(&mut self.pager, &name, &d)?;
            }
        } else if self.retired_old_mode()? {
            // Pinned versions keep the old mode (and key) until their snapshot
            // is released; the first commit after finishes (14 §8.3).
            self.conv_phase = 2; // the finish only, at the first commit after
            self.conv_pending = true;
            return Ok(Step::Done);
        } else if self.pager.write_clear {
            // Nothing encrypted remains: one superblock drops the cipher and
            // the keyslots together, so no file ever says `cipher = 0` while
            // carrying keyslots (14 §6.1). Twice, so neither slot keeps them.
            self.sb.keyslots.fill(0);
            self.sb.cipher = 0;
            self.sb.value_codec = self.profile.value_codec;
            self.sb.features_required &= !feature::bit(feature::CIPHER);
            self.sb.features_optional &= !(feature::bit(feature::CIPHER) | feature::bit(feature::CONVERTING));
            // Key dropped first: with `cipher = 0`, `sb_mac` is written as
            // zero (14 §6.2), and Dart refuses a plaintext superblock with one.
            let ring = self.keys.take();
            if !self.live_snapshots.is_empty() {
                // A snapshot may still read a retired encrypted segment.
                self.read_only_keys.extend(ring);
            }
            self.sb.sb_mac = [0; 32];
            self.pager.crypto = None;
            self.pager.write_clear = false;
            self.refresh_strict();
            self.conv_phase = 0;
            self.commit(Durability::Sync)?;
            self.commit(Durability::Sync)?;
            return Ok(Step::Done);
        } else {
            // F-127: nothing plaintext remains; the MAC'd superblock now says
            // so, and from here a plaintext object is tampering.
            self.conv_phase = 0;
            if self.sb.features_optional & feature::bit(feature::CONVERTING) != 0 {
                self.sb.features_optional &= !feature::bit(feature::CONVERTING);
                self.refresh_strict();
                self.commit(Durability::Sync)?;
            }
            return Ok(Step::Done);
        }
        self.commit(Durability::Sync)?;
        let converting = self.sb.features_optional & feature::bit(feature::CONVERTING) != 0;
        Ok(if self.conversion()?.done() && !self.pager.write_clear && !converting { Step::Done } else { Step::More })
    }

    fn conversion(&mut self) -> Result<Conversion> {
        let c = census(self)?;
        let remaining = c.plain_segments.len() as u64
            + c.plain_tree_pages
            + c.plain_vlog.len() as u64
            + c.plain_regions.len() as u64
            + c.plain_index_trees.len() as u64;
        Ok(Conversion { converted: c.converted, remaining })
    }

    fn fully_encrypted(&mut self) -> Result<bool> {
        Ok(self.pager.strict && !self.pager.write_clear && self.conversion()?.done())
    }
}

impl Engine {
    /// 14 §8.3 (a)-(d).
    fn convert_value_log(&mut self, want: bool) -> Result<()> {
        let was = std::mem::replace(&mut self.in_maint, true);
        let r = (|| -> Result<()> {
            self.seal_unsealed_vlog_segments()?; // (a)
            self.flush()?; // (b): an empty memtable writes no segment
            self.commit(self.loop_durability)?;
            let ids: Vec<u64> =
                self.vlog_stats.values().filter(|s| !s.retired() && s.bytes > 0).map(|s| s.segment_id).collect();
            let mut victims = Vec::new();
            for id in ids {
                if self.vlog_encrypted(id)? != want {
                    victims.push(id);
                }
            }
            if victims.is_empty() {
                return Ok(());
            }
            for &id in &victims {
                self.move_segment(id)?; // (c): move commits never force step D
            }
            self.flush()?; // (d)
            for &id in &victims {
                self.free_vlog(id)?;
            }
            self.commit(self.loop_durability)?;
            Ok(())
        })();
        self.in_maint = was;
        r
    }

    /// 14 §8.3 (e): every segment to the last level in the new mode; the
    /// publish commit rewrites every tree page. No forced flush.
    fn convert_segments(&mut self) -> Result<()> {
        let was = std::mem::replace(&mut self.in_maint, true);
        let r = (|| -> Result<()> {
            let last = self.policy.last_level();
            let mut all = Vec::new();
            for level in 0..=last {
                all.extend(self.healthy_refs_at(level)?);
            }
            if let Some(mut j) = self.begin_compaction(all, last)? {
                // Ids reserved as compact() does (10 §6.2).
                let bytes: u64 = j.inputs.iter().map(|r| r.pages as u64 * self.pager.page_size as u64).sum();
                let n = bytes.div_ceil(self.sb.segment_target_bytes.max(1) as u64) + j.inputs.len() as u64 + 1;
                j.ids = (self.sb.next_segment_id..self.sb.next_segment_id + n).collect();
                self.sb.next_segment_id += n;
                while !j.done {
                    self.compaction_step(&mut j, u64::MAX)?;
                }
                self.finish_compaction(j)?;
            }
            self.relocate_trees()?;
            self.commit(self.loop_durability)?;
            Ok(())
        })();
        self.in_maint = was;
        r
    }

    /// A retired segment a live snapshot pins, still in the old mode.
    pub(crate) fn retired_old_mode(&mut self) -> Result<bool> {
        let want = !self.pager.write_clear;
        // Pinned: freed while a snapshot still live now was older than the free.
        let oldest = self.live_snapshots.iter().map(|s| s.seq).min();
        let ids: Vec<u64> = self
            .vlog_stats
            .values()
            .filter(|s| s.retired() && oldest.is_some_and(|o| o < s.last_gc_seq))
            .map(|s| s.segment_id)
            .collect();
        for id in ids {
            if self.vlog_encrypted(id)? != want {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
