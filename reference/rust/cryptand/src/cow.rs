//! `04-segments.md` §3.3 — the reserved trees of `05-catalog.md` §2 are
//! **plain copy-on-write B+trees**, not levelled segment sets. They are small,
//! hot and almost entirely cached; levelling them would mean the manifest
//! needed a manifest.
//!
//! A write copies the path from leaf to root, appends the copied pages, and
//! publishes the new root in the next superblock. Freed pages go to the free
//! tree at the committing `commit_id` (`01-container.md` §6).

use std::collections::{BTreeMap, HashMap};

use crate::error::{corrupt, invalid, Result};
use crate::pager::Pager;
use crate::segment::{
    decode_cell_payload, encode_node_page, node_page_bytes, value_kind, Node, op,
};
use crate::varint::{get_uvar, put_uvar};

/// One node held for editing: the decoded form of a §2.2 page.
#[derive(Clone)]
pub(crate) struct CowNode {
    pub(crate) is_leaf: bool,
    pub(crate) keys: Vec<Vec<u8>>,
    pub(crate) payloads: Vec<Vec<u8>>,
}

impl CowNode {
    fn count(&self) -> usize {
        self.keys.len()
    }

    fn subtree_entries(&self) -> u64 {
        if self.is_leaf {
            return self.keys.len() as u64;
        }
        self.payloads.iter().map(|p| child_of(p).map(|c| c.1).unwrap_or(0)).sum()
    }

    pub(crate) fn decode(page: &[u8], page_id: u64) -> Result<CowNode> {
        let n = Node::parse(page, page_id)?;
        let mut keys = Vec::with_capacity(n.cell_count);
        let mut payloads = Vec::with_capacity(n.cell_count);
        for i in 0..n.cell_count {
            keys.push(n.key_at(i)?);
            let p = n.payload_at(i)?;
            if n.is_leaf {
                // A reserved tree's keys are user keys with no trailing `op`
                // byte, so the cell decoder is told PUT explicitly rather than
                // reading a byte that is part of the key.
                let (kind, _, value) = decode_cell_payload(p, op::PUT)?;
                if kind != value_kind::INLINE {
                    return corrupt(format!(
                        "copy-on-write leaf cell {i} has value_kind {kind}; \
                         reserved trees hold inline values only"
                    ));
                }
                payloads.push(leaf_payload(&value));
            } else {
                // F-128: a copy-on-write cell adds `child_nonce` (04 §2.2).
                let c = child_of(p)?;
                payloads.push(child_payload(c.0, c.1, c.2));
            }
        }
        Ok(CowNode { is_leaf: n.is_leaf, keys, payloads })
    }
}

/// `u8 kind_flags = INLINE || uvar len || value`.
pub(crate) fn leaf_payload(value: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(value.len() + 6);
    v.push(value_kind::INLINE);
    put_uvar(&mut v, value.len() as u64);
    v.extend_from_slice(value);
    v
}

pub(crate) fn child_payload(page: u64, entries: u64, nonce: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(24);
    v.extend_from_slice(&page.to_le_bytes());
    v.extend_from_slice(&entries.to_le_bytes());
    v.extend_from_slice(&nonce.to_le_bytes());
    v
}

pub(crate) fn value_of(payload: &[u8]) -> Result<Vec<u8>> {
    let (len, n) = get_uvar(&payload[1..])?;
    let start = 1 + n;
    let end = crate::limits::bounded(len, payload.len() - start, "cow leaf value")? + start;
    Ok(payload[start..end].to_vec())
}

/// F-113: child pointers come from the file, so every descent is bounded:
/// a pointer back up would otherwise loop (or recurse) forever.
const MAX_DEPTH: usize = 64;

fn too_deep<T>() -> Result<T> {
    corrupt(format!("copy-on-write tree is deeper than {MAX_DEPTH} levels"))
}

/// `(child_page, child_subtree_entries, child_nonce)`.
pub(crate) fn child_of(payload: &[u8]) -> Result<(u64, u64, u64)> {
    if payload.len() < 24 {
        return corrupt("copy-on-write internal cell shorter than 24 bytes");
    }
    let u = |a: usize| u64::from_le_bytes(payload[a..a + 8].try_into().unwrap());
    Ok((u(0), u(8), u(16)))
}

/// A child to descend into: its page id and the nonce its parent recorded.
fn link(payload: &[u8]) -> Result<(u64, u64)> {
    child_of(payload).map(|c| (c.0, c.2))
}

/// A reserved tree. `root` is the published root page id; 0 means empty, which
/// is what an unset superblock root field says.
pub struct CowTree {
    pub tree_id: u32,
    pub root: u64,
    /// F-128: the root page's header `nonce`, recorded by whoever holds `root`.
    pub root_nonce: u64,
    pub commit_id: u64,
    /// Pages a path copy has orphaned, to be added to the free tree at the
    /// committing `commit_id`.
    pub freed: Vec<u64>,
    pub pages_copied: u64,
    /// F-210: hand a never-published page straight back to the pager instead
    /// of `freed`. Only for trees nothing rolls back to an older in-memory root
    /// (the manifest is): 10^4 collection creates in one commit window path-
    /// copied ~19 pages each into fresh ones, 1.36 GB of file at 10^5.
    pub eager_free: bool,
    /// F-211: nodes this tree wrote, by `(page_id, nonce)`, taken back out by
    /// the next edit of their path; every node on an edited path is replaced,
    /// so nothing is cloned. Unencrypted, the nonce is always 0, so
    /// [`Self::write_at`] drops a page's entry when it writes the page again (F-214).
    /// 10^5 collection creates spent most of 47 s re-reading, verifying and
    /// re-decoding pages they had just written.
    pub(crate) nodes: HashMap<(u64, u64), CowNode>,
    /// F-211, as Java's `PageTree`: the tree's entries are read into
    /// [`Self::mem`] once and served from there, and edits are held in
    /// [`Self::pending`] (`None` a removal) until [`Self::flush`], which the
    /// engine runs before anything reads this tree's pages or root (commit,
    /// snapshot, relocate, cut, convert, verify). Path-copying every
    /// collection create wrote ~10 pages and read back ~5.
    pub deferred: bool,
    pub(crate) pending: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    pub(crate) mem: std::cell::OnceCell<BTreeMap<Vec<u8>, Vec<u8>>>,
}

/// ponytail: cleared when full; an LRU only if a hot path outgrows it.
const NODE_CACHE: usize = 1024;

impl CowTree {
    pub fn new(tree_id: u32, root: u64, root_nonce: u64) -> CowTree {
        CowTree { tree_id, root, root_nonce, commit_id: 0, freed: Vec::new(), pages_copied: 0, eager_free: false, nodes: HashMap::new(), deferred: false, pending: BTreeMap::new(), mem: std::cell::OnceCell::new() }
    }

    fn root_link(&self) -> (u64, u64) {
        (self.root, self.root_nonce)
    }

    pub fn is_empty(&self) -> bool {
        self.root == 0
    }

    fn load(&self, pager: &mut Pager, (page_id, nonce): (u64, u64)) -> Result<CowNode> {
        let (h, page) = pager.read_bound(page_id, nonce)?;
        // F-220: a page of another tree is one reused under a reader.
        if h.tree_id != self.tree_id {
            return corrupt(format!(
                "page {page_id} belongs to tree {}, not tree {}: reclaimed under this reader (13 §8) or misdirected",
                h.tree_id, self.tree_id
            ));
        }
        CowNode::decode(&page, page_id)
    }

    /// [`Self::load`] for a node about to be replaced: the cached copy if this
    /// tree wrote it, moved out.
    fn take(&mut self, pager: &mut Pager, at: (u64, u64)) -> Result<CowNode> {
        match self.nodes.remove(&at) {
            Some(n) => Ok(n),
            None => self.load(pager, at),
        }
    }

    /// Returns the page id and the nonce it was sealed under.
    fn write(&mut self, pager: &mut Pager, n: &CowNode) -> Result<(u64, u64)> {
        let id = pager.alloc_extent(1)?;
        self.write_at(pager, id, n)
    }

    /// [`Self::write`], keeping the node for the next edit of its path.
    fn write_kept(&mut self, pager: &mut Pager, n: CowNode) -> Result<(u64, u64)> {
        let at = self.write(pager, &n)?;
        if self.nodes.len() >= NODE_CACHE {
            self.nodes.clear();
        }
        self.nodes.insert(at, n);
        Ok(at)
    }

    fn write_at(&mut self, pager: &mut Pager, id: u64, n: &CowNode) -> Result<(u64, u64)> {
        let page = encode_node_page(
            pager.page_size,
            pager.payload_cap(),
            n.is_leaf,
            &n.keys,
            &n.payloads,
            n.subtree_entries(),
            self.tree_id,
            self.commit_id,
        )?;
        pager.write_page(id, &page)?;
        self.pages_copied += 1;
        // F-214: unencrypted, every nonce is 0, so a page this tree freed and
        // now writes again has the key of the node it held before. `build`
        // writes without caching, and `get` served that old node.
        self.nodes.remove(&(id, pager.written_nonce));
        Ok((id, pager.written_nonce))
    }

    pub fn entry_count(&self, pager: &mut Pager) -> Result<u64> {
        self.published();
        if self.root == 0 {
            return Ok(0);
        }
        Ok(self.load(pager, self.root_link())?.subtree_entries())
    }

    // -----------------------------------------------------------------
    // Reading
    // -----------------------------------------------------------------

    /// The deferred tree's entries, read from its pages on first use.
    fn mem(&self, pager: &mut Pager) -> Result<&BTreeMap<Vec<u8>, Vec<u8>>> {
        if self.mem.get().is_none() {
            let mut out = Vec::new();
            if self.root != 0 {
                self.walk(pager, self.root_link(), None, None, &mut out, 0, &mut Default::default())?;
            }
            let _ = self.mem.set(out.into_iter().collect());
        }
        Ok(self.mem.get().unwrap())
    }

    fn mem_mut(&mut self, pager: &mut Pager) -> Result<&mut BTreeMap<Vec<u8>, Vec<u8>>> {
        self.mem(pager)?;
        Ok(self.mem.get_mut().unwrap())
    }

    pub fn get(&self, pager: &mut Pager, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.deferred {
            return Ok(self.mem(pager)?.get(key).cloned());
        }
        if self.root == 0 {
            return Ok(None);
        }
        let mut page_id = self.root_link();
        for _ in 0..=MAX_DEPTH {
            let loaded;
            let n = match self.nodes.get(&page_id) {
                Some(n) => n,
                None => {
                    loaded = self.load(pager, page_id)?;
                    &loaded
                }
            };
            if n.is_leaf {
                return match find(&n.keys, key) {
                    Some(i) => Ok(Some(value_of(&n.payloads[i])?)),
                    None => Ok(None),
                };
            }
            if n.count() == 0 {
                return Ok(None);
            }
            page_id = link(&n.payloads[descend(&n.keys, key)])?;
        }
        too_deep()
    }

    /// Every entry in `[lower, upper)`, in key order.
    pub fn scan(
        &self,
        pager: &mut Pager,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        if self.deferred {
            use std::ops::Bound::{Excluded, Included, Unbounded};
            let lo = lower.map_or(Unbounded, Included);
            let hi = upper.map_or(Unbounded, Excluded);
            if lower.is_some() && upper.is_some() && lower >= upper {
                return Ok(out);
            }
            return Ok(self.mem(pager)?.range::<[u8], _>((lo, hi)).map(|(k, v)| (k.clone(), v.clone())).collect());
        }
        if self.root != 0 {
            self.walk(pager, self.root_link(), lower, upper, &mut out, 0, &mut Default::default())?;
        }
        Ok(out)
    }

    fn walk(
        &self,
        pager: &mut Pager,
        (page_id, nonce): (u64, u64),
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
        depth: usize,
        seen: &mut std::collections::HashSet<u64>,
    ) -> Result<bool> {
        // F-113: a tree reaches each page once; shared children would make
        // the walk exponential, a pointer back up would recurse forever.
        if depth > MAX_DEPTH {
            return too_deep();
        }
        if !seen.insert(page_id) {
            return corrupt(format!("copy-on-write page {page_id} is reached twice"));
        }
        let n = self.load(pager, (page_id, nonce))?;
        if n.is_leaf {
            for i in 0..n.count() {
                let k = &n.keys[i];
                if let Some(l) = lower {
                    if k.as_slice() < l {
                        continue;
                    }
                }
                if let Some(u) = upper {
                    if k.as_slice() >= u {
                        return Ok(false);
                    }
                }
                out.push((k.clone(), value_of(&n.payloads[i])?));
            }
            return Ok(true);
        }
        let start = lower.map_or(0, |l| descend(&n.keys, l));
        for i in start..n.count() {
            // Separators are lower bounds on their subtree, so a child whose
            // separator is already at or past `upper` holds nothing in range.
            if let Some(u) = upper {
                if i > start && n.keys[i].as_slice() >= u {
                    return Ok(false);
                }
            }
            if !self.walk(pager, link(&n.payloads[i])?, lower, upper, out, depth + 1, seen)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Every page the tree reaches, for the verifier's reachability pass
    /// (`01-container.md` §9 step 7).
    pub fn reachable(&self, pager: &mut Pager, out: &mut Vec<u64>) -> Result<()> {
        self.published();
        if self.root == 0 {
            return Ok(());
        }
        self.reach(pager, self.root_link(), out, 0, &mut Default::default())
    }

    /// 01 §2.2 rule 1–2: walk from the root, descending only into pages
    /// `is_new` names; each such page passes its checksum (and tag), belongs
    /// to this tree and carries `lo < commit_id <= hi`.
    pub fn check_new(&self, pager: &mut Pager, is_new: &dyn Fn(u64) -> bool, lo: u64, hi: u64) -> Result<()> {
        if self.root == 0 {
            return Ok(());
        }
        self.check_from(pager, self.root_link(), is_new, lo, hi, 0)
    }

    fn check_from(
        &self,
        pager: &mut Pager,
        (page_id, nonce): (u64, u64),
        is_new: &dyn Fn(u64) -> bool,
        lo: u64,
        hi: u64,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return too_deep();
        }
        if !is_new(page_id) {
            return Ok(());
        }
        let (h, page) = pager.read_bound(page_id, nonce)?;
        if h.tree_id != self.tree_id || h.commit_id <= lo || h.commit_id > hi {
            return corrupt(format!("page {page_id}: tree {} commit {} is not new in ({lo}, {hi}]", h.tree_id, h.commit_id));
        }
        let n = CowNode::decode(&page, page_id)?;
        if !n.is_leaf {
            for p in &n.payloads {
                self.check_from(pager, link(p)?, is_new, lo, hi, depth + 1)?;
            }
        }
        Ok(())
    }

    fn reach(
        &self,
        pager: &mut Pager,
        (page_id, nonce): (u64, u64),
        out: &mut Vec<u64>,
        depth: usize,
        seen: &mut std::collections::HashSet<u64>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return too_deep();
        }
        if !seen.insert(page_id) {
            return corrupt(format!("copy-on-write page {page_id} is reached twice"));
        }
        out.push(page_id);
        let n = self.load(pager, (page_id, nonce))?;
        if n.is_leaf {
            return Ok(());
        }
        for p in &n.payloads {
            self.reach(pager, link(p)?, out, depth + 1, seen)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // Writing
    // -----------------------------------------------------------------

    pub fn put(&mut self, pager: &mut Pager, key: &[u8], value: &[u8]) -> Result<()> {
        if self.deferred {
            self.mem_mut(pager)?.insert(key.to_vec(), value.to_vec());
            self.pending.insert(key.to_vec(), Some(value.to_vec()));
            return Ok(());
        }
        let payload = leaf_payload(value);
        self.edit(pager, key, Some(payload))
    }

    pub fn remove(&mut self, pager: &mut Pager, key: &[u8]) -> Result<bool> {
        if self.deferred {
            let had = self.mem_mut(pager)?.remove(key).is_some();
            if had {
                self.pending.insert(key.to_vec(), None);
            }
            return Ok(had);
        }
        if self.root == 0 || self.get(pager, key)?.is_none() {
            return Ok(false);
        }
        self.edit(pager, key, None)?;
        Ok(true)
    }

    /// True while edits are held for [`Self::flush`].
    pub fn is_dirty(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Drops held edits: the root is being replaced (restore, reload).
    pub fn discard_pending(&mut self) {
        self.pending.clear();
        self.mem = std::cell::OnceCell::new();
    }

    /// A page-level reader of a tree with held edits would miss them.
    fn published(&self) {
        debug_assert!(self.pending.is_empty(), "tree {}: flush() before reading its pages", self.tree_id);
    }

    /// F-211: writes the held edits. Many against the tree's size: one
    /// rebuild through the allocator, as `relocate`; few: a path copy each.
    pub fn flush(&mut self, pager: &mut Pager) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        // F-223: the edits are dropped only once written. A failed flush
        // (ENOSPC, EIO) is retried whole by the next one: a put twice is the
        // same put, a removal of an absent key a no-op. Dropped up front, the
        // retried commit published a tree without them.
        let pending = std::mem::take(&mut self.pending);
        let r = self.write_held(pager, &pending);
        if r.is_err() {
            self.pending = pending;
        }
        r
    }

    fn write_held(&mut self, pager: &mut Pager, pending: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Result<()> {
        // ponytail: a path copy is ~height pages, a rebuild ~entries/50;
        // rebuild once a 64th of the tree changed. Tune if commits get slow.
        let total = if self.root == 0 { 0 } else { self.entry_count(pager)? };
        if (pending.len() as u64) * 64 < total {
            for (k, v) in pending {
                self.edit(pager, k, v.as_deref().map(leaf_payload))?;
            }
            return Ok(());
        }
        let entries = self.scan(pager, None, None)?;
        let mut old = Vec::new();
        self.reachable(pager, &mut old)?;
        self.build(pager, entries, Place::Alloc)?;
        for id in old {
            self.retire(pager, id);
        }
        Ok(())
    }

    fn edit(&mut self, pager: &mut Pager, key: &[u8], payload: Option<Vec<u8>>) -> Result<()> {
        let Some(payload_present) = payload.clone() else {
            if self.root == 0 {
                return Ok(());
            }
            return self.edit_existing(pager, key, None);
        };
        if self.root == 0 {
            // Through `publish`, not straight to `write`: a first entry too
            // large for a page must be refused by the same check every later
            // one meets.
            let node = CowNode { is_leaf: true, keys: vec![key.to_vec()], payloads: vec![payload_present] };
            return self.publish(pager, vec![(0, node, usize::MAX)]);
        }
        self.edit_existing(pager, key, payload)
    }

    fn edit_existing(&mut self, pager: &mut Pager, key: &[u8], payload: Option<Vec<u8>>) -> Result<()> {
        let mut path: Vec<(u64, CowNode, usize)> = Vec::new();
        let mut at_link = self.root_link();
        loop {
            if path.len() > MAX_DEPTH {
                return too_deep();
            }
            let n = self.take(pager, at_link)?;
            if n.is_leaf {
                path.push((at_link.0, n, usize::MAX));
                break;
            }
            let i = descend(&n.keys, key);
            let child = link(&n.payloads[i])?;
            path.push((at_link.0, n, i));
            at_link = child;
        }
        {
            let leaf = &mut path.last_mut().unwrap().1;
            let at = lower_bound(&leaf.keys, key);
            let hit = at < leaf.count() && leaf.keys[at] == key;
            match payload {
                None => {
                    if !hit {
                        return Ok(());
                    }
                    leaf.keys.remove(at);
                    leaf.payloads.remove(at);
                }
                Some(p) => {
                    if hit {
                        leaf.payloads[at] = p;
                    } else {
                        leaf.keys.insert(at, key.to_vec());
                        leaf.payloads.insert(at, p);
                    }
                }
            }
        }
        self.publish(pager, path)
    }

    fn retire(&mut self, pager: &mut Pager, id: u64) {
        if self.eager_free && pager.is_unpublished(id) {
            pager.free_extent(id, 1, 0);
        } else {
            self.freed.push(id);
        }
    }

    /// Writes the copied path back up, splitting where a page no longer fits.
    fn publish(&mut self, pager: &mut Pager, mut path: Vec<(u64, CowNode, usize)>) -> Result<()> {
        let mut level = path.len() - 1;
        let cap = pager.payload_cap() + crate::container::PAGE_HEADER_BYTES;
        let leaf = std::mem::replace(&mut path[level].1, CowNode { is_leaf: true, keys: Vec::new(), payloads: Vec::new() });
        let mut replacements = self.split(cap, leaf)?;
        if path[level].0 != 0 {
            self.retire(pager, path[level].0);
        }

        while level > 0 {
            let mut children = Vec::with_capacity(replacements.len());
            for n in replacements {
                // An emptied page is unlinked, not written: writing it first
                // allocated a page nothing referenced or freed (F-065).
                if n.count() > 0 {
                    let (first, entries) = (n.keys[0].clone(), n.subtree_entries());
                    children.push((self.write_kept(pager, n)?, first, entries));
                }
            }
            let (parent_id, parent, child_index) = &mut path[level - 1];
            if *parent_id != 0 {
                let id = *parent_id;
                self.retire(pager, id);
            }
            let ci = *child_index;
            parent.keys.remove(ci);
            parent.payloads.remove(ci);
            let mut at = ci;
            for ((id, nonce), first, entries) in children {
                parent.keys.insert(at, first);
                parent.payloads.insert(at, child_payload(id, entries, nonce));
                at += 1;
            }
            let parent = std::mem::replace(parent, CowNode { is_leaf: false, keys: Vec::new(), payloads: Vec::new() });
            replacements = self.split(cap, parent)?;
            level -= 1;
        }

        if replacements.len() == 1 {
            let only = replacements.pop().unwrap();
            (self.root, self.root_nonce) = if only.count() == 0 {
                (0, 0)
            } else if !only.is_leaf && only.count() == 1 {
                // A root with one child is a chain of one; its child is already
                // a valid root, so the level is dropped rather than written.
                link(&only.payloads[0])?
            } else {
                self.write_kept(pager, only)?
            };
            return Ok(());
        }
        // The root split: a new level above it.
        let mut keys = Vec::new();
        let mut payloads = Vec::new();
        for n in replacements {
            if n.count() == 0 {
                continue;
            }
            keys.push(n.keys[0].clone());
            let entries = n.subtree_entries();
            let (id, nonce) = self.write_kept(pager, n)?;
            payloads.push(child_payload(id, entries, nonce));
        }
        let node = CowNode { is_leaf: false, keys, payloads };
        (self.root, self.root_nonce) = self.write_kept(pager, node)?;
        Ok(())
    }

    /// Replaces the whole tree with `entries` -- sorted, distinct keys -- built
    /// bottom-up with **file-extending allocations only**, and without reading
    /// or freeing the old pages; the caller owns those.
    ///
    /// This is tree 1's commit path. Editing the free tree one `put` at a time
    /// copies a root-to-leaf path per entry, and every copy frees pages that
    /// the *next* commit has to record: measured, the free list roughly doubled
    /// on every commit of a compact-and-update loop, 3 extents to 5 205 in
    /// thirteen commits, and commit went from 0.1 ms to 606 ms. A rebuild
    /// costs the tree's own page count per commit, whatever changed. Allocating
    /// out of the list it is recording would make a page both free and in use,
    /// which `01-container.md` §9 calls a double allocation.
    pub fn rebuild_fresh(&mut self, pager: &mut Pager, entries: Vec<(Vec<u8>, Vec<u8>)>) -> Result<()> {
        self.build(pager, entries, Place::Fresh).map(|_| ())
    }

    /// Pages [`Self::rebuild_into`] writes for `entries`, counted without
    /// writing (child pointers are fixed-width, so the count is id-free).
    pub fn pages_needed(&mut self, pager: &mut Pager, entries: Vec<(Vec<u8>, Vec<u8>)>) -> Result<u64> {
        self.build(pager, entries, Place::Count)
    }

    /// F-080: tree 1 into the pages from `start` on, which the caller took off
    /// the free list before snapshotting it -- written fresh every commit, it
    /// grew the file by its own size per commit, and grew with the fragments.
    pub fn rebuild_into(&mut self, pager: &mut Pager, entries: Vec<(Vec<u8>, Vec<u8>)>, start: u64) -> Result<()> {
        self.build(pager, entries, Place::At(start)).map(|_| ())
    }

    /// `13-operations.md` §5's `shrink()`: every page rewritten through the
    /// ordinary allocator, the old ones orphaned into `freed`.
    pub fn relocate(&mut self, pager: &mut Pager) -> Result<()> {
        self.published();
        if self.root == 0 {
            return Ok(());
        }
        let entries = self.scan(pager, None, None)?;
        let mut old = Vec::new();
        self.reachable(pager, &mut old)?;
        self.build(pager, entries, Place::Alloc)?;
        self.freed.extend(old);
        Ok(())
    }

    /// Returns the number of pages written (or, for `Place::Count`, needed).
    fn build(&mut self, pager: &mut Pager, entries: Vec<(Vec<u8>, Vec<u8>)>, mut place: Place) -> Result<u64> {
        if entries.is_empty() {
            if !matches!(place, Place::Count) {
                (self.root, self.root_nonce) = (0, 0);
            }
            return Ok(0);
        }
        let mut written = 0u64;
        let cap = pager.payload_cap() + crate::container::PAGE_HEADER_BYTES;
        let (keys, payloads) = entries.into_iter().map(|(k, v)| (k, leaf_payload(&v))).unzip();
        let mut level = self.split(cap, CowNode { is_leaf: true, keys, payloads })?;
        loop {
            let mut keys = Vec::with_capacity(level.len());
            let mut payloads = Vec::with_capacity(level.len());
            for n in &level {
                written += 1;
                let id = match &mut place {
                    Place::Fresh => pager.alloc_fresh(1)?,
                    Place::Alloc => pager.alloc_extent(1)?,
                    Place::At(next) => {
                        *next += 1;
                        *next - 1
                    }
                    Place::Count => 0,
                };
                let nonce = if matches!(place, Place::Count) { 0 } else { self.write_at(pager, id, n)?.1 };
                keys.push(n.keys[0].clone());
                payloads.push(child_payload(id, n.subtree_entries(), nonce));
            }
            if level.len() == 1 {
                if !matches!(place, Place::Count) {
                    (self.root, self.root_nonce) = link(&payloads[0])?;
                }
                return Ok(written);
            }
            level = self.split(cap, CowNode { is_leaf: false, keys, payloads })?;
        }
    }

    fn split(&self, page_size: usize, n: CowNode) -> Result<Vec<CowNode>> {
        if n.count() == 0 || node_page_bytes(&n.keys, &n.payloads) <= page_size {
            return Ok(vec![n]);
        }
        if n.count() == 1 {
            return invalid(format!(
                "a single cell of {} B does not fit a {page_size} B page",
                node_page_bytes(&n.keys, &n.payloads)
            ));
        }
        let mid = n.count() / 2;
        let left = CowNode {
            is_leaf: n.is_leaf,
            keys: n.keys[..mid].to_vec(),
            payloads: n.payloads[..mid].to_vec(),
        };
        let right = CowNode {
            is_leaf: n.is_leaf,
            keys: n.keys[mid..].to_vec(),
            payloads: n.payloads[mid..].to_vec(),
        };
        let mut out = self.split(page_size, left)?;
        out.extend(self.split(page_size, right)?);
        Ok(out)
    }

    pub fn height(&self, pager: &mut Pager) -> Result<usize> {
        self.published();
        if self.root == 0 {
            return Ok(0);
        }
        let mut h = 1;
        let mut n = self.load(pager, self.root_link())?;
        while !n.is_leaf {
            h += 1;
            if h > MAX_DEPTH {
                return too_deep();
            }
            n = self.load(pager, link(&n.payloads[0])?)?;
        }
        Ok(h)
    }
}

/// Where [`CowTree::build`] puts each page.
enum Place {
    Fresh,
    Alloc,
    At(u64),
    Count,
}

fn find(keys: &[Vec<u8>], key: &[u8]) -> Option<usize> {
    let (mut lo, mut hi) = (0isize, keys.len() as isize - 1);
    while lo <= hi {
        let mid = ((lo + hi) / 2) as usize;
        match keys[mid].as_slice().cmp(key) {
            std::cmp::Ordering::Equal => return Some(mid),
            std::cmp::Ordering::Less => lo = mid as isize + 1,
            std::cmp::Ordering::Greater => hi = mid as isize - 1,
        }
    }
    None
}

fn lower_bound(keys: &[Vec<u8>], key: &[u8]) -> usize {
    let (mut lo, mut hi) = (0usize, keys.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if keys[mid].as_slice() < key {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// The child to descend into: the last separator <= `key`, clamped to 0. The
/// clamp is what lets a separator be a child's exact minimum key — the descent
/// only needs a separator never to *exceed* its subtree's minimum.
fn descend(keys: &[Vec<u8>], key: &[u8]) -> usize {
    let (mut lo, mut hi) = (0isize, keys.len() as isize - 1);
    let mut ans = -1isize;
    while lo <= hi {
        let mid = ((lo + hi) / 2) as usize;
        if keys[mid].as_slice() <= key {
            ans = mid as isize;
            lo = mid as isize + 1;
        } else {
            hi = mid as isize - 1;
        }
    }
    if ans < 0 {
        0
    } else {
        ans as usize
    }
}
