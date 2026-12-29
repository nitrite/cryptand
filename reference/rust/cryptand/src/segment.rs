//! `04-segments.md` §1, §2, §2.5 and §8 — the internal key, the immutable
//! segment, and the cursor over it.
//!
//! A segment is built **bottom-up from a sorted stream** and written once.
//! There is no insertion path, so no split algorithm, no rebalancing, and no
//! in-place page update anywhere in this file.

use crate::container::{
    page_flags, page_type, u16le, u64le, PageHeader, PAGE_HEADER_BYTES,
};
use crate::error::{corrupt, invalid, Result};
use crate::filter::{user_key_prefix, BlockedBloom, MAGIC as FILTER_MAGIC};
use crate::limits::check_page_size;
use crate::varint::{get_uvar, put_uvar};

pub const SEGMENT_MAGIC: [u8; 8] = [0x43, 0x52, 0x59, 0x5F, 0x53, 0x45, 0x47, 0x1A];
pub const POINTER_BYTES: usize = 16;
/// `kind_flags` bit 4 — an `expiry_ms` follows. The rest of the high nibble is
/// reserved and MUST be zero.
pub const HAS_EXPIRY: u8 = 0x10;

/// §1's `op`.
pub mod op {
    pub const PUT: u8 = 0;
    pub const DELETE: u8 = 1;
    pub const MERGE: u8 = 2; // reserved
    pub const RANGE_DELETE: u8 = 3;
}

/// §2.2's `value_kind`, the low nibble of `kind_flags`.
pub mod value_kind {
    pub const INLINE: u8 = 0;
    pub const OVERFLOW: u8 = 1;
    pub const BLOB: u8 = 2;
    pub const EMPTY: u8 = 3;
    pub const VLOG: u8 = 4;
    pub const MAX: u8 = VLOG;

    /// True when the value is a fixed 16-byte pointer, so no `value_len` is
    /// written: a length field whose only legal value is 16 is not
    /// information, it is a second place for two implementations to disagree.
    pub fn is_pointer(k: u8) -> bool {
        k == VLOG || k == BLOB
    }
}

/// §2.1's `flags`.
pub mod seg_flags {
    pub const HAS_RANGE_DELETES: u8 = 0x01;
    pub const SINGLE_TREE: u8 = 0x02;
    pub const HAS_TTL: u8 = 0x04;
}

pub const NODE_IS_LEAF: u16 = 0x01;

/// `u32be(tree_id) || CKE(key) || u64be(seq XOR ~0) || u8(op)`.
pub fn internal_key(tree_id: u32, cke: &[u8], seq: u64, op: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + cke.len() + 9);
    out.extend_from_slice(&tree_id.to_be_bytes());
    out.extend_from_slice(cke);
    out.extend_from_slice(&(seq ^ u64::MAX).to_be_bytes());
    out.push(op);
    out
}

/// The `(tree_id, CKE(key))` prefix: what a filter is built over (§2.4) and
/// what a point read seeks to.
pub fn user_prefix(tree_id: u32, cke: &[u8]) -> Vec<u8> {
    user_key_prefix(tree_id, cke)
}

#[derive(Clone, Copy, Debug)]
pub struct ParsedKey<'a> {
    pub tree_id: u32,
    pub cke: &'a [u8],
    pub seq: u64,
    pub op: u8,
}

pub fn parse_internal_key(ik: &[u8]) -> Result<ParsedKey<'_>> {
    if ik.len() < 13 {
        return corrupt("internal key shorter than 13 bytes");
    }
    let cke_end = ik.len() - 9;
    Ok(ParsedKey {
        tree_id: u32::from_be_bytes(ik[0..4].try_into().unwrap()),
        cke: &ik[4..cke_end],
        seq: u64::from_be_bytes(ik[cke_end..cke_end + 8].try_into().unwrap()) ^ u64::MAX,
        op: ik[ik.len() - 1],
    })
}

/// The user-key prefix of an internal key: everything but `~seq || op`.
pub fn user_part(ik: &[u8]) -> &[u8] {
    &ik[..ik.len().saturating_sub(9)]
}

/// One entry handed to [`SegmentBuilder`].
#[derive(Clone, Debug, Default)]
pub struct SegEntry {
    pub internal_key: Vec<u8>,
    pub value_kind: u8,
    pub value: Vec<u8>,
    pub expiry_ms: Option<u64>,
}

impl SegEntry {
    pub fn new(internal_key: Vec<u8>, value_kind: u8, value: Vec<u8>) -> SegEntry {
        SegEntry { internal_key, value_kind, value, expiry_ms: None }
    }
    pub fn seq(&self) -> u64 {
        parse_internal_key(&self.internal_key).map(|p| p.seq).unwrap_or(0)
    }
    pub fn op(&self) -> u8 {
        *self.internal_key.last().unwrap_or(&op::PUT)
    }
}

/// One decoded leaf entry.
#[derive(Clone, Debug)]
pub struct SegRecord {
    pub internal_key: Vec<u8>,
    pub value_kind: u8,
    pub value: Vec<u8>,
    pub expiry_ms: Option<u64>,
}

impl SegRecord {
    pub fn op(&self) -> u8 {
        *self.internal_key.last().unwrap()
    }
    pub fn seq(&self) -> u64 {
        parse_internal_key(&self.internal_key).map(|p| p.seq).unwrap_or(0)
    }
    pub fn user_key(&self) -> &[u8] {
        user_part(&self.internal_key)
    }
}

/// §2.2: "A writer SHOULD truncate separators to the shortest string that
/// still separates the neighbouring subtrees." Every returned separator
/// satisfies `prev < sep <= next`, which is what the descent needs.
pub fn shortest_separator(prev: Option<&[u8]>, next: &[u8]) -> Vec<u8> {
    let Some(prev) = prev else { return Vec::new() };
    if next.is_empty() {
        return Vec::new();
    }
    let n = prev.len().min(next.len());
    for i in 0..n {
        if prev[i] != next[i] {
            return next[..=i].to_vec();
        }
    }
    if prev.len() >= next.len() {
        next.to_vec()
    } else {
        next[..prev.len() + 1].to_vec()
    }
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    (0..n).take_while(|&i| a[i] == b[i]).count()
}

fn uvar_len(mut v: u64) -> usize {
    let mut n = 1;
    v >>= 7;
    while v != 0 {
        n += 1;
        v >>= 7;
    }
    n
}

fn page_prefix(keys: &[Vec<u8>]) -> usize {
    let Some(first) = keys.first() else { return 0 };
    let mut n = first.len();
    for k in keys.iter().skip(1) {
        if n == 0 {
            break;
        }
        n = n.min(common_prefix(first, k));
    }
    n
}

/// Exact encoded size of a B+tree page — exact, not an upper bound, because
/// the copy-on-write trees of §3.3 decide splits by this number.
pub fn node_page_bytes(keys: &[Vec<u8>], payloads: &[Vec<u8>]) -> usize {
    let prefix_len = page_prefix(keys);
    let mut n = PAGE_HEADER_BYTES + 16 + prefix_len + 2 * keys.len();
    for i in 0..keys.len() {
        let suffix = keys[i].len() - prefix_len;
        n += uvar_len(suffix as u64) + suffix + payloads[i].len();
    }
    n
}

/// §2.2 — one encoder for both users of the format: the segment builder and
/// the copy-on-write trees. Two encoders would be two places for the same
/// bytes to drift.
pub fn encode_node_page(
    page_size: usize,
    payload_size: usize,
    is_leaf: bool,
    keys: &[Vec<u8>],
    payloads: &[Vec<u8>],
    subtree_entries: u64,
    tree_id: u32,
    commit_id: u64,
) -> Result<Vec<u8>> {
    check_page_size(page_size)?;
    let mut page = vec![0u8; page_size];
    encode_node_page_into(&mut page, payload_size, is_leaf, keys, payloads, subtree_entries, tree_id, commit_id)?;
    Ok(page)
}

/// [`encode_node_page`] into `page`, one zeroed page.
#[allow(clippy::too_many_arguments)]
fn encode_node_page_into(
    page: &mut [u8],
    payload_size: usize,
    is_leaf: bool,
    keys: &[Vec<u8>],
    payloads: &[Vec<u8>],
    subtree_entries: u64,
    tree_id: u32,
    commit_id: u64,
) -> Result<()> {
    if payload_size > page.len() - PAGE_HEADER_BYTES {
        return invalid("payload_size exceeds the page");
    }
    let base = PAGE_HEADER_BYTES;
    let count = keys.len();
    let prefix_len = page_prefix(keys);

    // Cells grow downward from the payload end; cell_ptr[] grows up. Each cell
    // is written straight into the page: assembling it in its own `Vec` first
    // was an allocation and a second copy per cell of every page every flush
    // and compaction emits.
    let free_start = 16 + prefix_len + 2 * count;
    let mut cell_top = payload_size;
    for i in (0..count).rev() {
        let suffix = &keys[i][prefix_len..];
        let p = &payloads[i];
        let len = uvar_len(suffix.len() as u64) + suffix.len() + p.len();
        cell_top = match cell_top.checked_sub(len) {
            Some(t) if t >= free_start => t,
            _ => return invalid(format!("page overflow: header+pointers {free_start}, cells past {cell_top}")),
        };
        let mut at = base + cell_top;
        let mut v = suffix.len() as u64;
        while v >= 0x80 {
            page[at] = (v as u8) | 0x80;
            v >>= 7;
            at += 1;
        }
        page[at] = v as u8;
        at += 1;
        page[at..at + suffix.len()].copy_from_slice(suffix);
        page[at + suffix.len()..at + suffix.len() + p.len()].copy_from_slice(p);
        let ptr = base + 16 + prefix_len + i * 2;
        page[ptr..ptr + 2].copy_from_slice(&(cell_top as u16).to_le_bytes());
    }

    if free_start > cell_top {
        return invalid(format!("page overflow: header+pointers {free_start}, cells at {cell_top}"));
    }
    page[base..base + 2].copy_from_slice(&(count as u16).to_le_bytes());
    page[base + 2..base + 4].copy_from_slice(&(free_start as u16).to_le_bytes());
    page[base + 4..base + 6].copy_from_slice(&(prefix_len as u16).to_le_bytes());
    page[base + 6..base + 8]
        .copy_from_slice(&(if is_leaf { NODE_IS_LEAF } else { 0 }).to_le_bytes());
    page[base + 8..base + 16].copy_from_slice(&subtree_entries.to_le_bytes());
    if prefix_len > 0 {
        page[base + 16..base + 16 + prefix_len].copy_from_slice(&keys[0][..prefix_len]);
    }
    PageHeader {
        page_type: if is_leaf { page_type::BTREE_LEAF } else { page_type::BTREE_INTERNAL },
        tree_id,
        commit_id,
        payload_len: payload_size as u32,
        ..Default::default()
    }
    .write_into(page);
    Ok(())
}

/// A parsed B+tree page.
pub struct Node<'a> {
    pub page: &'a [u8],
    pub page_index: u64,
    pub cell_count: usize,
    pub free_start: usize,
    pub prefix_len: usize,
    pub is_leaf: bool,
    pub subtree_entries: u64,
    base: usize,
    /// The `2 * cell_count` bytes of cell pointers, sliced once in
    /// [`Node::parse`] where their extent is already checked, so a probe reads
    /// one out of a slice whose length it cannot exceed rather than
    /// re-deriving and re-checking the offset.
    ptrs: &'a [u8],
}

impl<'a> Node<'a> {
    pub fn parse(page: &'a [u8], page_index: u64) -> Result<Node<'a>> {
        let base = PAGE_HEADER_BYTES;
        if page.len() < base + 16 {
            return corrupt(format!("page {page_index} is too small for a node header"));
        }
        let cell_count = u16le(page, base) as usize;
        let free_start = u16le(page, base + 2) as usize;
        let prefix_len = u16le(page, base + 4) as usize;
        let flags = u16le(page, base + 6);
        let subtree_entries = u64le(page, base + 8);
        if 16 + prefix_len + cell_count * 2 > page.len() - base {
            return corrupt(format!("page {page_index}: cell pointers overrun the payload"));
        }
        let ptr_base = base + 16 + prefix_len;
        let Some(ptrs) = page.get(ptr_base..ptr_base + cell_count * 2) else {
            return corrupt(format!("page {page_index}: cell pointers overrun the payload"));
        };
        Ok(Node {
            page,
            page_index,
            cell_count,
            free_start,
            prefix_len,
            is_leaf: flags & NODE_IS_LEAF != 0,
            subtree_entries,
            base,
            ptrs,
        })
    }

    #[inline]
    pub fn prefix(&self) -> &[u8] {
        &self.page[self.base + 16..self.base + 16 + self.prefix_len]
    }

    #[inline]
    fn cell_offset(&self, i: usize) -> Result<usize> {
        let Some(p) = self.ptrs.get(i * 2..i * 2 + 2) else {
            return corrupt(format!("page {}: cell {i} out of range", self.page_index));
        };
        let off = self.base + u16::from_le_bytes([p[0], p[1]]) as usize;
        if off >= self.page.len() {
            return corrupt(format!("page {}: cell {i} points past the page", self.page_index));
        }
        Ok(off)
    }

    /// The key suffix of cell `i`, and where the cell's payload begins.
    ///
    /// This runs once per probe of every binary search of every descent -- a
    /// point read at 20 000 documents makes about twenty calls -- and after the
    /// rest of the read path was fixed it was **38 %** of the profile. Two
    /// things make it cheap: the suffix length is a uvar and a suffix under 128
    /// bytes encodes in one byte, which is every cell in practice, so that byte
    /// is read directly; and the bounds are one `get` on a range rather than a
    /// chain of separate checks. Corruption is still refused -- a hostile page
    /// declares both the cell offset and the suffix length -- with the same
    /// two limits the general path enforces.
    #[inline]
    fn suffix_at(&self, i: usize) -> Result<(&'a [u8], usize)> {
        let at = self.cell_offset(i)?;
        let page = self.page;
        let Some(&b0) = page.get(at) else {
            return corrupt(format!("page {}: cell {i} points past the page", self.page_index));
        };
        let (len, n) = if b0 < 0x80 {
            (b0 as usize, 1usize)
        } else {
            let (l, n) = get_uvar(&page[at..])?;
            (l as usize, n)
        };
        let start = at + n;
        let Some((sfx, end)) =
            start.checked_add(len).and_then(|e| page.get(start..e).map(|sl| (sl, e)))
        else {
            return corrupt(format!(
                "page {}: cell {i} suffix runs past the page",
                self.page_index
            ));
        };
        Ok((sfx, end))
    }

    pub fn key_at(&self, i: usize) -> Result<Vec<u8>> {
        let (suffix, _) = self.suffix_at(i)?;
        let mut out = Vec::with_capacity(self.prefix_len + suffix.len());
        out.extend_from_slice(self.prefix());
        out.extend_from_slice(suffix);
        Ok(out)
    }

    /// Compares the search key against cell `i` without materializing the key.
    /// How the whole node compares to `target` on its shared prefix alone.
    ///
    /// Every key in a node begins with the same `prefix_len` bytes (§2.2), so
    /// this answer is the same for every cell and does not belong inside the
    /// binary search. `Ok(rest)` means the prefix matched and the search
    /// continues on `rest`, the part of `target` after it; `Err(ord)` means the
    /// prefix already decides it and **every** cell compares that way.
    ///
    /// Factoring this out is what makes a probe cheap: the prefix is the long
    /// half of an internal key (`u32be(tree_id) || CKE(key)` shares a lot
    /// between neighbours) and it was re-compared byte for byte on each of the
    /// ~20 probes a descent costs.
    #[inline]
    fn prefix_split<'t>(&self, target: &'t [u8]) -> std::result::Result<&'t [u8], std::cmp::Ordering> {
        let prefix = self.prefix();
        let n = prefix.len().min(target.len());
        for j in 0..n {
            if prefix[j] != target[j] {
                // The cell key is greater exactly when the prefix is.
                return Err(prefix[j].cmp(&target[j]));
            }
        }
        if target.len() < prefix.len() {
            return Err(std::cmp::Ordering::Greater);
        }
        Ok(&target[prefix.len()..])
    }

    /// Cell `i`'s key against `rest`, the tail of a target whose prefix has
    /// already been matched by [`Node::prefix_split`].
    #[inline]
    fn compare_suffix(&self, i: usize, rest: &[u8]) -> Result<std::cmp::Ordering> {
        let (suffix, _) = self.suffix_at(i)?;
        // `crate::compare::cmp_bytes`, not `<[u8] as Ord>`: the latter calls
        // `memcmp` through a stub, and this is the inner loop of the binary
        // search of every node of every descent. It was 31 % of a point read.
        Ok(crate::compare::cmp_bytes(suffix, rest))
    }

    pub fn compare_cell(&self, i: usize, target: &[u8]) -> Result<std::cmp::Ordering> {
        match self.prefix_split(target) {
            Err(ord) => Ok(ord),
            Ok(rest) => self.compare_suffix(i, rest),
        }
    }

    /// The bytes after the key of cell `i` — the cell's payload.
    pub fn payload_at(&self, i: usize) -> Result<&[u8]> {
        let (_, end) = self.suffix_at(i)?;
        Ok(&self.page[end..])
    }

    /// `(child_page, child_subtree_entries)` of internal cell `i`.
    pub fn child_at(&self, i: usize) -> Result<(u64, u64)> {
        let p = self.payload_at(i)?;
        if p.len() < 16 {
            return corrupt("internal cell shorter than its 16-byte child pointer");
        }
        Ok((u64le(p, 0), u64le(p, 8)))
    }

    /// The full length of cell `i`'s key, without building it.
    #[inline]
    pub fn key_len(&self, i: usize) -> Result<usize> {
        let (suffix, _) = self.suffix_at(i)?;
        Ok(self.prefix_len + suffix.len())
    }

    /// Whether cell `i`'s key begins with `p`, without building it.
    /// Cell `i`'s key suffix and the offset its payload starts at, in one
    /// decode. Every in-place reader of a cell goes through this.
    #[inline]
    pub fn cell_suffix(&self, i: usize) -> Result<(&'a [u8], usize)> {
        self.suffix_at(i)
    }

    /// Whether `page_prefix || suffix` begins with `p`.
    #[inline]
    pub fn key_has_prefix(page_prefix: &[u8], suffix: &[u8], p: &[u8]) -> bool {
        let n = page_prefix.len().min(p.len());
        if crate::compare::cmp_bytes(&page_prefix[..n], &p[..n]) != std::cmp::Ordering::Equal {
            return false;
        }
        if p.len() <= page_prefix.len() {
            return true;
        }
        let rest = &p[page_prefix.len()..];
        suffix.len() >= rest.len()
            && crate::compare::cmp_bytes(&suffix[..rest.len()], rest) == std::cmp::Ordering::Equal
    }

    /// The last nine bytes of `page_prefix || suffix` -- `u64be(~seq) || u8 op`
    /// (§1) -- copied to the stack. The nine may straddle the two.
    #[inline]
    pub fn key_tail9_of(page_prefix: &[u8], suffix: &[u8]) -> Result<[u8; 9]> {
        let total = page_prefix.len() + suffix.len();
        if total < 9 {
            return corrupt("segment cell key is shorter than 9 bytes");
        }
        let start = total - 9;
        if start >= page_prefix.len() {
            let at = start - page_prefix.len();
            return Ok(suffix[at..at + 9].try_into().unwrap());
        }
        let mut out = [0u8; 9];
        for (k, slot) in out.iter_mut().enumerate() {
            let at = start + k;
            *slot = if at < page_prefix.len() {
                page_prefix[at]
            } else {
                suffix[at - page_prefix.len()]
            };
        }
        Ok(out)
    }

    #[inline]
    pub fn key_starts_with(&self, i: usize, p: &[u8]) -> Result<bool> {
        // Compared in place for the same reason as `compare_suffix`.
        let prefix = self.prefix();
        let n = prefix.len().min(p.len());
        if crate::compare::cmp_bytes(&prefix[..n], &p[..n]) != std::cmp::Ordering::Equal {
            return Ok(false);
        }
        if p.len() <= prefix.len() {
            return Ok(true);
        }
        let (suffix, _) = self.suffix_at(i)?;
        let rest = &p[prefix.len()..];
        if suffix.len() < rest.len() {
            return Ok(false);
        }
        Ok(crate::compare::cmp_bytes(&suffix[..rest.len()], rest) == std::cmp::Ordering::Equal)
    }

    /// The last nine bytes of cell `i`'s key -- `u64be(~seq) || u8 op` (§1) --
    /// copied to the stack rather than materialising the whole key. The nine
    /// may straddle the page prefix and the cell suffix, so both are consulted.
    pub fn key_tail9(&self, i: usize) -> Result<[u8; 9]> {
        let (suffix, _) = self.suffix_at(i)?;
        let total = self.prefix_len + suffix.len();
        if total < 9 {
            return corrupt(format!("page {}: cell {i} key is shorter than 9 bytes", self.page_index));
        }
        let mut out = [0u8; 9];
        let start = total - 9;
        let prefix = self.prefix();
        for (k, slot) in out.iter_mut().enumerate() {
            let at = start + k;
            *slot = if at < self.prefix_len { prefix[at] } else { suffix[at - self.prefix_len] };
        }
        Ok(out)
    }

    /// Where cell `i`'s payload starts, as an offset into this node's page.
    #[inline]
    pub fn payload_offset(&self, i: usize) -> Result<usize> {
        let (_, end) = self.suffix_at(i)?;
        Ok(end)
    }

    pub fn record_at(&self, i: usize) -> Result<SegRecord> {
        let key = self.key_at(i)?;
        // §1: an internal key is `u32be(tree_id) || CKE(key) || u64be(~seq) ||
        // u8 op`, so it is never shorter than 13 bytes and in particular never
        // empty. A hostile page can declare one that is — `prefix_len` and
        // `suffix_len` are both read from the file — and taking its last byte
        // for the op was a panic rather than §9.1's typed error.
        // `parse_internal_key` already holds that minimum; reusing it keeps the
        // rule in one place rather than two that can drift.
        let op_byte = parse_internal_key(&key)?.op;
        let p = self.payload_at(i)?;
        let (value_kind, expiry, value) = decode_cell_payload(p, op_byte)?;
        Ok(SegRecord { internal_key: key, value_kind, value, expiry_ms: expiry })
    }

    /// Index of the last cell whose key is <= `target`, or `None`.
    pub fn floor_index(&self, target: &[u8]) -> Result<Option<usize>> {
        let rest = match self.prefix_split(target) {
            // Every key in the node is greater than `target`: no floor.
            Err(std::cmp::Ordering::Greater) => return Ok(None),
            // Every key is less: the floor is the last cell.
            Err(_) => return Ok(self.cell_count.checked_sub(1)),
            Ok(rest) => rest,
        };
        // Measured, and reverted: the branchless `base`/`len` form of this
        // search is **slower** here, at 2.68 M reads/s against 3.0 M. The
        // conditional select it is supposed to buy cannot be reached, because
        // `compare_suffix` is fallible and the `?` on every probe is a branch
        // the CPU has to predict anyway; the extra probe the branchless form
        // needs to establish its invariant is then pure cost.
        let (mut lo, mut hi) = (0isize, self.cell_count as isize - 1);
        let mut ans = None;
        while lo <= hi {
            let mid = ((lo + hi) / 2) as usize;
            if self.compare_suffix(mid, rest)? != std::cmp::Ordering::Greater {
                ans = Some(mid);
                lo = mid as isize + 1;
            } else {
                hi = mid as isize - 1;
            }
        }
        Ok(ans)
    }

    /// Index of the first cell whose key is >= `target`, or `cell_count`.
    pub fn ceiling_index(&self, target: &[u8]) -> Result<usize> {
        let rest = match self.prefix_split(target) {
            // Every key is greater than `target`: the first cell is the ceiling.
            Err(std::cmp::Ordering::Greater) => return Ok(0),
            // Every key is less: there is none, which is `cell_count`.
            Err(_) => return Ok(self.cell_count),
            Ok(rest) => rest,
        };
        // See `floor_index`: the branchless form was measured and is slower.
        let (mut lo, mut hi) = (0isize, self.cell_count as isize - 1);
        let mut ans = self.cell_count;
        while lo <= hi {
            let mid = ((lo + hi) / 2) as usize;
            if self.compare_suffix(mid, rest)? != std::cmp::Ordering::Less {
                ans = mid;
                hi = mid as isize - 1;
            } else {
                lo = mid as isize + 1;
            }
        }
        Ok(ans)
    }
}

/// [`decode_cell_payload`] returning **where** the value is rather than a copy
/// of it: a byte range relative to `p`.
///
/// A point read that only needs to hand the value back can borrow it out of the
/// segment extent, which is already resident. Copying it charged a whole
/// document's `malloc` and `memcpy` to every read.
pub fn decode_cell_payload_ref(
    p: &[u8],
    op_byte: u8,
) -> Result<(u8, Option<u64>, std::ops::Range<usize>)> {
    if p.is_empty() {
        return corrupt("leaf cell has no kind_flags byte");
    }
    let kind_flags = p[0];
    let value_kind = kind_flags & 0x0F;
    if value_kind > value_kind::MAX {
        return corrupt(format!("value_kind {value_kind} is not 0..4"));
    }
    if kind_flags & 0xE0 != 0 {
        return corrupt("reserved kind_flags bits are set");
    }
    let mut at = 1usize;
    let expiry = if kind_flags & HAS_EXPIRY != 0 {
        if p.len() < at + 8 {
            return corrupt("truncated expiry_ms");
        }
        let v = u64le(p, at);
        at += 8;
        Some(v)
    } else {
        None
    };
    if value_kind == value_kind::EMPTY || op_byte == op::DELETE {
        return Ok((value_kind, expiry, 0..0));
    }
    if value_kind::is_pointer(value_kind) {
        if p.len() < at + POINTER_BYTES {
            return corrupt("truncated 16-byte pointer");
        }
        return Ok((value_kind, expiry, at..at + POINTER_BYTES));
    }
    let (len, n) = get_uvar(&p[at..])?;
    let start = at + n;
    let end = start
        .checked_add(len as usize)
        .filter(|e| *e <= p.len())
        .ok_or_else(|| crate::error::Error::Corrupt("value_len runs past the cell".into()))?;
    Ok((value_kind, expiry, start..end))
}

/// A record found in a segment, described **in place**: every field is read out
/// of the extent and `value` is a byte range within it, so resolving a point
/// read copies nothing.
#[derive(Clone, Debug)]
pub struct RecordRef {
    pub seq: u64,
    pub op: u8,
    pub value_kind: u8,
    pub expiry_ms: Option<u64>,
    /// The value's range in the **segment extent** (not in the page), empty for
    /// a delete or an `EMPTY` value.
    pub value: std::ops::Range<usize>,
}

/// §2.2's leaf cell payload, after the key.
pub fn decode_cell_payload(p: &[u8], op_byte: u8) -> Result<(u8, Option<u64>, Vec<u8>)> {
    if p.is_empty() {
        return corrupt("leaf cell has no kind_flags byte");
    }
    let kind_flags = p[0];
    let value_kind = kind_flags & 0x0F;
    if value_kind > value_kind::MAX {
        return corrupt(format!("value_kind {value_kind} is not 0..4"));
    }
    if kind_flags & 0xE0 != 0 {
        return corrupt("reserved kind_flags bits are set");
    }
    let mut at = 1usize;
    let expiry = if kind_flags & HAS_EXPIRY != 0 {
        if p.len() < at + 8 {
            return corrupt("truncated expiry_ms");
        }
        let v = u64le(p, at);
        at += 8;
        Some(v)
    } else {
        None
    };
    if value_kind == value_kind::EMPTY || op_byte == op::DELETE {
        return Ok((value_kind, expiry, Vec::new()));
    }
    let value = if value_kind::is_pointer(value_kind) {
        if p.len() < at + POINTER_BYTES {
            return corrupt("truncated 16-byte pointer");
        }
        p[at..at + POINTER_BYTES].to_vec()
    } else {
        let (len, n) = get_uvar(&p[at..])?;
        let start = at + n;
        let end = start
            .checked_add(len as usize)
            .filter(|e| *e <= p.len())
            .ok_or_else(|| crate::error::Error::Corrupt("value_len runs past the cell".into()))?;
        p[start..end].to_vec()
    };
    Ok((value_kind, expiry, value))
}

pub fn encode_cell_payload(e: &SegEntry) -> Result<Vec<u8>> {
    if e.value_kind > value_kind::MAX {
        return invalid(format!("value_kind {} is not 0..4", e.value_kind));
    }
    let mut out = Vec::with_capacity(e.value.len() + 12);
    let mut kind_flags = e.value_kind;
    if e.expiry_ms.is_some() {
        kind_flags |= HAS_EXPIRY;
    }
    out.push(kind_flags);
    if let Some(x) = e.expiry_ms {
        out.extend_from_slice(&x.to_le_bytes());
    }
    let op_byte = e.op();
    if e.value_kind == value_kind::EMPTY || op_byte == op::DELETE {
        return Ok(out);
    }
    if value_kind::is_pointer(e.value_kind) {
        if e.value.len() != POINTER_BYTES {
            return invalid(format!(
                "a VLOG or BLOB value is exactly {POINTER_BYTES} bytes, got {}",
                e.value.len()
            ));
        }
        out.extend_from_slice(&e.value);
    } else {
        put_uvar(&mut out, e.value.len() as u64);
        out.extend_from_slice(&e.value);
    }
    Ok(out)
}

/// §2.5 — `[start, end)` deleted at `seq`. Both bounds are user-key prefixes,
/// so a containment test is one comparison against the same bytes a point read
/// seeks with.
#[derive(Clone, Debug)]
pub struct RangeDelete {
    pub tree_id: u32,
    pub start: Vec<u8>,
    pub end: Vec<u8>,
    pub seq: u64,
}

impl RangeDelete {
    pub fn covers(&self, user_key_prefix: &[u8]) -> bool {
        user_key_prefix >= &self.start[..] && user_key_prefix < &self.end[..]
    }
}

/// F-309: the range deletes a walk in user-key order still needs, so a row is
/// tested against the ones open at its key and not against all of them.
pub(crate) struct RangeSweep {
    /// Not yet reached, greatest start first.
    ahead: Vec<RangeDelete>,
    /// `(seq, end)` of those started; the greatest seq is on top.
    open: std::collections::BinaryHeap<(u64, Vec<u8>)>,
}

impl RangeSweep {
    pub(crate) fn new(mut rds: Vec<RangeDelete>) -> RangeSweep {
        rds.sort_by(|a, b| b.start.cmp(&a.start));
        RangeSweep { ahead: rds, open: Default::default() }
    }

    /// The greatest seq covering `uk`, 0 if none. No call may go back in key
    /// order. CKE is prefix-free, so internal-key order is user-key order.
    pub(crate) fn seq_at(&mut self, uk: &[u8]) -> u64 {
        while self.ahead.last().is_some_and(|rd| rd.start[..] <= *uk) {
            let rd = self.ahead.pop().unwrap();
            self.open.push((rd.seq, rd.end));
        }
        while self.open.peek().is_some_and(|(_, end)| end[..] <= *uk) {
            self.open.pop();
        }
        self.open.peek().map_or(0, |(seq, _)| *seq)
    }
}

/// §2.5's payload: `uvar end_key_len || end_key`, carried as an INLINE value.
/// `end_key` is `CKE(end)`, the same `key` §1 puts inside the internal key,
/// with no tree id (F-042: this wrote `u32be(tree_id) || CKE(end)`, which
/// Java and Dart read as a different bound).
pub fn encode_range_delete_payload(end_cke: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    put_uvar(&mut v, end_cke.len() as u64);
    v.extend_from_slice(end_cke);
    v
}

/// The payload's end bound as a user-key prefix of `tree_id`, the form
/// [`RangeDelete::covers`] compares against.
pub fn decode_range_delete_payload(tree_id: u32, p: &[u8]) -> Result<Vec<u8>> {
    let (len, n) = get_uvar(p)?;
    let end = n
        .checked_add(len as usize)
        .filter(|e| *e <= p.len())
        .ok_or_else(|| crate::error::Error::Corrupt("range delete end_key runs past the cell".into()))?;
    Ok(user_prefix(tree_id, &p[n..end]))
}

// ---------------------------------------------------------------------------
// §2.1 — the segment header
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct SegmentHeader {
    pub segment_id: u64,
    pub level: u8,
    pub flags: u8,
    pub filter_bits_per_key: u16,
    pub tree_count: u32,
    pub root_page: u64,
    pub entry_count: u64,
    pub tombstone_count: u64,
    pub min_seq: u64,
    pub max_seq: u64,
    pub filter_page: u64,
    pub value_bytes: u64,
    pub vlog_bytes: u64,
    pub min_expiry: u64,
    pub group: u8,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub tree_span: Vec<(u32, u64)>,
}

impl SegmentHeader {
    pub fn has_range_deletes(&self) -> bool {
        self.flags & seg_flags::HAS_RANGE_DELETES != 0
    }

    pub fn parse(page: &[u8]) -> Result<SegmentHeader> {
        let base = PAGE_HEADER_BYTES;
        if page.len() < base + 112 {
            return corrupt("segment header page too small");
        }
        let b = &page[base..];
        if b[0..8] != SEGMENT_MAGIC {
            return corrupt("segment header magic mismatch");
        }
        let tree_count = u32::from_le_bytes(b[20..24].try_into().unwrap());
        let min_key_len = u32::from_le_bytes(b[104..108].try_into().unwrap()) as usize;
        let max_key_len = u32::from_le_bytes(b[108..112].try_into().unwrap()) as usize;
        let keys_end = 112 + min_key_len + max_key_len;
        if keys_end + tree_count as usize * 12 > b.len() {
            return corrupt("segment header key bounds or tree span run past the page");
        }
        let mut tree_span = Vec::with_capacity(tree_count as usize);
        for i in 0..tree_count as usize {
            let at = keys_end + i * 12;
            tree_span.push((
                u32::from_le_bytes(b[at..at + 4].try_into().unwrap()),
                u64le(b, at + 4),
            ));
        }
        Ok(SegmentHeader {
            segment_id: u64le(b, 8),
            level: b[16],
            flags: b[17],
            filter_bits_per_key: u16le(b, 18),
            tree_count,
            root_page: u64le(b, 24),
            entry_count: u64le(b, 32),
            tombstone_count: u64le(b, 40),
            min_seq: u64le(b, 48),
            max_seq: u64le(b, 56),
            filter_page: u64le(b, 64),
            value_bytes: u64le(b, 72),
            vlog_bytes: u64le(b, 80),
            min_expiry: u64le(b, 88),
            group: b[96],
            min_key: b[112..112 + min_key_len].to_vec(),
            max_key: b[112 + min_key_len..keys_end].to_vec(),
            tree_span,
        })
    }
}

// ---------------------------------------------------------------------------
// §2.3 — bulk construction
// ---------------------------------------------------------------------------

struct PendingPage {
    is_leaf: bool,
    keys: Vec<Vec<u8>>,
    payloads: Vec<Vec<u8>>,
    sum_key_len: usize,
    sum_payload_len: usize,
    subtree_entries: u64,
    /// The **real** least and greatest internal keys reachable through this
    /// page, as opposed to the separators stored in it. A parent's separator
    /// must be computed against these, not against a stored separator, or a
    /// descent misses keys that are physically present.
    min_real: Option<Vec<u8>>,
    max_real: Option<Vec<u8>>,
    /// `(prefix, n)`: how many cells' suffixes need a 2-byte `suffix_len` at
    /// that prefix, cached because the prefix only shrinks as cells arrive.
    long: (usize, usize),
}

impl PendingPage {
    fn new(is_leaf: bool) -> PendingPage {
        PendingPage {
            is_leaf,
            keys: Vec::new(),
            payloads: Vec::new(),
            sum_key_len: 0,
            sum_payload_len: 0,
            subtree_entries: 0,
            min_real: None,
            max_real: None,
            long: (usize::MAX, 0),
        }
    }

    /// The **exact** payload bytes (04 §2.2) of this page with one more cell
    /// of `extra_key` key bytes and `extra_payload` payload bytes, at prefix
    /// `new_prefix`: 04 §2.3's greedy fill is normative in CFF 2.0.
    fn size_with(&mut self, extra_key: usize, extra_payload: usize, new_prefix: usize) -> usize {
        let n = self.keys.len() + 1;
        let total_key = self.sum_key_len + extra_key;
        let total_payload = self.sum_payload_len + extra_payload;
        let suffix_bytes = total_key - n * new_prefix;
        // A suffix is under a page, so its uvar is 1 byte below 128, else 2.
        if self.long.0 != new_prefix {
            let c = self.keys.iter().filter(|k| k.len() - new_prefix >= 128).count();
            self.long = (new_prefix, c);
        }
        let long = self.long.1 + usize::from(extra_key - new_prefix >= 128);
        16 + new_prefix + n * 2 + suffix_bytes + n + long + total_payload
    }

    fn push(&mut self, k: Vec<u8>, payload: Vec<u8>) {
        if self.long.0 != usize::MAX && k.len() >= self.long.0 + 128 {
            self.long.1 += 1;
        }
        self.sum_key_len += k.len();
        self.sum_payload_len += payload.len();
        if self.is_leaf {
            self.subtree_entries += 1;
        }
        self.keys.push(k);
        self.payloads.push(payload);
    }
}

pub struct SegmentBuilder {
    pub page_size: usize,
    pub segment_id: u64,
    pub level: u8,
    pub group: u8,
    pub single_tree: Option<u32>,
    pub filter_bits_per_key: u16,
    /// F-188 (14 §5.5, 04 §2.1): one `commit_id` on every page of the extent,
    /// the head's, so a reader can refuse an older page replayed into it.
    pub commit_id: u64,
    payload_size: usize,
    /// The extent so far, page 0 left zeroed for the header. One buffer, not a
    /// `Vec` per page: the allocator kept those freed pages resident (F-307).
    out: Vec<u8>,
    /// Pages already taken out of the front of `out` ([`SegmentBuilder::take_pages`]).
    taken: usize,
    /// Lay the pages out without encoding them: only the page count and the
    /// header are wanted.
    pub measure: bool,
    leaf_pages: u64,
    leaf: Option<PendingPage>,
    pending: std::collections::BTreeMap<usize, PendingPage>,
    prev_last: std::collections::BTreeMap<usize, Vec<u8>>,
    emitted: std::collections::BTreeMap<usize, usize>,
    max_level: usize,
    min_key: Option<Vec<u8>>,
    max_key: Option<Vec<u8>>,
    prev_key: Option<Vec<u8>>,
    entry_count: u64,
    tombstones: u64,
    min_seq: Option<u64>,
    max_seq: u64,
    value_bytes: u64,
    vlog_bytes: u64,
    min_expiry: u64,
    flags: u8,
    tree_span: std::collections::BTreeMap<u32, u64>,
    /// Distinct **user** keys, for the filter: all versions of a key share one
    /// entry, so `entry_count` — which counts versions — is the wrong number.
    /// `cfh64` of each distinct user key, for the filter — not the keys.
    /// See `BlockedBloom::build_from_hashes`.
    user_key_hashes: Vec<u64>,
    /// How many distinct user keys, and the hash of the last.
    pub(crate) distinct: u64,
    last_hash: Option<u64>,
    /// The filter itself, when the caller knew `distinct` beforehand: no
    /// hashes are kept then.
    pub(crate) filter: Option<BlockedBloom>,
}

impl SegmentBuilder {
    /// `tag_reserve` is `14-security.md` §5.2's AEAD tag: 16 on an encrypted
    /// database, 0 otherwise. It has to be subtracted here, before a single
    /// cell is placed, because a page filled to `page_size - 40` has nowhere
    /// left to put a tag.
    pub fn new(page_size: usize, segment_id: u64, level: u8, group: u8, filter_bits: u16) -> Result<SegmentBuilder> {
        SegmentBuilder::with_reserve(page_size, 0, segment_id, level, group, filter_bits)
    }

    pub fn with_reserve(
        page_size: usize,
        tag_reserve: usize,
        segment_id: u64,
        level: u8,
        group: u8,
        filter_bits: u16,
    ) -> Result<SegmentBuilder> {
        check_page_size(page_size)?;
        Ok(SegmentBuilder {
            page_size,
            segment_id,
            level,
            group,
            single_tree: None,
            filter_bits_per_key: filter_bits,
            payload_size: page_size - PAGE_HEADER_BYTES - tag_reserve,
            out: vec![0u8; page_size],
            taken: 0,
            measure: false,
            leaf_pages: 0,
            leaf: None,
            pending: Default::default(),
            prev_last: Default::default(),
            emitted: Default::default(),
            max_level: 0,
            min_key: None,
            max_key: None,
            prev_key: None,
            entry_count: 0,
            tombstones: 0,
            min_seq: None,
            max_seq: 0,
            value_bytes: 0,
            vlog_bytes: 0,
            min_expiry: 0,
            flags: 0,
            tree_span: Default::default(),
            user_key_hashes: Vec::new(),
            distinct: 0,
            last_hash: None,
            filter: None,
            commit_id: 0,
        })
    }

    pub fn entry_count(&self) -> u64 {
        self.entry_count
    }

    pub fn page_count(&self) -> usize {
        self.taken + self.out.len() / self.page_size
    }

    /// The finished pages held, once there are 1 MiB of them or `all`: the
    /// caller writes them where the last ones ended, then `self.out` is empty.
    /// The first is page 0, zeroed: its bytes come from [`Self::finish`].
    pub fn take_pages(&mut self, all: bool, sink: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<()> {
        if self.out.is_empty() || (!all && self.out.len() < 1 << 20) {
            return Ok(());
        }
        sink(&mut self.out)?;
        self.taken += self.out.len() / self.page_size;
        self.out.clear();
        Ok(())
    }

    /// Builds in `buf` (cleared first), so a caller can reuse one buffer
    /// (F-226), with room for `expect` bytes: growing copies, and the
    /// allocator keeps what it copied from. Before the first `add`.
    pub fn reuse(&mut self, mut buf: Vec<u8>, expect: usize) {
        debug_assert_eq!(self.page_count(), 1);
        buf.clear();
        buf.reserve(expect);
        buf.resize(self.page_size, 0);
        self.out = buf;
    }

    /// [`Self::reuse`] for the filter's key hashes, with room for `expect`.
    pub fn reuse_hashes(&mut self, mut hashes: Vec<u64>, expect: usize) {
        hashes.clear();
        hashes.reserve(expect);
        self.user_key_hashes = hashes;
    }

    /// The buffers, to `reuse` again.
    pub fn into_bufs(self) -> (Vec<u8>, Vec<u64>) {
        (self.out, self.user_key_hashes)
    }

    /// The next page's index and its zeroed bytes.
    fn next_page(&mut self) -> (u64, &mut [u8]) {
        let (index, at) = (self.page_count() as u64, self.out.len());
        self.out.resize(at + self.page_size, 0);
        (index, &mut self.out[at..])
    }

    /// 04 §5.4: finished leaf pages × page_size (open leaf, internal,
    /// filter and header pages not counted): what the output split measures.
    pub fn bytes(&self) -> u64 {
        self.leaf_pages * self.page_size as u64
    }

    /// The user key of the last entry added.
    pub fn last_user_key(&self) -> Option<&[u8]> {
        self.prev_key.as_deref().map(user_part)
    }

    /// F-207, 04 §2.1: true when `internal_key` starts a tree this segment
    /// lacks and its `tree_span[]` entry would leave the head page under 256
    /// bytes for the bounds: the writer MUST split here.
    pub fn tree_span_full(&self, internal_key: &[u8]) -> bool {
        let Ok(k) = parse_internal_key(internal_key) else { return false };
        if self.tree_span.contains_key(&k.tree_id) {
            return false;
        }
        // Fixed header fields as written by `build_header`, then the two bound lengths.
        let fixed = SEGMENT_MAGIC.len() + 8 + 1 + 1 + 2 + 4 + 9 * 8 + 1 + 7 + 8 + 8;
        fixed + (self.tree_span.len() + 1) * 12 + 256 > self.payload_size
    }

    /// Appends one entry. Keys MUST arrive strictly increasing: bulk
    /// construction is the only construction, so an out-of-order entry is a
    /// caller bug, not something to sort around.
    pub fn add(&mut self, e: SegEntry) -> Result<()> {
        let k = e.internal_key.clone();
        if k.len() > crate::limits::MAX_KEY_BYTES + 13 || k.len() > self.page_size / 4 + 13 {
            return invalid(format!(
                "internal key of {} B exceeds the limit for page_size {}",
                k.len(),
                self.page_size
            ));
        }
        if let Some(prev) = &self.prev_key {
            if prev[..] >= k[..] {
                return invalid("SegmentBuilder::add requires strictly increasing internal keys");
            }
        }
        if self.filter_bits_per_key > 0 {
            let u = user_part(&k);
            let h = crate::hash::cfh64(u);
            // The keys arrive in order, so equal user keys are adjacent and the
            // last hash is the only one worth comparing against.
            //
            // De-duplicating on the hash rather than on the bytes is exact for
            // this purpose, not an approximation: the filter's bits are a
            // function of the hash alone, so two adjacent keys that collide in
            // 64 bits would set identical bits and skipping the second changes
            // nothing a probe can observe. What it affects is
            // `distinct_keys`, which sizes the filter — one short, on a 64-bit
            // collision between neighbours.
            if self.last_hash != Some(h) {
                self.last_hash = Some(h);
                self.distinct += 1;
                match &mut self.filter {
                    Some(f) => f.add_hash(h),
                    None if self.measure => {} // only the filter's size counts
                    None => self.user_key_hashes.push(h),
                }
            }
        }
        self.prev_key = Some(k.clone());
        if self.min_key.is_none() {
            self.min_key = Some(k.clone());
        }
        self.max_key = Some(k.clone());

        let parsed = parse_internal_key(&k)?;
        *self.tree_span.entry(parsed.tree_id).or_insert(0) += 1;
        self.min_seq = Some(self.min_seq.map_or(parsed.seq, |m| m.min(parsed.seq)));
        self.max_seq = self.max_seq.max(parsed.seq);
        if parsed.op == op::DELETE {
            self.tombstones += 1;
        }
        if parsed.op == op::RANGE_DELETE {
            self.flags |= seg_flags::HAS_RANGE_DELETES;
        }
        if e.value_kind == value_kind::INLINE {
            self.value_bytes += e.value.len() as u64;
        }
        if e.value_kind == value_kind::VLOG {
            self.vlog_bytes += e.value.len() as u64;
        }
        if let Some(x) = e.expiry_ms {
            self.flags |= seg_flags::HAS_TTL;
            if self.min_expiry == 0 || x < self.min_expiry {
                self.min_expiry = x;
            }
        }
        self.entry_count += 1;

        let payload = encode_cell_payload(&e)?;
        let need_flush = match &mut self.leaf {
            None => false,
            Some(leaf) => {
                let np = common_prefix(&leaf.keys[0], &k);
                leaf.size_with(k.len(), payload.len(), np) > self.payload_size
            }
        };
        if need_flush {
            self.flush_leaf()?;
        }
        if self.leaf.is_none() {
            self.leaf = Some(PendingPage::new(true));
        }
        let leaf = self.leaf.as_mut().unwrap();
        if leaf.min_real.is_none() {
            leaf.min_real = Some(k.clone());
        }
        leaf.max_real = Some(k.clone());
        leaf.push(k, payload);
        Ok(())
    }

    fn flush_leaf(&mut self) -> Result<()> {
        let Some(leaf) = self.leaf.take() else { return Ok(()) };
        if leaf.keys.is_empty() {
            return Ok(());
        }
        self.emit_and_route(0, leaf)
    }

    fn emit_page(&mut self, p: &PendingPage) -> Result<u64> {
        self.leaf_pages += p.is_leaf as u64;
        if self.measure {
            self.taken += 1;
            return Ok(self.page_count() as u64 - 1);
        }
        let (payload_size, commit_id) = (self.payload_size, self.commit_id);
        let (index, page) = self.next_page();
        encode_node_page_into(
            page,
            payload_size,
            p.is_leaf,
            &p.keys,
            &p.payloads,
            p.subtree_entries,
            crate::container::NO_TREE,
            commit_id,
        )?;
        Ok(index)
    }

    fn emit_and_route(&mut self, level: usize, p: PendingPage) -> Result<()> {
        let page_index = self.emit_page(&p)?;
        let min = p.min_real.clone().unwrap();
        let max = p.max_real.clone().unwrap();
        let sep = shortest_separator(self.prev_last.get(&level).map(|v| v.as_slice()), &min);
        self.prev_last.insert(level, max.clone());
        *self.emitted.entry(level).or_insert(0) += 1;
        self.add_child(level + 1, sep, page_index, p.subtree_entries, min, max)
    }

    fn add_child(
        &mut self,
        level: usize,
        sep: Vec<u8>,
        child_page: u64,
        child_entries: u64,
        child_min: Vec<u8>,
        child_max: Vec<u8>,
    ) -> Result<()> {
        self.max_level = self.max_level.max(level);
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&child_page.to_le_bytes());
        payload.extend_from_slice(&child_entries.to_le_bytes());

        if let Some(page) = self.pending.get_mut(&level) {
            let np = common_prefix(&page.keys[0], &sep);
            if page.size_with(sep.len(), payload.len(), np) > self.payload_size {
                let full = self.pending.remove(&level).unwrap();
                self.emit_and_route(level, full)?;
            }
        }
        let fresh_sep = if !self.pending.contains_key(&level) {
            // The first child of a fresh page: recompute its separator now
            // that we know it starts a page.
            Some(shortest_separator(self.prev_last.get(&level).map(|v| v.as_slice()), &child_min))
        } else {
            None
        };
        let page = self.pending.entry(level).or_insert_with(|| PendingPage::new(false));
        page.push(fresh_sep.unwrap_or(sep), payload);
        if page.min_real.is_none() {
            page.min_real = Some(child_min);
        }
        page.max_real = Some(child_max);
        page.subtree_entries += child_entries;
        Ok(())
    }

    /// Finishes the segment and returns the complete extent.
    pub fn build(mut self) -> Result<Vec<u8>> {
        debug_assert!(self.taken == 0 && !self.measure);
        let header = self.finish()?;
        self.out[..self.page_size].copy_from_slice(&header);
        Ok(self.out)
    }

    /// Lays out the last pages and returns the header page, which goes at page 0.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        self.flush_leaf()?;
        if self.page_count() == 1 {
            return invalid("an empty segment has no root");
        }
        let mut root_page = self.page_count() as u64 - 1;
        let mut root_entries = self.entry_count;

        let mut level = 1usize;
        while level <= self.max_level || !self.pending.is_empty() {
            let Some(p) = self.pending.remove(&level) else {
                if level > self.max_level {
                    break;
                }
                level += 1;
                continue;
            };
            let prior = *self.emitted.get(&level).unwrap_or(&0);
            let anything_above = self.pending.keys().any(|&l| l > level);
            if prior == 0 && !anything_above {
                if p.keys.len() == 1 {
                    // A chain of one: the child is already a valid root.
                    root_page = u64le(&p.payloads[0], 0);
                    root_entries = u64le(&p.payloads[0], 8);
                } else {
                    root_entries = p.subtree_entries;
                    root_page = self.emit_page(&p)?;
                }
                break;
            }
            root_entries = p.subtree_entries;
            self.emit_and_route(level, p)?;
            root_page = self.page_count() as u64 - 1;
            level += 1;
        }

        let filter_page = self.emit_filter()?;
        self.build_header(root_page, root_entries, filter_page)
    }

    fn emit_filter(&mut self) -> Result<u64> {
        if self.filter_bits_per_key == 0 || self.distinct == 0 {
            return Ok(0);
        }
        if self.measure {
            let first = self.page_count();
            let len = BlockedBloom::payload_len(self.filter_bits_per_key as u32, self.distinct);
            self.taken += len.div_ceil(self.payload_size);
            return Ok(first as u64);
        }
        let f = self.filter.take().unwrap_or_else(|| {
            BlockedBloom::build_from_hashes(&self.user_key_hashes, self.filter_bits_per_key as u32, self.distinct)
        });
        debug_assert_eq!(f.distinct_keys, self.distinct);
        let payload = f.encode_payload();
        let first = self.page_count() as u64;
        let (capacity, commit_id) = (self.payload_size, self.commit_id);
        let mut off = 0usize;
        while off < payload.len() {
            let n = (payload.len() - off).min(capacity);
            let (_, page) = self.next_page();
            page[PAGE_HEADER_BYTES..PAGE_HEADER_BYTES + n]
                .copy_from_slice(&payload[off..off + n]);
            PageHeader {
                page_type: page_type::SEGMENT_FILTER,
                tree_id: crate::container::NO_TREE,
                commit_id,
                payload_len: n as u32,
                ..Default::default()
            }
            .write_into(page);
            off += n;
        }
        Ok(first)
    }

    fn build_header(&self, root_page: u64, root_entries: u64, filter_page: u64) -> Result<Vec<u8>> {
        let mut page = vec![0u8; self.page_size];
        let base = PAGE_HEADER_BYTES;
        let mut w: Vec<u8> = Vec::with_capacity(256);
        w.extend_from_slice(&SEGMENT_MAGIC);
        w.extend_from_slice(&self.segment_id.to_le_bytes());
        w.push(self.level);
        w.push(if self.single_tree.is_some() {
            self.flags | seg_flags::SINGLE_TREE
        } else {
            self.flags
        });
        w.extend_from_slice(&self.filter_bits_per_key.to_le_bytes());
        w.extend_from_slice(&(self.tree_span.len() as u32).to_le_bytes());
        w.extend_from_slice(&root_page.to_le_bytes());
        w.extend_from_slice(&self.entry_count.to_le_bytes());
        w.extend_from_slice(&self.tombstones.to_le_bytes());
        w.extend_from_slice(&self.min_seq.unwrap_or(0).to_le_bytes());
        w.extend_from_slice(&self.max_seq.to_le_bytes());
        w.extend_from_slice(&filter_page.to_le_bytes());
        w.extend_from_slice(&self.value_bytes.to_le_bytes());
        w.extend_from_slice(&self.vlog_bytes.to_le_bytes());
        w.extend_from_slice(&self.min_expiry.to_le_bytes());
        w.push(self.group);
        w.extend_from_slice(&[0u8; 7]); // reserved
        let _ = root_entries;

        // §2.1: min_key / max_key are BOUNDS, and the whole header MUST fit the
        // head page. Shortened bounds only widen the range a pruner considers,
        // so they cost a candidate, never a correct answer.
        let mut min_key = self.min_key.clone().unwrap_or_default();
        let mut max_key = self.max_key.clone().unwrap_or_default();
        let budget = self
            .payload_size
            .saturating_sub(w.len() + 8 + self.tree_span.len() * 12 + 8);
        if min_key.len() + max_key.len() > budget {
            let half = (budget / 2).min(min_key.len());
            min_key.truncate(half);
            let keep = budget.saturating_sub(min_key.len() + 1).min(max_key.len());
            max_key.truncate(keep);
            max_key.push(0xFF);
        }
        w.extend_from_slice(&(min_key.len() as u32).to_le_bytes());
        w.extend_from_slice(&(max_key.len() as u32).to_le_bytes());
        w.extend_from_slice(&min_key);
        w.extend_from_slice(&max_key);
        for (&t, &n) in &self.tree_span {
            w.extend_from_slice(&t.to_le_bytes());
            w.extend_from_slice(&n.to_le_bytes());
        }
        if base + w.len() > self.page_size {
            return invalid("segment header does not fit its page");
        }
        page[base..base + w.len()].copy_from_slice(&w);
        PageHeader {
            page_type: page_type::SEGMENT_HEADER,
            flags: page_flags::EXTENT_HEAD,
            tree_id: crate::container::NO_TREE,
            extent_pages: self.page_count() as u32,
            commit_id: self.commit_id,
            payload_len: w.len() as u32,
            ..Default::default()
        }
        .write_into(&mut page);
        Ok(page)
    }
}

// ---------------------------------------------------------------------------
// Reading a segment
// ---------------------------------------------------------------------------

/// Where a segment's filter lives in its pages (F-166).
pub(crate) struct FilterLayout {
    block_count: u64,
    probes: u32,
    /// Offset in the filter of each filter page's payload, and its length.
    starts: Vec<usize>,
    lens: Vec<usize>,
}

/// An immutable segment, read from its extent.
pub struct Segment {
    /// The extent's pages, filled on first use when `loader` is set (F-151):
    /// a point read touches the head, the filter and one root-to-leaf path,
    /// not every page.
    pages: Vec<std::sync::OnceLock<Vec<u8>>>,
    loader: Option<crate::pager::SegmentPages>,
    resident: std::sync::atomic::AtomicU64,
    pub page_size: usize,
    pub header: SegmentHeader,
    /// The parsed `04-segments.md` §2.4 filter, decoded at most once per open
    /// segment. See [`Segment::may_contain`] for why it is not decoded per
    /// probe. `OnceLock` rather than `OnceCell` because a `Segment` is held in
    /// an `Arc` and probed from every reader thread.
    /// F-166: the filter's header and page layout, not its blocks; a probe
    /// reads its block from the segment's own pages, which the page cache
    /// budgets. The decoded copy this replaced was charged to nothing.
    pub(crate) filter_layout: std::sync::OnceLock<Option<FilterLayout>>,
    /// The loaded leaf pages of a lazy segment: what [`Self::release_leaves`] drops.
    leaves: std::sync::Mutex<Vec<u32>>,
    /// How many times the filter payload has actually been decoded. A counter,
    /// so the caching above is provable rather than merely faster.
    pub filter_parses: std::sync::atomic::AtomicU64,
    /// When this segment was last used, on the engine's LRU clock.
    ///
    /// It lives here rather than in a `HashMap<segment_id, clock>` beside the
    /// cache because it is written on **every** segment fetch of every point
    /// read: a relaxed store into the segment the fetch just returned costs a
    /// single instruction, where the map cost a hash and an insert.
    pub last_used: std::sync::atomic::AtomicU64,
    /// The in-memory point index, built once the segment has served enough
    /// point lookups to pay for it. See [`Segment::lookup_ref_hashed`].
    point_index: std::sync::OnceLock<Option<PointIndex>>,
    /// Point lookups served before the index existed; what decides when to
    /// build it.
    point_lookups: std::sync::atomic::AtomicU64,
    /// [`Segment::range_deletes`], read once: finding them walks every entry.
    /// Beside each, the index of the greatest end up to it.
    range_deletes: std::sync::OnceLock<(Vec<RangeDelete>, Vec<usize>)>,
}

/// A hash table from user key to the **first** cell of that key in the
/// segment -- its newest version, by §1's inverted seq.
///
/// This is not part of the format. A segment is immutable, so a table built
/// from its cells can never go stale, and it turns a point read's B+tree
/// descent -- about sixteen binary-search probes across three pages at 20 000
/// documents, and 78 % of a read after every other cost was removed -- into
/// one hash, usually one slot, and one cell comparison.
///
/// Each slot is `page << 32 | cell << 16 | tag`, `0` when empty (page 0 is the
/// segment header and never a leaf). `tag` is sixteen more bits of the hash, so
/// a colliding slot almost never costs a cell comparison. Linear probing at a
/// load factor of at most one half.
struct PointIndex {
    slots: Vec<u64>,
    mask: usize,
}

impl PointIndex {
    #[inline]
    fn tag(hash: u64) -> u64 {
        hash >> 48
    }
}

enum CellMatch {
    /// The cell is this key's answer.
    Hit(RecordRef),
    /// The cell is this key but not its answer -- a `RANGE_DELETE`, or newer
    /// than the snapshot. The answer, if any, is further on.
    Skip,
    /// The cell is not this key.
    Other,
}

impl Segment {
    pub fn open(extent: Vec<u8>, page_size: usize) -> Result<Segment> {
        check_page_size(page_size)?;
        if extent.len() < page_size || extent.len() % page_size != 0 {
            return corrupt(format!(
                "segment extent of {} B is not a whole number of {page_size} B pages",
                extent.len()
            ));
        }
        let pages = extent.chunks(page_size).map(|p| std::sync::OnceLock::from(p.to_vec())).collect();
        Segment::with_pages(pages, None, extent.len() as u64, page_size)
    }

    /// F-151: a segment of `count` pages whose head is read and the rest of
    /// which `loader` fetches as they are used.
    pub fn lazy(head: Vec<u8>, loader: crate::pager::SegmentPages, count: u32, page_size: usize) -> Result<Segment> {
        check_page_size(page_size)?;
        if count == 0 || head.len() != page_size {
            return corrupt(format!("segment of {count} pages"));
        }
        let pages: Vec<_> = (0..count).map(|_| std::sync::OnceLock::new()).collect();
        let _ = pages[0].set(head);
        Segment::with_pages(pages, Some(loader), page_size as u64, page_size)
    }

    fn with_pages(
        pages: Vec<std::sync::OnceLock<Vec<u8>>>,
        loader: Option<crate::pager::SegmentPages>,
        resident: u64,
        page_size: usize,
    ) -> Result<Segment> {
        let header = SegmentHeader::parse(pages[0].get().unwrap())?;
        Ok(Segment {
            pages,
            loader,
            resident: std::sync::atomic::AtomicU64::new(resident),
            page_size,
            header,
            filter_layout: std::sync::OnceLock::new(),
            leaves: std::sync::Mutex::new(Vec::new()),
            filter_parses: std::sync::atomic::AtomicU64::new(0),
            last_used: std::sync::atomic::AtomicU64::new(0),
            point_index: std::sync::OnceLock::new(),
            point_lookups: std::sync::atomic::AtomicU64::new(0),
            range_deletes: std::sync::OnceLock::new(),
        })
    }

    pub fn page_count(&self) -> u64 {
        self.pages.len() as u64
    }

    /// Page `i` of the extent, read on first use.
    pub fn page(&self, i: u64) -> Result<&[u8]> {
        let Some(slot) = self.pages.get(i as usize) else {
            return corrupt(format!("page index {i} outside the extent"));
        };
        if let Some(p) = slot.get() {
            return Ok(p);
        }
        let Some(l) = &self.loader else { return corrupt("segment page missing") };
        let page = l.read(i)?;
        let leaf = PageHeader::parse(&page)?.page_type == page_type::BTREE_LEAF;
        if slot.set(page).is_ok() {
            if leaf {
                self.leaves.lock().unwrap().push(i as u32);
            }
            self.resident.fetch_add(self.page_size as u64, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(slot.get().unwrap())
    }

    /// F-170: drops every loaded page of a lazy segment this caller owns, so a
    /// long walk does not pin every page it passed. F-312: except `keep`, the
    /// path it stands on, which the next step would read again.
    pub fn release_pages(&mut self, keep: &[u64]) {
        if self.loader.is_none() {
            return;
        }
        self.leaves.get_mut().unwrap().retain(|i| keep.contains(&(*i as u64)));
        for (i, slot) in self.pages.iter_mut().enumerate() {
            if !keep.contains(&(i as u64)) && slot.take().is_some() {
                *self.resident.get_mut() -= self.page_size as u64;
            }
        }
    }

    /// F-307: whether only the head, inner and filter pages are loaded, which
    /// the page cache keeps while any other segment still holds a leaf.
    pub(crate) fn leafless(&self) -> bool {
        self.loader.is_some() && self.leaves.lock().unwrap().is_empty()
    }

    /// F-307: drops the loaded leaf pages, and the point index, which is not
    /// charged to the cache and would outlive them. False if there were none.
    pub(crate) fn release_leaves(&mut self) -> bool {
        let leaves = std::mem::take(self.leaves.get_mut().unwrap());
        for i in &leaves {
            if self.pages[*i as usize].take().is_some() {
                *self.resident.get_mut() -= self.page_size as u64;
            }
        }
        self.point_index = std::sync::OnceLock::new();
        *self.point_lookups.get_mut() = 0;
        !leaves.is_empty()
    }

    /// Bytes of this segment held in memory: what the page cache budgets.
    pub fn resident_bytes(&self) -> u64 {
        self.resident.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `range` of the extent, which a lookup already read: a cell never
    /// crosses a page, and a loaded page is dropped only by a sole owner.
    pub fn bytes(&self, range: std::ops::Range<usize>) -> &[u8] {
        if range.is_empty() {
            return &[]; // at a page's end it names the next page, maybe unread
        }
        let at = range.start / self.page_size * self.page_size;
        let page = self.pages[range.start / self.page_size].get().expect("a cell of a page a lookup read");
        &page[range.start - at..range.end - at]
    }

    pub fn node(&self, page_index: u64) -> Result<Node<'_>> {
        // No counters here. `Segment::node_accesses` and `Segment::page_reads`
        // were two relaxed atomic read-modify-writes on every node access --
        // about eight per point read -- and **nothing anywhere read either of
        // them**. The counter `13-operations.md` §6 requires is
        // `Pager::page_reads`, which counts pages fetched through the pager and
        // is what every benchmark and test here uses; these two counted node
        // accesses inside an already-resident extent, which
        // `reference/bench/README.md` explicitly says is a different quantity.
        if page_index < 1 || page_index >= self.page_count() {
            return corrupt(format!("page index {page_index} outside the extent"));
        }
        Node::parse(self.page(page_index)?, page_index)
    }

    /// `01-container.md` §9 step 2 — every page checksum in the extent.
    pub fn verify_checksums(&self) -> Result<()> {
        for i in 0..self.page_count() {
            PageHeader::verify(self.page(i)?, i)?;
        }
        Ok(())
    }

    /// §2.4 — the filter, or `None` when `filter_page = 0`, which a reader
    /// MUST read as "treat every probe as a hit".
    pub fn filter(&self) -> Result<Option<BlockedBloom>> {
        if self.header.filter_page == 0 {
            return Ok(None);
        }
        self.filter_parses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut payload = Vec::new();
        let cap = self.page_size - PAGE_HEADER_BYTES;
        let mut idx = self.header.filter_page;
        while idx < self.page_count() {
            let page = self.page(idx)?;
            let h = PageHeader::parse(page)?;
            if h.page_type != page_type::SEGMENT_FILTER {
                break;
            }
            let n = (h.payload_len as usize).min(cap);
            payload.extend_from_slice(&page[PAGE_HEADER_BYTES..PAGE_HEADER_BYTES + n]);
            idx += 1;
        }
        if payload.len() < 20 {
            return corrupt("filter page shorter than its 20-byte header");
        }
        let magic = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        if magic != FILTER_MAGIC {
            return corrupt("filter magic is not CFP1");
        }
        let block_count = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as u64;
        let bits_per_key = u16le(&payload, 8) as u32;
        // A reader MUST use the stored `probes`, not recompute it.
        let probes = u16le(&payload, 10) as u32;
        let distinct_keys = u64le(&payload, 12);
        // §2.4's two attacker-controlled loop/index bounds, refused here rather
        // than trusted downstream (`14-security.md` §9.1). `block_count = 0`
        // makes `locate` address byte 0 of a zero-length block array, which is
        // an out-of-bounds index and not a corruption error; `probes` is a loop
        // count a reader MUST take from the file rather than recompute.
        if block_count < 1 {
            return corrupt("filter block_count is 0");
        }
        if !(1..=16).contains(&probes) {
            return corrupt(format!("filter probes is {probes}, outside 1..16"));
        }
        let want = block_count as usize * crate::filter::BLOCK_BYTES;
        if payload.len() < 20 + want {
            return corrupt("filter blocks truncated");
        }
        Ok(Some(BlockedBloom {
            blocks: payload[20..20 + want].to_vec(),
            block_count,
            bits_per_key,
            probes,
            distinct_keys,
        }))
    }

    /// §2.4's probe.
    ///
    /// The filter is decoded **once per open segment**, not once per probe.
    /// Before this cache existed, every point read re-walked the filter's pages,
    /// copied the whole payload into a fresh `Vec`, and then copied the block
    /// array out of it a second time — for a probe that reads one bit. §12 costs
    /// a probe as "exactly one 64-byte block"; two full copies of a filter that
    /// is tens of kilobytes on a large segment is not that, and it happened on
    /// the hottest path in the engine. The Dart and Java implementations both
    /// already cached it (`_filterLoaded`, `filterLoaded`); this was a
    /// divergence, not a design.
    ///
    /// A filter that fails to decode caches as `None`, which answers "maybe" —
    /// always a sound answer for a Bloom filter, and the behaviour this method
    /// already had.
    pub fn may_contain(&self, user_key_prefix: &[u8]) -> bool {
        self.may_contain_hash(crate::hash::cfh64(user_key_prefix))
    }

    /// [`Segment::may_contain`] given the key's `cfh64`.
    pub fn may_contain_hash(&self, hash: u64) -> bool {
        let Some(l) = self.filter_layout.get_or_init(|| self.filter_layout().ok().flatten()) else {
            return true;
        };
        let off = 20 + crate::filter::block_of(hash, l.block_count) * crate::filter::BLOCK_BYTES;
        let mut block = [0u8; crate::filter::BLOCK_BYTES];
        let mut got = 0;
        // A block may straddle two filter pages.
        let mut i = l.starts.partition_point(|&s| s <= off) - 1;
        while got < block.len() {
            let Ok(page) = self.page(self.header.filter_page + i as u64) else { return true };
            let payload = &page[PAGE_HEADER_BYTES..PAGE_HEADER_BYTES + l.lens[i]];
            let from = off + got - l.starts[i];
            let n = (block.len() - got).min(payload.len().saturating_sub(from));
            if n == 0 {
                return true; // checked at layout time; "maybe" is always sound
            }
            block[got..got + n].copy_from_slice(&payload[from..from + n]);
            got += n;
            i += 1;
            if i >= l.starts.len() && got < block.len() {
                return true;
            }
        }
        crate::filter::probe_block(&block, hash, l.probes)
    }

    /// [`Segment::filter`]'s header checks and the filter's page layout,
    /// without copying its blocks.
    fn filter_layout(&self) -> Result<Option<FilterLayout>> {
        if self.header.filter_page == 0 {
            return Ok(None);
        }
        self.filter_parses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cap = self.page_size - PAGE_HEADER_BYTES;
        let (mut starts, mut lens, mut have) = (Vec::new(), Vec::new(), 0usize);
        let mut idx = self.header.filter_page;
        while idx < self.page_count() {
            let page = self.page(idx)?;
            let h = PageHeader::parse(page)?;
            if h.page_type != page_type::SEGMENT_FILTER {
                break;
            }
            let n = (h.payload_len as usize).min(cap);
            starts.push(have);
            lens.push(n);
            have += n;
            idx += 1;
        }
        let first = self.page(self.header.filter_page)?;
        let head = &first[PAGE_HEADER_BYTES..PAGE_HEADER_BYTES + lens.first().copied().unwrap_or(0)];
        if head.len() < 20 {
            return corrupt("filter page shorter than its 20-byte header");
        }
        if u32::from_le_bytes(head[0..4].try_into().unwrap()) != FILTER_MAGIC {
            return corrupt("filter magic is not CFP1");
        }
        let block_count = u32::from_le_bytes(head[4..8].try_into().unwrap()) as u64;
        let probes = u16le(head, 10) as u32;
        if block_count < 1 {
            return corrupt("filter block_count is 0");
        }
        if !(1..=16).contains(&probes) {
            return corrupt(format!("filter probes is {probes}, outside 1..16"));
        }
        if have < 20 + block_count as usize * crate::filter::BLOCK_BYTES {
            return corrupt("filter blocks truncated");
        }
        Ok(Some(FilterLayout { block_count, probes, starts, lens }))
    }

    /// A cursor positioned at the first entry at or after `target` (§8's
    /// `seek_ceiling`).
    pub fn seek(&self, target: &[u8]) -> Result<SegmentCursor<'_>> {
        let mut c = SegmentCursor::new(self);
        c.seek_ceiling(target)?;
        Ok(c)
    }

    /// The first record for `user_key_prefix` whose seq is <= `ceiling`.
    /// Newest-first order inside a key falls out of §1's inverted seq, so this
    /// is a seek and a short forward walk.
    pub fn lookup(&self, user_key_prefix: &[u8], ceiling: Option<u64>) -> Result<Option<SegRecord>> {
        // Borrowed when there is no ceiling, which is every read that is not
        // taken at a snapshot -- the common case, and one allocation per
        // candidate segment per point read.
        let target: std::borrow::Cow<'_, [u8]> = match ceiling {
            None => std::borrow::Cow::Borrowed(user_key_prefix),
            Some(c) => {
                let mut t = Vec::with_capacity(user_key_prefix.len() + 9);
                t.extend_from_slice(user_key_prefix);
                t.extend_from_slice(&(c ^ u64::MAX).to_be_bytes());
                t.push(0);
                std::borrow::Cow::Owned(t)
            }
        };
        let mut cur = self.seek(&target)?;
        while let Some(rec) = cur.record()? {
            if rec.internal_key.len() != user_key_prefix.len() + 9
                || !rec.internal_key.starts_with(user_key_prefix)
            {
                return Ok(None);
            }
            // A RANGE_DELETE is not a point key of this user key even though
            // its internal key has that shape (§2.5): it is the *start* of an
            // interval, and returning it as the entry would hand a reader the
            // interval's payload as a value. It is resolved separately, by
            // §4's `rd_sources` walk.
            if rec.op() != op::RANGE_DELETE && (ceiling.is_none() || rec.seq() <= ceiling.unwrap())
            {
                return Ok(Some(rec));
            }
            cur.next()?;
        }
        Ok(None)
    }

    /// [`Segment::lookup`] without copying anything out of the extent.
    ///
    /// Same resolution, same `RANGE_DELETE` rule, same ceiling: only the result
    /// shape differs. `lookup` materialises the internal key and the value on
    /// every call, which on the `desktop` profile is two allocations and a
    /// whole-document `memcpy` per point read.
    pub fn lookup_ref(
        &self,
        user_key_prefix: &[u8],
        ceiling: Option<u64>,
    ) -> Result<Option<RecordRef>> {
        let target: std::borrow::Cow<'_, [u8]> = match ceiling {
            None => std::borrow::Cow::Borrowed(user_key_prefix),
            Some(c) => {
                let mut t = Vec::with_capacity(user_key_prefix.len() + 9);
                t.extend_from_slice(user_key_prefix);
                t.extend_from_slice(&(c ^ u64::MAX).to_be_bytes());
                t.push(0);
                std::borrow::Cow::Owned(t)
            }
        };
        let mut cur = self.seek(&target)?;
        while let Some((page, idx)) = cur.position() {
            let node = self.node(page)?;
            if idx >= node.cell_count {
                return Ok(None);
            }
            match self.match_cell(&node, idx, user_key_prefix, ceiling)? {
                CellMatch::Hit(r) => return Ok(Some(r)),
                CellMatch::Other => return Ok(None),
                CellMatch::Skip => cur.next()?,
            }
        }
        Ok(None)
    }

    /// Cell `idx` of `node` against the lookup of `user_key_prefix` at
    /// `ceiling`.
    #[inline]
    fn match_cell(
        &self,
        node: &Node<'_>,
        idx: usize,
        user_key_prefix: &[u8],
        ceiling: Option<u64>,
    ) -> Result<CellMatch> {
        // One `suffix_at` for the whole cell. `key_len`,
        // `key_starts_with`, `key_tail9` and `payload_offset` each derive
        // the cell's suffix, so asking them separately decoded the same
        // cell pointer and the same length uvar four times per lookup.
        let (suffix, poff) = node.cell_suffix(idx)?;
        let page_prefix = node.prefix();
        let key_len = page_prefix.len() + suffix.len();
        if key_len != user_key_prefix.len() + 9
            || !Node::key_has_prefix(page_prefix, suffix, user_key_prefix)
        {
            return Ok(CellMatch::Other);
        }
        let tail = Node::key_tail9_of(page_prefix, suffix)?;
        let seq = u64::from_be_bytes(tail[..8].try_into().unwrap()) ^ u64::MAX;
        let op = tail[8];
        // As in `lookup`: a RANGE_DELETE has a point key's shape but is not
        // one, and is resolved by §4's `rd_sources` walk instead.
        if op == op::RANGE_DELETE || ceiling.is_some_and(|c| seq > c) {
            return Ok(CellMatch::Skip);
        }
        let (value_kind, expiry_ms, rel) = decode_cell_payload_ref(&node.page[poff..], op)?;
        // Page-relative to extent-relative.
        let base = node.page_index as usize * self.page_size + poff;
        Ok(CellMatch::Hit(RecordRef { seq, op, value_kind, expiry_ms, value: base + rel.start..base + rel.end }))
    }

    /// [`Segment::lookup_ref`] for a key whose `cfh64` the caller already has,
    /// answered from the [`PointIndex`] once the segment has one.
    ///
    /// The index maps a user key to its first cell, so it answers outright
    /// whenever that cell is the answer -- a read with no snapshot, of a key
    /// whose newest version here is not a `RANGE_DELETE`, which is nearly all
    /// of them. Every other case, and every lookup before the index exists,
    /// takes the ordered walk, which is the definition.
    pub fn lookup_ref_hashed(
        &self,
        user_key_prefix: &[u8],
        hash: u64,
        ceiling: Option<u64>,
    ) -> Result<Option<RecordRef>> {
        let Some(ix) = self.point_index() else {
            return self.lookup_ref(user_key_prefix, ceiling);
        };
        let tag = PointIndex::tag(hash);
        let mut i = hash as usize & ix.mask;
        loop {
            let s = ix.slots[i];
            if s == 0 {
                // Every user key in the segment is in the table, so an empty
                // slot is a definite miss.
                return Ok(None);
            }
            if s & 0xFFFF == tag {
                let node = self.node(s >> 32)?;
                let idx = (s >> 16 & 0xFFFF) as usize;
                if idx >= node.cell_count {
                    return corrupt("point index names a cell past its page");
                }
                match self.match_cell(&node, idx, user_key_prefix, ceiling)? {
                    CellMatch::Hit(r) => return Ok(Some(r)),
                    CellMatch::Skip => return self.lookup_ref(user_key_prefix, ceiling),
                    CellMatch::Other => {}
                }
            }
            i = (i + 1) & ix.mask;
        }
    }

    /// The index, once it exists; `None` until then, and for a segment it
    /// could not be built for.
    ///
    /// Building costs one pass over every cell, so it is deferred until the
    /// segment has served one lookup per 32 entries -- by then the descents
    /// already paid for cost about what the build does, and a segment read a
    /// handful of times, or a first read after opening a large database, never
    /// pays for a table it will not use.
    /// Whether the point index has been built, so a test can prove it read
    /// through one.
    pub fn point_indexed(&self) -> bool {
        matches!(self.point_index.get(), Some(Some(_)))
    }

    fn point_index(&self) -> Option<&PointIndex> {
        if let Some(ix) = self.point_index.get() {
            return ix.as_ref();
        }
        let seen = self.point_lookups.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if seen < (self.header.entry_count / 32).max(8) {
            return None;
        }
        // A segment that fails to index is read by the ordered walk, which is
        // what reports its corruption.
        self.point_index.get_or_init(|| self.build_point_index().ok().flatten()).as_ref()
    }

    fn build_point_index(&self) -> Result<Option<PointIndex>> {
        let mut entries: Vec<(u64, u64)> = Vec::new();
        let mut key: Vec<u8> = Vec::new();
        let mut prev_user: Vec<u8> = Vec::new();
        let mut first = true;
        // Leaves in key order, so a key's first cell is met before its others.
        let mut stack: Vec<(u64, u32)> = vec![(self.header.root_page, 0)];
        let mut seen = std::collections::HashSet::new();
        while let Some((page, depth)) = stack.pop() {
            if depth > 64 {
                return corrupt("segment tree is deeper than 64 levels");
            }
            if !seen.insert(page) {
                return corrupt(format!("segment page {page} is reached twice (F-111)"));
            }
            let node = self.node(page)?;
            if !node.is_leaf {
                for i in (0..node.cell_count).rev() {
                    stack.push((node.child_at(i)?.0, depth + 1));
                }
                continue;
            }
            let Ok(page32) = u32::try_from(page) else { return Ok(None) };
            for i in 0..node.cell_count {
                let (suffix, _) = node.cell_suffix(i)?;
                key.clear();
                key.extend_from_slice(node.prefix());
                key.extend_from_slice(suffix);
                let Some(user_len) = key.len().checked_sub(9) else {
                    return corrupt("segment cell key is shorter than 9 bytes");
                };
                let user = &key[..user_len];
                if !first && user == prev_user.as_slice() {
                    continue;
                }
                first = false;
                prev_user.clear();
                prev_user.extend_from_slice(user);
                let h = crate::hash::cfh64(user);
                entries.push((h, (page32 as u64) << 32 | (i as u64) << 16 | PointIndex::tag(h)));
            }
        }
        let cap = (entries.len() * 2).next_power_of_two().max(16);
        let mut slots = vec![0u64; cap];
        let mask = cap - 1;
        for (h, s) in entries {
            let mut i = h as usize & mask;
            while slots[i] != 0 {
                i = (i + 1) & mask;
            }
            slots[i] = s;
        }
        // F-007: the page cache budgets the index with the pages.
        self.resident.fetch_add(cap as u64 * 8, std::sync::atomic::Ordering::Relaxed);
        Ok(Some(PointIndex { slots, mask }))
    }

    /// Every entry, in internal-key order. Used by compaction and by scans.
    pub fn iter(&self) -> SegmentEntries<'_> {
        SegmentEntries { cursor: SegmentCursor::new(self), started: false, leaves: Default::default(), leaf: None }
    }

    /// §2.5 — every range delete in the segment, hoisted once so a scan does
    /// not pay per row, and kept (F-309): every read of the database asks.
    pub fn range_deletes(&self) -> Result<&[RangeDelete]> {
        if !self.header.has_range_deletes() {
            return Ok(&[]);
        }
        if let Some((rds, _)) = self.range_deletes.get() {
            return Ok(rds);
        }
        let mut out: Vec<RangeDelete> = Vec::new();
        let mut reach: Vec<usize> = Vec::new();
        for rec in self.iter() {
            let rec = rec?;
            if rec.op() != op::RANGE_DELETE {
                continue;
            }
            let parsed = parse_internal_key(&rec.internal_key)?;
            out.push(RangeDelete {
                tree_id: parsed.tree_id,
                start: user_part(&rec.internal_key).to_vec(),
                end: decode_range_delete_payload(parsed.tree_id, &rec.value)?,
                seq: parsed.seq,
            });
            let i = out.len() - 1;
            reach.push(reach.last().copied().filter(|&j| out[j].end >= out[i].end).unwrap_or(i));
        }
        // F-007: the page cache budgets the list with the pages.
        let bytes: usize = out.iter().map(|r| std::mem::size_of::<RangeDelete>() + 8 + r.start.len() + r.end.len()).sum();
        if self.range_deletes.set((out, reach)).is_ok() {
            self.resident.fetch_add(bytes as u64, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(&self.range_deletes.get().unwrap().0)
    }

    /// The range deletes that reach into `[lo, hi]` (user keys; no `hi`: to
    /// the end). They are in start order: back from the last that starts in
    /// time, until none before it ends late enough.
    pub fn range_deletes_in<'a>(&'a self, lo: &'a [u8], hi: Option<&[u8]>) -> Result<impl Iterator<Item = &'a RangeDelete>> {
        let rds = self.range_deletes()?;
        let reach = self.range_deletes.get().map_or(&[][..], |(_, r)| r);
        let n = hi.map_or(rds.len(), |h| rds.partition_point(|rd| rd.start[..] <= *h));
        Ok((0..n).rev().take_while(move |&i| rds[reach[i]].end[..] > *lo).map(move |i| &rds[i]).filter(move |rd| rd.end[..] > *lo))
    }

    /// §8's `skip(n)` in O(height), via `subtree_entries`.
    pub fn skip_to(&self, n: u64) -> Result<Option<(u64, usize)>> {
        let mut page = self.header.root_page;
        let mut remaining = n;
        loop {
            let node = self.node(page)?;
            if node.is_leaf {
                if remaining >= node.cell_count as u64 {
                    return Ok(None);
                }
                return Ok(Some((page, remaining as usize)));
            }
            let mut found = false;
            for i in 0..node.cell_count {
                let (child, entries) = node.child_at(i)?;
                if remaining < entries {
                    page = child;
                    found = true;
                    break;
                }
                remaining -= entries;
            }
            if !found {
                return Ok(None);
            }
        }
    }
}

/// §8 — the cursor. A segment has no sibling pointers, so iteration keeps a
/// path stack of `(page_id, cell_index)` from the root.
pub struct SegmentCursor<'a> {
    seg: &'a Segment,
    path: Path,
    valid: bool,
}

/// The cursor's root-to-leaf stack, held **inline**.
///
/// A `Vec` here allocated and freed once per point read, for a stack that is
/// the tree's height deep -- three levels at 20 000 documents, and
/// `design/performance-model.md` P1 bounds it at well under sixteen for any
/// database this format can hold. `spill` is the honest fallback rather than a
/// panic: nothing in the format *forbids* a taller tree, so a taller one is
/// slower here and still correct.
#[derive(Default)]
struct Path {
    inline: [(u64, usize); 16],
    len: usize,
    spill: Vec<(u64, usize)>,
}

impl Path {
    #[inline]
    fn clear(&mut self) {
        self.len = 0;
        self.spill.clear();
    }

    #[inline]
    fn push(&mut self, v: (u64, usize)) {
        if self.len < self.inline.len() {
            self.inline[self.len] = v;
        } else {
            self.spill.push(v);
        }
        self.len += 1;
    }

    #[inline]
    fn pop(&mut self) -> Option<(u64, usize)> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        if self.len < self.inline.len() {
            Some(self.inline[self.len])
        } else {
            self.spill.pop()
        }
    }

    #[inline]
    fn last(&self) -> Option<&(u64, usize)> {
        let i = self.len.checked_sub(1)?;
        if i < self.inline.len() {
            self.inline.get(i)
        } else {
            self.spill.last()
        }
    }

    #[inline]
    fn last_mut(&mut self) -> Option<&mut (u64, usize)> {
        let i = self.len.checked_sub(1)?;
        if i < self.inline.len() {
            self.inline.get_mut(i)
        } else {
            self.spill.last_mut()
        }
    }
}

impl<'a> SegmentCursor<'a> {
    pub fn new(seg: &'a Segment) -> SegmentCursor<'a> {
        SegmentCursor { seg, path: Path::default(), valid: false }
    }

    pub fn seek_first(&mut self) -> Result<()> {
        self.path.clear();
        self.valid = self.descend(self.seg.header.root_page, None)?;
        Ok(())
    }

    pub fn seek_last(&mut self) -> Result<()> {
        self.path.clear();
        let mut page = self.seg.header.root_page;
        loop {
            let node = self.seg.node(page)?;
            if node.cell_count == 0 {
                self.valid = false;
                return Ok(());
            }
            let i = node.cell_count - 1;
            self.path.push((page, i));
            if node.is_leaf {
                self.valid = true;
                return Ok(());
            }
            page = node.child_at(i)?.0;
        }
    }

    /// Descends to the leftmost cell at or after `target` (or the leftmost cell
    /// outright when `target` is `None`). Returns whether a cell was found.
    fn descend(&mut self, mut page: u64, target: Option<&[u8]>) -> Result<bool> {
        loop {
            // F-111: a child that points back up loops forever without this.
            if self.path.len > 64 {
                return corrupt("segment tree is deeper than 64 levels");
            }
            let node = self.seg.node(page)?;
            if node.cell_count == 0 {
                return Ok(false);
            }
            if node.is_leaf {
                let i = match target {
                    Some(t) => node.ceiling_index(t)?,
                    None => 0,
                };
                self.path.push((page, i));
                if i < node.cell_count {
                    return Ok(true);
                }
                // Past this leaf's last cell: the answer is the next leaf.
                return self.step_forward();
            }
            let i = match target {
                Some(t) => node.floor_index(t)?.unwrap_or(0),
                None => 0,
            };
            self.path.push((page, i));
            let (child, _) = node.child_at(i)?;
            if child == page {
                return corrupt("segment descent does not make progress");
            }
            page = child;
        }
    }

    pub fn seek_ceiling(&mut self, target: &[u8]) -> Result<()> {
        self.path.clear();
        self.valid = self.descend(self.seg.header.root_page, Some(target))?;
        Ok(())
    }

    pub fn valid(&self) -> bool {
        self.valid
    }

    /// The pages from the root to the cell the cursor stands on.
    pub(crate) fn path_pages(&self) -> Vec<u64> {
        let p = &self.path;
        p.inline[..p.len.min(p.inline.len())].iter().chain(&p.spill).map(|&(page, _)| page).collect()
    }

    /// `(page, cell)` the cursor stands on, for callers that read the cell in
    /// place rather than through [`SegmentCursor::record`].
    pub fn position(&self) -> Option<(u64, usize)> {
        if !self.valid {
            return None;
        }
        self.path.last().copied()
    }

    pub fn record(&self) -> Result<Option<SegRecord>> {
        if !self.valid {
            return Ok(None);
        }
        let &(page, idx) = self.path.last().unwrap();
        let node = self.seg.node(page)?;
        if idx >= node.cell_count {
            return Ok(None);
        }
        Ok(Some(node.record_at(idx)?))
    }

    pub fn key(&self) -> Result<Option<Vec<u8>>> {
        if !self.valid {
            return Ok(None);
        }
        let &(page, idx) = self.path.last().unwrap();
        let node = self.seg.node(page)?;
        if idx >= node.cell_count {
            return Ok(None);
        }
        Ok(Some(node.key_at(idx)?))
    }

    pub fn next(&mut self) -> Result<()> {
        if !self.valid {
            return Ok(());
        }
        let &(page, idx) = self.path.last().unwrap();
        let node = self.seg.node(page)?;
        if idx + 1 < node.cell_count {
            self.path.last_mut().unwrap().1 = idx + 1;
            return Ok(());
        }
        self.path.pop();
        self.valid = self.step_forward()?;
        Ok(())
    }

    /// Walks up until a parent has an unvisited child, then descends leftmost.
    fn step_forward(&mut self) -> Result<bool> {
        while let Some(&(page, idx)) = self.path.last() {
            let node = self.seg.node(page)?;
            if node.is_leaf {
                self.path.pop();
                continue;
            }
            if idx + 1 < node.cell_count {
                self.path.last_mut().unwrap().1 = idx + 1;
                let (child, _) = node.child_at(idx + 1)?;
                return self.descend(child, None);
            }
            self.path.pop();
        }
        Ok(false)
    }

    /// **Reverse iteration is a first-class direction** (§8), not `next`
    /// collected and reversed.
    pub fn prev(&mut self) -> Result<()> {
        if !self.valid {
            return Ok(());
        }
        let &(_, idx) = self.path.last().unwrap();
        if idx > 0 {
            self.path.last_mut().unwrap().1 = idx - 1;
            return Ok(());
        }
        self.path.pop();
        self.valid = self.step_back()?;
        Ok(())
    }

    fn step_back(&mut self) -> Result<bool> {
        while let Some(&(page, idx)) = self.path.last() {
            let node = self.seg.node(page)?;
            if node.is_leaf {
                self.path.pop();
                continue;
            }
            if idx > 0 {
                self.path.last_mut().unwrap().1 = idx - 1;
                let (child, _) = node.child_at(idx - 1)?;
                return self.descend_rightmost(child);
            }
            self.path.pop();
        }
        Ok(false)
    }

    fn descend_rightmost(&mut self, mut page: u64) -> Result<bool> {
        loop {
            let node = self.seg.node(page)?;
            if node.cell_count == 0 {
                return Ok(false);
            }
            let i = node.cell_count - 1;
            self.path.push((page, i));
            if node.is_leaf {
                return Ok(true);
            }
            page = node.child_at(i)?.0;
        }
    }
}

pub struct SegmentEntries<'a> {
    cursor: SegmentCursor<'a>,
    started: bool,
    /// F-111: a tree reaches each leaf once. Children shared between internal
    /// cells would otherwise make a full walk exponential in the height.
    leaves: std::collections::HashSet<u64>,
    leaf: Option<u64>,
}

/// F-157: [`Segment::iter`] in batches over a segment it owns, dropping each
/// page once the cursor has left it. A compaction run collected a whole input
/// segment, and a lazy segment keeps every page it read: one run of each
/// level held at once came to 921 MB at 10^7.
pub struct SegmentStream {
    seg: Segment,
    path: Path,
    valid: bool,
    started: bool,
    leaves: std::collections::HashSet<u64>,
    leaf: Option<u64>,
}

impl SegmentStream {
    pub fn new(seg: Segment) -> SegmentStream {
        SegmentStream { seg, path: Path::default(), valid: false, started: false, leaves: Default::default(), leaf: None }
    }

    /// Up to `n` more entries into `out`; fewer only at the end.
    pub fn next_batch(&mut self, n: usize, out: &mut std::collections::VecDeque<SegRecord>) -> Result<()> {
        let mut it = SegmentEntries {
            cursor: SegmentCursor { seg: &self.seg, path: std::mem::take(&mut self.path), valid: self.valid },
            started: self.started,
            leaves: std::mem::take(&mut self.leaves),
            leaf: self.leaf,
        };
        let mut res = Ok(());
        for _ in 0..n {
            match it.next() {
                Some(Ok(r)) => out.push_back(r),
                Some(Err(e)) => {
                    res = Err(e);
                    break;
                }
                None => break,
            }
        }
        let SegmentEntries { cursor, started, leaves, leaf } = it;
        (self.path, self.valid, self.started, self.leaves, self.leaf) = (cursor.path, cursor.valid, started, leaves, leaf);
        // Only a lazy segment can read a page again.
        if self.seg.loader.is_some() {
            let mut keep = vec![0u64];
            let mut p = Path::default();
            while let Some(v) = self.path.pop() {
                keep.push(v.0);
                p.push(v);
            }
            while let Some(v) = p.pop() {
                self.path.push(v);
            }
            for (i, slot) in self.seg.pages.iter_mut().enumerate() {
                if !keep.contains(&(i as u64)) && slot.take().is_some() {
                    *self.seg.resident.get_mut() -= self.seg.page_size as u64;
                }
            }
        }
        res
    }
}

impl<'a> Iterator for SegmentEntries<'a> {
    type Item = Result<SegRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.started {
            self.started = true;
            if let Err(e) = self.cursor.seek_first() {
                return Some(Err(e));
            }
        } else if let Err(e) = self.cursor.next() {
            return Some(Err(e));
        }
        if let Some((page, _)) = self.cursor.position() {
            if self.leaf != Some(page) {
                if !self.leaves.insert(page) {
                    return Some(corrupt(format!("segment leaf {page} is reached twice")));
                }
                self.leaf = Some(page);
            }
        }
        match self.cursor.record() {
            Ok(Some(r)) => Some(Ok(r)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }
}
