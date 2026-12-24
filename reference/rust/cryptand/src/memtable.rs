//! One shard of the memtable (`10-transactions.md` §2): entries ordered by
//! internal key, their bytes packed in chunks.
//!
//! F-307: a `BTreeMap<Vec<u8>, MemEntry>` cost about 165 B for a 34 B entry, so
//! a 32 MB budget held 130 MB, and freeing it left small blocks the allocator
//! kept resident. Here an entry costs its bytes, 3 B and one pointer, and a
//! flush gives back whole chunks.

use crate::compare::{cmp_bytes, MemSlice};
use crate::engine::MemEntry;
use std::collections::BTreeSet;

const CHUNK: usize = 256 << 10;
const HAS_EXPIRY: u8 = 0x80;
/// An entry is `u8 kind (| HAS_EXPIRY) || uvar key_len || uvar value_len ||
/// [u64 expiry] || key || value`; this is the most its first three take.
const HEAD: usize = 1 + 10 + 10;

/// A fixed block of append-only bytes that never moves. On Unix it is mapped,
/// not allocated: macOS malloc counts a freed block as resident until the
/// system runs short, which kept a whole flushed memtable in the RSS.
struct Chunk {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl Chunk {
    fn new(cap: usize) -> Chunk {
        #[cfg(unix)]
        // SAFETY: a new private anonymous mapping, checked below.
        let ptr = unsafe {
            let (prot, flags) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANON);
            let p = libc::mmap(std::ptr::null_mut(), cap, prot, flags, -1, 0);
            if p == libc::MAP_FAILED { std::ptr::null_mut() } else { p.cast::<u8>() }
        };
        #[cfg(not(unix))]
        // SAFETY: `cap` is never 0; the result is checked below.
        let ptr = unsafe { std::alloc::alloc(Self::layout(cap)) };
        if ptr.is_null() {
            std::alloc::handle_alloc_error(Self::layout(cap));
        }
        Chunk { ptr, len: 0, cap }
    }

    fn layout(cap: usize) -> std::alloc::Layout {
        std::alloc::Layout::array::<u8>(cap).unwrap()
    }

    /// Appends `b` and returns where it went.
    fn push(&mut self, b: &[u8]) -> *const u8 {
        assert!(b.len() <= self.cap - self.len);
        // SAFETY: the assert keeps the copy inside the block, past every byte
        // already handed out; `b` cannot overlap unused bytes.
        let at = unsafe {
            let at = self.ptr.add(self.len);
            std::ptr::copy_nonoverlapping(b.as_ptr(), at, b.len());
            at
        };
        self.len += b.len();
        at
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `cap` are what `new` mapped or allocated, freed once.
        unsafe {
            #[cfg(unix)]
            libc::munmap(self.ptr.cast(), self.cap);
            #[cfg(not(unix))]
            std::alloc::dealloc(self.ptr, Self::layout(self.cap));
        }
    }
}

/// Points at an entry in a chunk of the shard that owns it. Never leaves this module.
struct Rec(*const u8);

impl Rec {
    fn view(&self) -> MemRef<'_> {
        // SAFETY: `Shard::insert` wrote a whole entry here, in a chunk that is
        // never reallocated or changed at these bytes, and that `Shard` drops
        // only after (`clear`) or together with (drop) every `Rec`.
        unsafe {
            let mut at = self.0.add(1);
            let mut uvar = || {
                let (mut v, mut shift) = (0usize, 0);
                loop {
                    let b = *at;
                    at = at.add(1);
                    v |= ((b & 0x7F) as usize) << shift;
                    if b < 0x80 {
                        return v;
                    }
                    shift += 7;
                }
            };
            let (klen, vlen) = (uvar(), uvar());
            let kind = *self.0;
            let x = if kind & HAS_EXPIRY != 0 { 8 } else { 0 };
            let body = std::slice::from_raw_parts(at, x + klen + vlen);
            MemRef {
                key: &body[x..x + klen],
                value_kind: kind & !HAS_EXPIRY,
                value: &body[x + klen..],
                expiry_ms: (x != 0).then(|| u64::from_le_bytes(body[..8].try_into().unwrap())),
            }
        }
    }
}

impl std::borrow::Borrow<MemSlice> for Rec {
    fn borrow(&self) -> &MemSlice {
        MemSlice::new(self.view().key)
    }
}
impl Ord for Rec {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        cmp_bytes(self.view().key, other.view().key)
    }
}
impl PartialOrd for Rec {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Rec {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Rec {}

/// One entry, borrowed from its shard.
#[derive(Clone, Copy)]
pub struct MemRef<'a> {
    pub key: &'a [u8],
    pub value_kind: u8,
    pub value: &'a [u8],
    pub expiry_ms: Option<u64>,
}

impl From<MemRef<'_>> for crate::segment::SegEntry {
    fn from(e: MemRef<'_>) -> Self {
        crate::segment::SegEntry {
            internal_key: e.key.to_vec(),
            value_kind: e.value_kind,
            value: e.value.to_vec(),
            expiry_ms: e.expiry_ms,
        }
    }
}

#[derive(Default)]
pub struct Shard {
    recs: BTreeSet<Rec>,
    chunks: Vec<Chunk>,
}

// SAFETY: a `Rec` points only into this shard's own chunks, which move with it
// (heap memory), and are written only through `&mut self`.
unsafe impl Send for Shard {}
// SAFETY: as above; `&self` only reads.
unsafe impl Sync for Shard {}

impl Shard {
    pub fn insert(&mut self, key: &[u8], e: &MemEntry) {
        debug_assert_eq!(e.value_kind & HAS_EXPIRY, 0);
        let need = HEAD + 8 + key.len() + e.value.len();
        if self.chunks.last().is_none_or(|c| c.cap - c.len < need) {
            self.chunks.push(Chunk::new(need.max(CHUNK)));
        }
        let c = self.chunks.last_mut().unwrap();
        let at = c.push(&[e.value_kind | if e.expiry_ms.is_some() { HAS_EXPIRY } else { 0 }]);
        for mut v in [key.len(), e.value.len()] {
            while v >= 0x80 {
                c.push(&[v as u8 | 0x80]);
                v >>= 7;
            }
            c.push(&[v as u8]);
        }
        if let Some(x) = e.expiry_ms {
            c.push(&x.to_le_bytes());
        }
        c.push(key);
        c.push(&e.value);
        self.recs.replace(Rec(at));
    }

    pub fn len(&self) -> usize {
        self.recs.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = MemRef<'_>> + Clone {
        self.recs.iter().map(Rec::view)
    }

    /// The entries at or above `from`, in key order.
    pub fn from(&self, from: &[u8]) -> impl Iterator<Item = MemRef<'_>> {
        use std::ops::Bound;
        self.recs.range::<MemSlice, _>((Bound::Included(MemSlice::new(from)), Bound::Unbounded)).map(Rec::view)
    }

    pub fn clear(&mut self) {
        self.recs.clear();
        self.chunks.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn behaves_as_a_map() {
        let (mut s, mut m) = (Shard::default(), std::collections::BTreeMap::new());
        let mut x = 7u64;
        for i in 0..40_000u64 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let key = (x >> 50).to_be_bytes()[(x % 5) as usize..].to_vec();
            // One value larger than a chunk; replaced keys; with and without expiry.
            let n = if i == 100 { CHUNK * 2 } else { (x >> 20) as usize % 40 };
            let e = MemEntry { value_kind: (i % 5) as u8, value: vec![i as u8; n], expiry_ms: (i % 3 == 0).then_some(x) };
            s.insert(&key, &e);
            m.insert(key, (e.value_kind, e.value, e.expiry_ms));
        }
        let s = std::thread::spawn(move || s).join().unwrap(); // moved: entries stay valid
        let row = |r: MemRef| (r.key.to_vec(), (r.value_kind, r.value.to_vec(), r.expiry_ms));
        assert_eq!(s.len(), m.len());
        assert!(s.iter().map(row).eq(m.clone()));
        let from = 5000u64.to_be_bytes().to_vec();
        assert!(s.from(&from).map(row).eq(m.range(from.clone()..).map(|(k, v)| (k.clone(), v.clone()))));
    }
}
