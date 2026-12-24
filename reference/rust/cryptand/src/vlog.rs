//! `04-segments.md` §6 — the value log: two streams, append-only segments,
//! reserve-then-write appends, and the pointer that replaces a value in a leaf
//! cell.
//!
//! There is **no write-ahead log** (§7): the value-log record *is* the
//! durability record, so a value is written once, not twice.

use crate::container::{page_flags, page_type, u32le, u64le, PageHeader, PAGE_HEADER_BYTES};
use crate::error::{corrupt, invalid, Result};
use crate::hash::crc32c_seeded;
use crate::varint::{get_uvar, put_uvar};

pub const VLOG_MAGIC: [u8; 8] = [0x43, 0x52, 0x59, 0x5F, 0x56, 0x4C, 0x47, 0x1A];
/// §6.2: the head page's 40-byte page header plus this 64-byte header, rounded
/// up to 8. Written down so a future minor version can grow either header
/// without changing how records are addressed.
pub const DATA_OFFSET: u32 = 104;
pub const POINTER_BYTES: usize = 16;

/// §6.1: the two append streams, head byte 36.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stream {
    Write = 0,
    Survivor = 1,
}

impl Stream {
    pub fn from_code(c: u8) -> Stream {
        if c == 1 {
            Stream::Survivor
        } else {
            Stream::Write
        }
    }
}

/// §6.4 — 16 bytes. `offset` is extent-relative, so resolving a pointer is one
/// addition against `start_page` and needs nothing from the head page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VlogPointer {
    pub segment_id: u64,
    pub offset: u32,
    pub len: u32,
    /// The value's uncompressed length, so an overwrite never reads the record (F-307).
    pub raw_len: u32,
}

impl VlogPointer {
    pub fn encode(&self) -> [u8; POINTER_BYTES] {
        let mut b = [0u8; POINTER_BYTES];
        // The id fits: `open_vlog_segment` refuses one past u32::MAX.
        b[0..4].copy_from_slice(&(self.segment_id as u32).to_le_bytes());
        b[4..8].copy_from_slice(&self.raw_len.to_le_bytes());
        b[8..12].copy_from_slice(&self.offset.to_le_bytes());
        b[12..16].copy_from_slice(&self.len.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8]) -> Result<VlogPointer> {
        if b.len() < POINTER_BYTES {
            return corrupt("VLOG pointer shorter than 16 bytes");
        }
        Ok(VlogPointer { segment_id: u32le(b, 0) as u64, raw_len: u32le(b, 4), offset: u32le(b, 8), len: u32le(b, 12) })
    }
}

/// §6.2's head page: the segment's **immutable identity** and nothing else.
/// Everything that changes as the segment fills lives in tree 7 (§6.7),
/// because a mutable field here would break `01-container.md` §1's rule that
/// no page a live superblock references is ever overwritten.
#[derive(Clone, Debug)]
pub struct VlogHead {
    pub segment_id: u64,
    pub created_seq: u64,
    pub capacity: u64,
    pub data_offset: u32,
    pub stream: Stream,
    pub codec: u8,
    pub encrypted: bool,
    pub nonce_base: u64,
    /// 04 §6.2 (f0c4f7d): the commit_id the segment was created under (the
    /// last published one plus 1); every record's crc32c covers it first.
    /// Kept when the extent is relocated.
    pub crc_seed: u64,
}

impl VlogHead {
    pub fn encode(&self, page_size: usize, extent_pages: u32) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        let b = PAGE_HEADER_BYTES;
        page[b..b + 8].copy_from_slice(&VLOG_MAGIC);
        page[b + 8..b + 16].copy_from_slice(&self.segment_id.to_le_bytes());
        page[b + 16..b + 24].copy_from_slice(&self.created_seq.to_le_bytes());
        page[b + 24..b + 32].copy_from_slice(&self.capacity.to_le_bytes());
        page[b + 32..b + 36].copy_from_slice(&self.data_offset.to_le_bytes());
        page[b + 36] = self.stream as u8;
        page[b + 37] = 0; // reserved (was heat_class)
        page[b + 38] = self.codec;
        page[b + 39] = u8::from(self.encrypted);
        page[b + 40..b + 48].copy_from_slice(&self.nonce_base.to_le_bytes());
        page[b + 48..b + 56].copy_from_slice(&self.crc_seed.to_le_bytes());
        PageHeader {
            page_type: page_type::VLOG_SEGMENT,
            flags: page_flags::EXTENT_HEAD,
            tree_id: crate::container::NO_TREE,
            extent_pages,
            payload_len: 64,
            ..Default::default()
        }
        .write_into(&mut page);
        page
    }

    pub fn parse(page: &[u8]) -> Result<VlogHead> {
        let b = PAGE_HEADER_BYTES;
        if page.len() < b + 64 {
            return corrupt("value-log head page too small");
        }
        if page[b..b + 8] != VLOG_MAGIC {
            return corrupt("value-log head page magic mismatch");
        }
        Ok(VlogHead {
            segment_id: u64le(page, b + 8),
            created_seq: u64le(page, b + 16),
            capacity: u64le(page, b + 24),
            data_offset: u32le(page, b + 32),
            stream: Stream::from_code(page[b + 36]),
            codec: page[b + 38],
            encrypted: page[b + 39] != 0,
            nonce_base: u64le(page, b + 40),
            crc_seed: u64le(page, b + 48),
        })
    }
}

/// §6.7 — tree 7's value, the **authority** for everything mutable about a
/// value-log segment.
#[derive(Clone, Debug, Default)]
pub struct VlogStats {
    pub segment_id: u64,
    /// The durable contiguous watermark (§6.2, `10-transactions.md` §2.3).
    /// Only records entirely below it may be referenced by a `VLOG` pointer.
    pub bytes: u64,
    pub records: u64,
    pub sealed: bool,
    pub min_key: Option<Vec<u8>>,
    pub max_key: Option<Vec<u8>>,
    pub start_page: u64,
    pub pages: u32,
    /// §6.7: an **estimate that MUST be conservative** — it may overstate
    /// liveness (GC skips a segment) and MUST NOT understate it.
    pub live_bytes: u64,
    pub live_records: u64,
    pub stream: u8,
    pub created_seq: u64,
    pub last_gc_seq: u64,
    /// §6.7 (CFF 2.0): `next_seq` when sealed; 0 while open.
    pub sealed_seq: u64,
    /// Uncompressed key + value bytes of the live records.
    pub live_raw: u64,
    /// The part of (live_bytes, live_raw, live_records) whose entries are only
    /// in the memtable. Tree 7 is written without it: under none/os a crash
    /// loses those entries, and a count that outlived them could reach 0 on a
    /// segment that still holds live records (F-291). Not on disk.
    pub unflushed: (i64, i64, i64),
}

impl VlogStats {
    /// Collected (§6.8): its extent is already on the free list. The entry
    /// stays so a snapshot older than the collection can still resolve its
    /// pointers, but the pages are not this segment's any more -- moving,
    /// copying or freeing them again hands one extent to two owners (F-022).
    /// `last_gc_seq` is set only by `collect`, at the moment it frees.
    pub fn retired(&self) -> bool {
        self.last_gc_seq != 0
    }
}

/// One decoded value-log record.
#[derive(Clone, Debug)]
pub struct VlogRecord {
    pub tree_id: u32,
    /// The seq of the index entry that points here (§6.2, CFF 2.0).
    pub seq: u64,
    /// Bit 0 COMPRESSED; bits 1-7 MUST be 0.
    pub rflags: u8,
    pub key: Vec<u8>,
    /// The **stored** value bytes: with `rflags.COMPRESSED`, `uvar raw_len ||
    /// block`; see [`raw_value`].
    pub value: Vec<u8>,
    /// The encrypted payload, when the segment is encrypted: `key` and `value`
    /// are then empty and only a key holder can separate them.
    pub ciphertext: Vec<u8>,
    /// Total bytes on disk, `record_len` varint included — what a pointer's
    /// `len` carries so a reader issues exactly one sized read.
    pub total_len: usize,
    pub nonce: Option<u64>,
}

pub const RFLAG_COMPRESSED: u8 = 1;

/// §6.2: the stored form of a value — compressed with the normative encoder
/// (`01-container.md` §7) iff `len(uvar raw_len) + len(block) < raw_len`.
pub fn store_value(codec: u8, raw: &[u8]) -> (u8, Vec<u8>) {
    if codec == crate::codec::LZ4 {
        let block = crate::codec::lz4_encode(raw);
        let mut out = Vec::with_capacity(block.len() + 5);
        put_uvar(&mut out, raw.len() as u64);
        if out.len() + block.len() < raw.len() {
            out.extend_from_slice(&block);
            return (RFLAG_COMPRESSED, out);
        }
    }
    (0, raw.to_vec())
}

/// The raw value of a stored one, given the record's `rflags` and the
/// segment's `codec`.
pub fn raw_value(rflags: u8, codec: u8, stored: Vec<u8>) -> Result<Vec<u8>> {
    if rflags & RFLAG_COMPRESSED == 0 {
        return Ok(stored);
    }
    let (raw_len, n) = get_uvar(&stored)?;
    let raw_len = crate::limits::bounded(raw_len, 1 << 32, "value-log raw_len")?;
    crate::codec::decompress(codec, &stored[n..], raw_len)
}

/// §6.2's record framing. `record_len`, `nonce`, `tree_id`, `seq`, `rflags`
/// and `crc32c` stay in the clear so a segment can be walked, and damage in it
/// bounded, without the key.
pub fn encode_record(seed: u64, tree_id: u32, seq: u64, rflags: u8, key: &[u8], stored: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(key.len() + stored.len() + 24);
    body.extend_from_slice(&tree_id.to_le_bytes());
    body.extend_from_slice(&seq.to_le_bytes());
    body.push(rflags);
    put_uvar(&mut body, key.len() as u64);
    body.extend_from_slice(key);
    put_uvar(&mut body, stored.len() as u64);
    body.extend_from_slice(stored);
    let crc = crc32c_seeded(seed, &body);
    body.extend_from_slice(&crc.to_le_bytes());
    let mut out = Vec::with_capacity(body.len() + 10);
    put_uvar(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}

/// Encrypted framing (`14-security.md` §5.3): the counter is in the clear
/// immediately after `record_len`, so one record decrypts without reading any
/// other — which is exactly what a point read does.
pub fn encode_record_encrypted(seed: u64, tree_id: u32, nonce_counter: u64, seq: u64, rflags: u8, ciphertext_with_tag: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(ciphertext_with_tag.len() + 32);
    body.extend_from_slice(&nonce_counter.to_le_bytes());
    body.extend_from_slice(&tree_id.to_le_bytes());
    body.extend_from_slice(&seq.to_le_bytes());
    body.push(rflags);
    body.extend_from_slice(ciphertext_with_tag);
    let crc = crc32c_seeded(seed, &body[8..]);
    body.extend_from_slice(&crc.to_le_bytes());
    let mut out = Vec::new();
    put_uvar(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}

/// Rewrites an **unencrypted** record's `seq` in place and its CRC with it
/// (§6.8 `move_step`: stored value and `rflags` unchanged, same length).
pub fn reseq_record(seed: u64, rec: &mut [u8], seq: u64) -> Result<()> {
    let (len, n) = get_uvar(rec)?;
    let end = n + len as usize;
    if end > rec.len() || len < 17 {
        return corrupt("value-log record too short to reseq");
    }
    rec[n + 4..n + 12].copy_from_slice(&seq.to_le_bytes());
    let crc = crc32c_seeded(seed, &rec[n..end - 4]);
    rec[end - 4..end].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

/// Decodes the record at the start of `b`. `encrypted` selects the framing.
pub fn decode_record(seed: u64, b: &[u8], encrypted: bool) -> Result<VlogRecord> {
    let (len, n) = get_uvar(b)?;
    let len = len as usize;
    if len > b.len() - n {
        return corrupt("value-log record runs past the buffer");
    }
    let body = &b[n..n + len];
    if body.len() < 4 {
        return corrupt("value-log record shorter than its CRC");
    }
    let (nonce, rest) = if encrypted {
        if body.len() < 12 {
            return corrupt("encrypted value-log record shorter than its nonce");
        }
        (Some(u64le(body, 0)), &body[8..])
    } else {
        (None, body)
    };
    let crc_at = rest.len() - 4;
    let stored = u32le(rest, crc_at);
    if crc32c_seeded(seed, &rest[..crc_at]) != stored {
        return corrupt("value-log record CRC mismatch");
    }
    let payload = &rest[..crc_at];
    if payload.len() < 13 {
        return corrupt("value-log record has no tree_id/seq/rflags");
    }
    let tree_id = u32le(payload, 0);
    let seq = u64le(payload, 4);
    let rflags = payload[12];
    if rflags & !RFLAG_COMPRESSED != 0 {
        return corrupt("value-log record rflags bits 1-7 must be 0");
    }
    if encrypted {
        if rflags != 0 {
            return corrupt("an encrypted value-log record must not be compressed");
        }
        // `14-security.md` §5.3 — `key_len || key || value_len || value` is
        // encrypted as one unit, so there is nothing here to parse without the
        // key.
        return Ok(VlogRecord {
            tree_id,
            seq,
            rflags,
            key: Vec::new(),
            value: Vec::new(),
            ciphertext: payload[13..].to_vec(),
            total_len: n + len,
            nonce,
        });
    }
    let mut at = 13usize;
    let (klen, kn) = get_uvar(&payload[at..])?;
    at += kn;
    let klen = crate::limits::bounded(klen, payload.len() - at, "value-log key_len")?;
    let key = payload[at..at + klen].to_vec();
    at += klen;
    let (vlen, vn) = get_uvar(&payload[at..])?;
    at += vn;
    let vlen = crate::limits::bounded(vlen, payload.len() - at, "value-log value_len")?;
    let value = payload[at..at + vlen].to_vec();
    Ok(VlogRecord { tree_id, seq, rflags, key, value, ciphertext: Vec::new(), total_len: n + len, nonce })
}

/// One open or sealed value-log segment, held as an extent in the page space.
pub struct VlogSegment {
    pub head: VlogHead,
    pub stats: VlogStats,
    /// The bytes reserved so far, which may exceed the durable `bytes`
    /// watermark: a crash can leave a reserved-but-unwritten hole below the
    /// tail, and that is safe because durability is defined by a *contiguous*
    /// watermark (§6.2).
    pub tail: u64,
}

impl VlogSegment {
    pub fn capacity(&self) -> u64 {
        self.head.capacity
    }
    pub fn remaining(&self) -> u64 {
        self.head.capacity.saturating_sub(self.tail)
    }
    /// §6.2's reservation: one `fetch_add` on the tail, then a write straight
    /// into the reserved range. Concurrent writers never touch the same bytes.
    pub fn reserve(&mut self, n: u64) -> Option<u64> {
        if self.remaining() < n {
            return None;
        }
        let at = self.head.data_offset as u64 + self.tail;
        self.tail += n;
        Some(at)
    }
}

pub fn live_runs(stats: &[VlogStats]) -> u64 {
    stats.iter().filter(|s| s.live_bytes > 0).count() as u64
}

/// §6.5 — the inline/value-log cut-off. A tree MAY opt out entirely with
/// `params.inline_values`; a reader MUST honour whichever `value_kind` it
/// finds, because the flag is a writer's policy, not a promise about disk.
pub fn separate(value_len: usize, inline_max: u32, inline_values: bool) -> bool {
    // 04 §6.5: at most `inline_max` bytes stay inline; longer MUST separate.
    !inline_values && value_len > inline_max as usize
}

pub fn check_pointer_in_bounds(p: &VlogPointer, stats: &VlogStats, data_offset: u32) -> Result<()> {
    let end = p.offset as u64 + p.len as u64;
    if end > data_offset as u64 + stats.bytes {
        return corrupt(format!(
            "VLOG pointer into segment {} ends at {end}, past the durable watermark {}",
            p.segment_id,
            data_offset as u64 + stats.bytes
        ));
    }
    Ok(())
}

pub fn check_segment_bytes(vlog_segment_bytes: u32) -> Result<()> {
    // §6.4: both `offset` and `len` are u32, so a value-log segment MUST NOT
    // exceed 4 GiB. `vlog_segment_bytes` is a u32 field, so this is not a new
    // constraint -- it is stated so a writer cannot drift past it.
    if vlog_segment_bytes == 0 {
        return invalid("vlog_segment_bytes must be positive");
    }
    Ok(())
}
