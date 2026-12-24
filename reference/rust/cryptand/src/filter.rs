//! The blocked Bloom filter of `04-segments.md` §2.4, specified to the bit
//! because a filter that disagrees between languages loses keys silently.

use crate::hash::cfh64;

pub const BLOCK_BITS: usize = 512;
pub const BLOCK_BYTES: usize = BLOCK_BITS / 8;
pub const MAGIC: u32 = 0x4346_5031; // "CFP1"

pub fn probes_for(bits_per_key: u32) -> u32 {
    let k = (bits_per_key as f64 * std::f64::consts::LN_2).round() as i64;
    k.clamp(1, 16) as u32
}

pub fn block_count_for(distinct_keys: u64, bits_per_key: u32) -> u64 {
    let bits = distinct_keys * bits_per_key as u64;
    std::cmp::max(1, bits.div_ceil(BLOCK_BITS as u64))
}

/// The filter's key domain: `u32be(tree_id) || CKE(key)`, excluding seq and op
/// so that every version of a key shares one entry.
pub fn user_key_prefix(tree_id: u32, cke: &[u8]) -> Vec<u8> {
    let mut v = tree_id.to_be_bytes().to_vec();
    v.extend_from_slice(cke);
    v
}

pub struct BlockedBloom {
    pub blocks: Vec<u8>,
    pub block_count: u64,
    pub bits_per_key: u32,
    pub probes: u32,
    pub distinct_keys: u64,
}

/// §2.4's block for `hash`: `(h1 * block_count) >> 32`.
pub fn block_of(hash: u64, block_count: u64) -> usize {
    (((hash & 0xFFFF_FFFF) * block_count) >> 32) as usize
}

/// §2.4's probe of one 64-byte `block`.
pub fn probe_block(block: &[u8], hash: u64, probes: u32) -> bool {
    let h1 = (hash & 0xFFFF_FFFF) as u32;
    let h2 = ((hash >> 32) as u32) | 1; // forced odd, so the probes spread
    (0..probes).all(|i| {
        let bit = h1.wrapping_add(i.wrapping_mul(h2)) % BLOCK_BITS as u32;
        block[(bit / 8) as usize] & (1 << (bit % 8)) != 0
    })
}

impl BlockedBloom {
    pub fn build(keys: &[Vec<u8>], bits_per_key: u32, distinct_keys: u64) -> BlockedBloom {
        Self::build_from_hashes(
            &keys.iter().map(|k| cfh64(k)).collect::<Vec<_>>(),
            bits_per_key,
            distinct_keys,
        )
    }

    /// The same filter from the keys' hashes rather than the keys.
    ///
    /// A segment's user keys are prefixes of its internal keys, so a builder
    /// that keeps them keeps a copy of every key in the segment — one
    /// allocation per distinct key, held until the filter is built at the end.
    /// `cfh64` hashes a slice, so the prefix can be hashed where it already is
    /// and only the `u64` kept.
    pub fn build_from_hashes(hashes: &[u64], bits_per_key: u32, distinct_keys: u64) -> BlockedBloom {
        let block_count = block_count_for(distinct_keys, bits_per_key);
        let probes = probes_for(bits_per_key);
        let mut f = BlockedBloom {
            blocks: vec![0u8; block_count as usize * BLOCK_BYTES],
            block_count,
            bits_per_key,
            probes,
            distinct_keys,
        };
        for h in hashes {
            f.add_hash(*h);
        }
        f
    }

    fn locate_hash(&self, hash: u64) -> (usize, u32, u32) {
        let h1 = (hash & 0xFFFF_FFFF) as u32;
        let h2 = ((hash >> 32) as u32) | 1; // forced odd, so the probes spread
        let block = ((h1 as u64 * self.block_count) >> 32) as usize;
        (block, h1, h2)
    }

    pub fn add(&mut self, key: &[u8]) {
        self.add_hash(cfh64(key));
    }

    pub(crate) fn add_hash(&mut self, hash: u64) {
        let (block, h1, h2) = self.locate_hash(hash);
        for i in 0..self.probes {
            let bit = h1.wrapping_add(i.wrapping_mul(h2)) % BLOCK_BITS as u32;
            let byte = block * BLOCK_BYTES + (bit / 8) as usize;
            self.blocks[byte] |= 1 << (bit % 8);
        }
    }

    pub fn may_contain(&self, key: &[u8]) -> bool {
        self.may_contain_hash(cfh64(key))
    }

    /// [`BlockedBloom::may_contain`] for a key whose `cfh64` the caller
    /// already has: the point read hashes the key once for this and for the
    /// segment's point index.
    pub fn may_contain_hash(&self, hash: u64) -> bool {
        let block = block_of(hash, self.block_count) * BLOCK_BYTES;
        probe_block(&self.blocks[block..block + BLOCK_BYTES], hash, self.probes)
    }

    /// The filter page payload, after the 40-byte page header.
    /// The length of [`Self::encode_payload`] for that many keys.
    pub(crate) fn payload_len(bits_per_key: u32, distinct_keys: u64) -> usize {
        20 + block_count_for(distinct_keys, bits_per_key) as usize * BLOCK_BYTES
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.blocks.len());
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&(self.block_count as u32).to_le_bytes());
        out.extend_from_slice(&(self.bits_per_key as u16).to_le_bytes());
        out.extend_from_slice(&(self.probes as u16).to_le_bytes());
        out.extend_from_slice(&self.distinct_keys.to_le_bytes());
        out.extend_from_slice(&self.blocks);
        out
    }
}
