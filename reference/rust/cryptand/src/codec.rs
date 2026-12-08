//! `01-container.md` §7 — per page and per value-log record, never per file.
//! LZ4 block format is the only codec a Level-0 implementation MUST support;
//! Zstd is feature bit `ZSTD` and is not built here, so a writer never sets
//! `page_codec = 2` and a reader refuses a page that carries it rather than
//! guessing.

use crate::error::{corrupt, Result};

pub const NONE: u8 = 0;
pub const LZ4: u8 = 1;
pub const ZSTD: u8 = 2;

/// §7: "a page is stored compressed only if compression saves >= 12.5 % of the
/// page."
pub fn worth_compressing(raw: usize, compressed: usize) -> bool {
    compressed + raw / 8 <= raw
}

pub fn compress(codec: u8, raw: &[u8]) -> Result<Option<Vec<u8>>> {
    match codec {
        NONE => Ok(None),
        LZ4 => {
            let out = lz4_flex::block::compress(raw);
            Ok(if worth_compressing(raw.len(), out.len()) { Some(out) } else { None })
        }
        ZSTD => corrupt("codec 2 (Zstd) needs feature bit ZSTD, which this build does not set"),
        c => corrupt(format!("unknown codec id {c}")),
    }
}

/// `payload_len` gives the decompressed size, so the raw block format needs no
/// frame header (§7).
pub fn decompress(codec: u8, data: &[u8], payload_len: usize) -> Result<Vec<u8>> {
    match codec {
        NONE => {
            if data.len() != payload_len {
                return corrupt(format!(
                    "uncompressed payload is {} bytes, the header declares {payload_len}",
                    data.len()
                ));
            }
            Ok(data.to_vec())
        }
        LZ4 => {
            let out = lz4_flex::block::decompress(data, payload_len)
                .map_err(|e| crate::error::Error::Corrupt(format!("LZ4 block: {e}")))?;
            // `lz4_flex` takes the size as a *capacity hint*, not an exact
            // length, so a truncated block decodes short and returns `Ok`. The
            // Dart and Java implementations refuse it, and so must this one:
            // `payload_len` is the declared plaintext length and a page that
            // decodes to fewer bytes is a page whose tail the caller would read
            // as zeros. A crafted file is exactly where that happens
            // (`14-security.md` §9).
            if out.len() != payload_len {
                return corrupt(format!(
                    "LZ4 block decoded to {} bytes, the header declares {payload_len}",
                    out.len()
                ));
            }
            Ok(out)
        }
        ZSTD => corrupt("this build cannot decompress Zstd (feature bit ZSTD)"),
        c => corrupt(format!("unknown codec id {c}")),
    }
}

/// `01-container.md` §7 (CFF 2.0): the normative LZ4 block encoder for
/// value-log records. Every writer MUST produce exactly these bytes, because
/// record lengths decide value-log offsets and the collection schedule.
/// Greedy, one candidate per hash slot, step 1, forward extension only.
pub fn lz4_encode(src: &[u8]) -> Vec<u8> {
    let n = src.len();
    let mut out = Vec::with_capacity(n + n / 255 + 16);
    let mut table = [u32::MAX; 4096];
    let mut anchor = 0usize;
    let mut i = 0usize;
    let limit = n.saturating_sub(12);
    let u32at = |p: usize| u32::from_le_bytes(src[p..p + 4].try_into().unwrap());
    while i < limit {
        let h = (u32at(i).wrapping_mul(2654435761) >> 20) as usize;
        let c = table[h];
        table[h] = i as u32;
        if c != u32::MAX && i - c as usize <= 65535 && src[c as usize..c as usize + 4] == src[i..i + 4] {
            let c = c as usize;
            let mut m = 4;
            while i + m < n - 5 && src[c + m] == src[i + m] {
                m += 1;
            }
            emit(&mut out, &src[anchor..i], Some((i - c, m)));
            i += m;
            anchor = i;
        } else {
            i += 1;
        }
    }
    emit(&mut out, &src[anchor..], None);
    out
}

/// One LZ4 sequence in the standard token / length-extension encoding,
/// shortest form; `None` is the final literals-only sequence.
fn emit(out: &mut Vec<u8>, lit: &[u8], m: Option<(usize, usize)>) {
    fn ext(out: &mut Vec<u8>, mut v: usize) {
        while v >= 255 {
            out.push(255);
            v -= 255;
        }
        out.push(v as u8);
    }
    let ml = m.map_or(0, |(_, len)| len - 4);
    out.push(((lit.len().min(15) as u8) << 4) | ml.min(15) as u8);
    if lit.len() >= 15 {
        ext(out, lit.len() - 15);
    }
    out.extend_from_slice(lit);
    if let Some((off, _)) = m {
        out.extend_from_slice(&(off as u16).to_le_bytes());
        if ml >= 15 {
            ext(out, ml - 15);
        }
    }
}

#[cfg(test)]
mod lz4_encoder {
    use super::*;

    #[test]
    fn round_trips_and_shrinks_repetitive_input() {
        for src in [Vec::new(), b"abc".to_vec(), b"0123456789abcdef".repeat(64), (0..5000u32).map(|i| (i * 7 % 251) as u8).collect()] {
            let enc = lz4_encode(&src);
            assert_eq!(decompress(LZ4, &enc, src.len()).unwrap(), src);
        }
        assert!(lz4_encode(&b"0123456789abcdef".repeat(64)).len() < 64);
        // n < 13: literals only, one token.
        assert_eq!(lz4_encode(b"abc"), vec![0x30, b'a', b'b', b'c']);
    }
}
