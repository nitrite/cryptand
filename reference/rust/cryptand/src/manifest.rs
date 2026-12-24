//! `04-segments.md` §3.2 — the manifest: reserved tree 6, a plain
//! copy-on-write B+tree keyed `CKE(Array[U8 level, U8 group, BYTES
//! min_internal_key])`.
//!
//! The manifest is what makes the level policy *not* part of the format. It
//! records only a segment's level, group, key range and seq range, and a
//! reader answers "which segments at level L can hold key k" with
//! `overlap_bound` seeks.

use crate::cke;
use crate::cow::CowTree;
use crate::cve;
use crate::error::{invalid, Result};
use crate::pager::Pager;
use crate::segment::{seg_flags, Segment};
use crate::value::{NumType, Value};

/// One segment's manifest entry, §3.2.
#[derive(Clone, Debug)]
pub struct SegmentRef {
    pub segment_id: u64,
    pub level: u8,
    pub group: u8,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub min_seq: u64,
    pub max_seq: u64,
    pub entries: u64,
    pub tombstones: u64,
    pub has_range_deletes: bool,
    pub start_page: u64,
    pub pages: u32,
    pub root: u64,
    pub filter: u64,
    pub min_expiry: u64,
    pub value_bytes: u64,
    pub vlog_bytes: u64,
    pub trees: Vec<u32>,
    /// F-128, 14 §5.5: the head page's header nonce.
    pub nonce: u64,
}

impl SegmentRef {
    pub fn of(s: &Segment, level: u8, group: u8, start_page: u64, nonce: u64) -> SegmentRef {
        SegmentRef::of_header(&s.header, s.page_count() as u32, level, group, start_page, nonce)
    }

    /// [`SegmentRef::of`] from the head page alone, for an extent of `pages`.
    pub fn of_header(
        h: &crate::segment::SegmentHeader,
        pages: u32,
        level: u8,
        group: u8,
        start_page: u64,
        nonce: u64,
    ) -> SegmentRef {
        let mut trees: Vec<u32> = h.tree_span.iter().map(|(t, _)| *t).collect();
        trees.sort_unstable();
        SegmentRef {
            segment_id: h.segment_id,
            level,
            group,
            min_key: h.min_key.clone(),
            max_key: h.max_key.clone(),
            min_seq: h.min_seq,
            max_seq: h.max_seq,
            entries: h.entry_count,
            tombstones: h.tombstone_count,
            has_range_deletes: h.flags & seg_flags::HAS_RANGE_DELETES != 0,
            start_page,
            pages,
            root: h.root_page,
            filter: h.filter_page,
            min_expiry: h.min_expiry,
            value_bytes: h.value_bytes,
            vlog_bytes: h.vlog_bytes,
            trees,
            nonce,
        }
    }

    /// §4.1's first mechanism, and the reason it costs no I/O: the test runs
    /// on the manifest entry, not on the segment.
    pub fn covers(&self, user_key_prefix: &[u8]) -> bool {
        if user_key_prefix > &self.max_key[..] {
            return false;
        }
        // `min_key < successor(prefix)` without building the successor.
        // `successor(k)` is the least byte string greater than every string
        // with prefix `k`, so `min_key < successor(k)` holds exactly when
        // `min_key` carries the prefix or sorts below it -- and when `k` is
        // all-`0xFF` and has no successor, no `min_key` can fail both tests,
        // which is the `None` branch this replaces. `cke::successor` allocated
        // a `Vec` here, once per candidate segment per point read.
        self.min_key.starts_with(user_key_prefix) || self.min_key[..] < *user_key_prefix
    }

    pub fn key(&self) -> Vec<u8> {
        manifest_key(self.level, self.group, &self.min_key)
    }

    pub fn encode(&self) -> Vec<u8> {
        let u64v = |v: u64| Value::Int { w: NumType::U64, neg: false, mag: v as u128 };
        let doc = Value::Doc(vec![
            ("segment_id".into(), u64v(self.segment_id)),
            ("start_page".into(), u64v(self.start_page)),
            ("pages".into(), Value::Int { w: NumType::U32, neg: false, mag: self.pages as u128 }),
            ("root".into(), u64v(self.root)),
            ("nonce".into(), u64v(self.nonce)),
            ("filter".into(), u64v(self.filter)),
            ("min_seq".into(), u64v(self.min_seq)),
            ("max_seq".into(), u64v(self.max_seq)),
            ("entries".into(), u64v(self.entries)),
            ("tombstones".into(), u64v(self.tombstones)),
            ("min_expiry".into(), u64v(self.min_expiry)),
            ("min_key".into(), Value::Bytes(self.min_key.clone())),
            ("max_key".into(), Value::Bytes(self.max_key.clone())),
            ("value_bytes".into(), u64v(self.value_bytes)),
            ("vlog_bytes".into(), u64v(self.vlog_bytes)),
            ("range_deletes".into(), Value::Bool(self.has_range_deletes)),
            (
                "trees".into(),
                Value::Array(
                    self.trees
                        .iter()
                        .map(|&t| Value::Int { w: NumType::U32, neg: false, mag: t as u128 })
                        .collect(),
                ),
            ),
        ]);
        cve::encode(&doc)
    }

    pub fn decode(key: &[u8], value: &[u8]) -> Result<SegmentRef> {
        let k = cke::decode_all(key)?;
        let Value::Array(items) = k else { return invalid("manifest key is not an ARRAY") };
        // F-118: indexed below.
        if items.len() < 2 {
            return invalid("manifest key has fewer than two parts");
        }
        let d = cve::decode_all(value, &|_| None)?;
        let u = |f: &str| -> u64 {
            match d.field(f) {
                Some(Value::Int { mag, .. }) => *mag as u64,
                _ => 0,
            }
        };
        let bytes = |f: &str| -> Vec<u8> {
            match d.field(f) {
                Some(Value::Bytes(b)) => b.clone(),
                _ => Vec::new(),
            }
        };
        let num = |v: &Value| -> u64 {
            match v {
                Value::Int { mag, .. } => *mag as u64,
                _ => 0,
            }
        };
        Ok(SegmentRef {
            level: num(&items[0]) as u8,
            group: num(&items[1]) as u8,
            segment_id: u("segment_id"),
            start_page: u("start_page"),
            pages: u("pages") as u32,
            root: u("root"),
            nonce: u("nonce"),
            filter: u("filter"),
            min_seq: u("min_seq"),
            max_seq: u("max_seq"),
            entries: u("entries"),
            tombstones: u("tombstones"),
            min_expiry: u("min_expiry"),
            min_key: bytes("min_key"),
            max_key: bytes("max_key"),
            value_bytes: u("value_bytes"),
            vlog_bytes: u("vlog_bytes"),
            has_range_deletes: matches!(d.field("range_deletes"), Some(Value::Bool(true))),
            trees: match d.field("trees") {
                Some(Value::Array(items)) => items.iter().map(|v| num(v) as u32).collect(),
                _ => Vec::new(),
            },
        })
    }
}

pub fn manifest_key(level: u8, group: u8, min_internal_key: &[u8]) -> Vec<u8> {
    cke::encode(&Value::Array(vec![
        Value::Int { w: NumType::U8, neg: false, mag: level as u128 },
        Value::Int { w: NumType::U8, neg: false, mag: group as u128 },
        Value::Bytes(min_internal_key.to_vec()),
    ]))
    .expect("manifest key components are all CKE-encodable")
}

/// Hands out a value no manifest state has had before. See `Manifest::epoch`.
fn next_epoch() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Tree 6.
pub struct Manifest {
    pub tree: CowTree,
    /// A value no other manifest state has had, so a cache of a decoded level
    /// can tell whether it is stale without re-reading the tree to find out.
    ///
    /// It is drawn from a **process-global** counter, and both `new` and every
    /// mutator take a fresh one. Two things follow, and the second is why it is
    /// global rather than an instance counter starting at zero:
    ///
    /// - `add` and `remove` are the only ways to *edit* tree 6, so bumping
    ///   there is exhaustive where bumping at the call sites is a list a later
    ///   caller can fail to join.
    /// - but a manifest is also **replaced whole** — `repair` rebuilds one from
    ///   the segment headers, a checkpoint restore rolls its root back — and a
    ///   per-instance counter restarts at 0 on each of those, which is a value
    ///   a cache may already be holding. Both paths served a stale manifest
    ///   until the counter became global.
    ///
    /// Keying on `root()` instead does not work either: a copy-on-write root
    /// page can be freed and handed back by the allocator, so one root number
    /// can name two different trees.
    epoch: u64,
}

impl Manifest {
    pub fn new((root, nonce): (u64, u64)) -> Manifest {
        Manifest { tree: CowTree::new(crate::catalog::tree_id::MANIFEST, root, nonce), epoch: next_epoch() }
    }

    pub fn root(&self) -> u64 {
        self.tree.root
    }

    /// Changes on every `add` or `remove`. See the field.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Two segments in one `(level, group)` cannot share a `min_internal_key`:
    /// every entry carries a distinct seq, so two segments' first entries
    /// differ. A collision would silently unlink a live segment — losing every
    /// key in it with no checksum able to see it — so it is refused here.
    pub fn add(&mut self, pager: &mut Pager, r: &SegmentRef) -> Result<()> {
        let k = r.key();
        if self.tree.get(pager, &k)?.is_some() {
            return invalid(format!(
                "manifest already holds a segment at level {} group {} with this min_key",
                r.level, r.group
            ));
        }
        self.epoch = next_epoch();
        self.tree.put(pager, &k, &r.encode())
    }

    pub fn remove(&mut self, pager: &mut Pager, r: &SegmentRef) -> Result<bool> {
        self.epoch = next_epoch();
        self.tree.remove(pager, &r.key())
    }

    pub fn all(&self, pager: &mut Pager) -> Result<Vec<SegmentRef>> {
        self.tree
            .scan(pager, None, None)?
            .into_iter()
            .map(|(k, v)| SegmentRef::decode(&k, &v))
            .collect()
    }

    pub fn group(&self, pager: &mut Pager, level: u8, group: u8) -> Result<Vec<SegmentRef>> {
        let lower = manifest_key(level, group, &[]);
        let upper = manifest_key(level, group.saturating_add(1), &[]);
        self.tree
            .scan(pager, Some(&lower), Some(&upper))?
            .into_iter()
            .map(|(k, v)| SegmentRef::decode(&k, &v))
            .collect()
    }

    pub fn level(&self, pager: &mut Pager, level: u8) -> Result<Vec<SegmentRef>> {
        let lower = manifest_key(level, 0, &[]);
        let upper = manifest_key(level.saturating_add(1), 0, &[]);
        self.tree
            .scan(pager, Some(&lower), Some(&upper))?
            .into_iter()
            .map(|(k, v)| SegmentRef::decode(&k, &v))
            .collect()
    }

    /// The segments of one group that can hold `user_key_prefix`. Within a
    /// group the segments are disjoint, so this yields **at most one** — which
    /// is the whole point of range partitioning (§3.1).
    pub fn covering(
        &self,
        pager: &mut Pager,
        level: u8,
        group: u8,
        user_key_prefix: &[u8],
    ) -> Result<Vec<SegmentRef>> {
        Ok(self
            .group(pager, level, group)?
            .into_iter()
            .filter(|r| r.covers(user_key_prefix))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-118: a key with fewer than two parts was indexed into a panic.
    #[test]
    fn short_key_is_an_error() {
        let key = crate::cke::encode(&Value::Array(vec![])).unwrap();
        let value = crate::cve::encode(&Value::Doc(vec![]));
        assert!(SegmentRef::decode(&key, &value).is_err());
    }
}
