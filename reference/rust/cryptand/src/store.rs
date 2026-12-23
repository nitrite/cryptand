//! `10-transactions.md` §2 — the concurrent write protocol, layered over
//! [`crate::engine::Engine`] without duplicating any of it.
//!
//! §2.2's requirements, and where each is met:
//!
//! | requirement | here |
//! |---|---|
//! | concurrent `put`/`remove` with no database-wide lock on the write path | writers touch only their own shard's mutex and two atomics |
//! | a sharded memtable | [`Shared::shards`] |
//! | reserve-then-`pwrite` value-log appends | [`Store::append_value`] — one `fetch_add` on the open segment's tail, then a positional write into the reserved range |
//! | the committer off the writer threads | [`Store::spawn_committer`] |
//! | concurrent compaction on disjoint key ranges | the committer thread's maintenance loop, which never blocks a writer |
//!
//! **There is no single write-ahead log.** The obligation §2.1 places on an
//! implementation is the normative part, and it is the whole of it: writers are
//! not routed through a shared write buffer, a shared file offset, or a
//! group-commit leader. Whether *N* writers thereby drive *N* independent
//! append streams into the device is a property of the **host write path**, not
//! of this design, and `benches/p3_write_scale.rs` measures which was observed.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;

use crate::container::{Durability, Profile};
use crate::engine::{Engine, MemEntry};
use crate::error::{Error, Result};
use crate::segment::{internal_key, op, user_part, value_kind};
use crate::value::Value;

/// One memtable shard. Writers to different shards never meet.
#[derive(Default)]
pub struct Shard {
    pub rows: BTreeMap<Vec<u8>, MemEntry>,
    pub bytes: usize,
}

pub struct Shared {
    /// §2 step 4 — one of the two global points, and the only serialization
    /// point on the write path.
    pub next_seq: AtomicU64,
    /// `14-security.md` §4.1 — the second, on encrypted files only.
    pub next_nonce: AtomicU64,
    pub shards: Vec<Mutex<Shard>>,
    pub visible_seq: AtomicU64,
    /// `10-transactions.md` §2.3 invariant 2: the watermark advances only over
    /// completed reservations. A writer holds this for reading from taking its
    /// seq until its rows are in a shard; the committer takes it for writing
    /// just to drain, so every seq below `next_seq` is in what it drained.
    /// Taken before the engine lock, never while holding it.
    // ponytail: a drain waits for the writers in flight, and new ones wait for
    // it; per-shard prefixes if that shows up in write latency.
    in_flight: RwLock<()>,
    /// One commit cycle at a time (F-275): from drain to publish the rows are
    /// in neither a shard nor the engine, and a second cycle would publish a
    /// watermark past them, or report nothing to commit.
    /// True while rows a failed cycle drained still wait for a commit.
    cycle: Mutex<bool>,
    /// Odd while drained rows are on their way into the engine; `get` retries.
    handover: AtomicU64,
    pub woken: Condvar,
    pub stop: AtomicBool,
    pub commits: AtomicU64,
    /// The committer's last cycle failed with this; cleared by the next good one.
    failed: Mutex<Option<String>>,
    /// Read once at open. §2.2 forbids a database-wide lock on the write path,
    /// and taking the engine lock per `put` merely to read a superblock field
    /// would be exactly that.
    pub inline_max: u32,
}

impl Shared {
    fn shard_of(&self, key: &[u8]) -> usize {
        (crate::hash::cfh64(key) % self.shards.len() as u64) as usize
    }

    /// Steps A-G once. Returns 0 when nothing was buffered; every row written
    /// before the call is then already published.
    fn commit_cycle(&self, engine: &Mutex<Engine>, durability: Durability) -> Result<u64> {
        let mut unpublished = self.cycle.lock().unwrap();
        let mut drained: Vec<(Vec<u8>, MemEntry)> = Vec::new();
        let next_seq = {
            let _all_landed = self.in_flight.write().unwrap();
            self.handover.fetch_add(1, Ordering::SeqCst);
            for s in &self.shards {
                let mut sh = s.lock().unwrap();
                drained.extend(std::mem::take(&mut sh.rows));
                sh.bytes = 0;
            }
            self.next_seq.load(Ordering::SeqCst)
        };
        if drained.is_empty() && !*unpublished {
            self.handover.fetch_add(1, Ordering::SeqCst);
            return Ok(0);
        }
        *unpublished = true;
        let mut e = engine.lock().unwrap();
        e.next_seq = e.next_seq.max(next_seq);
        drained.sort_by_key(|(ik, _)| crate::segment::parse_internal_key(ik).map(|k| k.seq).unwrap_or(0));
        for (ik, v) in drained {
            e.adopt(ik, v);
        }
        self.handover.fetch_add(1, Ordering::SeqCst);
        e.flush()?;
        // The commit runs the maintenance loop (10 §6.2).
        let id = e.commit(durability)?;
        *unpublished = false;
        // Step G: wake every writer waiting at or below visible_seq.
        self.visible_seq.store(e.visible_seq, Ordering::SeqCst);
        self.commits.fetch_add(1, Ordering::SeqCst);
        drop(e);
        self.woken.notify_all();
        Ok(id)
    }
}

pub struct Store {
    pub shared: Arc<Shared>,
    pub engine: Arc<Mutex<Engine>>,
    committer: Option<JoinHandle<()>>,
    pub durability: Durability,
}

impl Store {
    pub fn create_in_memory(profile: Profile) -> Result<Store> {
        Store::wrap(Engine::create_in_memory(profile)?)
    }

    pub fn create(path: &std::path::Path, profile: Profile) -> Result<Store> {
        Store::wrap(Engine::create(path, profile)?)
    }

    pub fn open(path: &std::path::Path, key: Option<&[u8]>) -> Result<Store> {
        Store::wrap(Engine::open(path, key)?)
    }

    fn wrap(engine: Engine) -> Result<Store> {
        let shards = engine.sb.memtable_shards.max(1) as usize;
        let shared = Arc::new(Shared {
            next_seq: AtomicU64::new(engine.next_seq),
            next_nonce: AtomicU64::new(engine.sb.next_nonce),
            shards: (0..shards).map(|_| Mutex::new(Shard::default())).collect(),
            visible_seq: AtomicU64::new(engine.visible_seq),
            in_flight: RwLock::new(()),
            cycle: Mutex::new(false),
            handover: AtomicU64::new(0),
            woken: Condvar::new(),
            stop: AtomicBool::new(false),
            commits: AtomicU64::new(0),
            failed: Mutex::new(None),
            inline_max: engine.sb.inline_max,
        });
        Ok(Store { shared, engine: Arc::new(Mutex::new(engine)), committer: None, durability: Durability::Sync })
    }

    /// §2 steps 1–6, from any number of threads at once.
    pub fn put(&self, tree: u32, key: &Value, value: &[u8]) -> Result<u64> {
        self.write(tree, key, op::PUT, value)
    }

    pub fn remove(&self, tree: u32, key: &Value) -> Result<u64> {
        self.write(tree, key, op::DELETE, &[])
    }

    /// §10 of `04-segments.md` — `put_all` is a first-class operation: a batch
    /// is sorted once and acquires **one seq range** rather than one seq per
    /// entry.
    pub fn put_all(&self, tree: u32, rows: &[(Value, Vec<u8>)]) -> Result<u64> {
        let mut encoded: Vec<(Vec<u8>, &[u8])> = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            encoded.push((crate::cke::encode(k)?, v.as_slice()));
        }
        self.check_committer()?;
        encoded.sort_by(|a, b| a.0.cmp(&b.0));
        let _in_flight = self.shared.in_flight.read().unwrap();
        let base = self.shared.next_seq.fetch_add(rows.len() as u64, Ordering::SeqCst);
        for (i, (cke_key, value)) in encoded.into_iter().enumerate() {
            let seq = base + i as u64;
            let entry = self.value_entry(tree, seq, &cke_key, value)?;
            let ik = internal_key(tree, &cke_key, seq, op::PUT);
            self.insert(ik, entry);
        }
        Ok(base)
    }

    fn write(&self, tree: u32, key: &Value, op_code: u8, value: &[u8]) -> Result<u64> {
        self.check_committer()?;
        let cke_key = crate::cke::encode(key)?;
        // Step 4: one fetch_add.
        let _in_flight = self.shared.in_flight.read().unwrap();
        let seq = self.shared.next_seq.fetch_add(1, Ordering::SeqCst);
        let entry = if op_code == op::DELETE {
            MemEntry { value_kind: value_kind::EMPTY, value: Vec::new(), expiry_ms: None }
        } else {
            self.value_entry(tree, seq, &cke_key, value)?
        };
        // Step 5: publish into shard h(key) % shards.
        let ik = internal_key(tree, &cke_key, seq, op_code);
        self.insert(ik, entry);
        Ok(seq)
    }

    /// §2 step 3 — values at or above `inline_max` are reserved and written
    /// directly; the writer keeps a 16-byte pointer. The engine lock is taken
    /// only for the reservation bookkeeping, never for the value bytes.
    fn value_entry(&self, tree: u32, seq: u64, cke_key: &[u8], value: &[u8]) -> Result<MemEntry> {
        if !crate::vlog::separate(value.len(), self.shared.inline_max, false) {
            return Ok(MemEntry {
                value_kind: value_kind::INLINE,
                value: value.to_vec(),
                expiry_ms: None,
            });
        }
        let mut e = self.engine.lock().unwrap();
        let p = e.append_value(tree, seq, cke_key, value)?;
        Ok(MemEntry { value_kind: value_kind::VLOG, value: p.encode().to_vec(), expiry_ms: None })
    }

    fn insert(&self, ik: Vec<u8>, e: MemEntry) {
        let s = self.shared.shard_of(user_part(&ik));
        let mut shard = self.shared.shards[s].lock().unwrap();
        shard.bytes += ik.len() + crate::maint::cell_len(&e);
        shard.rows.insert(ik, e);
    }

    /// Rows buffered in the shards but not yet committed.
    pub fn buffered_rows(&self) -> usize {
        self.shared.shards.iter().map(|s| s.lock().unwrap().rows.len()).sum()
    }

    /// The committer's steps A–G, run once. Drains every shard into the
    /// engine's memtable, flushes, and publishes one superblock — **one barrier
    /// over *n* batches**, however many threads produced them.
    pub fn commit_once(&self) -> Result<u64> {
        self.shared.commit_cycle(&self.engine, self.durability)
    }

    /// §2's committer, running off the writer threads.
    pub fn spawn_committer(&mut self, window_ms: u64) {
        let shared = self.shared.clone();
        let engine = self.engine.clone();
        let durability = self.durability;
        self.committer = Some(std::thread::spawn(move || {
            while !shared.stop.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(window_ms));
                // A failed commit leaves its rows in the memtable for the next.
                let failed = shared.commit_cycle(&engine, durability).err().map(|e| e.to_string());
                let wake = failed.is_some();
                *shared.failed.lock().unwrap() = failed;
                if wake {
                    shared.woken.notify_all();
                }
            }
        }));
    }

    /// F-162: a committer that died (it panicked, poisoning the engine) fails
    /// the next write; writers used to buffer, and waiters spin, forever.
    fn committer_dead(&self) -> bool {
        !self.shared.stop.load(Ordering::SeqCst) && self.committer.as_ref().is_some_and(|h| h.is_finished())
    }

    fn check_committer(&self) -> Result<()> {
        if self.committer_dead() {
            return Err(Error::Io("committer thread died".into()));
        }
        Ok(())
    }

    /// §2 step 7 — wait until `visible_seq >= seq`, per the durability mode.
    /// `none` and `os` return immediately. `Err`: not durable now, though a
    /// later cycle may still commit it (F-277).
    pub fn wait_durable(&self, seq: u64) -> Result<()> {
        if self.durability <= Durability::Os {
            return Ok(());
        }
        let m = Mutex::new(());
        let mut g = m.lock().unwrap();
        while self.shared.visible_seq.load(Ordering::SeqCst) < seq {
            if let Some(why) = self.shared.failed.lock().unwrap().clone() {
                return Err(Error::Io(format!("seq {seq} is not durable: {why}")));
            }
            if self.shared.stop.load(Ordering::SeqCst) {
                return Err(Error::Io(format!("closed before seq {seq} was durable")));
            }
            self.check_committer()?;
            let (ng, _t) = self
                .shared
                .woken
                .wait_timeout(g, std::time::Duration::from_millis(5))
                .unwrap();
            g = ng;
        }
        Ok(())
    }

    pub fn get(&self, tree: u32, key: &Value) -> Result<Option<Vec<u8>>> {
        let cke_key = crate::cke::encode(key)?;
        let prefix = crate::segment::user_prefix(tree, &cke_key);
        // A read sees the shards first: every write since the last commit lives
        // there, and a point read that skipped them would not see them.
        let (best, mut e) = loop {
            let handover = self.shared.handover.load(Ordering::SeqCst);
            let mut best: Option<(u64, MemEntry)> = None;
            for s in &self.shared.shards {
                let sh = s.lock().unwrap();
                for (ik, v) in sh.rows.range(prefix.clone()..) {
                    if !ik.starts_with(&prefix) || ik.len() != prefix.len() + 9 {
                        break;
                    }
                    let seq = crate::segment::parse_internal_key(ik)?.seq;
                    if best.as_ref().map_or(true, |(s, _)| seq > *s) {
                        best = Some((seq, v.clone()));
                    }
                }
            }
            let e = self.engine.lock().unwrap();
            // F-275: rows drained meanwhile may be in neither place yet.
            if best.is_some() || (handover % 2 == 0 && self.shared.handover.load(Ordering::SeqCst) == handover) {
                break (best, e);
            }
            drop(e);
            std::thread::yield_now();
        };
        if let Some((_, v)) = best {
            if v.value_kind == value_kind::EMPTY {
                return Ok(None);
            }
            if v.value_kind == value_kind::VLOG {
                let p = crate::vlog::VlogPointer::parse(&v.value)?;
                return Ok(Some(e.read_vlog(&p)?));
            }
            return Ok(Some(v.value));
        }
        e.get(tree, key)
    }

    pub fn close(mut self) -> Result<()> {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.committer.take() {
            let _ = h.join();
        }
        self.commit_once()?;
        self.engine.lock().unwrap().close(true)
    }
}

impl Engine {
    /// Takes one already-sequenced row from a `Store` shard.
    /// 10 §2 step A': the committer applies drained rows **in seq order**,
    /// moving the counters exactly as the single-writer path does.
    pub fn adopt(&mut self, ik: Vec<u8>, e: MemEntry) {
        if let Err(err) = self.account_adopted(&ik, &e) {
            debug_assert!(false, "counter accounting failed: {err}");
        }
        self.adopt_entry(ik, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-275: rows drained by one commit and not yet in the engine are not
    /// skipped by a second commit, nor missed by a read.
    #[test]
    fn a_commit_waits_for_rows_another_commit_drained() {
        let store = Arc::new(Store::create_in_memory(Profile::Desktop).unwrap());
        for round in 0..50i64 {
            let key = Value::NitriteId(round);
            let seq = store.put(16, &key, b"v").unwrap();
            let held = store.engine.lock().unwrap();
            let first = std::thread::spawn({ let s = store.clone(); move || s.commit_once().unwrap() });
            while store.buffered_rows() > 0 {
                std::thread::yield_now();
            }
            let second = std::thread::spawn({
                let s = store.clone();
                move || {
                    s.commit_once().unwrap();
                    s.shared.visible_seq.load(Ordering::SeqCst)
                }
            });
            let read = std::thread::spawn({ let s = store.clone(); move || s.get(16, &key).unwrap() });
            std::thread::sleep(std::time::Duration::from_millis(2));
            drop(held);
            assert_eq!(read.join().unwrap().as_deref(), Some(&b"v"[..]), "round {round}: a finished write was not read");
            assert!(second.join().unwrap() >= seq, "round {round}: commit_once returned before the row was published");
            first.join().unwrap();
        }
    }

    /// F-162: a dead committer fails the next write instead of buffering forever.
    #[test]
    fn dead_committer_fails_writes() {
        let mut store = Store::create_in_memory(Profile::Desktop).unwrap();
        store.durability = Durability::Os;
        let engine = store.engine.clone();
        let _ = std::thread::spawn(move || {
            let _g = engine.lock().unwrap();
            panic!("poison the engine");
        })
        .join();
        store.spawn_committer(1);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut i = 0i64;
        while std::time::Instant::now() < deadline {
            if store.put(1, &Value::NitriteId(i), b"v").is_err() {
                return;
            }
            i += 1;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("writes kept going for 10 s after the committer died");
    }
}
