//! CFF 2.0 (f0c4f7d, ceff981): `none` and `os` commits survive a power cut.
//! A random workload of unsynced commits loses power at a random write; a
//! random subset of the un-fsynced writes is kept, some torn (superblock
//! slots included). On reopen the file verifies clean and holds the state of
//! `S` (the last synced commit), the last acknowledged commit, or the one in
//! flight. A process kill loses nothing `os` promises. A second run of the
//! same workload after the reopen, cut again, is the `crc_seed` case: its
//! records land where the lost ones were, byte for byte.
//!
//! `CRYPTAND_FAULT_SEEDS=a..b` widens the run (default 0..24).

mod support;
use support::*;

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use cryptand::container::{Durability, Profile};
use cryptand::engine::Engine;
use cryptand::fault::{self, splitmix, Plan};
use cryptand::value::Value;
use cryptand::verify::{Class, EngineVerify};

const T: u32 = 16;
const KEY: [u8; 32] = [9u8; 32];

type Model = BTreeMap<i64, Vec<u8>>;

fn seeds() -> std::ops::Range<u64> {
    std::env::var("CRYPTAND_FAULT_SEEDS")
        .ok()
        .and_then(|s| {
            let (a, b) = s.split_once("..")?;
            Some(a.parse().ok()?..b.parse().ok()?)
        })
        .unwrap_or(0..24)
}

fn open(path: &Path, encrypted: bool) -> Engine {
    Engine::open(path, encrypted.then_some(&KEY[..])).unwrap()
}

fn state(e: &mut Engine) -> Model {
    (0..120i64).filter_map(|k| e.get(T, &Value::NitriteId(k)).unwrap().map(|v| (k, v))).collect()
}

/// States a reopen may legally show. 10 §4: a crash loses the batches whose
/// seq had not reached the superblock's `visible_seq`, the last step-D flush
/// it carries; `none` and `os` never force one, so each state is the model
/// as of the last flush a commit published.
#[derive(Default)]
struct Run {
    /// What `S` reaches.
    synced: Model,
    /// What the last acknowledged commit reaches.
    acked: Model,
    /// What the commit in flight would reach.
    inflight: Model,
}

/// Unsynced commits only (`none`/`os`), with flushes so new segments and
/// tree pages appear, and values past the value-log threshold. Stops at the
/// first error, which is the injected fault.
/// `salt` changes every value but no key, length or seq: a second run puts
/// records of the same size at the same places, under the same keys and seqs.
fn workload(e: &mut Engine, seed: u64, start: Model, salt: u8) -> Run {
    let mut rng = seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1;
    let mut model = start.clone();
    let mut run = Run { synced: start.clone(), acked: start.clone(), inflight: start };
    for _ in 0..10 {
        for _ in 0..(1 + splitmix(&mut rng) % 30) {
            let r = splitmix(&mut rng);
            let k = (r % 120) as i64;
            let res = if r % 6 == 0 {
                model.remove(&k);
                e.remove(T, &Value::NitriteId(k))
            } else {
                let len = if r % 3 == 0 { 2500 } else { 1 + (r >> 20) as usize % 50 };
                let v = vec![(r >> 8) as u8 ^ salt; len];
                model.insert(k, v.clone());
                e.put(T, &Value::NitriteId(k), &v)
            };
            if res.is_err() {
                return run;
            }
        }
        let r = splitmix(&mut rng);
        let d = if r % 2 == 0 { Durability::Os } else { Durability::None };
        let flush = r % 3 == 0;
        run.inflight = if flush { model.clone() } else { run.acked.clone() };
        if (flush && e.flush().is_err()) || e.commit(d).is_err() {
            return run;
        }
        run.acked = run.inflight.clone();
        if e.pager.slot_synced[e.pager.last_slot] {
            run.synced = run.acked.clone();
        }
    }
    run
}

fn base(path: &Path, encrypted: bool) -> (Engine, Model) {
    let mut e = if encrypted {
        Engine::create_encrypted(path, Profile::Desktop, &KEY, 0, 0, 0, 0).unwrap()
    } else {
        Engine::create(path, Profile::Desktop).unwrap()
    };
    let mut m = Model::new();
    for k in 0..40i64 {
        let v = vec![k as u8; if k % 4 == 0 { 2000 } else { 20 }];
        e.put(T, &Value::NitriteId(k), &v).unwrap();
        m.insert(k, v);
    }
    e.commit(Durability::Sync).unwrap();
    (e, m)
}

fn writes_of(name: &str, seed: u64, encrypted: bool) -> u64 {
    let t = TempDb::new(&format!("pc-dry-{name}-{seed}"));
    let (mut e, m) = base(&t.path, encrypted);
    fault::arm(&t.path, Plan::default());
    workload(&mut e, seed, m, 0);
    let (w, _) = fault::counts(&t.path);
    fault::disarm(&t.path);
    w
}

/// Reopens and checks: verify clean, state one of the run's legal states.
fn reopen_and_check(path: &Path, encrypted: bool, run: &Run, ctx: &str) -> (Engine, Model) {
    let mut e = match catch_unwind(AssertUnwindSafe(|| Engine::open(path, encrypted.then_some(&KEY[..])))) {
        Err(_) => panic!("{ctx}: open panicked"),
        Ok(Err(err)) => panic!("{ctx}: open refused: {err}"),
        Ok(Ok(e)) => e,
    };
    let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
    assert!(bad.is_empty(), "{ctx}: verify: {bad:?}");
    let got = state(&mut e);
    assert!(
        got == run.synced || got == run.acked || got == run.inflight,
        "{ctx}: state is not S ({} keys), the acked commit ({}) or the in-flight one ({}): {} keys",
        run.synced.len(),
        run.acked.len(),
        run.inflight.len(),
        got.len()
    );
    // And it keeps working.
    e.put(T, &Value::NitriteId(500), b"after").unwrap();
    e.commit(Durability::Sync).unwrap();
    let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
    assert!(bad.is_empty(), "{ctx}: verify after a write: {bad:?}");
    e.remove(T, &Value::NitriteId(500)).unwrap();
    e.commit(Durability::Sync).unwrap();
    (e, got)
}

fn power_cut(seed: u64, encrypted: bool, twice: bool) {
    let writes = writes_of(if twice { "cut2" } else { "cut" }, seed, encrypted);
    let mut rng = seed ^ 0xC0FF_EE00;
    let t = TempDb::new(&format!("pc-cut-{seed}-{encrypted}-{twice}"));
    let (mut e, m) = base(&t.path, encrypted);
    let k = splitmix(&mut rng) % writes.max(1);
    fault::arm(&t.path, Plan { crash_at_write: Some(k), ..Plan::default() });
    let run = workload(&mut e, seed, m, 0);
    let _ = catch_unwind(AssertUnwindSafe(|| drop(e)));
    let dropped = fault::crash(&t.path, splitmix(&mut rng)).unwrap();
    let ctx = format!("seed {seed} enc={encrypted} cut at write {k}/{writes}, {dropped} dropped");
    let (mut e, got) = reopen_and_check(&t.path, encrypted, &run, &ctx);
    if !twice {
        return;
    }
    // The same workload again from the reopened state: its records and pages
    // land where the lost ones were. Cut again.
    let k2 = splitmix(&mut rng) % writes.max(1);
    fault::arm(&t.path, Plan { crash_at_write: Some(k2), ..Plan::default() });
    let run2 = workload(&mut e, seed, got, 0x5A);
    let _ = catch_unwind(AssertUnwindSafe(|| drop(e)));
    fault::crash(&t.path, splitmix(&mut rng)).unwrap();
    reopen_and_check(&t.path, encrypted, &run2, &format!("{ctx}; second cut at {k2}"));
}

#[test]
fn unsynced_commits_survive_a_power_cut() {
    for seed in seeds() {
        power_cut(seed, seed % 2 == 1, false);
    }
}

#[test]
fn a_repeated_workload_after_a_fall_back_survives_a_second_cut() {
    for seed in seeds() {
        power_cut(seed, seed % 2 == 1, true);
    }
}

/// A process kill: every write before it reached the file, so the reopen
/// loses nothing a published superblock reaches (10 §4), never falling back
/// to `S` past it.
#[test]
fn a_process_kill_loses_nothing_os_promises() {
    for seed in seeds() {
        let encrypted = seed % 2 == 1;
        let writes = writes_of("kill", seed, encrypted);
        let mut rng = seed ^ 0xDEAD;
        let t = TempDb::new(&format!("pc-kill-{seed}"));
        let (mut e, m) = base(&t.path, encrypted);
        let k = splitmix(&mut rng) % writes.max(1);
        fault::arm(&t.path, Plan { crash_at_write: Some(k), ..Plan::default() });
        let run = workload(&mut e, seed, m, 0);
        let _ = catch_unwind(AssertUnwindSafe(|| drop(e)));
        fault::disarm(&t.path);
        let ctx = format!("seed {seed} enc={encrypted} killed at write {k}/{writes}");
        let strict = Run { synced: run.acked.clone(), acked: run.acked.clone(), inflight: run.inflight.clone() };
        reopen_and_check(&t.path, encrypted, &strict, &ctx);
    }
}

/// 10 §7: `os` commits alone sync once `sync_window` bytes are written.
#[test]
fn os_commits_sync_by_themselves_every_sync_window() {
    let t = TempDb::new("pc-window");
    let (mut e, _) = base(&t.path, false);
    let window = e.sb.vlog_segment_bytes as u64;
    let mut synced = 0;
    let mut x = 0x1234_5678u64;
    for i in 0..400i64 {
        let v: Vec<u8> = (0..512 * 1024).map(|_| splitmix(&mut x) as u8).collect(); // incompressible
        e.put(T, &Value::NitriteId(1000 + i), &v).unwrap();
        e.commit(Durability::Os).unwrap();
        if e.pager.slot_synced[e.pager.last_slot] {
            synced += 1;
        }
        assert!(e.pager.written_since_s < window + (1 << 20) + 64 * 1024, "the window was overrun");
    }
    assert!(synced >= 2, "no os commit synced by itself ({synced})");
    let _ = open; // keep the helper for ad-hoc runs
}

/// The `crc_seed` case (04 §6.2) and the session publish (01 §2.2), made
/// to happen rather than waited for. A first run's value-log records reach
/// the disk but its superblock does not; the reopen falls back to `S`. The
/// same workload with other values then reuses the segment id and pages; the
/// cut keeps its superblock and the segment head but drops the data pages,
/// so the first run's records sit at the very offsets, under the same keys
/// and seqs. Only a different seed tells them apart: the reopen must refuse
/// that `U` and show `S`. With no 2^32 jump the two seeds would be equal.
#[test]
fn stale_value_log_records_from_a_lost_run_are_not_read_back() {
    let t = TempDb::new("pc-seed");
    let (e, m) = base(&t.path, false);
    drop(e);
    // Incompressible, so they go to the value log.
    let big = |salt: u8| -> Vec<(i64, Vec<u8>)> {
        let mut x = 77u64;
        (0..8i64).map(|k| (100 + k, (0..3000).map(|_| splitmix(&mut x) as u8 ^ salt).collect())).collect()
    };
    let run = |salt: u8, keep: &dyn Fn(&Engine) -> Box<dyn Fn(u64, u64, usize) -> usize>| -> (u64, u64) {
        let mut e = open(&t.path, false);
        fault::arm(&t.path, Plan::default());
        for (k, v) in big(salt) {
            e.put(T, &Value::NitriteId(k), &v).unwrap();
        }
        e.flush().unwrap();
        e.commit(Durability::Os).unwrap();
        let (&id, seg) = e.vlog_stats.iter().filter(|(_, v)| !v.sealed && !v.retired()).max_by_key(|(id, _)| **id).unwrap();
        let at = (id, seg.start_page);
        let keep = keep(&e);
        drop(e); // writes nothing: only the lock goes
        fault::crash_keep(&t.path, keep).unwrap();
        at
    };
    // Run 1: everything but the superblocks.
    let first = run(0, &|e| {
        let sb: Vec<u64> = (0..2).map(|i| e.pager.slot_offset_of(i)).collect();
        Box::new(move |_, off, len| if sb.contains(&off) { 0 } else { len })
    });
    assert_eq!(state(&mut open(&t.path, false)), m, "run 1 should be lost");
    // Run 2: everything but its value-log bytes after the first record. The
    // eight records are the same size, so the cut falls on a record boundary:
    // a record torn in two would fail its CRC whatever the seed.
    let second = run(0x5A, &|e| {
        let (_, seg) = e.vlog_stats.iter().filter(|(_, v)| !v.sealed && !v.retired()).max_by_key(|(id, _)| **id).unwrap();
        assert_eq!(seg.bytes % 8, 0, "eight records of one size");
        let ps = e.pager.page_size as u64;
        let lo = seg.start_page * ps + cryptand::vlog::DATA_OFFSET as u64 + seg.bytes / 8;
        let hi = (seg.start_page + seg.pages as u64) * ps;
        Box::new(move |_, off, len| if off >= hi || off + len as u64 <= lo { len } else { lo.saturating_sub(off) as usize })
    });
    assert_eq!(first, second, "run 2 should reuse run 1's segment id and pages, or this tests nothing");
    let mut e = open(&t.path, false);
    let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
    assert!(bad.is_empty(), "verify: {bad:?}");
    let got = state(&mut e);
    let stale: Model = m.clone().into_iter().chain(big(0).into_iter().skip(1)).chain(big(0x5A).into_iter().take(1)).collect();
    assert!(got != stale, "run 1's lost values came back: its records passed as run 2's");
    let diff: Vec<_> = got.iter().filter(|(k, v)| m.get(k) != Some(v)).map(|(k, v)| (*k, v.len(), v[0])).collect();
    assert!(got == m, "the reopen should fall back to S; keys that differ (key, len, byte): {diff:?}");
}

/// 01 §2.2, the tree pages: an unsynced commit that writes only copy-on-write
/// tree pages (a checkpoint, with nothing to flush) loses them all but keeps
/// its superblock. No segment or value-log byte is new, so only the walk of
/// the trees can refuse that `U`.
#[test]
fn a_superblock_whose_tree_pages_were_lost_is_not_used() {
    let t = TempDb::new("pc-trees");
    let (e, m) = base(&t.path, false);
    drop(e);
    let mut e = open(&t.path, false);
    fault::arm(&t.path, Plan::default());
    {
        use cryptand::checkpoint::Checkpoints;
        e.create_checkpoint("lost", None).unwrap();
    }
    e.commit(Durability::Os).unwrap();
    assert!(!e.pager.slot_synced[e.pager.last_slot]);
    let sb: Vec<u64> = (0..2).map(|i| e.pager.slot_offset_of(i)).collect();
    drop(e);
    let dropped = fault::crash_keep(&t.path, |_, off, len| if sb.contains(&off) { len } else { 0 }).unwrap();
    assert!(dropped > 0, "the checkpoint wrote no tree page");
    let mut e = match Engine::open(&t.path, None) {
        Ok(e) => e,
        Err(err) => panic!("open refused: {err}"),
    };
    let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
    assert!(bad.is_empty(), "verify: {bad:?}");
    use cryptand::checkpoint::Checkpoints;
    assert!(e.checkpoint("lost").unwrap().is_none(), "the lost checkpoint is visible");
    assert_eq!(state(&mut e), m);
}

/// The session publish's 2^32 jump (01 §2.2, ceff981 (a)). Three unsynced
/// commits; the cut keeps the first one's superblock (its pages lost, so it
/// fails the check) and the pages of the other two (their superblocks lost).
/// The third commit's pages then carry an id above both slots. A second
/// session runs the same three commits with other values and loses its third
/// commit's pages, which sit where the first session's third commit put
/// them. Without the jump the second session's third commit has the very id
/// of that debris, so it passes the check and old values come back.
/// Two sessions of three unsynced commits each, `body(e, salt, c)` for
/// commit `c`. The first session's cut keeps its first commit's superblock
/// (its pages lost, so it fails the check) and the pages of the other two
/// (their superblocks lost), so the third commit's pages carry an id above
/// both slots. The second session (other values) loses only its third
/// commit's pages, which sit where the first session's third commit put
/// them. Returns the reopened engine.
fn lost_third_commit(name: &str, body: &dyn Fn(&mut Engine, u8, i64)) -> (TempDb, Engine, Model) {
    let t = TempDb::new(name);
    let (e, m) = base(&t.path, false);
    drop(e);
    let mut ends = Vec::new();
    for salt in [0u8, 0x5A] {
        let mut e = open(&t.path, false);
        fault::arm(&t.path, Plan::default());
        let mut w = Vec::new();
        for c in 0..3i64 {
            body(&mut e, salt, c);
            e.commit(Durability::Os).unwrap();
            assert!(!e.pager.slot_synced[e.pager.last_slot]);
            w.push(fault::counts(&t.path).0);
        }
        let sb: Vec<u64> = (0..2).map(|i| e.pager.slot_offset_of(i)).collect();
        drop(e);
        let first = salt == 0;
        fault::crash_keep(&t.path, |i, off, len| {
            let is_sb = sb.contains(&off);
            let commit = w.iter().position(|&end| i < end).unwrap_or(3);
            let keep = if first { (commit == 0) == is_sb } else { commit != 2 || is_sb };
            if keep { len } else { 0 }
        })
        .unwrap();
        ends.push(w);
    }
    assert_eq!(ends[0], ends[1], "the two sessions should write alike, or this tests nothing");
    let mut e = match Engine::open(&t.path, None) {
        Ok(e) => e,
        Err(err) => panic!("open refused: {err}"),
    };
    let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
    assert!(bad.is_empty(), "verify: {bad:?}");
    (t, e, m)
}

/// The session publish's 2^32 jump (01 §2.2, ceff981 (a)): without it the
/// second session's third commit has the very id of the first session's lost
/// third commit, whose pages then pass the check and bring old values back.
#[test]
fn debris_above_both_slots_is_not_taken_for_a_later_session() {
    let (_t, mut e, m) = lost_third_commit("pc-jump", &|e, salt, c| {
        for k in 0..6i64 {
            e.put(T, &Value::NitriteId(60 + c * 10 + k), &[salt ^ (c * 10 + k) as u8; 24]).unwrap();
        }
        e.flush().unwrap();
    });
    let got = state(&mut e);
    let old: Vec<_> = got.iter().filter(|(k, v)| **k >= 60 && v[0] == (**k - 60) as u8).map(|(k, _)| *k).collect();
    assert!(old.is_empty(), "the first session's lost values came back: keys {old:?}");
    assert_eq!(got, m, "the reopen should show S");
}

/// 01 §2.2 rule 2 for tree pages: the same debris, in a commit that writes
/// nothing but copy-on-write tree pages (a checkpoint). Every page reads and
/// checks out; only its commit_id says it is not this session's.
#[test]
fn debris_tree_pages_from_a_lost_session_are_not_used() {
    use cryptand::checkpoint::Checkpoints;
    let (_t, mut e, m) = lost_third_commit("pc-tree-debris", &|e, salt, c| {
        e.create_checkpoint(&format!("{}{c}", if salt == 0 { 'a' } else { 'b' }), None).unwrap();
    });
    let names: Vec<String> = e.list_checkpoints().unwrap().into_iter().map(|c| c.name).collect();
    assert!(!names.iter().any(|n| n.starts_with('a')), "the first session's lost checkpoints came back: {names:?}");
    assert!(names.is_empty(), "the reopen should show S, which has no checkpoint: {names:?}");
    assert_eq!(state(&mut e), m);
}

/// 10 §2.3 (F-264): step D runs only between whole batches. One batch many
/// times the memtable budget, then a process kill before its commit: none of
/// it is visible. The same batch committed at `os`, then killed: all of it is.
#[test]
fn a_batch_larger_than_the_memtable_is_all_or_nothing_across_a_kill() {
    let t = TempDb::new("pc-batch");
    let (mut e, m) = base(&t.path, false);
    let budget = e.profile.memtable_bytes as u64;
    let mut x = 5u64;
    let batch: Vec<(i64, Vec<u8>)> =
        (0..((3 * budget) / 600 + 1) as i64).map(|i| (1000 + i, (0..600).map(|_| splitmix(&mut x) as u8).collect())).collect();
    let all = |e: &mut Engine| batch.iter().filter(|(k, _)| e.get(T, &Value::NitriteId(*k)).unwrap().is_some()).count();
    for (k, v) in &batch {
        e.put(T, &Value::NitriteId(*k), v).unwrap();
    }
    drop(e); // killed: every write reached the file, the batch is uncommitted
    let mut e = open(&t.path, false);
    assert_eq!(all(&mut e), 0, "part of an uncommitted batch is visible");
    assert_eq!(state(&mut e), m);
    for (k, v) in &batch {
        e.put(T, &Value::NitriteId(*k), v).unwrap();
    }
    e.commit(Durability::Os).unwrap();
    drop(e);
    let mut e = open(&t.path, false);
    let n = all(&mut e);
    assert!(n == 0 || n == batch.len(), "{n} of {} keys of one batch are visible", batch.len());
}

/// 09 §6 (F-265): a changed vector takes a new slot. The update is killed
/// before its commit, with every write it made on disk: the document must
/// still find its old vector, at distance 0.
#[test]
fn a_changed_vector_never_overwrites_the_slot_the_last_commit_maps() {
    use cryptand::database::Database;
    let (t, mut db) = db("pc-vec-slot", Profile::Desktop);
    let mut c = db.collection("c").unwrap();
    let ix = db.create_vector_index(&c, "emb", 4, "l2", 8).unwrap();
    let a = vec![1.0f32, 0.0, 0.0, 0.0];
    for i in 1..=20i64 {
        let v = if i == 1 { a.clone() } else { vec![i as f32, 5.0, 5.0, 5.0] };
        c.insert(&mut db.engine, &doc(i, vec![("emb", Value::VectorF32(v))])).unwrap();
    }
    db.commit(Durability::Sync).unwrap();
    c.insert(&mut db.engine, &doc(1, vec![("emb", Value::VectorF32(vec![0.0, 9.0, 9.0, 9.0]))])).unwrap();
    drop(c);
    drop(db); // killed before the commit
    let mut db = Database::open(&t.path, None).unwrap();
    db.collection("c").unwrap();
    let hit = db.with_vector(&ix, |v, e| v.search_ef(e, &a, 1, None, 64)).unwrap();
    assert_eq!(hit.first().map(|h| h.0), Some(1));
    assert!(hit[0].1 < 1e-6, "document 1 now reads another vector: distance {}", hit[0].1);
}

/// 09 §6: a commit that writes a vector region is synced, whatever was asked.
#[test]
fn a_commit_that_writes_a_vector_region_is_synced() {
    let (_t, mut db) = db("pc-vec-sync", Profile::Desktop);
    let mut c = db.collection("c").unwrap();
    db.create_vector_index(&c, "emb", 4, "l2", 8).unwrap();
    db.commit(Durability::Sync).unwrap();
    c.insert(&mut db.engine, &doc(1, vec![("name", Value::Str("x".into()))])).unwrap();
    db.commit(Durability::Os).unwrap();
    assert!(!db.engine.pager.slot_synced[db.engine.pager.last_slot], "a commit with no region write stays os");
    c.insert(&mut db.engine, &doc(2, vec![("emb", Value::VectorF32(vec![1.0, 2.0, 3.0, 4.0]))])).unwrap();
    db.commit(Durability::Os).unwrap();
    assert!(db.engine.pager.slot_synced[db.engine.pager.last_slot], "a region write was published unsynced");
}

/// F-266 in Rust's terms: a nonce raise in the middle of a batch publishes a
/// synced superblock with the next commit_id. What the batch wrote before it
/// (here a value-log segment whose crc_seed is that id) is then at or below
/// `S`, so the batch's commit is synced; a process kill after an `os` commit
/// loses nothing. Also every frame stays readable and verify is clean.
#[test]
fn a_nonce_raise_inside_a_batch_makes_its_commit_synced() {
    let t = TempDb::new("pc-raise");
    let (mut e, mut m) = base(&t.path, true);
    let mut x = 11u64;
    e.narrow_nonce_window(3);
    let before = e.sb.commit_id;
    for k in 200..212i64 {
        let v: Vec<u8> = (0..2500).map(|_| splitmix(&mut x) as u8).collect();
        e.put(T, &Value::NitriteId(k % 120), &v).unwrap();
        m.insert(k % 120, v);
    }
    assert!(e.sb.commit_id > before, "no raise happened inside the batch");
    e.flush().unwrap(); // step D, so the batch is what the commit publishes
    e.commit(Durability::Os).unwrap();
    assert!(e.pager.slot_synced[e.pager.last_slot], "the commit after a mid-batch raise was published unsynced");
    drop(e); // killed
    let mut e = open(&t.path, true);
    let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
    assert!(bad.is_empty(), "verify: {bad:?}");
    assert_eq!(state(&mut e), m, "the batch was lost");
}

/// F-299: a raise between step D and the superblock republishes the last
/// commit's roots, so it carries that commit's counters, not the flushed ones.
#[test]
fn a_nonce_raise_after_the_flush_keeps_the_last_commits_counters() {
    let t = TempDb::new("pc-raise-count");
    let (mut e, m) = base(&t.path, true);
    e.commit(Durability::Sync).unwrap();
    for k in 500..520i64 {
        e.put(T, &Value::NitriteId(k), b"inline").unwrap();
        e.put(T, &Value::NitriteId(k + 100), &[7; 2500]).unwrap();
    }
    e.flush().unwrap();
    let before = e.sb.commit_id;
    e.narrow_nonce_window(0);
    e.allocate_nonce().unwrap();
    assert!(e.sb.commit_id > before, "no raise happened");
    drop(e); // killed before the commit
    let mut e = open(&t.path, true);
    let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class == Class::Corruption).collect();
    assert!(bad.is_empty(), "verify: {bad:?}");
    assert_eq!(state(&mut e), m);
}

/// F-266 item 3: an extent the pending commit freed is still named by the
/// superblock a nonce raise publishes, so it stays blocked after the raise.
#[test]
fn frees_of_the_pending_commit_stay_blocked_after_a_nonce_raise() {
    let t = TempDb::new("pc-raise-free");
    let (mut e, _) = base(&t.path, true);
    let start = e.pager.alloc_extent(4).unwrap();
    e.commit(Durability::Sync).unwrap(); // published: S names it
    // The next unit of work frees it, as an engine free does, then raises.
    e.pager.free_extent(start, 4, e.sb.commit_id);
    let before = e.sb.commit_id;
    e.narrow_nonce_window(0);
    e.allocate_nonce().unwrap();
    assert!(e.sb.commit_id > before, "no raise happened");
    // Nothing else holds the floor down (as when the last snapshot goes):
    // it rises as far as the newest synced superblock allows, S - 1.
    e.pager.set_floor(u64::MAX);
    let again = e.pager.alloc_extent(4).unwrap();
    assert_ne!(again, start, "an extent the raise's superblock still names was handed out again");
}

/// 10 §7: commits the maintenance loop makes take the mode the outer commit
/// asked for. Under `os`, a window sync must not make the collection commits
/// after it synced too: every synced superblock needs a window of writes.
#[test]
fn loop_commits_after_a_window_sync_stay_os() {
    let t = TempDb::new("pc-window-loop");
    let _ = std::fs::remove_file(&t.path);
    let mut e = Engine::create(&t.path, Profile::Mobile).unwrap();
    let window = e.sb.vlog_segment_bytes as u64;
    let mut s = 1u64;
    for _ in 0..60 {
        for _ in 0..600 {
            let k = (splitmix(&mut s) % 3000) as i64;
            let v: Vec<u8> = (0..2000).map(|_| splitmix(&mut s) as u8).collect();
            e.put(T, &Value::NitriteId(k), &v).unwrap();
        }
        e.commit(Durability::Os).unwrap();
    }
    assert!(e.counters.write_amp_gc > 0, "no collection ran");
    let bound = e.pager.bytes_written_device / window + 1;
    assert!(e.pager.synced_superblocks <= bound, "{} synced superblocks for {} windows", e.pager.synced_superblocks, bound);
}

/// 10 §7: `w` is read just before the superblock, after the commit's own
/// tree pages, so no unsynced superblock follows more than a window of writes.
#[test]
fn a_commit_whose_tree_pages_cross_the_window_syncs() {
    let t = TempDb::new("pc-window-tree");
    let (mut e, _) = base(&t.path, false);
    let window = e.sb.vlog_segment_bytes as u64;
    let mut x = 0x5eedu64;
    for i in 0..300i64 {
        let left = window.saturating_sub(e.pager.written_since_s);
        // Stop a little short of the window, so only the commit's own pages cross it.
        let n = if left > (600 << 10) { 512 << 10 } else { left.saturating_sub(64 + (i as u64 % 7) * 512).max(8 << 10) as usize };
        let v: Vec<u8> = (0..n).map(|_| splitmix(&mut x) as u8).collect();
        e.put(T, &Value::NitriteId(1000 + i), &v).unwrap();
        e.commit(Durability::Os).unwrap();
        if !e.pager.slot_synced[e.pager.last_slot] {
            assert!(e.pager.written_since_s < window, "commit {i}: unsynced superblock after {} bytes", e.pager.written_since_s);
        }
    }
}

/// 04 §6.8 (fbca8e5): under `os`, the superblock that carries a collection's
/// free is synced; the move commit after it is not; and the next value-log
/// segment takes the freed extent.
#[test]
fn a_collection_free_is_published_synced_and_reused() {
    let t = TempDb::new("pc-gc-free");
    let _ = std::fs::remove_file(&t.path);
    let mut e = Engine::create(&t.path, Profile::Mobile).unwrap();
    e.pager.events = Some(Vec::new());
    let mut s = 1u64;
    for _ in 0..60 {
        for _ in 0..600 {
            let k = (splitmix(&mut s) % 3000) as i64;
            let v: Vec<u8> = (0..2000).map(|_| splitmix(&mut s) as u8).collect();
            e.put(T, &Value::NitriteId(k), &v).unwrap();
        }
        e.commit(Durability::Os).unwrap();
    }
    let ev = e.pager.events.take().unwrap();
    let frees: Vec<usize> = (0..ev.len()).filter(|&i| ev[i].0 == b'f').collect();
    assert!(frees.len() >= 3, "only {} collections", frees.len());
    let (mut unsynced_after, mut reused) = (0, 0);
    for &i in &frees {
        let (c, start) = (ev[i].1, ev[i].2);
        let sbs: Vec<&(u8, u64, u64)> = ev[i..].iter().filter(|x| x.0 == b's').collect();
        assert_eq!((sbs[0].1, sbs[0].2), (c, 1), "the free's superblock {c} is not synced");
        if sbs.get(1).is_some_and(|x| x.2 == 0) {
            unsynced_after += 1;
        }
        if ev[i..].iter().find(|x| x.0 == b'a' && x.2 >= 1024).is_some_and(|x| x.1 == start) {
            reused += 1;
        }
    }
    assert!(unsynced_after > 0, "every superblock after a free was synced too");
    assert!(reused > 0, "no next segment took a freed extent");
}
