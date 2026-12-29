//! PLAN M2.1 — crash consistency under injected faults. Each seed runs a
//! random workload of batches (puts and removes, `flush`, `commit(Sync)`,
//! sometimes a compaction), loses power at a random write, keeps a random
//! subset of the un-fsynced writes (some torn), and reopens. On reopen:
//!
//! - the file opens (a typed error is not enough: only un-fsynced writes were
//!   lost, so the last durable commit is intact) and never panics;
//! - `verify` is clean;
//! - the state is the last acknowledged batch, or that batch plus the one in
//!   flight, never anything in between;
//! - an encrypted file's next nonce is above every nonce used before the cut.
//!
//! `CRYPTAND_FAULT_SEEDS=a..b` widens the run (default 0..40).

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
const KEY: [u8; 32] = [7u8; 32];

type Model = BTreeMap<i64, Vec<u8>>;

fn seeds() -> std::ops::Range<u64> {
    std::env::var("CRYPTAND_FAULT_SEEDS")
        .ok()
        .and_then(|s| {
            let (a, b) = s.split_once("..")?;
            Some(a.parse().ok()?..b.parse().ok()?)
        })
        .unwrap_or(0..40)
}

fn create(path: &Path, encrypted: bool) -> Engine {
    if encrypted {
        Engine::create_encrypted(path, Profile::Desktop, &KEY, 0, 0, 0, 0).unwrap()
    } else {
        Engine::create(path, Profile::Desktop).unwrap()
    }
}

fn next_nonce(e: &Engine) -> u64 {
    e.pager.crypto.as_ref().map_or(0, |c| c.next)
}

struct Run {
    acked: Model,
    inflight: Model,
    max_nonce: u64,
    /// Every batch ran: nothing failed.
    finished: bool,
}

/// The workload. Stops at the first error, which is the injected fault.
fn workload(e: &mut Engine, seed: u64) -> Run {
    workload_with(e, seed, false)
}

/// `convert`: plaintext files are encrypted in place at batch 4, and every
/// later batch is followed by a conversion step (F-072).
fn workload_with(e: &mut Engine, seed: u64, convert: bool) -> Run {
    let mut rng = seed;
    let mut model = Model::new();
    let mut run = Run { acked: Model::new(), inflight: Model::new(), max_nonce: 0, finished: false };
    for _batch in 0..12 {
        for _ in 0..(1 + splitmix(&mut rng) % 40) {
            let r = splitmix(&mut rng);
            let k = (r % 200) as i64;
            if r % 5 == 0 {
                model.remove(&k);
                if e.remove(T, &Value::NitriteId(k)).is_err() {
                    return run;
                }
            } else {
                // Some values cross the value-log threshold.
                let len = if r % 7 == 0 { 3000 } else { 1 + (r >> 20) as usize % 60 };
                let v = vec![(r >> 8) as u8; len];
                model.insert(k, v.clone());
                if e.put(T, &Value::NitriteId(k), &v).is_err() {
                    return run;
                }
            }
        }
        run.inflight = model.clone();
        let r = splitmix(&mut rng);
        let ok = e.flush().is_ok()
            && (r % 4 != 0 || e.compact().is_ok())
            && e.commit(Durability::Sync).is_ok()
            && (!convert || e.sb.cipher != 0 && e.keys.is_none() || {
                use cryptand::convert::ConvertApi;
                if e.sb.cipher == 0 && _batch == 4 {
                    e.encrypt(&KEY, 0, 0, 0, 0).is_ok()
                } else if e.sb.cipher != 0 {
                    e.convert_step().is_ok()
                } else {
                    true
                }
            });
        run.max_nonce = run.max_nonce.max(next_nonce(e));
        if !ok {
            return run;
        }
        run.acked = model.clone();
    }
    run.finished = true;
    run
}

fn state(e: &mut Engine) -> Model {
    let mut m = Model::new();
    for k in 0..200i64 {
        if let Some(v) = e.get(T, &Value::NitriteId(k)).unwrap() {
            m.insert(k, v);
        }
    }
    m
}

fn one(name: &str, seed: u64, plan_of: impl Fn(u64, u64, &mut u64) -> Plan) -> Result<(), String> {
    one_with(name, seed, false, plan_of)
}

fn one_with(name: &str, seed: u64, convert: bool, plan_of: impl Fn(u64, u64, &mut u64) -> Plan) -> Result<(), String> {
    let encrypted = seed % 2 == 1 && !convert;
    let mut rng = seed.wrapping_mul(31) + 1;

    // Dry run: how many writes and syncs does this seed's workload issue?
    let t = TempDb::new(&format!("fault-dry-{name}-{seed}"));
    let mut e = create(&t.path, encrypted);
    fault::arm(&t.path, Plan::default());
    // With no fault planned an error is a real one, and every later check would pass on nothing.
    if !workload_with(&mut e, seed, convert).finished {
        return Err(format!("seed {seed}: the dry run failed with no fault injected"));
    }
    let (writes, syncs) = fault::counts(&t.path);
    fault::disarm(&t.path);
    drop(e);

    let t = TempDb::new(&format!("fault-{name}-{seed}"));
    let mut e = create(&t.path, encrypted);
    let plan = plan_of(writes, syncs, &mut rng);
    fault::arm(&t.path, plan);
    let run = workload_with(&mut e, seed, convert);
    // The process dies here: no close, no flush. Drop must not panic either.
    catch_unwind(AssertUnwindSafe(|| drop(e))).map_err(|_| format!("seed {seed}: drop panicked"))?;
    let dropped = fault::crash(&t.path, splitmix(&mut rng)).unwrap();
    let ctx = format!("seed {seed} enc={encrypted} {plan:?} writes={writes} dropped={dropped}");

    // A converting file may or may not have reached `cipher = 1`.
    let key = (encrypted || convert).then_some(&KEY[..]);
    let mut e = match catch_unwind(AssertUnwindSafe(|| {
        Engine::open(&t.path, key).or_else(|err| if convert { Engine::open(&t.path, None) } else { Err(err) })
    })) {
        Err(_) => return Err(format!("{ctx}: open panicked")),
        Ok(Err(err)) => return Err(format!("{ctx}: open refused: {err}")),
        Ok(Ok(e)) => e,
    };
    let report = e.verify().map_err(|err| format!("{ctx}: verify error: {err}"))?;
    // A torn fallback slot is a Warning (F-070); anything else is a failure.
    if report.findings.iter().any(|f| f.class != Class::Warning) {
        return Err(format!("{ctx}: verify: {report:?}"));
    }
    let got = state(&mut e);
    if got != run.acked && got != run.inflight {
        return Err(format!(
            "{ctx}: state is neither the acked batch ({} keys) nor the in-flight one ({} keys): {} keys",
            run.acked.len(),
            run.inflight.len(),
            got.len()
        ));
    }
    if encrypted || (convert && e.sb.cipher != 0) {
        let n = e.allocate_nonce().map_err(|err| format!("{ctx}: nonce: {err}"))?;
        if n < run.max_nonce {
            return Err(format!("{ctx}: nonce {n} reissued (used up to {})", run.max_nonce));
        }
    }
    e.close(true).map_err(|err| format!("{ctx}: close after recovery: {err}"))?;
    Ok(())
}

fn sweep(name: &str, plan_of: impl Fn(u64, u64, &mut u64) -> Plan + Copy) {
    let failures: Vec<String> = seeds().filter_map(|s| one(name, s, plan_of).err()).collect();
    assert!(failures.is_empty(), "{name}: {} failures:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn power_cut_at_a_random_write() {
    sweep("crash", |w, _, rng| Plan { crash_at_write: Some(splitmix(rng) % w.max(1)), ..Plan::default() });
}

#[test]
fn fsync_eio_then_power_cut() {
    sweep("eio", |_, s, rng| Plan { eio_at_sync: Some(splitmix(rng) % s.max(1)), ..Plan::default() });
}

#[test]
fn enospc_at_a_random_write_then_power_cut() {
    sweep("enospc", |w, _, rng| Plan { enospc_at_write: Some(splitmix(rng) % w.max(1)), ..Plan::default() });
}

#[test]
fn power_cut_during_in_place_encryption() {
    let failures: Vec<String> = seeds()
        .filter_map(|s| {
            one_with("convert", s, true, |w, _, rng| Plan { crash_at_write: Some(splitmix(rng) % w.max(1)), ..Plan::default() })
                .err()
        })
        .collect();
    assert!(failures.is_empty(), "convert: {} failures:\n{}", failures.len(), failures.join("\n"));
}

/// The control (PLAN rule 5): when `fsync` lies, acknowledged batches are
/// lost, and the checks above must say so.
#[test]
fn control_a_lying_fsync_is_caught() {
    let failures = (0..20)
        .filter(|&s| {
            one("control", s, |w, _, rng| Plan { crash_at_write: Some(w - 1 - splitmix(rng) % (w / 4).max(1)), sync_lies: true, ..Plan::default() })
                .is_err()
        })
        .count();
    assert!(failures > 0, "a lying fsync went unnoticed in 20 seeds");
}

/// F-069: `create` publishes slot B only, so until the first close slot A is
/// zeros. A reader that guessed 4096 for the page size could not find slot B
/// of an 8 KiB file, and a crash before the first close lost the database.
#[test]
fn crash_before_the_first_close_reopens() {
    for encrypted in [false, true] {
        let t = TempDb::new("f069");
        let mut e = create(&t.path, encrypted);
        assert_ne!(e.pager.page_size, 4096, "the case needs a non-4 KiB page");
        e.put(T, &Value::NitriteId(1), b"x").unwrap();
        drop(e);
        let mut e = Engine::open(&t.path, encrypted.then_some(&KEY[..])).unwrap();
        assert!(e.verify().unwrap().ok());
    }
}

/// F-275: rows a failed commit already took from the shards are still owed a
/// commit; the next `commit_once` publishes them, not "nothing to do".
#[test]
fn a_commit_after_a_failed_one_publishes_its_rows() {
    let t = TempDb::new("f275");
    let store = cryptand::store::Store::create(&t.path, Profile::Desktop).unwrap();
    let seq = store.put(T, &Value::NitriteId(1), b"x").unwrap();
    fault::arm(&t.path, Plan { eio_at_sync: Some(0), ..Plan::default() });
    assert!(store.commit_once().is_err());
    fault::disarm(&t.path);
    assert!(store.commit_once().unwrap() > 0);
    assert!(store.shared.visible_seq.load(std::sync::atomic::Ordering::SeqCst) >= seq);
}

/// F-304: a full disk refuses the new value of a key. The old one is still the
/// key's value, so it must still be counted live: at 0 its segment is freed unread.
#[test]
fn an_overwrite_that_fails_leaves_the_old_value_counted() {
    // A large value is refused by its own put. Small ones go to the file
    // together (F-307), so a later put, or the commit, is refused instead.
    for (encrypted, at, size) in [false, true].into_iter().flat_map(|x| (0..6).flat_map(move |n| [(x, n, 3000), (x, n, 300_000)])) {
        let t = TempDb::new(&format!("fault-overwrite-{encrypted}-{at}-{size}"));
        let mut e = create(&t.path, encrypted);
        e.put(T, &Value::NitriteId(1), &vec![1; size]).unwrap();
        e.flush().unwrap();
        e.commit(Durability::Sync).unwrap();
        e.close(true).unwrap();
        let mut e = Engine::open(&t.path, encrypted.then_some(&KEY[..])).unwrap(); // the value's segment is sealed now
        // Write `at` fails: a segment's head page, or a value.
        fault::arm(&t.path, Plan { enospc_at_write: Some(at), ..Plan::default() });
        let mut last = 1;
        for v in 2..9 {
            match e.put(T, &Value::NitriteId(1), &vec![v; size]) {
                Ok(_) => last = v,
                Err(_) => break,
            }
        }
        let refused = last < 8 || e.commit(Durability::Sync).is_err();
        assert!(refused, "write {at} never failed");
        fault::disarm(&t.path);
        for i in 10..20 {
            e.put(T, &Value::NitriteId(i), &[3; 3000]).unwrap();
            e.flush().unwrap();
            e.compact().unwrap();
            e.commit(Durability::Sync).unwrap();
        }
        let got = e.get(T, &Value::NitriteId(1)).unwrap().unwrap();
        assert!(got == vec![last; size], "enc={encrypted} at={at} size={size}: {:?} x {}", got.first(), got.len());
        // A commit refused at a tree page may leak that page (01 §9: repairable).
        let r = e.verify().unwrap();
        assert!(r.findings.iter().all(|f| f.class == Class::Warning || (last == 8 && f.class == Class::Leak)), "enc={encrypted} at={at} size={size}: {r:?}");
    }
}

/// F-321: a flush the disk refuses keeps its rows. It had emptied the memtable
/// first, so the next commit succeeded without them.
#[test]
fn a_flush_that_fails_keeps_its_rows() {
    for at in 0..3 {
        let t = TempDb::new(&format!("f321-{at}"));
        let mut e = create(&t.path, false);
        for i in 0..2000 {
            e.put(T, &Value::NitriteId(i), &[i as u8; 40]).unwrap(); // inline: only the memtable has it
        }
        fault::arm(&t.path, Plan { enospc_at_write: Some(at), ..Plan::default() });
        let refused = e.flush().is_err();
        assert!(refused || at > 0, "write {at} never failed");
        fault::disarm(&t.path);
        e.commit(Durability::Sync).unwrap();
        drop(e);
        let mut e = Engine::open(&t.path, None).unwrap();
        for i in 0..2000 {
            assert_eq!(e.get(T, &Value::NitriteId(i)).unwrap().as_deref(), Some(&[i as u8; 40][..]), "at={at}");
        }
        assert!(e.verify().unwrap().ok());
    }
}

/// F-277: a writer waiting on a device that keeps failing is told, and one
/// the store closed under is not told its row is durable.
#[test]
fn wait_durable_reports_a_commit_that_keeps_failing() {
    let t = TempDb::new("f277");
    let mut store = cryptand::store::Store::create(&t.path, Profile::Desktop).unwrap();
    fault::arm(&t.path, Plan { eio_at_sync: Some(0), ..Plan::default() });
    let seq = store.put(T, &Value::NitriteId(1), b"x").unwrap();
    store.spawn_committer(200);
    assert!(store.wait_durable(seq).is_err());
    fault::disarm(&t.path);
    while store.wait_durable(seq).is_err() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(store.get(T, &Value::NitriteId(1)).unwrap().is_some());
    let seq = store.put(T, &Value::NitriteId(2), b"y").unwrap();
    store.shared.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(store.wait_durable(seq + 1000).is_err(), "closed before it was durable");
}

/// F-095: a commit whose superblock write fails must not keep its number.
/// Slots alternate by `commit_id`, so the retry, numbered one too high,
/// overwrote the last durable superblock; and an unpublished nonce floor
/// left allocation running above what a crash would reissue.
#[test]
fn a_failed_publish_keeps_its_commit_id_and_nonce_floor() {
    for encrypted in [false, true] {
        let t = TempDb::new("f095");
        let mut e = create(&t.path, encrypted);
        e.put(T, &Value::NitriteId(1), b"x").unwrap();
        e.commit(Durability::Sync).unwrap();
        let (before, floor) = (e.sb.commit_id, e.sb.next_nonce);
        // The first sync of a commit is the barrier in front of the superblock,
        // after the commit is numbered.
        fault::arm(&t.path, Plan { eio_at_sync: Some(0), ..Plan::default() });
        e.put(T, &Value::NitriteId(2), b"y").unwrap();
        assert!(e.commit(Durability::Sync).is_err());
        fault::disarm(&t.path);
        assert_eq!(e.sb.commit_id, before, "encrypted={encrypted}");
        assert_eq!(e.sb.next_nonce, floor, "encrypted={encrypted}");
        e.commit(Durability::Sync).unwrap();
        assert_eq!(e.sb.commit_id, before + 1, "encrypted={encrypted}");
        if encrypted {
            // A failed floor publish leaves the limit where the durable floor is.
            let durable_floor = e.sb.next_nonce;
            fault::arm(&t.path, Plan { eio_at_sync: Some(0), ..Plan::default() });
            let r = e.ensure_nonces(u64::MAX / 4);
            fault::disarm(&t.path);
            assert!(r.is_err());
            assert_eq!(e.sb.next_nonce, durable_floor);
            assert!(e.pager.crypto.as_ref().unwrap().limit <= durable_floor, "limit above the durable floor");
        }
    }
}

/// F-096: every reopen opens a fresh hot segment; each one was a full 64 MiB
/// extent, so ten reopens of a 40 KB database made a 640 MB file.
#[test]
fn a_fresh_hot_segment_is_not_a_full_extent() {
    let t = TempDb::new("f096");
    drop(create(&t.path, false));
    for i in 0..10 {
        let mut e = Engine::open(&t.path, None).unwrap();
        e.put(T, &Value::NitriteId(i), &[i as u8; 4096]).unwrap();
        e.commit(Durability::Sync).unwrap();
    }
    let len = std::fs::metadata(&t.path).unwrap().len();
    // CFF 2.0 (04 §6.2): the open segment is a full vlog_segment_bytes
    // extent (64 MiB on desktop); each reopen's seal frees the old one's
    // tail, so the file holds at most about two, not one per reopen.
    assert!(len < 3 * (64 << 20), "file is {len} bytes");
}

/// F-223: a commit that fails while writing the catalog's held edits keeps
/// them for the retry. `flush` used to take the edits before writing them, so
/// the retried commit published a catalog without the new collections while
/// this handle still served them from memory: gone at the next open. (A small
/// catalog hid it: any later edit rebuilt the whole tree from memory.)
#[test]
fn f223_a_failed_commit_keeps_the_catalog_edits_for_the_retry() {
    let t = TempDb::new("f223");
    create(&t.path, false).close(true).unwrap();
    let mut db = cryptand::database::Database::open(&t.path, None).unwrap();
    let mut made = 0i64;
    let mut make = |db: &mut cryptand::database::Database, n: i64| {
        for _ in 0..n {
            made += 1;
            let mut c = db.collection(&format!("c{made}")).unwrap();
            c.insert(&mut db.engine, &Value::Doc(vec![("_id".into(), Value::NitriteId(made))])).unwrap();
        }
        made as usize
    };
    make(&mut db, 300);
    db.engine.commit(Durability::Sync).unwrap();
    for at in 0..8u64 {
        let want = make(&mut db, 2);
        fault::arm(&t.path, Plan { enospc_at_write: Some(at), ..Plan::default() });
        let failed = db.engine.commit(Durability::Sync).is_err();
        fault::disarm(&t.path);
        db.engine.commit(Durability::Sync).unwrap();
        db.engine.close(true).unwrap();
        db = cryptand::database::Database::open(&t.path, None).unwrap();
        let have = db.collections().unwrap().len();
        assert_eq!(have, want, "ENOSPC at write {at} (commit failed: {failed})");
    }
}

/// 10 §5 (83b9c5c): a maintain-loop publish writes no superblock. A crash
/// before the next commit reopens to the state before the job, verifies
/// clean, and none of the extents the job freed were reused meanwhile.
#[test]
fn a_pending_publish_lost_in_a_crash_reopens_to_the_state_before_the_job() {
    for encrypted in [false, true] {
        let t = TempDb::new("pending-publish");
        let mut e = create(&t.path, encrypted);
        let mut i = 0i64;
        for _ in 0..e.policy.l0_trigger + 1 {
            for _ in 0..200 {
                e.put(T, &Value::NitriteId(i), format!("v{i}").as_bytes()).unwrap();
                i += 1;
            }
            e.flush().unwrap();
        }
        let before: Vec<u64> = e.all_refs().unwrap().iter().map(|r| r.segment_id).collect();
        let extents: Vec<(u64, u32)> = e.all_refs().unwrap().iter().map(|r| (r.start_page, r.pages)).collect();
        // The durable superblock names `before`; the loop after it runs the
        // L0 job and publishes in memory only.
        e.commit(Durability::Sync).unwrap();
        let after: Vec<u64> = e.all_refs().unwrap().iter().map(|r| r.segment_id).collect();
        assert_ne!(after, before, "encrypted={encrypted}: no job ran after the commit");
        let ps = e.pager.page_size as u64;
        let read = |p: &Path| std::fs::read(p).unwrap();
        let snap = read(&t.path);
        let bytes_of = |f: &[u8], (s, n): (u64, u32)| f[(s * ps) as usize..((s + n as u64) * ps) as usize].to_vec();
        let old: Vec<Vec<u8>> = extents.iter().map(|&x| bytes_of(&snap, x)).collect();
        // More allocation before the crash: a flush must not reuse them.
        for _ in 0..600 {
            e.put(T, &Value::NitriteId(i), format!("w{i}").as_bytes()).unwrap();
            i += 1;
        }
        e.flush().unwrap();
        drop(e); // the crash: no commit, no close
        let file = read(&t.path);
        for (x, o) in extents.iter().zip(&old) {
            assert_eq!(&bytes_of(&file, *x), o, "encrypted={encrypted}: freed extent {x:?} was overwritten");
        }
        let mut e = Engine::open(&t.path, encrypted.then_some(&KEY[..])).unwrap();
        let reopened: Vec<u64> = e.all_refs().unwrap().iter().map(|r| r.segment_id).collect();
        assert_eq!(reopened, before, "encrypted={encrypted}");
        assert!(e.verify().unwrap().ok(), "encrypted={encrypted}");
        assert_eq!(e.get(T, &Value::NitriteId(5)).unwrap().as_deref(), Some(&b"v5"[..]));
    }
}

/// 01 §6 tail truncation (F-261): a file whose newest value-log segment,
/// at the end of the file, is fully dead and collected. The next commits
/// make its extent reclaimable and cut it. Returns the engine and
/// `page_count` before the cut.
fn tail_setup(path: &Path, encrypted: bool) -> (Engine, u64) {
    let mut e = create(path, encrypted);
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut val = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    };
    for i in 0..50i64 {
        e.put(T, &Value::NitriteId(i), &val(4000)).unwrap();
    }
    e.commit(Durability::Sync).unwrap();
    e.collect().unwrap(); // seals the base segment: nothing in it is dead
    for i in 1000..1400i64 {
        e.put(T, &Value::NitriteId(i), &val(20_000)).unwrap();
    }
    e.commit(Durability::Sync).unwrap();
    for i in 1000..1400i64 {
        e.remove(T, &Value::NitriteId(i)).unwrap();
    }
    e.commit(Durability::Os).unwrap();
    e.collect().unwrap();
    let high = e.pager.page_count;
    (e, high)
}

/// After `tail_setup`: commits that cut the tail, then more writes. With
/// `sync_cut` the cut rides a `Sync` commit (the file shortens) and so does
/// every later one; otherwise every commit is `os` (the file keeps its length).
fn tail_post(e: &mut Engine, sync_cut: bool) -> cryptand::error::Result<()> {
    let d = if sync_cut { Durability::Sync } else { Durability::Os };
    e.commit(d)?;
    for i in 3000..3040i64 {
        e.put(T, &Value::NitriteId(i), &vec![5u8; 9000])?;
        if i % 10 == 9 {
            e.commit(d)?;
        }
    }
    Ok(())
}

/// Several `none`/`os` commits make the tail reclaimable before the commit
/// that cuts it.
fn tail_prefix(e: &mut Engine) {
    // 01 §6 (ceff981): what was freed after S waits for a synced superblock.
    e.commit(Durability::Sync).unwrap();
    e.commit(Durability::None).unwrap();
    e.commit(Durability::Os).unwrap();
}

/// 10 §7: `os` survives a process crash, `sync` power loss. `sync_cut` sweeps
/// a power cut (un-synced writes undone, some replayed torn, superblock
/// slots included) over the `Sync` commits; otherwise the process dies at
/// each write of the `os` commits and every write before it stays.
fn tail_sweep(encrypted: bool, sync_cut: bool) {
    let t = TempDb::new("tail-cut");
    let (mut e, high) = tail_setup(&t.path, encrypted);
    let ps = e.pager.page_size as u64;
    tail_prefix(&mut e);
    e.commit(if sync_cut { Durability::Sync } else { Durability::Os }).unwrap();
    let len = std::fs::metadata(&t.path).unwrap().len();
    assert!(e.pager.page_count < high, "enc={encrypted} sync_cut={sync_cut}: no tail was cut");
    if sync_cut {
        let floor = e.pager.slot_pages.iter().copied().max().unwrap().max(e.pager.page_count);
        assert_eq!(len, floor * ps, "a durable cut shortens the file to the larger slot's page_count");
    } else {
        assert!(len >= high * ps, "a cut no durable superblock names must not shorten the file");
    }
    drop(e);
    let t = TempDb::new("tail-dry");
    let (mut e, _) = tail_setup(&t.path, encrypted);
    tail_prefix(&mut e);
    fault::arm(&t.path, Plan::default());
    tail_post(&mut e, sync_cut).unwrap();
    let (writes, _) = fault::counts(&t.path);
    fault::disarm(&t.path);
    drop(e);
    let mut rng = 0x5EED_u64 + sync_cut as u64 * 7 + encrypted as u64;
    for k in (0..writes).step_by((writes / 40).max(1) as usize) {
        let t = TempDb::new("tail-crash");
        let (mut e, _) = tail_setup(&t.path, encrypted);
        tail_prefix(&mut e);
        fault::arm(&t.path, Plan { crash_at_write: Some(k), ..Plan::default() });
        let _ = catch_unwind(AssertUnwindSafe(|| tail_post(&mut e, sync_cut)));
        let _ = catch_unwind(AssertUnwindSafe(|| drop(e)));
        if sync_cut {
            fault::crash(&t.path, splitmix(&mut rng)).unwrap();
        }
        fault::disarm(&t.path);
        let ctx = format!("enc={encrypted} sync_cut={sync_cut} crash at write {k}/{writes}");
        let mut e = Engine::open(&t.path, encrypted.then_some(&KEY[..])).unwrap_or_else(|err| panic!("{ctx}: open: {err}"));
        let bad = |e: &mut Engine| e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect::<Vec<_>>();
        assert!(bad(&mut e).is_empty(), "{ctx}: {:?}", bad(&mut e));
        for i in 0..50i64 {
            assert_eq!(e.get(T, &Value::NitriteId(i)).unwrap().map(|v| v.len()), Some(4000), "{ctx}");
        }
        for i in 5000..5100i64 {
            e.put(T, &Value::NitriteId(i), &vec![3u8; 9000]).unwrap();
        }
        e.commit(Durability::Sync).unwrap();
        assert!(bad(&mut e).is_empty(), "{ctx} after writing: {:?}", bad(&mut e));
    }
}
#[test]
fn a_tail_cut_by_os_commits_survives_a_process_crash_at_any_write() {
    tail_sweep(false, false);
    tail_sweep(true, false);
}

#[test]
fn a_durable_tail_cut_survives_power_loss_at_any_write() {
    tail_sweep(false, true);
    tail_sweep(true, true);
}

/// 01 §6 (f0c4f7d): the file is never cut below either slot's page_count.
/// A synced commit cuts the tail; its own slot is then damaged, so open
/// falls back to the other slot, whose free tree still names the cut pages.
#[test]
fn a_cut_never_goes_below_the_older_slot() {
    for encrypted in [false, true] {
        let t = TempDb::new("tail-older-slot");
        let (mut e, high) = tail_setup(&t.path, encrypted);
        // Synced commits until one cuts: its predecessor still names `high`.
        for _ in 0..4 {
            if e.pager.page_count < high {
                break;
            }
            e.commit(Durability::Sync).unwrap();
        }
        let cut = e.pager.page_count;
        assert!(cut < high, "enc={encrypted}: no tail was cut");
        let ps = e.pager.page_size as u64;
        let slot = e.pager.last_slot as u64 * ps;
        drop(e);
        let mut f = std::fs::OpenOptions::new().write(true).open(&t.path).unwrap();
        use std::io::{Seek, SeekFrom, Write};
        f.seek(SeekFrom::Start(slot + 64)).unwrap();
        f.write_all(&[0xA5; 256]).unwrap();
        drop(f);
        let mut e = Engine::open(&t.path, encrypted.then_some(&KEY[..])).unwrap();
        assert_eq!(e.pager.page_count, high, "enc={encrypted}: open did not fall back to the older slot");
        let bad: Vec<_> = e.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
        assert!(bad.is_empty(), "enc={encrypted}: {bad:?}");
    }
}
