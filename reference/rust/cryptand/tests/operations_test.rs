//! `10-transactions.md` §3 and §6, and the whole operational surface of
//! `13-operations.md`: checkpoints, backup, repair, metrics, the change feed
//! and multi-process readers.

use std::path::Path;

mod support;
use support::*;

use cryptand::backup::{restore, Backup, BackupMode};
use cryptand::changefeed::ChangeFeed;
use cryptand::checkpoint::Checkpoints;
use cryptand::container::{Durability, Profile};
use cryptand::engine::Engine;
use cryptand::metrics::{Metric, Metrics};
use cryptand::multiproc::Sidecar;
use cryptand::repair::EngineRepair;
use cryptand::spaceapi::{SpaceApi, Step};
use cryptand::txn::{bounds_of, Backpressure, Bound, Isolation, Transaction, MAX_DELAY_MS};
use cryptand::value::Value;
use cryptand::verify::{Class, EngineVerify};

const T: u32 = 16;

#[test]
fn a_snapshot_transaction_commits_and_a_conflicting_one_aborts() {
    let (_t, mut e) = engine("txn", Profile::Desktop);
    e.put(T, &Value::NitriteId(1), b"base").unwrap();
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();

    let mut a = Transaction::begin(&mut e, Isolation::Snapshot).unwrap();
    a.put(T, Value::NitriteId(1), b"from-a".to_vec()).unwrap();
    e.put(T, &Value::NitriteId(1), b"interloper").unwrap();
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    let err = a.commit(&mut e, Durability::Sync).unwrap_err();
    assert!(matches!(err, cryptand::Error::Conflict(_)), "{err}");
    assert_eq!(e.get(T, &Value::NitriteId(1)).unwrap().as_deref(), Some(&b"interloper"[..]));
}

#[test]
fn rollback_is_free_and_leaves_no_trace() {
    // §3 — "Nothing durable is written before sequencing, so rollback is free
    // and leaves no trace — unlike the undo-log approach all three SDKs use
    // today, which writes and then reverses."
    let (_t, mut e) = engine("rollback", Profile::Desktop);
    let before = e.pager.page_writes;
    let mut tx = Transaction::begin(&mut e, Isolation::Snapshot).unwrap();
    for i in 0..100i64 {
        tx.put(T, Value::NitriteId(i), b"x".to_vec()).unwrap();
    }
    tx.rollback(&mut e);
    assert_eq!(e.pager.page_writes, before, "a rolled-back transaction wrote pages");
    assert!(e.get(T, &Value::NitriteId(0)).unwrap().is_none());
}

#[test]
fn savepoints_discard_buffered_entries_after_a_mark() {
    let (_t, mut e) = engine("savepoint", Profile::Desktop);
    let mut tx = Transaction::begin(&mut e, Isolation::Snapshot).unwrap();
    tx.put(T, Value::NitriteId(1), b"keep".to_vec()).unwrap();
    let mark = tx.savepoint();
    tx.put(T, Value::NitriteId(2), b"drop".to_vec()).unwrap();
    tx.rollback_to(mark);
    tx.commit(&mut e, Durability::Sync).unwrap();
    assert!(e.get(T, &Value::NitriteId(1)).unwrap().is_some());
    assert!(e.get(T, &Value::NitriteId(2)).unwrap().is_none());
}

#[test]
fn a_read_only_transaction_cannot_write_and_never_conflicts() {
    let (_t, mut e) = engine("readonly", Profile::Desktop);
    e.put(T, &Value::NitriteId(1), b"v").unwrap();
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    let mut tx = Transaction::begin(&mut e, Isolation::ReadOnly).unwrap();
    assert!(tx.put(T, Value::NitriteId(2), b"x".to_vec()).is_err());
    e.put(T, &Value::NitriteId(1), b"changed").unwrap();
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    assert!(tx.commit(&mut e, Durability::Sync).is_ok(), "a read-only txn never conflicts");
}

#[test]
fn the_backpressure_curve_is_quadratic_and_has_no_cliff() {
    let at = |cur: f64| {
        Backpressure::compute(&[Bound { name: "l0_segments", current: cur, soft: 4.0, hard: 16.0 }])
            .delay_ms
    };
    assert_eq!(at(4.0), 0.0, "at the soft bound the delay is zero");
    assert!((at(16.0) - MAX_DELAY_MS).abs() < 1e-9, "at the hard bound it is max_delay_ms");
    // Quadratic: halfway is a quarter, not a half.
    assert!((at(10.0) - MAX_DELAY_MS * 0.25).abs() < 1e-9);
    let mut prev = 0.0;
    for i in 0..=12 {
        let d = at(4.0 + i as f64);
        assert!(d >= prev, "the curve must be monotone: no cliff before the hard threshold");
        prev = d;
    }
    let bp =
        Backpressure::compute(&[Bound { name: "space_budget", current: 40.0, soft: 20.0, hard: 40.0 }]);
    assert_eq!(bp.cause, Some("space_budget"), "the bound that caused it MUST be exposed");
}

#[test]
fn every_bound_of_section_6_is_reported() {
    let (_t, mut e) = engine("bounds", Profile::Desktop);
    let names: Vec<&str> = bounds_of(&mut e).unwrap().iter().map(|b| b.name).collect();
    for want in ["l0_segments", "tier_segments", "memtable_bytes", "file_space"] {
        assert!(names.contains(&want), "bound {want} is not reported");
    }
}

#[test]
fn a_checkpoint_restores_roots_and_never_rolls_a_counter_back() {
    let (_t, mut e) = engine("checkpoint", Profile::Desktop);
    for i in 0..100i64 {
        e.put(T, &Value::NitriteId(i), b"before").unwrap();
    }
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    e.create_checkpoint("v1", None).unwrap();
    let before = (e.next_seq, e.sb.next_segment_id, e.sb.next_vlog_segment_id, e.sb.next_nonce);

    for i in 100..200i64 {
        e.put(T, &Value::NitriteId(i), b"after").unwrap();
    }
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    assert!(e.get(T, &Value::NitriteId(150)).unwrap().is_some());

    e.restore_checkpoint("v1").unwrap();
    assert!(e.get(T, &Value::NitriteId(150)).unwrap().is_none(), "restore did not roll roots back");
    assert!(e.get(T, &Value::NitriteId(50)).unwrap().is_some());
    let after = (e.next_seq, e.sb.next_segment_id, e.sb.next_vlog_segment_id, e.sb.next_nonce);
    assert!(after.0 >= before.0 && after.1 >= before.1 && after.2 >= before.2);
    assert!(after.3 >= before.3, "next_nonce was rolled back");
    // A restore keeps the *current* `checkpoint_root`, so it does not delete
    // the other checkpoints.
    assert!(e.checkpoint("v1").unwrap().is_some());
}

#[test]
fn an_expired_checkpoint_is_dropped_automatically() {
    let (_t, mut e) = engine("expiry", Profile::Desktop);
    e.create_checkpoint("soon", Some(1000)).unwrap();
    e.create_checkpoint("later", Some(9999)).unwrap();
    assert_eq!(e.drop_expired_checkpoints(2000).unwrap(), vec!["soon".to_string()]);
    assert!(e.checkpoint("later").unwrap().is_some());
    // F-296: a commit past `expires` drops it unasked and releases its pin.
    e.now_ms = Some(9998);
    e.put(T, &Value::NitriteId(1), b"x").unwrap();
    e.commit(Durability::Sync).unwrap();
    assert!(e.checkpoint("later").unwrap().is_some());
    let pinned = e.min_retained_commit();
    e.now_ms = Some(9999);
    e.commit(Durability::Sync).unwrap();
    assert!(e.checkpoint("later").unwrap().is_none());
    assert!(e.min_retained_commit() > pinned);
}

#[test]
fn an_incremental_backup_copies_only_what_changed() {
    let (_t, mut e) = engine("incr", Profile::Desktop);
    // Three L0 segments, under `l0_trigger`: at it, the commit's credit compacts them (10 §6.2).
    for i in 0..300i64 {
        e.put(T, &Value::NitriteId(i), b"v").unwrap();
        if e.memtable_len() >= 100 {
            e.flush().unwrap();
        }
    }
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();

    let dest = TempDb::new("incr-dest");
    let full = e.backup_incremental(&dest.path).unwrap();
    assert!(full.segments_copied > 1);
    // A re-backup with nothing changed copies **zero** segments.
    assert_eq!(e.backup_incremental(&dest.path).unwrap().segments_copied, 0);

    for i in 0..20i64 {
        e.put(T, &Value::NitriteId(i), b"touched").unwrap();
    }
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    let delta = e.backup_incremental(&dest.path).unwrap();
    assert!(delta.segments_copied >= 1);
    assert!(delta.segments_copied < full.segments_copied, "the delta was not smaller");
}

#[test]
fn a_restore_verifies_before_reporting_success() {
    let t = TempDb::new("restore-source");
    {
        let mut e = Engine::create(&t.path, Profile::Desktop).unwrap();
        for i in 0..100i64 {
            e.put(T, &Value::NitriteId(i), b"v").unwrap();
        }
        e.close(true).unwrap();
    }
    let src = TempDb::new("restore-copy");
    let dst = TempDb::new("restore-dst");
    let mut e = Engine::open(&t.path, None).unwrap();
    e.backup(&src.path, BackupMode::Plain).unwrap();
    let r = restore(&src.path, &dst.path, None).unwrap();
    assert!(r.of(Class::Corruption).is_empty(), "{:?}", r.findings);
    let mut restored = Engine::open(&dst.path, None).unwrap();
    assert!(restored.get(T, &Value::NitriteId(7)).unwrap().is_some());
}

#[test]
fn a_lost_manifest_is_rebuilt_from_the_segment_headers() {
    // §3 — "every field the manifest holds is duplicated in the segment header
    // for exactly this reason", and `group` is there for no other reason.
    let (_t, mut e) = engine("repair", Profile::Desktop);
    for i in 0..600i64 {
        e.put(T, &Value::NitriteId(i), b"v").unwrap();
        if e.memtable_len() >= 100 {
            e.flush().unwrap();
            e.maintain().unwrap();
        }
    }
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    let mut before: Vec<(u64, u8, u8)> =
        e.all_refs().unwrap().iter().map(|r| (r.segment_id, r.level, r.group)).collect();
    before.sort_unstable();
    assert!(!before.is_empty());

    e.manifest.tree.root = 0;
    assert!(e.all_refs().unwrap().is_empty());
    let rep = e.rebuild_manifest().unwrap();
    assert_eq!(rep.segments_recovered as usize, before.len());
    let mut after: Vec<(u64, u8, u8)> =
        e.all_refs().unwrap().iter().map(|r| (r.segment_id, r.level, r.group)).collect();
    after.sort_unstable();
    assert_eq!(after, before, "level and group must survive the rebuild");
    for i in 0..600i64 {
        assert!(e.get(T, &Value::NitriteId(i)).unwrap().is_some(), "id {i} lost by the repair");
    }
}

#[test]
fn a_lost_value_log_stats_entry_is_rebuilt_by_scanning_the_records() {
    let (_t, mut e) = engine("repair-vlog", Profile::Desktop);
    // Sized off `inline_max` rather than off a literal: the cut-off moved to a
    // quarter page (`12-profiles.md` §2.5) and a 700-byte value that used to
    // separate now stays inline, so this stopped exercising the value log at
    // all rather than failing.
    let big = vec![1u8; e.sb.inline_max as usize + 512];
    for i in 0..50i64 {
        e.put(T, &Value::NitriteId(i), &big).unwrap();
    }
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    let want: Vec<(u64, u64)> = e.vlog_stats.iter().map(|(id, s)| (*id, s.bytes)).collect();
    assert!(!want.is_empty());
    e.vlog_stats.clear();
    let rep = e.rebuild_vlog_stats().unwrap();
    assert_eq!(rep.vlog_entries_rebuilt as usize, want.len());
    for (id, bytes) in want {
        assert_eq!(e.vlog_stats[&id].bytes, bytes, "watermark for value-log segment {id}");
        // §4.3 of `14-security.md` forbids appending to a segment this session
        // did not open, and a repair is by definition a new session.
        assert!(e.vlog_stats[&id].sealed);
    }
    for i in 0..50i64 {
        assert_eq!(e.get(T, &Value::NitriteId(i)).unwrap().unwrap(), big);
    }
}

/// F-048: a collected value-log segment's head page outlives it in its freed
/// extent. Rebuilding tree 7 from it gave the free list and tree 7 one extent.
#[test]
fn rebuilding_value_log_stats_skips_a_collected_segments_leftover_head() {
    let (t, mut e) = engine("repair-collected", Profile::Desktop);
    let n = e.sb.inline_max as usize + 512;
    // Half the keys per round, so every cold run stays partly live and
    // `collect` (which takes only runs with live bytes) has something to merge.
    let mut want = vec![0u8; 50];
    for round in 0..4u8 {
        for i in (0..50i64).filter(|i| round == 0 || (i + round as i64) % 2 == 0) {
            e.put(T, &Value::NitriteId(i), &vec![round; n]).unwrap();
            want[i as usize] = round;
        }
        e.flush().unwrap();
        e.commit(Durability::Sync).unwrap();
        e.compact().unwrap();
    }
    e.collect().unwrap();
    e.commit(Durability::Sync).unwrap();
    assert!(e.vlog_stats.values().any(|s| s.retired()), "nothing was collected; the test needs it");
    e.close(true).unwrap();
    let mut e = Engine::open(&t.path, None).unwrap();
    e.rebuild_vlog_stats().unwrap();
    let free: std::collections::HashSet<u64> =
        e.pager.free_list().into_iter().flat_map(|x| x.start_page..x.start_page + x.pages as u64).collect();
    for (id, s) in &e.vlog_stats {
        assert!(!free.contains(&s.start_page), "value-log segment {id} rebuilt over a free extent");
    }
    let v = e.verify().unwrap();
    assert!(v.of(Class::Corruption).is_empty(), "{:?}", v.of(Class::Corruption));
    for i in 0..50i64 {
        assert_eq!(e.get(T, &Value::NitriteId(i)).unwrap().unwrap(), vec![want[i as usize]; n]);
    }
}

#[test]
fn every_maintenance_operation_is_incremental_and_resumable() {
    let (_t, mut e) = engine("spaceapi", Profile::Mobile);
    for i in 0..1500i64 {
        e.put(T, &Value::NitriteId(i), b"v").unwrap();
        if e.memtable_len() >= 100 {
            e.flush().unwrap();
        }
    }
    e.flush().unwrap();
    let mut steps = 0;
    while e.compact_step().unwrap() == Step::More && steps < 2000 {
        steps += 1;
    }
    assert!(steps > 0, "compaction finished in zero bounded steps");
    assert_eq!(e.collect_pass().unwrap(), Step::Done);
    let freed = e.shrink().unwrap();
    println!("compaction took {steps} bounded steps; shrink released {freed} pages");
    let v = e.verify().unwrap();
    assert!(v.of(Class::Corruption).is_empty(), "{:?}", v.of(Class::Corruption));
}

#[test]
fn a_metric_that_cannot_be_computed_is_reported_unavailable_by_name() {
    // §6 — "A fabricated answer defeats this section more thoroughly than a
    // missing one, because a caller cannot tell the two apart."
    let (_t, mut e) = engine("metrics", Profile::Desktop);
    let m = e.metrics().unwrap();
    assert!(matches!(m["value_reads_per_scanned_row"], Metric::Unavailable(_)));
    assert!(matches!(m["filter_false_positive_rate"], Metric::Unavailable(_)));

    for i in 0..200i64 {
        e.put(T, &Value::NitriteId(i), &vec![7u8; 700]).unwrap();
    }
    e.flush().unwrap();
    e.scan_tree(T, None, None, None, true).unwrap();
    for i in 0..200i64 {
        e.get(T, &Value::NitriteId(i)).unwrap();
    }
    let m = e.metrics().unwrap();
    for name in [
        "bytes_written_logical",
        "bytes_written_device",
        "write_amp_value",
        "write_amp_key_index",
        "write_amp_gc",
        "backpressure_delay_ms",
        "stall_events",
        "live_bytes",
        "allocated_bytes",
        "vlog_live_bytes",
        "vlog_allocated_bytes",
        "vlog_live_runs",
        "pinned_by_snapshots",
        "pinned_by_checkpoints",
        "unencrypted_pages",
        "nonces_allocated",
        "nonce_floor",
        "page_cache_hit_rate",
        "segments_probed_per_lookup_p50",
        "segments_probed_per_lookup_p99",
        "filter_false_positive_rate",
        "value_reads_per_scanned_row",
        "oldest_snapshot_age_ms",
        "compaction_backlog_bytes",
        "unavailable_ranges",
    ] {
        assert!(m.contains_key(name), "required metric {name} is missing");
    }
    assert!(!matches!(m["value_reads_per_scanned_row"], Metric::Unavailable(_)));
    assert_eq!(m["unavailable_ranges"], Metric::Count(0), "0 is the normal state");
}

#[test]
fn the_change_feed_is_exactly_consistent_with_the_data() {
    let (_t, mut e) = engine("feed", Profile::Desktop);
    e.enable_change_feed(T);
    for i in 0..20i64 {
        e.put(T, &Value::NitriteId(i), b"v").unwrap();
    }
    e.remove(T, &Value::NitriteId(3)).unwrap();
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    let changes = e.read_changes(T, 0).unwrap();
    assert_eq!(changes.len(), 21);
    assert_eq!(changes.last().unwrap().op, "delete");
    for w in changes.windows(2) {
        assert!(w[0].seq < w[1].seq, "the feed is a sequential range scan");
    }
    let cut = changes[10].seq;
    assert_eq!(e.trim_change_feed(T, cut).unwrap(), 10);
    assert_eq!(e.read_changes(T, 0).unwrap().len(), 11);
}

#[test]
fn a_stale_slot_is_a_free_slot_to_a_claimer() {
    // §8's rule 1, and the reason it is normative rather than an optimization:
    // when the writing process dies -- or was never there, as for two
    // `dbinspect` sessions against a file no application has open -- nothing
    // reclaims stale slots. They accumulate, and after `slot_count` reader
    // opens every subsequent reader falls to volatile mode, for a reason it
    // cannot see, against a database where volatile mode is not even necessary.
    let t = TempDb::new("sidecar");
    let side = Sidecar::open_writer(&t.path, 2000).unwrap();
    for c in 0..side.slot_count() as u64 {
        assert!(side.claim(c, 1_000_000).unwrap().is_some());
    }
    // Every slot held by a live reader (the engine reports SidecarFull).
    assert!(side.claim(99, 1_000_000).unwrap().is_none());
    // Time passes; the heartbeats go stale, so a *claimer* recycles one —
    // which is rule 1's clause, and the fix for the accumulation above.
    let later = 1_000_000 + 10 * 2000;
    assert!(side.claim(100, later).unwrap().is_some());
}

#[test]
fn a_dead_writer_is_visible_to_a_reader() {
    // §8 rule 5 — a reader MUST treat a `writer_pid` of 0, or a writer
    // heartbeat older than `3 x reader_heartbeat_ms`, as **no live writer**:
    // nothing will reclaim extents, so its own pin protects nothing.
    let t = TempDb::new("nowriter");
    let side = Sidecar::open_writer(&t.path, 2000).unwrap();
    let now = cryptand::multiproc::now_ms();
    assert!(side.writer_alive(now).unwrap(), "create publishes the writer's own identity");
    assert!(!side.writer_alive(now + 10_000).unwrap(), "a stale heartbeat is no live writer");
    side.refresh_writer(now + 10_000).unwrap();
    assert!(side.writer_alive(now + 10_000).unwrap());
}

#[test]
fn a_reader_slot_pins_min_retained_commit() {
    // §8 rule 2 — the writer computes `min_retained_commit` as the minimum over
    // its own snapshots **and** every live slot; a stale slot does not pin.
    let t = TempDb::new("pin");
    let side = Sidecar::open_writer(&t.path, 2000).unwrap();
    let now = 5_000_000u64;
    let slot = side.claim(42, now).unwrap().unwrap();
    assert_eq!(side.reclaim_and_min_pinned(now).unwrap(), Some(42));
    side.release(&slot).unwrap();
    assert_eq!(side.reclaim_and_min_pinned(now).unwrap(), None);
    side.claim(42, now).unwrap().unwrap();
    let stale = now + 10 * 2000;
    assert_eq!(side.reclaim_and_min_pinned(stale).unwrap(), None, "a stale slot does not pin");
    assert!(side.slots().unwrap().iter().all(|s| s.is_free()), "and is reclaimed");
}

// ---------------------------------------------------------------------------
// `01-container.md` §10 — one writing process per database.
// ---------------------------------------------------------------------------

#[test]
fn a_second_writer_is_refused_by_name_and_never_falls_back() {
    // "a second process opening for writing MUST fail with a clear 'locked by
    // another process' error and MUST NOT fall back to opening anyway."
    // `flock` binds to the open file description, so a second descriptor here
    // is refused exactly as another process's would be.
    let t = TempDb::new("writerlock");
    let mut a = Engine::create(&t.path, Profile::Desktop).unwrap();
    a.put(16, &Value::NitriteId(1), b"v").unwrap();
    a.commit(Durability::Sync).unwrap();

    match Engine::open(&t.path, None) {
        Err(cryptand::Error::Locked(m)) => assert!(m.contains("another process"), "{m}"),
        Err(other) => panic!("the second writer must be refused as locked, got {other}"),
        Ok(_) => panic!("a second writer opened anyway, which §10 forbids"),
    }

    // The lock is held for the writing lifetime and no longer.
    a.close(true).unwrap();
    let mut b = Engine::open(&t.path, None).unwrap();
    assert_eq!(b.get(16, &Value::NitriteId(1)).unwrap().unwrap(), b"v");
}

/// `13-operations.md` §6's anti-fabrication rule, which is the half of that
/// section a name-presence check cannot see:
///
/// > "A metric an implementation cannot compute MUST be reported as
/// > unavailable, by name, and MUST NOT be given a plausible-looking value. A
/// > fabricated answer defeats this section more thoroughly than a missing one,
/// > because a caller cannot tell the two apart: `page_cache_hit_rate: 1.0`
/// > from an engine with no page-cache accounting reads exactly like a perfect
/// > cache."
///
/// The test above checks every required metric is **present**. It passed while
/// `stall_events` and `stall_total_ms` were `Count(0)` against a counter
/// **nothing anywhere increments** — and zero stalls is the most
/// plausible-looking value there is. `StoreEvent::Backpressure` is declared and
/// never constructed; the delay `Backpressure::compute` derives is reported and
/// never applied. Java increments a real counter in its committer and Dart
/// reports `stallViolations.length`; this implementation had neither.
///
/// So this pins the honest state: these are `Unavailable`, by name. It fails
/// both ways — if someone implements the stall path without updating it, and,
/// more importantly, if someone "fixes" the metric by handing it a zero.
#[test]
fn a_metric_this_engine_cannot_compute_is_unavailable_and_not_a_plausible_zero() {
    let (_t, mut e) = engine("metrics_honesty", Profile::Desktop);
    let m = e.metrics().unwrap();
    for name in ["stall_events", "stall_total_ms"] {
        match m.get(name) {
            Some(cryptand::metrics::Metric::Unavailable(why)) => {
                assert!(!why.is_empty(), "{name} is unavailable without saying why");
            }
            Some(other) => panic!(
                "§6: {name} is reported as {other} by an engine that never enters a stall. \
                 A metric it cannot compute MUST be reported as unavailable, by name."
            ),
            None => panic!("{name} is required by §6 and is absent"),
        }
    }
    // And the control: a metric this engine *can* compute must not have been
    // swept into `Unavailable` to make the assertion above easy.
    assert!(
        matches!(m.get("bytes_written_logical"), Some(cryptand::metrics::Metric::Count(_))),
        "bytes_written_logical is computable and must be reported as a count"
    );
}

#[test]
fn f280_a_restore_drops_the_memtable_and_the_running_jobs() {
    // 13 §1: everything written after the checkpoint becomes unreachable. The
    // memtable and a running compaction both hold such rows.
    let (_t, mut e) = engine("f280", Profile::Desktop);
    e.profile.segment_target_bytes = 64 << 10;
    e.sb.segment_target_bytes = 64 << 10;
    e.profile.compaction_step_bytes = 8 << 10;
    e.profile.memtable_bytes = 128 << 10;
    for i in 0..1000i64 {
        e.put(T, &Value::NitriteId(i), b"before").unwrap();
    }
    e.create_checkpoint("v1", None).unwrap();
    let mut i = 0i64;
    while !e.unpublished_outputs() {
        assert!(i < 200_000, "no commit landed inside a job");
        e.put(T, &Value::NitriteId(i), &[7u8; 60]).unwrap();
        i += 1;
        if i % 100 == 0 {
            e.commit(Durability::Os).unwrap();
        }
    }
    e.put(T, &Value::NitriteId(1), b"unflushed").unwrap();
    e.restore_checkpoint("v1").unwrap();
    let check = |e: &mut Engine| {
        let rows = e.scan_tree(T, None, None, None, true).unwrap();
        assert_eq!(rows.len(), 1000);
        assert_eq!(e.get(T, &Value::NitriteId(1)).unwrap().as_deref(), Some(&b"before"[..]));
    };
    check(&mut e);
    e.put(T, &Value::NitriteId(2), b"before").unwrap(); // visible_seq passes the abandoned rows
    e.commit(Durability::Sync).unwrap();
    check(&mut e);
    e.compact().unwrap();
    check(&mut e);
    assert!(e.verify().unwrap().of(Class::Corruption).is_empty());
}

#[test]
fn f281_restored_pages_are_not_reused_and_abandoned_ones_are_reclaimed() {
    // Pages freed after the checkpoint are live again after a restore, so they
    // must leave the free list; pages written after it are nobody's.
    f281(None);
    f281(Some([7; 32])); // the checkpoint's root nonces are bound too
}

fn f281(key: Option<[u8; 32]>) {
    let (t, mut e) = match &key {
        None => engine("f281", Profile::Mobile),
        Some(k) => {
            let t = TempDb::new("f281enc");
            let e = Engine::create_encrypted(&t.path, Profile::Mobile, k, 0, 0, 0, 0).unwrap();
            (t, e)
        }
    };
    let val = |i: i64, r: u8| vec![r ^ i as u8; if i % 3 == 0 { 900 } else { 40 }];
    for i in 0..2000i64 {
        e.put(T, &Value::NitriteId(i), &val(i, 1)).unwrap();
    }
    e.commit(Durability::Sync).unwrap();
    e.create_checkpoint("v1", None).unwrap();
    e.commit(Durability::Sync).unwrap();
    let churn = |e: &mut Engine, base: i64| {
        for r in 2..5u8 {
            for i in 0..2000i64 {
                e.put(T, &Value::NitriteId(base + i), &val(i, r)).unwrap();
                if i % 200 == 0 {
                    e.commit(Durability::Sync).unwrap();
                }
            }
        }
        e.compact().unwrap();
        e.commit(Durability::Sync).unwrap();
    };
    let check = |e: &mut Engine, when: &str| {
        for i in 0..2000i64 {
            assert_eq!(e.get(T, &Value::NitriteId(i)).unwrap(), Some(val(i, 1)), "row {i} {when}");
        }
        let r = e.verify().unwrap();
        assert!(r.of(Class::Corruption).is_empty(), "{when}: {:?}", r.of(Class::Corruption).first());
        let leaks = r.of(Class::Leak).len();
        assert_eq!(leaks, 0, "{when}: leaked pages");
    };
    churn(&mut e, 0);
    e.create_checkpoint("v2", None).unwrap(); // the later state must survive the restore
    e.restore_checkpoint("v1").unwrap();
    check(&mut e, "after the restore");
    e.drop_checkpoint("v1").unwrap();
    e.commit(Durability::Sync).unwrap();
    churn(&mut e, 10_000);
    check(&mut e, "after the space was reused");
    e.restore_checkpoint("v2").unwrap();
    for i in 0..2000i64 {
        assert_eq!(e.get(T, &Value::NitriteId(i)).unwrap(), Some(val(i, 4)), "row {i} of the later checkpoint");
    }
    assert!(e.verify().unwrap().findings.iter().all(|f| f.class == Class::Warning));
    e.close(true).unwrap();
    drop(e);
    let mut e = Engine::open(&t.path, key.as_ref().map(|k| &k[..])).unwrap();
    assert_eq!(e.get(T, &Value::NitriteId(7)).unwrap(), Some(val(7, 4)));
    assert!(e.verify().unwrap().findings.iter().all(|f| f.class == Class::Warning));
}

#[test]
fn f287_a_checkpoint_holds_rows_not_yet_committed() {
    for flushed in [false, true] {
        let (_t, mut e) = engine("f287", Profile::Mobile);
        e.put(T, &Value::NitriteId(1), &[1; 900]).unwrap();
        if flushed {
            e.flush().unwrap(); // tree 7's entry waits for the commit
        }
        e.create_checkpoint("c", None).unwrap();
        e.put(T, &Value::NitriteId(1), &[2; 900]).unwrap();
        e.commit(Durability::Sync).unwrap();
        e.restore_checkpoint("c").unwrap();
        assert_eq!(e.get(T, &Value::NitriteId(1)).unwrap().as_deref(), Some(&[1; 900][..]), "flushed {flushed}");
        assert!(e.verify().unwrap().findings.iter().all(|f| f.class == Class::Warning));
    }
}

#[test]
fn f283_a_damaged_segment_does_not_stop_commits_outside_it() {
    // 13 §4: every key outside the damaged range keeps being served.
    let (t, mut e) = engine("f283", Profile::Mobile);
    for i in 0..2000i64 {
        e.put(T, &Value::NitriteId(i), &[1; 40]).unwrap();
    }
    e.flush().unwrap();
    e.commit(Durability::Sync).unwrap();
    let r = e.refs_at(0).unwrap().remove(0);
    let ps = e.sb.page_size() as u64;
    e.close(true).unwrap();
    drop(e);
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(&t.path).unwrap();
    f.seek(SeekFrom::Start((r.start_page + 2) * ps + 1000)).unwrap();
    f.write_all(&[0xff; 64]).unwrap();
    drop(f);
    let mut e = Engine::open(&t.path, None).unwrap();
    let mut failed = Vec::new();
    for c in 0..40i64 {
        for i in 0..200i64 {
            e.put(T, &Value::NitriteId(10_000 + c * 200 + i), &[2; 40]).unwrap();
        }
        if let Err(x) = e.flush().and_then(|()| e.commit(Durability::Sync).map(drop)) {
            failed.push(format!("{c}: {x}"));
        }
    }
    assert!(failed.is_empty(), "{} commits failed: {:?}", failed.len(), failed.first());
    for i in 0..8000i64 {
        assert!(e.get(T, &Value::NitriteId(10_000 + i)).unwrap().is_some(), "row {i}");
    }
    let bad = (0..2000i64).filter(|&i| e.get(T, &Value::NitriteId(i)).is_err()).count();
    assert!(bad > 0, "damage was never reported");
    assert!((0..2000i64).all(|i| !matches!(e.get(T, &Value::NitriteId(i)), Ok(None))), "a damaged row read as absent");
}

#[test]
fn f289_an_empty_value_at_a_page_end_reads() {
    // Its range starts at the next page, which the lookup never loaded.
    let (t, mut e) = engine("f289", Profile::Desktop);
    for i in 0..3000i64 {
        e.put(T, &Value::NitriteId(i), b"").unwrap();
    }
    e.close(true).unwrap();
    drop(e);
    let mut e = Engine::open(&t.path, None).unwrap();
    let r = e.all_refs().unwrap().remove(0);
    let ps = e.sb.page_size() as usize;
    let seg = e.segment(&r).unwrap();
    for p in 1..=seg.page_count() as usize {
        assert_eq!(seg.bytes(p * ps..p * ps), b"");
    }
}

#[test]
fn f285_a_dead_pointer_to_a_collected_segment_does_not_refuse_an_unsynced_superblock() {
    // 01 §2.2 rule 4 asks only pointers into new bytes to resolve. A record a
    // snapshot keeps may name a value-log segment that is gone; a compaction
    // since S writes it into a new segment.
    let (t, mut e) = engine("f285", Profile::Mobile);
    let fill = |e: &mut Engine, b: u8| {
        for i in 0..300i64 {
            e.put(T, &Value::NitriteId(i), &[b; 900]).unwrap();
        }
        e.flush().unwrap();
        e.commit(Durability::Sync).unwrap();
    };
    fill(&mut e, 1);
    let snap = e.snapshot().unwrap();
    fill(&mut e, 2);
    e.compact().unwrap();
    e.commit(Durability::Sync).unwrap();
    for r in 0..3u8 {
        for i in 0..300i64 {
            e.put(T, &Value::NitriteId(1000 + i), &[r; 40]).unwrap();
        }
        e.flush().unwrap();
        e.commit(Durability::Os).unwrap();
    }
    e.compact().unwrap();
    let mut dangling = 0;
    for r in e.all_refs().unwrap() {
        let seg = e.segment(&r).unwrap();
        for rec in seg.iter() {
            let rec = rec.unwrap();
            if rec.value_kind == cryptand::segment::value_kind::VLOG {
                let p = cryptand::vlog::VlogPointer::parse(&rec.value).unwrap();
                dangling += e.vlog_stats.get(&p.segment_id).is_none_or(|v| v.retired()) as u32;
            }
        }
    }
    e.put(T, &Value::NitriteId(5000), b"last").unwrap();
    e.flush().unwrap();
    e.commit(Durability::Os).unwrap();
    println!("dangling {dangling} durability {} commit {}", e.sb.durability_achieved, e.sb.commit_id);
    // The process dies here: the file as it is, no close.
    let copy = t.path.with_extension("killed");
    std::fs::copy(&t.path, &copy).unwrap();
    e.release(&snap);
    let mut k = Engine::open(&copy, None).unwrap();
    let got = k.get(T, &Value::NitriteId(5000)).unwrap();
    drop(k);
    let _ = std::fs::remove_file(&copy);
    assert!(dangling > 0, "the case was not built");
    assert_eq!(got.as_deref(), Some(&b"last"[..]), "an intact commit was dropped");
}

/// F-300: every kind of backup opens, verifies, and holds the last commit's
/// rows (large values too), whatever has been written since.
#[test]
fn every_backup_mode_restores_the_last_commit() {
    let key = [5u8; 32];
    for encrypted in [false, true] {
        let t = TempDb::new("bk-src");
        let mut e = if encrypted {
            Engine::create_encrypted(&t.path, Profile::Desktop, &key, 0, 0, 0, 0).unwrap()
        } else {
            Engine::create(&t.path, Profile::Desktop).unwrap()
        };
        let uuid = e.sb.database_uuid;
        let check = |path: &Path, cred: Option<&[u8]>, rows: i64, same_uuid: bool, what: &str| {
            let mut b = Engine::open(path, cred).unwrap_or_else(|x| panic!("{what}: {x}"));
            assert_eq!(b.sb.database_uuid == uuid, same_uuid, "{what}: uuid");
            for i in 0..rows + 10 {
                let want = (i < rows).then(|| vec![i as u8; if i % 2 == 0 { 5000 } else { 10 }]);
                assert_eq!(b.get(T, &Value::NitriteId(i)).unwrap(), want, "{what}: row {i}");
            }
            let bad: Vec<_> = b.verify().unwrap().findings.into_iter().filter(|f| f.class != Class::Warning).collect();
            assert!(bad.is_empty(), "{what}: {bad:?}");
        };
        let put = |e: &mut Engine, i: i64| {
            e.put(T, &Value::NitriteId(i), &vec![i as u8; if i % 2 == 0 { 5000 } else { 10 }]).unwrap();
        };
        (0..40).for_each(|i| put(&mut e, i));
        e.commit(Durability::Sync).unwrap();
        // Uncommitted: one part flushed to a segment, one only in memory.
        (40..44).for_each(|i| put(&mut e, i));
        e.flush().unwrap();
        (44..48).for_each(|i| put(&mut e, i));

        let d = TempDb::new("bk-dst");
        let mode = if encrypted { BackupMode::CiphertextCopy } else { BackupMode::Plain };
        let cred = encrypted.then_some(&key[..]);
        e.backup(&d.path, mode.clone()).unwrap();
        check(&d.path, cred, 40, encrypted, "full");
        assert!(e.backup(&t.path, mode).is_err(), "overwrote its own source");
        if encrypted {
            let p = TempDb::new("bk-plain");
            assert!(e.backup(&p.path, BackupMode::Plain).is_err());
            e.backup(&p.path, BackupMode::PlaintextDowngrade).unwrap();
            check(&p.path, None, 40, false, "downgrade");
            let r = TempDb::new("bk-re");
            e.backup(&r.path, BackupMode::ReEncrypted { password: b"other".to_vec() }).unwrap();
            check(&r.path, Some(b"other"), 40, false, "re-encrypted");
        }
        e.commit(Durability::Sync).unwrap();
        (48..60).for_each(|i| put(&mut e, i));
        e.commit(Durability::Sync).unwrap();
        // `d` was opened for writing since, so its pages have moved on too.
        let before = if encrypted { None } else { Some(Engine::open(&d.path, None).unwrap().sb.database_uuid) };
        let r = e.backup_incremental(&d.path).unwrap();
        assert!(r.segments_copied > 0 && r.vlog_segments_copied > 0);
        check(&d.path, cred, 60, encrypted, "incremental");
        if let Some(u) = before {
            assert_eq!(Engine::open(&d.path, None).unwrap().sb.database_uuid, u, "the backup's own uuid changed");
        }
        // The source is unharmed.
        drop(e);
        check(&t.path, cred, 60, true, "source");
    }
}
