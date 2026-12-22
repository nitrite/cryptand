//! F-150: dead value-log space must come back (04 §6.8).

mod support;
use support::*;

use cryptand::container::{Durability, Profile};
use cryptand::database::Database;
use cryptand::value::Value;

#[test]
fn f150_overwriting_the_same_values_does_not_grow_the_file() {
    // 100 x (open, overwrite 256 x 4 KiB, commit, close). Before the fix
    // the file grew ~1.9 MB a cycle (56 MB at 30); it plateaued near
    // 30 MB with tiered levels keeping every version; since §5 drops a
    // superseded version at any level (F-150), ~13 MB.
    let (t, mut e) = engine("f150", Profile::Desktop);
    e.close(true).unwrap();
    let path = t.path.clone();
    let mut at_50 = 0;
    for cycle in 0..100u8 {
        let mut d = Database::open(&path, None).unwrap();
        for i in 0..256i64 {
            d.engine.put(16, &Value::NitriteId(i), &vec![cycle; 4096]).unwrap();
        }
        d.commit(Durability::Sync).unwrap();
        d.close().unwrap();
        if cycle == 50 {
            at_50 = std::fs::metadata(&path).unwrap().len();
        }
    }
    let len = std::fs::metadata(&path).unwrap().len();
    let mut d = Database::open(&path, None).unwrap();
    for i in 0..256i64 {
        assert_eq!(d.engine.get(16, &Value::NitriteId(i)).unwrap().unwrap(), vec![99u8; 4096]);
    }
    assert!(len <= at_50 + at_50 / 10, "still growing: {at_50} at cycle 50, {len} at 100");
    // CFF 2.0 (04 §6.2): an open value-log extent is vlog_segment_bytes
    // (64 MiB on desktop) and a sealed tail is freed, so one extent's worth
    // of free space may sit inside the file. 01 §6 (f0c4f7d): the file is
    // never cut below the other slot's page_count, which still names the
    // extent the commit before the cut had open: one more extent.
    assert!(len < 2 * (64 << 20) + (16 << 20), "file {len} bytes for 1 MiB live");
}

#[test]
fn f151_a_cold_point_read_reads_pages_not_the_segment() {
    // Before the fix a page-cache miss read, decrypted and decoded the whole
    // segment extent: 609 pages for one `get` here. Now the head, the
    // filter (~7 pages), the manifest and one descent.
    let (t, mut e) = engine("f151", Profile::Desktop);
    e.close(true).unwrap();
    let path = t.path.clone();
    let mut d = Database::open(&path, None).unwrap();
    for i in 0..20_000i64 {
        d.engine.put(16, &Value::NitriteId(i), &vec![(i % 251) as u8; 100]).unwrap();
    }
    d.commit(Durability::Sync).unwrap();
    d.close().unwrap();
    let mut d = Database::open(&path, None).unwrap();
    for i in [7i64, 12_345, 19_999] {
        let p0 = d.engine.pager.reads();
        assert_eq!(d.engine.get(16, &Value::NitriteId(i)).unwrap().unwrap(), vec![(i % 251) as u8; 100]);
        let n = d.engine.pager.reads() - p0;
        assert!(n <= 32, "a cold get of {i} read {n} pages");
    }
}

#[cfg(unix)]
#[test]
fn f160_reading_many_segments_holds_one_descriptor() {
    // Before the fix each lazily read segment opened its own descriptor:
    // 10^8 documents ran out at open (EMFILE, macOS limit 256).
    let (t, mut e) = engine("f160", Profile::Desktop);
    e.close(true).unwrap();
    let path = t.path.clone();
    let mut d = Database::open(&path, None).unwrap();
    for i in 0..40_000i64 {
        d.engine.put(16, &Value::NitriteId(i * 7919 % 40_000), &vec![(i % 251) as u8; 100]).unwrap();
        if i % 1_000 == 999 {
            d.commit(Durability::Sync).unwrap();
        }
    }
    d.close().unwrap();
    let fds = || std::fs::read_dir("/dev/fd").unwrap().count();
    let mut d = Database::open(&path, None).unwrap();
    let before = fds();
    for i in (0..40_000i64).step_by(97) {
        assert!(d.engine.get(16, &Value::NitriteId(i)).unwrap().is_some());
    }
    // ponytail: /dev/fd is process-wide; parallel tests open and close a few
    // meanwhile. The bug was one per segment read, far above this bound.
    let grew = fds().saturating_sub(before);
    assert!(grew <= 4, "{grew} descriptors opened by reads");
}

#[test]
fn f170_a_scan_streams_in_bounded_memory() {
    // `scan_tree` collected every version in range before returning: O(range).
    // The cursor holds one readahead window plus one batch per segment, and
    // the memtable's part of the range (bounded by `memtable_entry_limit`).
    let (_t, mut e) = engine("f170", Profile::Desktop);
    for i in 0..20_000i64 {
        e.put(16, &Value::NitriteId(i), &vec![(i % 251) as u8; 100]).unwrap();
        if i % 5_000 == 4_999 {
            e.flush().unwrap();
        }
    }
    for i in (0..20_000i64).step_by(7) {
        e.put(16, &Value::NitriteId(i), b"new").unwrap(); // newer versions over older segments
    }
    e.flush().unwrap();
    for i in 0..7i64 {
        e.put(16, &Value::NitriteId(i * 1_000 + 7), b"new").unwrap(); // the memtable, copied whole
    }
    e.remove_range(16, &Value::NitriteId(100), &Value::NitriteId(200)).unwrap();
    let all = e.scan_tree(16, None, None, None, true).unwrap();
    assert_eq!(all.len(), 20_000 - 100);
    assert_eq!(all.iter().filter(|(_, v)| v == b"new").count(), 2_858 - 14 + 6); // newest wins (key 7 was already new)
    let mut c = e.scan_cursor(16, None, None, None, true).unwrap();
    let (mut n, mut most) = (0, 0);
    while let Some((k, v)) = c.next(&mut e).unwrap() {
        assert_eq!((&k, &v), (&all[n].0, &all[n].1));
        most = most.max(c.held());
        n += 1;
    }
    assert_eq!(n, all.len());
    assert!(most < 1_000, "the cursor held {most} rows of {n}");
}

#[test]
fn f171_an_unbounded_scan_opens_only_its_own_trees_segments() {
    // `Database::collection` scans its name dictionary unbounded; that opened
    // every segment of the file (228 MB at 10^8), the data tree's included.
    let (_t, mut e) = engine("f171", Profile::Desktop);
    for i in 0..5i64 {
        e.put(16, &Value::NitriteId(i), b"name").unwrap();
    }
    e.flush().unwrap();
    for s in 0..10i64 {
        for i in 0..500i64 {
            e.put(17, &Value::NitriteId(s * 1_000 + i), &[1u8; 100]).unwrap();
        }
        e.flush().unwrap();
    }
    let opens = |e: &cryptand::engine::Engine| e.counters.page_cache_hits + e.counters.page_cache_misses;
    let before = opens(&e);
    assert_eq!(e.scan_tree(16, None, None, None, true).unwrap().len(), 5);
    let n = opens(&e) - before;
    assert!(n <= 2, "an unbounded scan of tree 16 opened {n} segments");
}

#[test]
fn f172_page_writes_alone_widen_the_nonce_window() {
    // 10^8 encrypted rung died at 5x10^6 docs: `ensure_nonces` read the
    // engine's cursor, which only value-log records advance, so inline-only
    // writes never re-published and the pager ran out at 2^20 pages. Headroom
    // = the whole gap: any page written since the open publish must make the
    // next `arm` publish a new floor.
    use cryptand::engine::Engine;
    let t = TempDb::new("f172");
    let mut e = Engine::create_encrypted(&t.path, Profile::Desktop, &[7u8; 32], 0, 0, 0, 0).unwrap();
    e.nonce_headroom = cryptand::security::NONCE_GAP;
    let floor = e.sb.next_nonce;
    for i in 0..2_000i64 {
        e.put(1, &Value::NitriteId(i), &[b'v'; 100]).unwrap();
    }
    e.flush().unwrap();
    e.flush().unwrap(); // arms again, after the first flush wrote pages
    assert!(e.sb.next_nonce > floor, "floor never re-published: {floor}");
    e.close(true).unwrap();
}

#[test]
fn f173_compact_and_shrink_rearm_per_extent() {
    // 10^8 encrypted settle died: `compact()` ran its whole merge as one
    // unbounded step and `relocate_down` never armed, so one window had to
    // cover every page of the file. Scaled down: 64 KiB segments, a 64-page
    // headroom, and the window drained to exactly that before each pass.
    use cryptand::engine::Engine;
    use cryptand::spaceapi::SpaceApi;
    let t = TempDb::new("f173");
    let mut e = Engine::create_encrypted(&t.path, Profile::Desktop, &[7u8; 32], 0, 0, 0, 0).unwrap();
    e.profile.segment_target_bytes = 64 << 10;
    e.sb.segment_target_bytes = 64 << 10;
    e.profile.compaction_step_bytes = 8 << 10;
    e.profile.memtable_bytes = 128 << 10;
    e.nonce_headroom = 64;
    let drain = |e: &mut Engine| {
        e.allocate_nonce().unwrap();
        while e.pager.crypto.as_ref().map(|c| c.limit - c.next).unwrap() > 64 {
            e.allocate_nonce().unwrap();
        }
    };
    for i in 0..20_000i64 {
        e.put(1, &Value::NitriteId(i), &[b'v'; 100]).unwrap();
        if i % 2_000 == 1_999 {
            e.flush().unwrap();
        }
    }
    drain(&mut e);
    e.compact().unwrap();
    drain(&mut e);
    e.shrink().unwrap();
    e.close(true).unwrap();
    let mut e = Engine::open(&t.path, Some(&[7u8; 32])).unwrap();
    assert_eq!(e.scan_tree(1, None, None, None, true).unwrap().len(), 20_000);
}

#[test]
fn f182_a_commit_inside_a_compaction_job_leaks_no_pages() {
    // A paced job places each output as it fills (F-147) but the manifest
    // names them only when it publishes. A commit between the two persisted a
    // free list without them: unreachable and not free, for good on a crash.
    use cryptand::verify::{Class, EngineVerify};
    let (t, mut e) = engine("f182", Profile::Desktop);
    e.profile.segment_target_bytes = 64 << 10;
    e.sb.segment_target_bytes = 64 << 10;
    e.profile.compaction_step_bytes = 8 << 10;
    e.profile.memtable_bytes = 128 << 10;
    let (mut mid_job, mut leaks) = (0, 0);
    // CFF 2.0: jobs run after commits (10 §6.2) and stay running across them,
    // so commit often and check the commits that land inside a job.
    for i in 0..100_000i64 {
        e.put(16, &Value::NitriteId(i), &[7u8; 60]).unwrap();
        if i % 100 == 99 {
            let inside = e.unpublished_outputs();
            e.commit(Durability::Os).unwrap();
            if inside && mid_job < 20 {
                mid_job += 1;
                leaks += e.verify().unwrap().of(Class::Leak).len();
            }
        }
    }
    e.close(true).unwrap();
    let mut d = Database::open(&t.path, None).unwrap();
    leaks += d.engine.verify().unwrap().of(Class::Leak).len();
    assert!(mid_job > 0, "no commit landed inside a job");
    assert_eq!(leaks, 0, "pages neither reachable nor free");
}

#[test]
fn f206_verify_reads_a_value_log_record_longer_than_its_window() {
    // A 2 MiB value in a last-level (clustered) value-log segment: verify read
    // 1 MiB of it and reported the record as running past the buffer.
    use cryptand::verify::EngineVerify;
    let (_t, mut e) = engine("f206", Profile::Desktop);
    for i in 0..4i64 {
        e.put(16, &Value::NitriteId(i), &vec![i as u8; 2 << 20]).unwrap();
    }
    e.compact().unwrap();
    let rep = e.verify().unwrap();
    assert!(rep.ok(), "{:?}", rep.findings.iter().map(|f| &f.what).collect::<Vec<_>>());
}

#[test]
fn f207_a_flush_over_more_trees_than_a_head_page_lists_splits() {
    // One key in each of 2000 trees: 12 B of tree_span[] each is 24 KB of
    // header, which no 4 KiB head page holds. 04 §2.1: split the segment.
    let (t, mut e) = engine("f207", Profile::Desktop);
    for tree in 16..2016u32 {
        e.put(tree, &Value::NitriteId(1), &[tree as u8]).unwrap();
    }
    e.flush().unwrap();
    e.compact().unwrap();
    e.close(true).unwrap();
    let mut d = Database::open(&t.path, None).unwrap();
    for tree in 16..2016u32 {
        assert_eq!(d.engine.get(tree, &Value::NitriteId(1)).unwrap(), Some(vec![tree as u8]));
    }
}

#[test]
fn f208_an_expired_entry_is_invisible_on_the_wall_clock() {
    // `now_ms` was a test clock left at 0, so nothing ever expired.
    let (_t, mut e) = engine("f208", Profile::Desktop);
    e.put_with_expiry(16, &Value::NitriteId(1), b"gone", 1).unwrap();
    e.put(16, &Value::NitriteId(2), b"kept").unwrap();
    assert_eq!(e.get(16, &Value::NitriteId(1)).unwrap(), None);
    e.flush().unwrap();
    assert_eq!(e.get(16, &Value::NitriteId(1)).unwrap(), None);
    assert_eq!(e.get(16, &Value::NitriteId(2)).unwrap(), Some(b"kept".to_vec()));
}

#[test]
fn f210_collection_creates_in_one_window_reuse_their_path_copies() {
    // Each create path-copied the catalog into fresh pages kept until commit:
    // 2000 creates in one window grew the file to 84 MB for ~1.2 MB live.
    let (t, mut e) = engine("f210", Profile::Desktop);
    e.close(true).unwrap();
    let mut db = Database::open(&t.path, None).unwrap();
    for i in 0..2_000i64 {
        let mut c = db.collection(&format!("c{i}")).unwrap();
        c.insert(&mut db.engine, &Value::Doc(vec![("_id".into(), Value::NitriteId(i + 1))])).unwrap();
    }
    db.commit(Durability::Sync).unwrap();
    let bytes = std::fs::metadata(&t.path).unwrap().len();
    assert!(bytes < 8 << 20, "2000 one-document collections took {bytes} bytes");
}

#[test]
fn f211_collection_creates_do_not_reread_the_pages_they_wrote() {
    // Each create path-copied three catalog trees and read every page back
    // from the file to edit it again: ~19 page reads per create, most of 47 s
    // at 10^5. Pages this window wrote are now edited from memory.
    let (t, mut e) = engine("f211", Profile::Desktop);
    e.close(true).unwrap();
    let mut db = Database::open(&t.path, None).unwrap();
    let before = db.engine.pager.page_reads;
    for i in 0..2_000i64 {
        let mut c = db.collection(&format!("c{i}")).unwrap();
        c.insert(&mut db.engine, &Value::Doc(vec![("_id".into(), Value::NitriteId(i + 1))])).unwrap();
    }
    let reads = db.engine.pager.page_reads - before;
    assert!(reads < 2_000, "2000 creates read {reads} pages");
}

#[test]
fn f221_copy_on_write_pages_carry_the_commit_that_wrote_them() {
    // 01 §3: a page's commit_id is the commit that wrote it; F-220's reader
    // ceiling is blind on pages stamped 0.
    let (t, mut e) = engine("f221", Profile::Desktop);
    e.close(true).unwrap();
    let mut db = Database::open(&t.path, None).unwrap();
    for i in 0..3i64 {
        let mut c = db.collection(&format!("c{i}")).unwrap();
        c.insert(&mut db.engine, &Value::Doc(vec![("_id".into(), Value::NitriteId(i + 1))])).unwrap();
        db.engine.commit(Durability::Sync).unwrap();
    }
    let ps = db.engine.pager.page_size as usize;
    db.engine.close(true).unwrap();
    let raw = std::fs::read(&t.path).unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for id in 2..raw.len() / ps {
        let Ok(h) = cryptand::container::PageHeader::parse(&raw[id * ps..(id + 1) * ps]) else { continue };
        // B+tree pages (0x01, 0x02) of reserved trees.
        if !(h.page_type == 1 || h.page_type == 2) || h.tree_id >= 16 || h.tree_id == 0 {
            continue;
        }
        seen.entry(h.tree_id).or_insert_with(Vec::new).push((id, h.commit_id));
    }
    let zero: Vec<_> = seen.iter().filter(|(_, v)| v.iter().any(|(_, c)| *c == 0)).map(|(t, _)| *t).collect();
    assert!(zero.is_empty(), "trees with commit_id 0 pages: {zero:?} ({seen:?})");
}


/// Random 8 KiB values, so LZ4 cannot shrink them.
fn noise(x: &mut u64, v: &mut [u8]) {
    for b in v.iter_mut() {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        *b = *x as u8;
    }
}

/// `maint_pace = 0`: each commit earns no credit, so the loop takes one
/// step per commit while each commit writes ~3 MB of overwrites. Only the
/// wait at `space_bound` (04 §6.7) holds `used`. Returns the worst
/// `used − space_bound` seen after a commit, and the engine.
fn starve(name: &str, snapshot: bool) -> (i64, u64, TempDb, cryptand::engine::Engine) {
    let (t, mut e) = engine(name, Profile::Mobile);
    e.sb.maint_pace = 0;
    let snap = snapshot.then(|| {
        e.put(16, &Value::NitriteId(-1), &[1u8; 9000]).unwrap();
        e.commit(Durability::Sync).unwrap();
        e.snapshot().unwrap()
    });
    let (mut x, mut v) = (0x9E37_79B9_7F4A_7C15u64, vec![0u8; 8192]);
    let (mut worst, mut max_file) = (i64::MIN, 0u64);
    for n in 0..12_000i64 {
        noise(&mut x, &mut v);
        // Every 50th write is a new key, so no segment dies whole (a whole
        // dead segment is freed without a step) and collection must scan.
        let k = if n % 50 == 0 { 1_000_000 + n } else { n % 64 };
        e.put(16, &Value::NitriteId(k), &v).unwrap();
        if n % 400 == 399 {
            e.commit(Durability::Os).unwrap();
            let (used, _) = e.space_used_and_live();
            worst = worst.max(used as i64 - e.space_levels().1 as i64);
            max_file = max_file.max(e.pager.page_count * e.pager.page_size as u64);
        }
    }
    for i in 0..64 {
        assert!(e.get(16, &Value::NitriteId(i)).unwrap().is_some());
    }
    if let Some(s) = snap {
        assert_eq!(e.get_at(16, &Value::NitriteId(-1), Some(&s)).unwrap().unwrap().len(), 9000);
        e.release(&s);
    }
    (worst, max_file, t, e)
}

#[test]
fn a_starved_writer_waits_at_space_bound() {
    let (worst, _, _t, mut e) = starve("starve", false);
    assert!(e.counters.space_waits > 0, "the writer never waited");
    assert!(worst <= 0, "used {worst} B over space_bound after a commit");
    // 13 §6 metric and verifier invariant 11 agree with the engine.
    use cryptand::metrics::Metrics;
    use cryptand::verify::{Class, EngineVerify};
    let m = e.metrics().unwrap();
    let (u, _) = e.space_used_and_live();
    assert_eq!(m["space_used"], cryptand::metrics::Metric::Count(u));
    assert_eq!(m["space_bound"], cryptand::metrics::Metric::Count(e.space_levels().1));
    assert!(e.verify().unwrap().ok());
}

#[test]
fn space_pinned_by_a_snapshot_is_not_used_and_does_not_stall_the_writer() {
    // 16841d6: the snapshot pins every extent freed after it. The file
    // outgrows the bound, `used` does not, and the writes complete.
    let (worst, max_file, _t, e) = starve("starve-snap", true);
    let bound = e.space_levels().1;
    assert!(max_file > bound, "the snapshot pinned nothing: file {max_file} <= bound {bound}");
    assert!(worst <= 0, "used {worst} B over space_bound after a commit");
}

#[test]
fn over_the_bound_with_a_victim_is_a_warning_and_the_next_commit_collects() {
    // 04 §6.7: the check is before a commit's batch. Rust appends values at
    // put, so ~98 MB of uncommitted overwrites sit over the bound with
    // eligible victims. Verifier invariant 11 calls that a warning, never
    // corruption (16841d6); the commit then waits and brings `used` under.
    use cryptand::verify::{Class, EngineVerify};
    let (_t, mut e) = engine("over-bound", Profile::Mobile);
    let (mut x, mut v) = (7u64, vec![0u8; 8192]);
    for n in 0..12_000i64 {
        noise(&mut x, &mut v);
        e.put(16, &Value::NitriteId(n % 64), &v).unwrap();
    }
    let r = e.verify().unwrap();
    assert!(r.of(Class::Corruption).is_empty() && r.of(Class::Leak).is_empty());
    assert!(r.of(Class::Warning).iter().any(|f| f.what.contains("space_bound")), "{:?}", r.findings);
    e.commit(Durability::Sync).unwrap();
    assert_eq!(e.counters.space_waits, 1);
    assert!(e.space_used_and_live().0 <= e.space_levels().1);
    assert!(e.verify().unwrap().ok());
}
