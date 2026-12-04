//! F-150: dead value-log space must come back (04 §6.8).

mod support;
use support::*;
use cryptand::verify::EngineVerify;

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
    assert!(len < 16 << 20, "file {len} bytes for 1 MiB live");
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
    e.memtable_entry_limit = 2_000;
    let (mut mid_job, mut leaks) = (0, 0);
    for i in 0..100_000i64 {
        e.put(16, &Value::NitriteId(i), &[7u8; 256]).unwrap();
        if e.unpublished_outputs() && mid_job < 20 && i % 500 == 0 {
            mid_job += 1;
            e.commit(Durability::Sync).unwrap();
            leaks += e.verify().unwrap().of(Class::Leak).len();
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

#[test]
fn f236_one_space_collection_moves_at_most_one_segment_of_survivors() {
    // Before the fix one pass took every half-dead segment and held all their
    // survivors in memory (7.8 GB at P2): here ~6 segments' worth in one go.
    let (_t, mut e) = engine("f236", Profile::Mobile);
    e.auto_collect = false;
    let seg = e.profile.vlog_segment_bytes as u64;
    let n = (8 * seg / 4096) as i64;
    for i in 0..n {
        e.put(16, &Value::NitriteId(i), &vec![1u8; 4096]).unwrap();
    }
    e.flush().unwrap();
    for i in (0..n).filter(|i| i % 4 != 0) {
        e.put(16, &Value::NitriteId(i), &vec![2u8; 4096]).unwrap();
    }
    e.flush().unwrap();
    e.compact().unwrap();
    let before = e.counters.write_amp_gc;
    e.collect_over_space_target().unwrap();
    let moved = e.counters.write_amp_gc - before;
    assert!(moved > 0, "nothing collected; the test measures nothing");
    assert!(moved <= 2 * seg, "one pass moved {moved} bytes, segment is {seg}");
    for i in 0..n {
        let want = if i % 4 == 0 { 1u8 } else { 2u8 };
        assert_eq!(e.get(16, &Value::NitriteId(i)).unwrap().unwrap(), vec![want; 4096]);
    }
}

#[test]
fn f236_one_debt_pass_merges_a_bounded_set_of_cold_runs() {
    // Before the fix `collect()` merged every cold run at once, holding each
    // survivor in memory: here 32 generations of 1 MiB in one pass.
    use cryptand::verify::EngineVerify;
    let (_t, mut e) = engine("f236-debt", Profile::Mobile);
    e.auto_collect = false;
    let seg = e.sb.vlog_segment_bytes as u64;
    let gens = 32i64;
    for g in 0..gens {
        for i in 0..256i64 {
            let k = i * gens + g; // interleaved, so every run spans the key space
            e.put(16, &Value::NitriteId(k), &vec![g as u8; 4096]).unwrap();
        }
        e.flush().unwrap();
        e.compact().unwrap();
    }
    let total = gens as u64 * 256 * 4096;
    let before = e.counters.write_amp_gc;
    e.collect().unwrap();
    let moved = e.counters.write_amp_gc - before;
    assert!(moved > 0, "collect() did nothing; the test measures nothing");
    assert!(moved < total / 2 && moved <= 2 * seg, "one pass moved {moved} of {total} bytes");
    for _ in 0..64 {
        if e.locality_debt() * 100.0 <= e.sb.locality_debt_pct as f64 {
            break;
        }
        e.collect().unwrap();
    }
    assert!(e.locality_debt() * 100.0 <= e.sb.locality_debt_pct as f64, "debt {}", e.locality_debt());
    for k in 0..gens * 256 {
        assert_eq!(e.get(16, &Value::NitriteId(k)).unwrap().unwrap(), vec![(k % gens) as u8; 4096], "key {k}");
    }
    assert!(e.verify().unwrap().ok());
}

#[test]
fn f237_promotion_reads_the_hot_log_sequentially() {
    // Before the fix the last-level merge promoted each hot value with its own
    // read, in key order (F-235: a ~17 min commit at P2). Keys are written in
    // a scrambled order so the hot log is not already key-ordered.
    let (_t, mut e) = engine("f237", Profile::Desktop);
    e.auto_collect = false;
    let n = 4000i64;
    for i in 0..n {
        let k = (i * 7919) % n;
        e.put(16, &Value::NitriteId(k), &vec![(k % 251) as u8; 4096]).unwrap();
    }
    let before = e.pager.read_calls;
    e.compact().unwrap();
    let reads = e.pager.read_calls - before;
    assert!(reads < n as u64 / 4, "{reads} reads to promote {n} values");
    let hot: u64 = e.vlog_stats.values().filter(|s| s.tier == 0 && !s.retired()).map(|s| s.live_bytes).sum();
    assert_eq!(hot, 0, "hot values left after compact()");
    for k in 0..n {
        assert_eq!(e.get(16, &Value::NitriteId(k)).unwrap().unwrap(), vec![(k % 251) as u8; 4096]);
    }
}

#[test]
fn f239_one_step_promotes_at_most_a_step_budget() {
    // Before the fix one promotion step moved a whole hot segment (64 MiB on
    // desktop, 4 MiB here): 16 step budgets in a single foreground call.
    let (_t, mut e) = engine("f239", Profile::Mobile);
    e.auto_collect = false;
    let step = e.profile.compaction_step_bytes as u64;
    let n = 4000i64;
    let (mut worst, mut total) = (0u64, 0u64);
    let mut measure = |e: &mut cryptand::engine::Engine, f: &mut dyn FnMut(&mut cryptand::engine::Engine)| {
        let g = e.counters.write_amp_gc;
        f(e);
        let d = e.counters.write_amp_gc - g;
        worst = worst.max(d);
        total += d;
    };
    for round in 0..8u8 {
        for i in 0..n {
            let k = (i * 7919) % n;
            measure(&mut e, &mut |e| { e.put(16, &Value::NitriteId(k), &vec![round; 4096]).unwrap(); });
        }
        measure(&mut e, &mut |e| { e.commit(Durability::Sync).unwrap(); });
    }
    assert!(total > 2 * step, "nothing promoted: {total}");
    assert!(worst <= step + 8192, "one step promoted {worst} B, budget {step}");
    for k in 0..n {
        assert!(e.get(16, &Value::NitriteId(k)).unwrap().unwrap() == vec![7u8; 4096], "key {k}");
    }
    let r = e.verify().unwrap();
    assert!(r.ok(), "{:?}", r.findings);
}

#[test]
fn f241_one_space_target_step_moves_at_most_a_step_budget() {
    // Before the fix a paced compaction ran the whole space pass on the
    // writer's thread: every near-dead victim read in full and up to one
    // `vlog_segment_bytes` moved in one call (580 s for Dart at P2).
    let (_t, mut e) = engine("f241", Profile::Mobile);
    let step = e.profile.compaction_step_bytes as u64;
    let n = 4000i64;
    let (mut worst, mut total) = (0u64, 0u64);
    let mut measure = |e: &mut cryptand::engine::Engine, f: &mut dyn FnMut(&mut cryptand::engine::Engine)| {
        let g = e.counters.write_amp_gc;
        f(e);
        let d = e.counters.write_amp_gc - g;
        worst = worst.max(d);
        total += d;
    };
    // Each round rewrites two keys in three, so old segments end part live:
    // victims that must be read, not just retired.
    let mut last = vec![0u8; n as usize];
    for round in 0..8u8 {
        for i in 0..n {
            let k = (i * 7919) % n;
            if round > 0 && k % 3 == (round % 3) as i64 {
                continue;
            }
            last[k as usize] = round;
            measure(&mut e, &mut |e| { e.put(16, &Value::NitriteId(k), &vec![round; 4096]).unwrap(); });
        }
        measure(&mut e, &mut |e| { e.commit(Durability::Sync).unwrap(); });
    }
    // Promotion and the space pass each take one step per call.
    assert!(total > 4 * step, "nothing collected: {total}");
    assert!(worst <= 2 * (step + 8192), "one call moved {worst} B, step budget {step}");
    e.compact().unwrap();
    for k in 0..n {
        assert!(e.get(16, &Value::NitriteId(k)).unwrap().unwrap() == vec![last[k as usize]; 4096], "key {k}");
    }
    let r = e.verify().unwrap();
    assert!(r.ok(), "{:?}", r.findings);
}
