//! 01 §6 allocation order across engines. A fixed workload at `os`, run past
//! the first value-log collection, printing every extent allocation as
//!
//!   alloc commit=<id of the commit in flight> s=<S's commit id> pages=<n> start=<page>
//!
//! plus one `commit` line per commit. Workload (seeded, no clock): mobile
//! profile, plaintext, tree 16; 600 ops per commit; key = NitriteId(r % 3000);
//! value = 2000 bytes, each byte the low byte of the next splitmix64 output.
//! splitmix64: s += 0x9e3779b97f4a7c15; z = s; z = (z ^ z>>30) * 0xbf58476d1ce4e5b9;
//! z = (z ^ z>>27) * 0x94d049bb133111eb; return z ^ z>>31. r = next(), seed 1.
//! Runs 60 commits; the first collection lands well before that.
//!
//! usage: alloc_trace <path>

use cryptand::container::{Durability, Profile};
use cryptand::engine::Engine;
use cryptand::value::Value;

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn main() {
    let path = std::path::PathBuf::from(std::env::args().nth(1).expect("usage: alloc_trace <path>"));
    let _ = std::fs::remove_file(&path);
    let mut e = Engine::create(&path, Profile::Mobile).unwrap();
    e.pager.alloc_trace = Some(Vec::new());
    let mut s = 1u64;
    for _ in 0..60 {
        let (commit, s_id) = (e.sb.commit_id + 1, e.s_id());
        for _ in 0..600 {
            let k = (splitmix(&mut s) % 3000) as i64;
            let v: Vec<u8> = (0..2000).map(|_| splitmix(&mut s) as u8).collect();
            e.put(16, &Value::NitriteId(k), &v).unwrap();
        }
        e.commit(Durability::Os).unwrap();
        for (start, pages) in e.pager.alloc_trace.replace(Vec::new()).unwrap() {
            println!("alloc commit={commit} s={s_id} pages={pages} start={start}");
        }
        println!("commit id={} s={} synced={} gc_bytes={}", e.sb.commit_id, e.s_id(), e.pager.slot_synced[e.pager.last_slot], e.counters.write_amp_gc);
    }
}
