//! **P8 — scan locality as a database ages.** `04-segments.md` §6.9 states the
//! bound as an *outcome* because that is what can be measured, tested and
//! enforced: "a format whose scan performance silently decays is not
//! acceptable."
//!
//! Run: `cargo run --release --bin p8_aged_scan [documents] [--only-on]`

#[path = "harness.rs"]
mod harness;
use harness::*;

use cryptand::container::Profile;
use cryptand::engine::Engine;
use cryptand::value::Value;
use cryptand::vlog;

struct Shape {
    name: &'static str,
    readahead: bool,
}

fn measure(n: i64, value_bytes: usize, shape: &Shape) -> (f64, f64, u64) {
    let b = Bench::new("p8");
    let mut e = Engine::create(&b.path, Profile::Desktop).unwrap();
    if !shape.readahead {
        // The floor case: a window of one is no window at all.
        e.sb.readahead_window = 1;
    }
    // Random bytes: a repeated one compresses to nothing, below `inline_max`.
    let mut fill = Rng::new(0xF111);
    let mut load = |e: &mut Engine, id: i64| {
        let value: Vec<u8> = (0..value_bytes).map(|_| fill.below(256) as u8).collect();
        e.put(16, &Value::NitriteId(id), &value).unwrap();
        if e.memtable_len() >= 4_000 {
            e.flush().unwrap();
            e.maintain().unwrap();
        }
    };
    for i in 0..n {
        load(&mut e, i);
    }
    e.flush().unwrap();
    e.compact().unwrap();

    let r0 = e.pager.reads();
    e.counters.value_reads = 0;
    e.counters.scanned_rows = 0;
    let rows = e.scan_tree(16, None, None, None, true).unwrap();
    assert_eq!(rows.len(), n as usize);
    let first = e.pager.reads() - r0;

    let mut rng = Rng::new(0xA6ED);
    for _ in 0..n * 10 {
        let id = rng.below(n as u64) as i64;
        load(&mut e, id);
    }
    e.flush().unwrap();
    e.compact().unwrap();
    e.collect().unwrap();

    let r0 = e.pager.reads();
    e.counters.value_reads = 0;
    e.counters.scanned_rows = 0;
    let rows = e.scan_tree(16, None, None, None, true).unwrap();
    assert_eq!(rows.len(), n as usize);
    let second = e.pager.reads() - r0;
    let stats: Vec<_> = e.vlog_stats.values().cloned().collect();
    (
        second as f64 / first.max(1) as f64,
        e.counters.value_reads as f64 / e.counters.scanned_rows.max(1) as f64,
        vlog::live_runs(&stats),
    )
}

fn main() {
    let n = arg(0, 20_000) as i64;
    let only_on = flag("--only-on");
    println!("P8 — {n} documents of 600 B, aged by {}x in random updates\n", 10);
    println!("{:<48} {:>8} {:>8} {:>6}", "shape", "scan", "v/row", "runs");
    let mut shapes = vec![Shape { name: "readahead window", readahead: true }];
    if !only_on {
        shapes.push(Shape { name: "  control: no readahead window", readahead: false });
    }
    for s in &shapes {
        let (scan, vrow, runs) = measure(n, 600, s);
        println!("{:<48} {scan:>7.2}x {vrow:>8.3} {runs:>6}", s.name);
    }
    println!(
        "\n§6 of `11-conformance.md` bounds the first column at 1.5x and the second at 0.3."
    );
}
