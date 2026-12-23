//! PLAN 6.8 / performance-model P2: sustained uniform-random overwrites over a
//! dataset much larger than RAM; device bytes written per logical byte.
//!
//! `p2 ENGINE PATH N VALUE_BYTES MULT` loads N keys, then N*MULT uniform-random
//! overwrites, one barrier (no fsync) every 100k ops. Device bytes come from
//! the kernel (Darwin: whole-disk IOBlockStorageDriver bytes, box idle; Linux:
//! `/proc/self/io` write_bytes), not the file size. ENGINE: cryptand|fjall|rocksdb.
//! `P2_COMPRESSIBLE=1` makes each value a random quarter repeated.

use std::time::Instant;

use cryptand::container::{Durability, Profile};
use cryptand::engine::Engine;
use cryptand::value::Value;

const TREE: u32 = 16;
const BARRIER: u64 = 100_000;

// F-232: Darwin's per-process `ri_diskio_byteswritten` misses writeback the
// kernel does for unsynced buffered writes (Cryptand at `Durability::Os` read
// 0.49-0.79x of the disk's own count; fjall, which fsyncs, 0.99x). Read the
// whole-disk counter instead: the box must be otherwise idle during a run.
// `settle` syncs first; only the readings behind `wa_steady` do, since a sync
// at every progress line writes pages a later overwrite would have absorbed.
#[cfg(target_os = "macos")]
fn device_written(settle: bool) -> u64 {
    if settle {
        // SAFETY: sync(2) takes no arguments.
        unsafe { libc::sync() };
    }
    let out = std::process::Command::new("ioreg").args(["-c", "IOBlockStorageDriver", "-r", "-k", "Statistics"]).output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    s.split("\"Bytes (Write)\"=").skip(1).map(|t| t.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse::<u64>().unwrap()).sum()
}

#[cfg(not(target_os = "macos"))]
fn device_written(_settle: bool) -> u64 {
    let s = std::fs::read_to_string("/proc/self/io").unwrap();
    s.lines().find_map(|l| l.strip_prefix("write_bytes: ")).unwrap().trim().parse().unwrap()
}

fn next(mut s: u64) -> u64 {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    s
}

fn key(i: u64) -> Vec<u8> {
    cryptand::cke::encode(&Value::NitriteId((1_767_225_600_000i64 * 4_194_304) + (i as i64) * 4096 + 1)).unwrap()
}

const WORDS: [&str; 32] = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima",
    "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform", "victor", "whiskey",
    "xray", "yankee", "zulu", "red", "green", "blue", "amber", "silver", "violet",
];

/// P2_JSON=1, G1's compressible corpus, the same bytes as Dart's tool/p2
/// (0ed3bf0): a JSON-like document cut to `len` bytes; LZ4 stores 0.593 of
/// it at 1000 B. Per item, five xorshift draws a, b, c, e, f: sku = low 32
/// bits of a as 8 hex, qty = b % 100, price = (c % 1000).((c >> 32) % 100,
/// 2 digits), tag = WORDS[e % 32], note = WORDS[f % 32] WORDS[(f >> 32) % 32].
fn json_doc(i: u64, rev: u64, len: usize, buf: &mut Vec<u8>) {
    use std::fmt::Write;
    let mut s = (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ rev.wrapping_mul(0xD1B5_4A32_D192_ED03)) | 1;
    let mut r = || {
        s = next(s);
        s
    };
    let mut d = String::with_capacity(len + 200);
    write!(d, "{{\"_id\":{i},\"rev\":{rev},\"items\":[").unwrap();
    while d.len() < len {
        let (a, b, c, e, f) = (r(), r(), r(), r(), r());
        write!(
            d,
            "{{\"sku\":\"{:08x}\",\"qty\":{},\"price\":{}.{:02},\"tag\":\"{}\",\"note\":\"{} {}\"}},",
            a as u32,
            b % 100,
            c % 1000,
            (c >> 32) % 100,
            WORDS[(e % 32) as usize],
            WORDS[(f % 32) as usize],
            WORDS[((f >> 32) % 32) as usize]
        )
        .unwrap();
    }
    buf.clear();
    buf.extend_from_slice(&d.as_bytes()[..len]);
}

/// Incompressible bytes, different per (key, revision).
fn value(i: u64, rev: u64, len: usize, buf: &mut Vec<u8>) {
    if std::env::var_os("P2_JSON").is_some() {
        return json_doc(i, rev, len, buf);
    }
    buf.clear();
    let mut s = (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ rev.wrapping_mul(0xD1B5_4A32_D192_ED03)) | 1;
    while buf.len() < len {
        s = next(s);
        buf.extend_from_slice(&s.to_le_bytes());
    }
    buf.truncate(len);
    // P2_COMPRESSIBLE=1: a random quarter, repeated, so LZ4 stores ~1/4 (G1's
    // compressible corpus).
    if std::env::var_os("P2_COMPRESSIBLE").is_some() {
        let q = (len / 4).max(1);
        for j in q..len {
            buf[j] = buf[j % q];
        }
    }
}

trait Kv {
    fn put(&mut self, k: &[u8], i: u64, v: &[u8]);
    fn barrier(&mut self);
    fn stats(&self) -> String {
        String::new()
    }
    fn free_report(&self) -> String {
        String::new()
    }
}

struct C(Engine, std::path::PathBuf, std::collections::BTreeMap<(u8, u8), (u64, u64)>);
impl Kv for C {
    fn put(&mut self, _k: &[u8], i: u64, v: &[u8]) {
        let k = Value::NitriteId((1_767_225_600_000i64 * 4_194_304) + (i as i64) * 4096 + 1);
        self.0.put(TREE, &k, v).unwrap();
    }
    fn barrier(&mut self) {
        // os: no step D here; the engine flushes when the memtable is over budget.
        self.0.commit(Durability::Os).unwrap();
        for ev in self.0.events.drain(..) {
            if let cryptand::engine::StoreEvent::Compacted { from, to, bytes } = ev {
                let e = self.2.entry((from, to)).or_default();
                e.0 += 1;
                e.1 += bytes;
            }
        }
    }
    fn stats(&self) -> String {
        let c = &self.0.counters;
        let f = std::fs::metadata(&self.1).map(|m| m.len()).unwrap_or(0);
        let lv: String = self.2.iter().map(|((a, b), (n, by))| format!(" L{a}->L{b}:{n}/{}MB", by >> 20)).collect();
        let w = &self.0.pager.written_by_kind;
        let (used, live) = self.0.space_used_and_live();
        let ps = self.0.pager.page_size as u64;
        let free = self.0.pager.free_pages() * ps;
        // G2: is the free space reusable now, or waiting for a superblock?
        let min = self.0.pager.min_retained_commit;
        let (reusable, waiting) = self.0.pager.free_list().iter().fold((0, 0), |(r, w), x| {
            if x.commit_id <= min { (r + x.pages as u64 * ps, w) } else { (r, w + x.pages as u64 * ps) }
        });
        let pages = self.0.pager.page_count * ps;
        let free_extents = self.0.pager.free_list().len();
        // G3: what the process holds now, against what the engine accounts.
        let rss_kb: u64 = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        format!(
            " vlog={} keyidx={} gc={} file={f}{lv} | dev_vlog_user={} dev_gc={} dev_flush={} dev_compaction={} dev_cow={} dev_superblock={} used={used} free={free} free_reusable={reusable} free_waiting={waiting} free_extents={free_extents} pages_bytes={pages} L={live} rss_mb={} cache_mb={} memtable_mb={} syncs={} synced_sb={}",
            c.write_amp_value, c.write_amp_key_index, c.write_amp_gc, w[1], w[2], w[3], w[4], w[0], w[5],
            rss_kb >> 10, self.0.page_cache_resident_bytes() >> 20, self.0.memtable_cell_bytes() >> 20,
            self.0.pager.sync_calls, self.0.pager.synced_superblocks
        )
    }
    fn free_report(&self) -> String {
        self.free_histogram()
    }
}

impl C {
    /// G2, in Dart's tool/p2 format: free extents in power-of-two size
    /// buckets, reclaimable share, free pages in the last 10% of page_count,
    /// what ends at page_count, and the space figures.
    fn free_histogram(&self) -> String {
        let e = &self.0;
        let p = &e.pager;
        let (end, min) = (p.page_count, p.min_retained_commit);
        let ps = p.page_size as u64;
        let mut hist = std::collections::BTreeMap::<u32, (u64, u64)>::new();
        let (mut total, mut reclaimable, mut last10) = (0u64, 0u64, 0u64);
        let mut tail = None;
        for x in p.free_list() {
            let n = x.pages as u64;
            let h = hist.entry(63 - n.leading_zeros()).or_default();
            h.0 += 1;
            h.1 += n;
            total += n;
            if x.commit_id <= min {
                reclaimable += n;
            }
            let lo = x.start_page.max(end - end / 10);
            last10 += (x.start_page + n).saturating_sub(lo);
            if x.start_page + n == end {
                tail = Some(format!("free extent {n} pages, {}", if x.commit_id <= min { "reclaimable" } else { "pinned" }));
            }
        }
        let tail = tail.unwrap_or_else(|| match e.vlog_stats.iter().find(|(_, v)| v.start_page + v.pages as u64 == end) {
            Some((id, v)) => format!("vlog segment {id} ({} pages, {})", v.pages, if v.sealed { "sealed" } else { "open" }),
            None => "other".into(),
        });
        let mut out: String = hist
            .iter()
            .map(|(b, (c, n))| format!("free_hist pages=[{},{}) count={c} pages_total={n}\n", 1u64 << b, 1u64 << (b + 1)))
            .collect();
        let (used, live) = e.space_used_and_live();
        let raw = live - e.sb.live_key_bytes;
        out += &format!(
            "free_total={total} reclaimable={reclaimable} in_last_10pct={last10} page_count={end} tail=\"{tail}\"\nL={live} live_raw={raw} live_key_bytes={} used={used} space_bound={} free={}",
            e.sb.live_key_bytes,
            e.space_levels().1,
            total * ps
        );
        out
    }
}

struct F(fjall::Database, fjall::Keyspace);
impl Kv for F {
    fn put(&mut self, k: &[u8], _i: u64, v: &[u8]) {
        self.1.insert(k, v).unwrap();
    }
    fn barrier(&mut self) {
        self.0.persist(fjall::PersistMode::Buffer).unwrap();
    }
}

struct R(rocksdb::DB);
impl Kv for R {
    fn put(&mut self, k: &[u8], _i: u64, v: &[u8]) {
        let cf = self.0.cf_handle("p2").unwrap();
        self.0.put_cf(&cf, k, v).unwrap();
    }
    fn barrier(&mut self) {
        self.0.flush_wal(false).unwrap();
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (engine, path) = (a[1].as_str(), std::path::Path::new(&a[2]));
    let n: u64 = a[3].parse().unwrap();
    let vlen: usize = a[4].parse().unwrap();
    let mult: u64 = a[5].parse().unwrap();

    let mut db: Box<dyn Kv> = match engine {
        "cryptand" => {
            std::fs::create_dir_all(path).unwrap();
            let mut e = Engine::create(&path.join("db.cff"), Profile::Desktop).unwrap();
            // Experiment knob (F-231): P2_FANOUT overrides the in-memory policy only.
            if let Ok(f) = std::env::var("P2_FANOUT") {
                e.policy.fanout = f.parse().unwrap();
            }
            // Experiment knob: P2_INLINE_MAX sets this database's stored inline_max (spec cap page/4).
            if let Ok(m) = std::env::var("P2_INLINE_MAX") {
                e.sb.inline_max = m.parse().unwrap();
                cryptand::limits::check_inline_max(e.sb.inline_max, e.sb.page_size()).unwrap();
            }
            Box::new(C(e, path.join("db.cff"), Default::default()))
        }
        "fjall" => {
            let db = fjall::Database::open(fjall::Config::new(path)).unwrap();
            let ks = db.keyspace("p2", fjall::KeyspaceCreateOptions::default).unwrap();
            Box::new(F(db, ks))
        }
        "rocksdb" => {
            // As nitrite-rocksdb-adapter's StoreFactory: default DB options, each
            // map a column family with optimizeUniversalStyleCompaction() (Java's
            // default budget, 512 MB), plain puts (no sync).
            let mut o = rocksdb::Options::default();
            o.create_if_missing(true);
            o.create_missing_column_families(true);
            let mut cf = rocksdb::Options::default();
            cf.optimize_universal_style_compaction(512 << 20);
            let cfd = rocksdb::ColumnFamilyDescriptor::new("p2", cf);
            Box::new(R(rocksdb::DB::open_cf_descriptors(&o, path, vec![cfd]).unwrap()))
        }
        e => panic!("unknown engine {e}"),
    };

    println!("# p2 engine={engine} n={n} value_bytes={vlen} overwrites={}", n * mult);
    let dev0 = device_written(true);
    let t = Instant::now();
    let mut buf = Vec::with_capacity(vlen);
    let mut logical = 0u64;
    let report = |db: &dyn Kv, phase: &str, ops: u64, logical: u64, t: &Instant| {
        let dev = device_written(false) - dev0;
        println!(
            "phase={phase} ops={ops} logical={logical} device={dev} wa={:.3} secs={:.0}{}",
            dev as f64 / logical.max(1) as f64,
            t.elapsed().as_secs_f64(),
            db.stats()
        );
    };

    for i in 0..n {
        let k = key(i);
        value(i, 0, vlen, &mut buf);
        db.put(&k, i, &buf);
        logical += (k.len() + vlen) as u64;
        if (i + 1) % BARRIER == 0 {
            db.barrier();
        }
        if (i + 1) % (n / 20).max(1) == 0 {
            report(&*db, "load", i + 1, logical, &t);
        }
    }
    db.barrier();
    report(&*db, "load", n, logical, &t);
    let load_logical = logical;
    let load_dev = device_written(true) - dev0;

    let total = n * mult;
    let mut seed = 0x51ED_C0DEu64;
    for op in 0..total {
        seed = next(seed);
        let i = (seed >> 32) % n;
        let k = key(i);
        value(i, op + 1, vlen, &mut buf);
        db.put(&k, i, &buf);
        logical += (k.len() + vlen) as u64;
        if (op + 1) % BARRIER == 0 {
            db.barrier();
        }
        if (op + 1) % (total / 60).max(1) == 0 {
            report(&*db, "overwrite", op + 1, logical, &t);
        }
    }
    db.barrier();
    report(&*db, "final", n + total, logical, &t);
    println!("{}", db.free_report());
    drop(db);
    let dev = device_written(true) - dev0;
    println!(
        "{engine}_wa_steady={:.3} unit=ratio",
        (dev - load_dev) as f64 / (logical - load_logical).max(1) as f64
    );
    println!("# done");
}
