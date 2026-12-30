# Benchmark results

Measured 2026-09-12 on one machine: Apple Silicon, macOS/APFS, JDK 25, Dart
stable, Rust release with `lto = "fat"`. 20 000 documents, one durability
barrier per phase. Every number is the **median of 3 runs**, and every run
discards a first pass on a fresh database, because a few thousand operations on
a cold process measure the process (and on the JVM, the interpreter).

All harness code is outside the published artifacts: Java's benchmarks are
`test` scope, Dart's are outside `lib/`, Rust's are behind a non-default
`harness` feature, and each comparison suite is a separate crate, scope or
package, so no rival engine is in anybody's dependency tree but the benchmark's.

## 1. Each implementation against its field

Sections 1 to 3 were measured on the 1.x engine and format and not repeated on Cryptand 2.

`reference/bench/run_compare.sh`. Operations per second, higher is better.
"On disk" is the file after the run; Cryptand's is after `shrink()`, which is
untimed.

### Rust: Cryptand against fjall, redb and sled

| row | **cryptand** | fjall | redb | sled |
|---|---|---|---|---|
| create | **1 410 006** | 580 545 | 777 371 | 161 454 |
| read | **10 127 864** | 1 843 113 | 3 071 745 | 1 922 954 |
| update | **1 092 349** | 419 421 | 484 330 | 288 727 |
| delete | **2 956 904** | 824 029 | 988 647 | 166 376 |
| mixed | **1 875 000** | 914 777 | 1 489 393 | 646 188 |
| on disk (MB) | **20.9** | 67.1 | 33.7 | 51.4 |

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#4C7EF3, #E0803C, #D64550, #2E9E75"}}}}%%
xychart-beta
    title "Rust: Cryptand against fjall, redb and sled"
    x-axis ["create", "read", "update", "delete", "mixed"]
    y-axis "thousand ops/s" 0 --> 10200
    bar "cryptand" [1410, 10128, 1092, 2957, 1875]
    line "fjall" [581, 1843, 419, 824, 915]
    line "redb" [777, 3072, 484, 989, 1489]
    line "sled" [161, 1923, 289, 166, 646]
```

*Bars are Cryptand; the lines are fjall, redb and sled.*

**Cryptand leads every row against all three.** The narrowest lead is mixed
against redb, 1.26×; read is 3.3× redb's. Reads call `get_ref`, a handle, in every
engine. redb is a copy-on-write B-tree with no background compaction; fjall and
sled are LSMs, closer in shape to Cryptand.

### Java: Cryptand against MVStore, RocksDB and PalDB

| row | **cryptand** | mvstore | rocksdb | paldb |
|---|---|---|---|---|
| create | 731 725 | **1 293 665** | 281 972 | 619 082 |
| read | **3 095 496** | 1 893 730 | 859 476 | 2 486 171 |
| update | **826 441** | 434 768 | 237 126 | 145 177 |
| delete | **1 912 838** | 1 357 835 | 365 345 | 191 738 |
| mixed | **1 220 238** | 1 124 206 | 383 546 | 644 790 |
| on disk (MB) | 20.9 | 33.1 | 20.3 | **10.2** |

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#4C7EF3, #E0803C, #D64550, #2E9E75"}}}}%%
xychart-beta
    title "Java: Cryptand against MVStore, RocksDB and PalDB"
    x-axis ["create", "read", "update", "delete", "mixed"]
    y-axis "thousand ops/s" 0 --> 3200
    bar "cryptand" [732, 3095, 826, 1913, 1220]
    line "mvstore" [1294, 1894, 435, 1358, 1124]
    line "rocksdb" [282, 859, 237, 365, 384]
    line "paldb" [619, 2486, 145, 192, 645]
```

*Bars are Cryptand; the lines are MVStore, RocksDB and PalDB.*

**Cryptand leads every row against RocksDB and PalDB, and every row but create
against MVStore.**

- **MVStore leads create because its `put` never reaches the device.** It is
  file-backed here (`MVStore.Builder().fileName(...)`), but its
  `auto_commit_delay` is 1 000 ms, so the whole file lands in the one
  `store.commit()` the create phase times.
- **PalDB is a write-once store**: an immutable file with a perfect-hash index.
  The `net.soundvibe` fork adds a write buffer compacted into a new file on
  `flush`, which is the only reason update and delete rows exist; read those as
  the fork's buffer, not as PalDB.
- **The Java read row is the noisiest number here.** Its phase is 5 000 reads,
  about 1.5 ms, and a single run can land below PalDB's.

### Dart: Cryptand against Hive

| row | **cryptand** | hive |
|---|---|---|
| create | **472 077** | 55 890 |
| read | **3 656 307** | 2 336 449 |
| update | **347 222** | 57 542 |
| delete | **937 383** | 56 382 |
| mixed | **450 238** | 178 527 |
| on disk (MB) | 21.2 | **10.2** |

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#4C7EF3, #D64550"}}}}%%
xychart-beta
    title "Dart: Cryptand against Hive"
    x-axis ["create", "read", "update", "delete", "mixed"]
    y-axis "thousand ops/s" 0 --> 3700
    bar "cryptand" [472, 3656, 347, 937, 450]
    line "hive" [56, 2336, 58, 56, 179]
```

*Bars are Cryptand, the line is Hive.*

**Cryptand leads every row**, by 1.57× on read and 2.5× to 16.6× on the rest.

- **Reads call `getView`**, a handle, in both, as the other two tables do.
  Cryptand's copying `get` is about 28 % slower and level with Hive.
- **A Hive `Box` keeps every value in memory**: `openBox` reads the whole file
  into a map and serves every `get` from it. `LazyBox` reads from disk but its
  `get` is asynchronous, so a row for it would measure the event loop.

## 2. The three implementations against each other

`reference/bench/run_xlang_crud.sh`: the same workload in all three, same
documents encoded before the clock starts, same keys, profile (`desktop`),
durability and pseudo-random sequence.

| row | rust | java | dart |
|---|---|---|---|
| create | **1 387 692** | 638 678 | 484 531 |
| read | **4 582 775** | 3 420 850 | 1 711 743 |
| update | **1 145 191** | 774 783 | 372 218 |
| delete | **3 093 899** | 1 711 816 | 971 628 |
| mixed | **1 822 676** | 1 195 237 | 465 344 |
| persist (ms) | 0.0 | 0.1 | 10.7 |
| shrink (ms) | 21.0 | 20.8 | - |
| file bytes | **20 840 448** | **20 840 448** | 21 102 592 |
| storage model | file-backed, segments resident | file-backed | in-memory page space |

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#4C7EF3, #E0803C, #D64550"}}}}%%
xychart-beta
    title "Cryptand: Rust against Java against Dart"
    x-axis ["create", "read", "update", "delete", "mixed"]
    y-axis "thousand ops/s" 0 --> 4600
    line "rust" [1388, 4583, 1145, 3094, 1823]
    line "java" [639, 3421, 775, 1712, 1195]
    line "dart" [485, 1712, 372, 972, 465]
```

*Bars are Rust; the lines are Java and Dart.*

**Rust leads every row, Java is second and Dart third.** Reads here call `get`,
a copy, in all three, which is why they sit below the comparison tables' rows.

**The storage model is the largest term in any gap, so read it first.** Rust and
Java write segments into the file as they go; Java also commits on a background
thread, so part of each flush lands outside the phase's clock. Dart keeps
segments in memory and places them only when it saves, which is what `persist`
costs it.

**File size.** All three hold the same live data. A full compaction writes its
output while its input is still live, so a file-backed engine ends a run with
that input's space free in front of its data; `shrink()` moves the live extents
down over it and truncates, and Rust and Java then end at the same byte count.
Dart never has that space in its file, so it has nothing to shrink, and it ends
32 pages larger.

## 3. Memory

Rust through a counting global allocator in the bench, Java as live heap after a
full GC and as the smallest `-Xmx` that completes, all three as peak RSS of one
engine per process on the comparison suite minus a process that builds the
fixtures and runs nothing.

| | |
|---|---|
| rust, heap peak inside `compact()` | 44.0 MB |
| rust, peak RSS above baseline | 70.6 MB |
| java, heap retained after `compact()` | 13.7 MB |
| java, smallest `-Xmx` that completes (fixtures alone: 40 MB) | 72 MB |
| live segments at the end of the run: rust, java, dart | 20.8, 21.6, 20.9 MB |

Against the field, peak RSS above baseline: Rust Cryptand 70.6 MB, fjall 26.9,
redb 34.2, sled 72.2. Java Cryptand needs 72 MB of heap where MVStore needs 48,
and RocksDB and PalDB fit in 40 because both keep their data off the Java heap.
Dart Cryptand peaks at about 80 MB, Hive at about 100.

## 4. Known gap

A workload where every document goes to the value log does not end at the same
file size in all three. The difference is value-log collection policy (when a
segment qualifies, and whether an emptied one is dropped), not a leak.

## 3. Dart open at 10⁷ documents (PLAN 5.5 Verify)

`dart/cryptand/tool/rss_scale.dart` (now `tool/scale.dart`), AOT (`dart compile exe`), remote Mac
(Apple M1, 16 GB, internal SSD), 2026-10-13, branch `dart-storage` 63319c3.
`build`: 10⁷ `benchDoc` documents, commit per 10⁵, desktop profile, plaintext:
6 892 027 904 B file; writer RSS 121–604 MB (sampled at each commit).
`open` (fresh process): open + 10 000 random gets, 0 missing:
**peak RSS 58 MB** (`/usr/bin/time -l`: 61 652 992 B) against the budget
128 MB (desktop page cache 64 MB + 64 MB): **PASS**. Wall 393 s (336 s user).
Under `dart run` (JIT) the same check peaks near 265 MB from the compiler alone.

## 5. Scale rungs (PLAN M6)

Remote M1, 16 GB, internal SSD, desktop profile, plaintext, `benchDoc`
(516 B logical), commit per 10^5. Dart: `tool/scale.dart` AOT; Rust:
`examples/rss_scale.rs` (build, then `read`: open + 10k uniform gets).

| rung | impl | load docs/s | file | space amp | writer RSS | get p50 / p99 uniform | read RSS | verify | bars |
|---|---|---|---|---|---|---|---|---|---|
| 10^6 | Dart (10-13) | 18 641 | 744 MB | 1.44 | 159 MB | 36 / 72 ms | 814 MB | 3.6 s sound | FAIL: F-151 |
| 10^6 | Rust (10-13) | — | 487 MB | 0.94 | — | 7.6 / 7.7 ms | — | — | FAIL: F-151 |
| 10^7 | Java (10-14) | 135 000 | 7.07 GB | 1.37 settled | 682 MB at -Xmx512m, 438 at 256m, 301 at 128m | 86 / 582 us | 220 MB | — | PASS at -Xmx128m (JVM footprint tracks -Xmx, not N); open 111 ms |
| 10^8 | Rust (10-15) | 136 000 | 44.9 GB | 0.84 settled | 281 MB | 226 / 1035 us (p999 2601) | 291 MB | — | FAIL: settle footprint 408 MB (F-161); read needed F-160 |
| 10^8 | Rust (10-15, F-161 B) | 135 000 | 43.7 GB | 0.84 settled | 189 MB | 228 / 980 us (p999 1226) | 290 MB | — | PASS: settle footprint 315 MB (was 408) |
| 10^8 | Java (10-15) | — | OOM at 15 GB | — | OOM at -Xmx128m (~2x10^7 docs) | — | — | — | FAIL: F-161 |
| 10^8 | Java (10-15, F-161 B) | ~10 docs/s after stall | 0.45 GB at 10.7 h | — | — | — | — | — | FAIL: F-164 (compactor OOM, writer stalled forever) |
| 10^8 | Java (10-17, F-167) | 87 600 | 69.1 GB | 1.34 settled | 214 MB footprint at -Xmx128m | 241 / 1051 us (p999 1653) | 182 MB footprint | — | PASS: build, read (open 304 ms), settle 203 MB footprint |
| 10^8 | Dart AOT (10-17, @8fdbc3c) | 9 655 | 70.3 GB | 1.36 | 223 MB footprint | 642 / 1422 us (zipf p50 222) | 467 MB footprint | 8.4 h sound | FAIL: read footprint (F-168, verify filter decoded per entry; fixed c4f80d9, rerun pending); settle PASS 113 MB |
| 10^8 | Dart AOT (10-18, F-168+F-169) | 9 665 | 70.3 GB | 1.36 | 221 MB footprint | 650 / 1397 us (zipf p50 223) | 246 MB footprint | 510 s sound | PASS: build, read (scan 436k rows/s), settle 113 MB |
| 10^8 | Rust (10-18, full read rung) | 136 000 | 43.7 GB | — | 145 MB footprint | 211 / 994 us (zipf p50 125); scan 1.30M rows/s | 382 MB footprint | 33 s sound | FAIL: read (F-170, scan materializes the range) |
| 10^8 | Rust (10-18, F-170 cursor) | — | 43.7 GB | — | — | 205 / 1025 us (zipf p50 122); scan 3.16M rows/s | 305 MB footprint | 32 s sound | PASS: read (open alone 230 MB) |
| 10^8 | Rust (10-18, F-171) | — | 43.7 GB | — | — | 224 / 1038 us (zipf p50 125); scan 3.08M rows/s | 180 MB footprint | 32 s sound | PASS: read (open 3 MB) |
| 10^8 | Java (10-18, full read rung) | 88 600 | 69.1 GB | — | 223 MB footprint at -Xmx128m | 241 / 1055 us (zipf p50 142); scan 623k rows/s | 189 MB footprint | 119 s sound | PASS: build, read |
| 10^8 enc | Rust (10-19, b563988) | 65 300 | 43.7 GB | 0.84 settled | 188 MB footprint | 504 / 1322 us (zipf p50 164); scan 362k rows/s | 177 MB footprint | 137 s sound | PASS: build, read, settle 288 MB (F-172..F-174) |
| 10^8 enc | Java (10-20, 3831966) | 40 200 | 69.0 GB | 1.34 settled | 237 MB footprint at -Xmx128m | 344 / 1784 us (zipf p50 204); scan 224k rows/s | 194 MB footprint | 536 s sound | PASS: build, read, settle 200 MB |
| 10^8 enc | Dart AOT (10-21) | 2 327 | 70.2 GB | 1.36 | 219 MB footprint | 2261 / 4040 us (zipf p50 538); scan 71k rows/s | 246 MB footprint | 2832 s sound | PASS on memory: build, read, settle 113 MB; speed: F-175 |
| 10^8 enc | Dart AOT (10-21, F-175 b4f74f1) | 7 347 | 70.2 GB | 1.36 | 213 MB footprint | 2262 / 3567 us (zipf p50 540); scan 72k rows/s | 250 MB footprint | 2826 s sound | PASS: build (3.8 h, was 11.9), read, settle 113 MB; reads unchanged: F-176 |
| 10^8 enc | Dart AOT (10-22, F-176 5625cf6) | 10 499 | 70.2 GB | 1.36 | 221 MB footprint | 1263 / 2444 us (zipf p50 329); scan 154k rows/s | 244 MB footprint | 1336 s sound | PASS: build (2.6 h), read, settle 114 MB; vs plain 10^8: get 1.9x, scan 2.8x, verify 2.6x |

### Mobile profile (PLAN 6.2), plaintext

Remote M1, `CRYPTAND_PROFILE=mobile` (4 KB pages, 4 MB page cache), ebf2224, 10-22. Bar (6.3): peak
footprint <= 4 MB cache + memtables + 256 MB. Java at -Xmx128m.

| rung | impl | load docs/s | file built / settled | space amp settled | build footprint | get p50 / p99 uniform (zipf p50) | scan rows/s | read footprint | verify | bars |
|---|---|---|---|---|---|---|---|---|---|---|
| 10^6 | Rust | 125 000 | 0.61 / 0.47 GB | 0.90 | 14 MB | 6 / 13 us (4) | 2.02M | 14 MB | 0.3 s | PASS |
| 10^6 | Java | 138 000 | 0.79 / 0.78 GB | 1.51 | 223 MB | 16 / 94 us (9) | 1.21M | 165 MB | 0.7 s | PASS |
| 10^6 | Dart AOT | 26 371 | 1.32 / 0.71 GB | 1.37 | 112 MB | 84 / 107 us (26) | — | 120 MB | — | PASS |
| 10^7 | Rust | 120 000 | 4.77 / 4.69 GB | 0.91 | 15 MB | 21 / 26 us (20) | 2.02M | 18 MB | 2.9 s | PASS |
| 10^7 | Java | 86 000 | 7.92 / 7.81 GB | 1.51 | 228 MB | 62 / 384 us (40) | 1.32M | 170 MB | 7.1 s | PASS (p99 4.1x the 10^6 p99, ahead of the 10^8 check) |
| 10^7 | Dart AOT | 15 317 | 7.58 / 7.06 GB | 1.37 | 121 MB | 145 / 165 us (143) | — | 123 MB | — | PASS |
| 10^8 | Rust | 65 600 | 46.5 / 93.2 GB | 1.81 | 216 MB | 484 / 938 us (313) | 1.10M | 55 MB | 53 s sound | PASS on memory (settle 127 MB); settle doubled the file: F-179 |
| 10^8 | Rust (F-179 fixed, 10-26) | 65 600 | 46.5 / 46.8 GB | 0.91 | 216 MB | — | — | — | — | PASS (settle 120 MB) |
| 10^8 | Java (ed6893d, F-177/F-178) | 16 800 | 73.0 / 72.8 GB | 1.41 | 227 MB | 1710 / 2580 us (1398) | 606k | 186 MB | 177 s sound | PASS (settle 191 MB) |
| 10^8 | Dart AOT (ed6893d) | 3 195 | 71.1 / 70.6 GB | 1.37 | 135 MB | 1268 / 1590 us (1121) | 246k | 141 MB | 536 s sound | PASS (settle 88 MB) |

## 6. Java writer scaling: concurrent vs single-writer prototype (10-27)

Branch `java-single-writer`, remote M1 / APFS, desktop profile, puts/s,
`WriterScaleBench` (one put per commit). *single* = `-Dcryptand.singleWriter=true`:
steps 3-6 of 10 §2 under one lock, the durability wait outside it. Not Level 0
(11 §1.1); a prototype to measure what concurrent writers buy.

| durability | value | mode | 1 thr | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|---|---|
| os | 100 B | multi | 456k | 506k | 455k | 512k | 544k |
| os | 100 B | single | 478k | 413k | 321k | 749k | 573k |
| os | 4 KiB | multi | 26.9k | 34.1k | 20.8k | 8.1k | 4.3k |
| os | 4 KiB | single | 29.3k | 22.8k | 12.9k | 6.7k | 2.9k |
| sync | 100 B | multi | 61 | 83 | 142 | 266 | 477 |
| sync | 100 B | single | 61 | 73 | 139 | 266 | 474 |
| sync | 4 KiB | multi | 42 | | 123 | | 361 |
| sync | 4 KiB | single | 42 | | 111 | | 355 |

- Group commit (`sync`, ~8x at 16 threads) is the same in both modes.
- `os` scales in neither mode on this host; 10 §2's 14.8x is not reproduced here.
- Single loses 20-35 % at 4 KiB: value-log encode/write no longer runs in parallel.
- Both modes lose throughput with threads at 4 KiB: F-180.

### 6.1 After F-180, optimized single writer (10-27)

F-180 fixed (`clusterIfNeeded` liveness scan due-gated). Single writer now
serializes steps 4-6 only; value-log appends (step 3) and the durability wait
(step 7) stay concurrent. Fixed total ops split across threads: `os` 160 000,
`sync` 4 000. puts/s; *multi* = `-Dcryptand.singleWriter=false`.

| durability | value | mode | 1 thr | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|---|---|
| os | 100 B | multi | 401k | 550k | 632k | 940k | 790k |
| os | 100 B | single | 447k | 529k | 706k | 792k | 901k |
| os | 4 KiB | multi | 52.8k | 41.7k | 46.8k | 36.9k | 39.3k |
| os | 4 KiB | single | 50.9k | 37.9k | 43.0k | 38.9k | 35.5k |
| sync | 100 B | multi | 64 | 87 | 178 | 317 | 629 |
| sync | 100 B | single | 64 | 81 | 149 | 295 | 576 |
| sync | 4 KiB | multi | 48 | 86 | 133 | 257 | 454 |
| sync | 4 KiB | single | 47 | 83 | 133 | 253 | 485 |

- Single vs multi within ~10 % either way (worst: 100 B `sync` 4 thr, -16 %);
  the prototype's 20-35 % loss at 4 KiB is gone.
- 4 KiB `os` at 1 thread: 52.8k (was 26.9k with 20k ops, 3.5k at 1.3 GB).

## 7. Index rung (PLAN 6.5, 10-27 to 10-29)

The 10^N documents carry one unique index (`ordReference`) and one compound
index (`custCityName` across 1000 cities, then `ordTotMinorU`), so there are
three trees. The rung runs probes, `analyze` and `verify`. The bar is peak
footprint ≤ 416 MB: 64 MB of cache, 32 MB of memtable for each of 3 trees, plus
256 MB. All runs below have `verify` sound.

| N | impl | unique probe p50 | peak footprint | result |
|---|---|---|---|---|
| 10⁶ | Rust | 7 us | 375 MB | PASS |
| 10⁷ | Rust (F-186, F-187) | 5 us, 4 segments/probe | 356–516 MB across runs | spread open (F-184) |
| 10⁶ / 10⁷ | Java, -Xmx128m (F-185) | 7 us | 233 / 220 MB | PASS |
| 10⁶ | Dart AOT | 5 us | 312 MB | PASS |
| 10⁷ | Dart AOT | 32 us | 484–509 MB | FAIL: whole-tree scans pinned every decoded node (F-184) |
| 10⁷ | Dart AOT (df8b037) | 31 us | 314 MB | PASS: unbounded scans read uncached |

Still to run: 10⁸ Rust index, 10⁷ full text, 10⁷ spatial, HNSW recall@10 at 10⁶ × 128-d.

## 8. Soak (PLAN 6.7), 24 h at 10⁸, kill -9 every 10-30 min

Remote M1 16 GB. Each cycle: reopen, `verify`, mixed load, kill -9. PASS =
all verify sound and no RSS / fd / file-size growth from first to last third.

| Impl | Run | Cycles | Verify | RSS peak MB (1st -> last third) | fds | Bytes (1st -> last third) |
|---|---|---:|---|---|---:|---|
| Rust | soak6, 11-26/27, after F-226 | 70 | all sound | 309 -> 275 | 9 | 90.06 GB flat |
| Java | soak3, 11-13/14 | 62 | all sound | 3342 -> 3299 (fixed 3 GB heap) | 23 | 140.15 GB flat |
| Dart | soak3, 11-14/15 | 59 | all sound | 295 -> 241 | 16 | 139.0 -> 143.2 GB |

Rust's earlier soaks (soak3, soak5) failed on RSS from macOS malloc keeping
freed compaction buffers resident (F-226). Logs: remote `bench/runs/soak3`, `soak6`.

## 9. Write amplification (P2, PLAN 6.8), 12-01 to 12-03

Remote M1 16 GB, internal SSD. `cryptand-compare` bin `p2` at 5f46c63 (after
F-232 disk counter, F-233 levels by size), Rust engines, desktop profile.
40 GB loaded in key order, then 3x the dataset in uniform-random overwrites.
WA = device bytes / logical bytes, device bytes from the process disk counter.
RocksDB uses the `nitrite-rocksdb-adapter` config. Logs: remote `bench/runs/p2e`.

| row | engine | load WA | total WA | steady WA | file at end | time |
|---|---|---:|---:|---:|---:|---:|
| 1000 B (inline, under vlog_min 2048) | Cryptand | 5.88 | 9.56 | 10.78 | 107 GB | 4826 s |
| 1000 B (value log, `P2_VLOG_MIN=512`) | Cryptand | 2.04 | 2.91 | 3.19 | 108 GB | 12523 s |
| 1000 B | RocksDB | 4.30 | 5.45 | 5.84 | 93 GB | 1602 s |
| 1000 B | fjall | 2.11 | no result: 7.07 at 77.2M of 158.4M ops, then killed (rc 143, cause unknown) | — | — | — |
| 4096 B (value log) | Cryptand | 1.84 | 2.32 | 2.49 | 103 GB | 4581 s |
| 4096 B | RocksDB | 3.81 | no result: 4.59 at 15.6M of 29.2M overwrites, ENOSPC | — | — | — |
| 4096 B | fjall | 2.07 | no result: 4.81 at 834 s, then hung (no progress for 9 h at 0 % CPU), killed | — | — | — |

Partial WAs are cumulative up to that point and not comparable to a total.
RocksDB 1000 B first failed on the 256 open-files default; it ran under
`ulimit -n 10240`.

Against P2: the 4096 B row lands on the model (predicted 2.3x, measured 2.32
total, 2.49 steady). The 1000 B row misses: values below `vlog_min` stay in the
key index, and Cryptand writes 1.75x more device bytes than RocksDB (9.56 vs
5.45). The fjall and RocksDB 4096 B ratios are still unmeasured.

With `vlog_min` lowered to 512 (runs/p2v, 12-03), 1000 B values go to the
value log: steady WA 3.19, 3.4x below inline and 1.8x below RocksDB, but the
run took 2.6x as long as inline, from repeated 15-22 min commit stalls
(F-235 promotion reads, F-236 GC holding every live record). The default
`vlog_min` stays until both are fixed; changing it is a spec 12 decision.

## 10. Cryptand 2 baseline (PLAN N0.1), 12-08

Remote M1 16 GB, internal SSD, at 9e383ae. Same P2 workload and output lines
in all three (`p2`, Java `bench.P2`, Dart `tool/p2.dart`): 4M keys x 1000 B
loaded in order, then 12M uniform-random overwrites (3x), commit every 10^5,
desktop profile, default `vlog_min` (values inline), `Durability::Os`. Device
bytes: whole-disk `ioreg` counter (box idle). Peak RSS: `/usr/bin/time -l`.
Live = 4M x 1009 B = 4.04 GB. Script `~/p2n0.sh`, logs remote `bench/runs/n0`.

| engine | total WA | steady WA | file | file/live | peak RSS | wall |
|---|---:|---:|---:|---:|---:|---:|
| Rust | 5.41 | 6.45 | 11.26 GB | 2.79 | 274 MB | 252 s |
| Java | 5.21 | 6.46 | 11.16 GB | 2.76 | 3.41 GB (heap 2.67 GB at end) | 308 s |
| Dart | 9.02 | 10.32 | 11.29 GB | 2.80 | 208 MB | 788 s |

R and J agree on WA; Dart writes 1.6x their device bytes for the same file
size, on the inline path (no value log in play), so the gap is in key-index
compaction, not in the vlog machinery DIVERGENCE.md lists. Java's RSS is the
JVM heap default, not engine state. G1 (WA 1.x) and G2 (file <= 1.5x live)
are missed by all three at this baseline.

## 11. Cryptand 2 rungs (PLAN N7), 12-26

Remote M1 16 GB, internal SSD, d24eba6, desktop profile, plaintext, `~/n7.sh rungs`; logs remote `~/n7-logs`. Same tools as section 5.
Every step exit 0, every `verify` sound. The 1.0 column is section 5's last passing plaintext 10^8 row (10-17/18). Footprint = peak
memory footprint. Java ran at `-Xmx192m`, 1.0 at `-Xmx128m`.

| 10^8 | Rust 1.0 | Rust 2 | Java 1.0 | Java 2 | Dart 1.0 | Dart 2 |
|---|---:|---:|---:|---:|---:|---:|
| load docs/s | 136 000 | 103 500 | 88 600 | 69 700 | 9 665 | 26 138 |
| file built, GB | 43.7 | 30.4 | 69.1 | 50.7 | 70.3 | 50.7 |
| build footprint, MB | 189 | 60 | 223 | 269 | 221 | 109 |
| settle footprint, MB | 315 | 67 | 203 | 279 | 113 | 105 |
| read footprint, MB | 180 | 125 | 189 | 276 | 246 | 196 |
| get uniform p50 / p99, us | 224 / 1038 | 180 / 598 | 241 / 1055 | 188 / 1900 | 650 / 1397 | 146 / 2410 |
| get zipf p50, us | 125 | 103 | 142 | 102 | 223 | 130 |
| scan rows/s | 3.08M | 0.93M | 623k | 519k | 436k | 383k |
| verify, s | 32 | 315 | 119 | 1 477 | 510 | 768 |

Files compare within a language only: Java's tool stores each document with its field names, Rust's goes through the name dictionary.

Regressions past 1.0, and why:
- `verify` (all three): it now recounts tree 7's live counters exactly (N5, 04 §11 invariant 10), which looks up the current version of
  every row, and decodes the value-log records. Confirmed for Rust by a profile at 2x10^6; Java and Dart do the same lookups in code.
  F-310 (12-26, after this run; the table is not rerun) replaced the lookups with one merge. On a 32.2 GB file aged by three soak cycles:
  Rust 4,450 to 117 s, Java 371 s (old code unfinished at 32 min), Dart 269 s (old code not measured).
  It still grew with age, now in random value reads: 90 to 780 s over the first nine cycles of that code's Rust soak. Reading them in file
  order avoided the slow runs in Rust (one file age tried; the soak itself is not rerun). Clones of one 34 GB file (cycle 8), beside the soak, every run sound, seconds:

  | `verify` | key order (f57c575) | file order |
  |---|---|---|
  | Rust, six pairs in turn | 126, 705, 129, 525, 124, 717 | 125, 127, 127, 129, 126, 128 |
  | Java | 430, 429, 507 | 398, 409, 401 |
  | Dart, 16 KB gap | 306, 307, 309, 292, 299, 641 | 316, 346 |

  Key order has slow periods: the disk then serves about 14,000 to 21,000 reads/s of 15 KB instead of larger ones. What starts one is
  not found, so one timing of the old code proves little. File order was not caught in one in Rust (13 runs). Java's old code was
  not caught in one either, so its gain is only the 5 to 20 % shown. In Dart file order costs a little in good periods. Its gap is 16 KB because 128 KB
  took 365 to 377 s (94 GB read for 9.3 million values) and 4 KB took 511 and 628 s.
- Scan (all three) and get p99 (Java, Dart): not profiled. Expected from separation at 64 bytes (12 §2.5): each value is now a
  second read, from the value log, and is decompressed.
- Load (Rust -24 %, Java -21 %): not profiled. Each value is now compressed and written to the value log.
- Java footprint: the heap limit was 192 MB, not 128 MB; not rerun at 128 MB.

**Soaks, 24 h at 10^8, kill -9 every 10-30 min** (f57c575, 12-26 to 12-28, `tools/soak.py`; logs `~/n7-logs`):

| | cycles (1.0) | verify | RSS peak MB (1st -> last third) | fds | GB (1st -> last third) | script's result |
|---|---:|---|---|---:|---|---|
| Rust | 38 (70) | all sound | 291 -> 202 | 9 | 35.2 -> 40.3 | PASS by the space bound (FAIL by the old 10 % rule) |
| Java | 4 (62) | cycle 4 unsound: leaked pages (F-319) | 2167 -> 2559 (fixed 3 GB heap) | 23 | 51.2 -> 53.0 | FAIL; to be rerun with the fix |
| Dart | 45 (59) | all sound | 214 -> 214 | 16 | 53.9 -> 56.5 | PASS |

Fewer cycles than 1.0 because each starts with a `verify`, which took up to 1,953 s in Rust and 1,037 s in Dart (F-310; this code has only
its first part). Rust's file grew by about 10 GB over 89 million operations, about 27 million of them puts. No page leaked and every `verify`
recounted the live bytes. CFF 2.0 collects only near its space budget, so a freshly loaded file is expected to grow towards it. The script now
fails a file only above `space_bound`, 1.75x live + 3 segments (human 12-29). This run did not log the bound; it was at least 61 GB: 424 live bytes a
document (measured at 2x10^6), 10^8 loaded less at most 17.8 million deletes. The peak was 40.3 GB. Later runs log it per cycle.

Patho at 10^6, 8 workloads, `bad=0`, all sound. Total wall, 1.0 (72e7823) to now: Rust 106 to 150 s, Java 95 to 118 s, Dart 807 to
550 s. `rangedel` is the largest part: 97, 45 and 311 s, mostly the range deletes' own scans (F-309, fixed after this run; not rerun here). 1.0's times per workload were not recorded, except `colls`
(Rust 47 to 4.5 s, Java 2.4 to 8.9 s, Dart 112 to 5.2 s), so the reason for Rust's and Java's slower totals is not established.
Peak footprint over all 8 in one process: Rust 680 MB, Java 649 MB (`-Xmx512m`, was 4.4 GB), Dart 422 MB.

## 12. Aged scan (11 §6, PLAN N6), 12-26

N documents of 600 random bytes (Dart: the bench's own documents), a full scan, 10xN random updates, the scan again. Pages read, not
time; run on f57c575 beside the N7 soak. Limits (11 §6): 1.5x and 0.3.

| | N | aged/fresh | value reads per row |
|---|---|---|---|
| Rust | 2x10^4 | 1.33x | 0.084 |
| Rust | 10^5 | 1.42x | 0.101 |
| Rust | 3x10^5 | **1.52x** | 0.109 |
| Rust | 10^6 | **1.72x** | 0.130 |
| Java | 2x10^4 | 1.09x | 0.008 |
| Java | 3x10^5 | 1.41x | 0.035 |
| Java | 10^6 | **1.77x** | 0.066 |
| Java | 3x10^6 | **3.19x** | 0.186 |
| Dart | 2x10^4, 10^5 | 0.98x | 0.061 |
| Dart | 10^6 | 0.97x | 0.061 |

After F-311 and F-312 (12-26, same machine, beside the soak):

| | N | aged/fresh | value reads per row |
|---|---|---|---|
| Rust | 3x10^5 | 1.05x | 0.077 |
| Rust | 10^6 | 1.08x | 0.080 |
| Java | 3x10^5 | 1.05x | 0.033 |
| Java | 10^6 | 1.05x | 0.058 |
| Java | 3x10^6 | 1.09x | 0.079 |

Dart's query scan (`scanTree`, not the bench's `scanDocuments`) after F-313, same 600-byte workload, value pages only: 1.01x at 2x10^4,
1.03x at 10^5.

The misses were F-311 (R, J) and F-312 (R). Dart is not like for like: it reads through a 256-page cache, compacts after every N updates,
and its documents compress to about 280 bytes. Not run at 40 GB: Rust's and Dart's benches hold every row in memory.

## 13. Cryptand 2 against the goals (PLAN G1-G4, N6), 12-24 to 12-29

P2 at 40 GB: 39.6M keys x 1000 B or 9.74M x 4096 B loaded in key order, then 3x that in uniform-random overwrites. Remote M1 16 GB,
internal SSD, desktop profile, `Durability::Os`, 175 % budget. "random" is incompressible bytes, "JSON" a compressible document. WA = the
whole-disk device counter / logical bytes. R and D ran 5ec65c7 (12-28 and 12-29, with F-316's fix; logs remote `~/p2r-logs`), J 29be2a9 at
`-Xmx192m` (12-25, 12-26; `~/n6-logs`): F-316 did not touch J. All 12 runs ended with exit 0.

R's 1000 B random row is the second of two runs. The first wrote the same (WA 1.881) but took 4 638 s: it fell behind until 17:52, when an
hour of speaker output on that Mac ended, and kept the usual pace after that. It used only 227 s more CPU, so other use of the machine is the
likely cause; what ran was not recorded.

| row | | load WA | total WA | steady WA | peak file, GB | bound, GB | max RSS, MB | wall, s |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 1000 B random | Rust | 1.170 | 1.870 | 2.103 | 69.58 | 70.75 | 197 | 3 352 |
| | Java | 1.171 | 1.882 | 2.120 | 69.44 | 70.75 | 360 | 8 684 |
| | Dart | 1.168 | 1.867 | 2.100 | 69.38 | 70.75 | 254 | 10 203 |
| 1000 B JSON | Rust | 0.757 | 0.913 | 0.966 | 68.86 | 70.75 | 196 | 2 459 |
| | Java | 0.759 | 0.919 | 0.972 | 68.96 | 70.75 | 374 | 7 041 |
| | Dart | 0.758 | 0.920 | 0.974 | 68.86 | 70.75 | 254 | 8 670 |
| 4096 B random | Rust | 1.034 | 1.445 | 1.582 | 67.64 | 70.32 | 192 | 1 553 |
| | Java | 1.043 | 1.461 | 1.600 | 67.71 | 70.32 | 354 | 3 314 |
| | Dart | 1.037 | 1.466 | 1.609 | 67.67 | 70.32 | 238 | 3 699 |
| 4096 B JSON | Rust | 0.523 | 0.547 | 0.555 | 67.32 | 70.32 | 192 | 1 000 |
| | Java | 0.526 | 0.551 | 0.559 | 67.31 | 70.32 | 380 | 3 274 |
| | Dart | 0.523 | 0.548 | 0.556 | 67.18 | 70.32 | 242 | 3 455 |

**Rerun after N8** (12-30, 1000 B random only, eed0cc9: F-315, F-307 and F-323; logs remote `~/n8-logs/p2-fit`, `p2-eed0cc9`):

| | total WA | steady WA | peak file, GB | bound, GB | max RSS, MB | wall, s |
|---|---:|---:|---:|---:|---:|---:|
| Rust | 1.886 | 2.125 | 69.94 | 70.75 | 166 | 2 660 |
| Java | 1.909 | 2.143 | 69.74 | 70.75 | 347 | 8 457 |
| Dart | 1.890 | 2.130 | 70.11 | 70.75 | 268 | 9 491 |

G1 and G2 are met. G3 and G4 are still missed in all three. The human kept both targets and accepted the misses (12-30). G4: processor
time alone is over 1 602 s (R 2 282, J 10 167, D 9 083, user + sys) and collection and compaction share the writer's thread; a second
thread might bring R close, not J or D. RocksDB ran with its default memory budget, not 160 MB. G3: the JVM alone takes 141-247 MB; D's
excess is not explained.

| goal | limit | result |
|---|---|---|
| G1 write amplification | total <= 2.3 random, <= 1.5 JSON; load <= 1.2 | **met** in all 12: worst 1.882, 0.920 and 1.171. The limit was set for 4 GB; it holds at 40 GB too |
| G2 space | file <= 1.75x live + 3 segments, at every point | **met** in all 12: worst 69.58 of 70.75 GB. Free gaps do not grow with size: 8.1 % of the file at 4 GB, 4.5 % at 40 GB (R, 1000 B random) |
| G3 memory | max RSS <= 160 MB | **missed** in all 12: R 192-197, D 238-254, J 354-380 MB (F-315) |
| G4 speed, P2 | wall <= RocksDB's 1 602 s at 1000 B | **missed**: R 2.1x, J 5.4x, D 6.4x (F-307). No 4096 B comparison: RocksDB filled the disk and has no complete row |
| G4 speed, reads | get p50 <= 1.0's, 10^8 documents | **met**: R 180 (was 224), J 188 (241), D 146 us (650), section 11. The p99 is not a goal; it rose in J (1055 to 1900) and D (1397 to 2410) |

RocksDB's 1 602 s is section 9's run of the same workload. It wrote 5.45x the logical bytes and ended at 93 GB.

Where the bytes go (R, 1000 B random, GB written):

| | value log, user | value log, collection | key index | internal trees |
|---|---:|---:|---:|---:|
| 40 GB | 163.3 | 60.6 | 71.2 | 0.5 |
| 40 GB, before F-316 | 163.3 | 72.3 | 71.2 | 18.4 |
| 4 GB, before F-316 | 16.5 | 6.4 | 4.1 | 0.2 |

The 40 GB row's four columns add up to 295.7 of the 298.8 GB the disk counted; the rest was not written by the engine's own writes.

- The value log follows the model (04 §6.10): (user + moved) / user is 1.37 at both sizes, model 1.38.
- The key index does not: 71.2 GB is 0.45x the logical bytes, where the model says about 0.2. At 4 GB it is
  0.25x. Both sizes reach level 3; why the larger one merges more was not looked into.
- F-316's fix saved Rust 30.4 GB of 329.2 at 1000 B random and Dart 18.4 of 316.8: pages of tree 7, written once per changed segment
  before and once per commit now. Rust (298.8) and Dart (298.4) now write a little less than Java (300.9).

Aged scan (section 12), after F-311 to F-313: at most 1.09x fresh and 0.080 value reads per row, up to 10^6 documents in R, 3x10^6 in J
and 10^5 in D. The 1.5x and 0.3 of 11 §6 hold with room.

## Running it

```bash
reference/bench/run_compare.sh      # section 1
reference/bench/run_xlang_crud.sh   # section 2
reference/bench/run_all.sh          # the design-model suite, README.md
```

Each takes an optional document count and mixed-operation count. Read
`README.md` beside this file before comparing two columns: it says, row by row,
which are comparable across implementations and which are not.
