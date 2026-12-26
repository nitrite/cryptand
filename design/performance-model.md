# Performance model

What the format's structure predicts, and what was measured. A number here is a
**prediction** unless it is marked measured or cites `reference/bench/RESULTS.md`.
Predictions are kept when they miss, with the miss beside them. §11 has the list.

This describes CFF 2.0. Measurements marked **(1.x)** were taken on the earlier
design, which kept values inline below a quarter page and clustered the value log
by promotion; they were not repeated on 2.0.

---

## 1. Parameters

Assumed throughout, all from the spec's defaults.

The `desktop` profile unless stated; `12-profiles.md` gives the others, and
§10 covers `mobile`.

| | |
|---|---|
| page size | 8192 B; payload 8160 B. §2's leaf arithmetic is quoted at 4096 B so it can be read against the `mobile` profile too; at 8 KiB every fanout below doubles and every height shrinks by one bucket |
| `inline_max` | 64 B; longer values go to the value log, in every profile |
| `value_codec` | LZ4 per record; none when encrypted |
| `blob_threshold` | 256 KiB |
| `fanout` (T) | 4 (8 until F-231) |
| levels (L) | 4 at 10⁷ documents |
| `l0_trigger` | 4 |
| `overlap_bound` | 2 |
| filters | **16 bits/key above the last level** (≈0.33 % measured), 10 at the last level (≈1.7 % measured) — blocked-Bloom rates, `spec/04-segments.md` §2.4 |
| `space_budget_pct` | 175: file ≤ 1.75× live uncompressed bytes + 3 value-log segments |
| document shape | 20 fields, names averaging 12 B, values averaging 20 B |
| id | snowflake `i64` — ids share a long common prefix |

Two derived quantities drive everything below.

**Logical record** `R` = user key (16 B) + value (500 B) = **516 B**.

**Merged footprint** `K` — what compaction actually rewrites per entry:

```
internal key, prefix-compressed   ~13 B
cell overhead (suffix_len varint,  ~4 B     kind_flags, and the 2-byte
  kind_flags, cell pointer)                 cell pointer (04 §2.2)
value-log pointer                  16 B
                                  ─────
K                                 ~33 B          k = K/R = 6.4 %
```

**Measured: 33.1 B**, from 121.9 entries per leaf at a 4 KiB page
(`reference/dart/cryptand/bench/p1_height.dart`). The model said 32 B and the
first implementation measured **34 B**; `04-segments.md` §2.2 was then changed
to share `value_kind` with the entry flags and to omit `value_len` for the two
kinds whose width is fixed at 16, which recovered two of those bytes. The
remaining 1 B over the model is the prefix-compressed key, which runs ~13 B
rather than 12 on snowflake-shaped ids.

**`k` = 6.4 % is the number the whole write argument rests on.** Compaction
rewrites 6 % of the data, not 100 % of it.

## 2. Fanout and segment height

Leaf cell in a data segment ≈ 33 B → **~122 entries per leaf**. Internal cell
(separator ~5 B + 8 B child + 8 B count + 2 B pointer) ≈ 24 B → **~172 children
per internal page**.

Both are **measured**, not derived — the second column is what
`bench/p1_height.dart` reports at 10⁶ documents, and the first is the model:

| | model | measured |
|---|---|---|
| entries per leaf | ~127 | **121.9** |
| children per internal page | ~169 | **171.9** |

| entries | segment height |
|---|---|
| ≤ 122 | 1 |
| ≤ 21 k | 2 |
| ≤ 3.6 M | 3 |
| ≤ **619 M** | 4 |

Because values are separated, a data segment's leaves hold pointers rather than
documents, so a segment holding 3.6 M documents is 3 levels deep and ~115 MB of
key index — of which the interior is ~1 MB and stays cached permanently.

**Prediction P1 — CONFIRMED.** Segment height ≤ 4 for every collection below
613 M documents at 4 KiB pages, and the interior of the last level's key index
fits in under 2 MiB per 10⁷ documents.

*Measured* (`reference/dart/cryptand/bench/p1_height.dart`, 4 KiB pages,
snowflake ids, the 20-field document below): height 2 at 10⁴, height 3 at 10⁵
and 10⁶, capacity **619 M** at height 4, and an interior of **192 KiB** at 10⁶
documents — **1.88 MiB** extrapolated to 10⁷. The interior is 0.6 % of the
extent at every size measured, which is the property the claim is really about:
the part of the key index that has to stay cached is negligible.

The first implementation measured 548 M and 2.03 MiB, missing both. The gap was
two bytes per leaf cell, and `04-segments.md` §2.2 was changed to recover them
rather than the prediction being relaxed.

## 3. Write amplification — the main claim

Device bytes written per logical (uncompressed) byte, sustained random
overwrites over a dataset much larger than RAM.

### 3.1 Cryptand

With `c` the stored size over the raw size (1.0 for incompressible or encrypted
values, about 0.6 for JSON-like ones):

| component | model, 1000 B random | measured, 4 GB | measured, 40 GB |
|---|---:|---:|---:|
| value written once, `c` | 1.0 | 1.02 | 1.02 |
| collection | 0.38 `c` | 0.39 | 0.45 |
| key index: flush and compaction | 0.2 | 0.25 | 0.45 |
| internal trees | not modelled | 0.01 | 0.12 |
| **total** | **1.6** | **1.70** | **2.06** |

Measured: Rust, 175 % budget, load included, RESULTS §13. There is no WAL row,
because the value-log record is the durability record.

- **Collection matches the model** (`spec/04-segments.md` §6.10): moved plus user
  bytes over user bytes is 1.37 at both sizes, against 1.38. The
  measured column also holds 0.08 of internal-tree pages at 40 GB, written by the
  commits that end a move. Those pages came from writing one small tree many times
  per commit, fixed after this run (F-316).
- **The key index does not match.** The model takes a fixed five rewrites per
  entry. The real count is higher at 40 GB than at 4 GB, though both reach the same
  deepest level; about 60 % of it is merging within level 2 and into the last
  level. Why it grows was not looked into. At 4096 B the same index is spread over
  four times the bytes and the total is 1.50.
- **Compressible values cost about half**: totals of 1.03 at 1000 B and 0.58 at
  4096 B.
- **The budget sets the collection term**: 150 % gave a 2.27 total at 4 GB, 175 %
  1.70, 200 % 1.48.

### 3.2 Fjall

Fjall separates values above a threshold and quotes ~2–3× write amplification.
Predicted on the same workload with separation active:

| component | cost |
|---|---|
| journal — **the full record**, before anything useful happens | 1.00× |
| flush: value to the value log | 0.97× |
| flush: key to the SST | 0.06× |
| levelled key compaction, T×L ≈ 10 | 0.62× |
| value-log GC | 0.25–1.00× |
| **total** | **2.90 – 3.65×** |

If the value falls below Fjall's separation threshold, it is merged like a key
and the figure goes to 12× or worse. There is no complete measurement: at 1000 B
a run had reached 7.07 at 77M of 158M operations when it was killed (RESULTS §9).

### 3.3 RocksDB, as `nitrite-rocksdb-adapter` uses it

No key–value separation (BlobDB is not enabled), leveled compaction. Predicted
12 – 32×; **measured 5.45×** at 40 GB and 1000 B, so the model was far too
pessimistic about RocksDB. At 4096 B it stood at 4.43 with 13.6M of 29.2M
overwrites done when the disk filled.

### 3.4 MVStore and Hive

MVStore copies the root-to-leaf path per commit and, because a chunk is only
free when every page in it is dead, must rewrite live pages to reclaim space.
Hive appends at 1× and then requires a **full file rewrite** at `compact()` —
its 1× is an accounting artifact, not a property.

### 3.5 The claim

**P2, as first written:** 1.4–1.6× fewer device bytes than Fjall and 4–9× fewer
than RocksDB, with throughput following the same ratios.

**What was measured, 40 GB, 1000 B random:**

| | total WA | vs Cryptand | wall |
|---|---:|---:|---:|
| Cryptand, R / J / D | 2.06 / 1.88 / 1.98 | | 3 504 / 8 684 / 10 660 s |
| RocksDB (as used) | 5.45 | 2.6–2.9× more | 1 602 s |
| Fjall | no complete run | | |

- **Bytes: fewer, but by 2.6–2.9×, not 4–9×.** The Fjall half is not established.
- **Throughput: refuted.** Fewer bytes did not make the run faster. RocksDB
  finishes in under half of Rust's time (F-307).

*Measure:* bytes written to the device, not to the file, and at least 3× the
dataset in overwrites, so that compaction and collection reach a steady state.

## 4. Write concurrency

| engine | scaling limit |
|---|---|
| **Cryptand** | one `fetch_add` on `next_seq` and one on the value log's tail; sharded memtables; one committer. Writers share no buffer or file offset; a commit group shares one barrier |
| Fjall (as used) | `SingleWriterTxDatabase` — **literally one writer**; its optimistic mode still shares one journal |
| RocksDB | concurrent memtable insert, but one WAL file and a group-commit leader; plateaus a few threads in |
| MVStore | one store-wide commit lock |
| Hive | one box, one isolate |

**Prediction P3.** *In a durable mode* (`sync` or `full` — see below for why
that qualifier is load-bearing), insert throughput scales near-linearly with
writer threads, because one commit barrier is amortized over a commit group that
grows with the thread count. At 16 writer threads: **≥ 2× RocksDB**,
**≥ 3× Fjall** as `nitrite-rust` configures it, **≥ 5× MVStore**.

**The qualifier is not a hedge, and an earlier draft's omission of it made the
prediction unmeasurable.** Measured on the reference write-protocol
implementation (`reference/rust/cryptand-write`, macOS/APFS, 512-byte values),
1 → 32 writer threads: **14.8×** under `sync`, and **0.84×** — that is,
*negative* scaling past two threads — under `os`. Both are honest measurements
of "insert throughput versus writer threads". They disagree because the shared
cost is different: in a durable mode it is a barrier, which amortizes, and in a
non-durable one it is the host's write path, which on that platform does not
scale with threads no matter how the writes are laid out. Report the
non-durable configuration as its own line; it is a measurement of the operating
system, not of this design.

*Measure:* 1, 2, 4, 8, 16, 32 writer threads inserting disjoint and overlapping
key ranges; report throughput, p50/p99 latency, and CPU seconds per operation.
Report the overlapping case separately — that is where conflict detection and
memtable-shard collisions show up.

**Where P3 is fragile:** if the committer becomes the bottleneck (one thread
building segments for many writers), scaling stops early. The mitigation is in
the format: segments are immutable, so building them can move off the committer.
One flush now builds one segment from all shards (`spec/10-transactions.md`
§2.1.1), so it is not split by shard.

Measured, by injecting the per-batch cost a committer that builds segments would
pay (1 versus 16 writers, `sync`): **9.23×** at zero, 8.72× at 25 µs per batch,
6.68× at 100 µs, **3.49×** at 400 µs. So the fragility is real and it has a
budget: segment building above roughly 100 µs per batch costs scaling.

## 5. Read cost

```
point read = manifest key-range prune                          0 I/O
           + filter probes over candidates                     0 I/O (cached)
           + 1 leaf read at the last level (interior cached)    1
           + expected extra descents from filter false          0.026
             positives (range-partitioned tiers cap candidates
             at 9; 16-bit filters above the last level)
           + 1 value-log read at an unrelated offset            1
                                                              ─────
                                                          ≈ 2.0 device I/Os
```

Two, not three. A cold whole-document read is one leaf read plus one value read;
the interior of the key index is small enough to stay resident (§2), and filter
blocks come from the page cache. §9 records this as a deliberate loss against an
engine that inlines values.

**Be careful comparing this to the previous design.** A copy-on-write B+tree
with values inline also cost ~3 *page* reads, but two of those were cached
interior hits and the leaf carried the document — **1 real I/O**. Key–value
separation makes it **2**. Point reads of whole documents roughly double in
I/O count; that is the plain cost of the write path and
`design/tradeoff-analysis.md` §1.1 accounts for it rather than averaging it
away.

| engine | predicted cold point read |
|---|---|
| **Cryptand**, value > `inline_max` | **2 I/Os + 1 field decode** |
| **Cryptand**, value ≤ `inline_max` | **1 I/O + 1 field decode** |
| MVStore | 1 I/O + full Java deserialization |
| RocksDB (JNI) | 1–2 I/Os + JNI + full Kryo decode |
| Hive | 1 I/O + full adapter decode, **after** the whole key index is already resident |
| Fjall | bloom probes across levels + 1–2 block reads + a blob read for separated values + full bincode decode |

Key–value separation costs one extra I/O for a separated value. Three things pay
it back:

- **The key index is 6 % of the data**, so its interior stays cached even when
  the database is far larger than RAM. The descent is usually pure CPU.
- **Key-only reads never touch the value log.** Index scans, counts, existence
  checks and covering queries are served entirely from the key index — and
  Nitrite does a great deal of exactly this.
- **Projections decode one field, not the document.** The value encoding's
  sorted `(name_ref, offset)` table makes `doc["price"]` one pass and a slice.
  **Measured at 11× cheaper than a full decode for one field, 6× for two**; the
  table is varint-encoded, so it is a forward scan rather than the binary search
  an earlier draft described (`02-value-encoding.md` §5.2).

**Prediction P4.** Cold point reads of whole documents: at parity with Fjall
(which also separates), and **up to 2× slower than MVStore and Hive**, which
inline everything. Warm, or with a value cache, the gap closes. On projections
touching ≤ 25 % of a document's fields: **≥ 3× MVStore, ≥ 2× Fjall**, because
decode dominates. On key-only index scans: **≥ 5×**, because no value is read at
all. *Measure:* `find(eq(id))` cold and warm, with 1-field, 5-field and
all-field projections, plus a covering index scan.

*Measured, 10⁸ documents, uniform-random `get`* (RESULTS §11): p50 180 µs in
Rust, 188 in Java and 146 in Dart, all below 1.x; p99 598, 1 900 and 2 410 µs,
where Java and Dart are worse than 1.x. The engine-to-engine comparison at that
size was not run.

P4 is deliberately the least flattering prediction in this document. It is the
one an implementation is most tempted to quote selectively.

### 5.1 Scans

Because the last level is disjoint, a scan merges one segment per level plus L0
— a bounded heap of ~5, not an unbounded N-way merge. Advancing is a pointer
bump inside a leaf and a heap step across segments, with **no re-descent from the
root per row**.

**Prediction P5.** A paged walk over a whole collection costs ~1.0–1.2× one full
scan, and `nitrite-rust`'s measured 40.4× collapses to that. *Measure:* the exact
harness from `research/nitrite-survey.md` §7 — 20 k rows of ~1 KB, 400 per page,
paged walk vs full scan.

P5 is the most defensible prediction here: the cause of the 40.4× is known and
named (no cursor, `higher_key` re-descends from the root) and the spec fixes
exactly that.

### 5.2 Scans that return whole documents — the load-bearing one

Everything above assumes values adjacent in key order are adjacent on disk.
Data loaded in key order has that for free; randomly updated data loses it.

Take an inline-value engine as the baseline: ~8 documents of 500 B per 4 KiB
page, so `N/8` sequential page reads for *N* documents.

| state of the value log | reads for *N* documents | ratio |
|---|---|---|
| key-ordered | `N/127` key + `N/8` value, both sequential | **≈ 1.06×** |
| fully scattered | `N/127` key + up to `N` **random** value reads | **≈ 8×** in read count, and worse in time |

`value_reads_per_scanned_row` (`spec/13-operations.md` §6) is the metric: `1/8 =
0.125` when order holds, near `1.0` when it does not.

Two mechanisms close the gap in CFF 2.0:

- **Collection writes survivors in key order** (`spec/04-segments.md` §6.8), so
  old data ends up in key-ordered runs, one per job.
- **Pointer-sorted readahead** (§8.1 there, a MUST): a cursor reads values in
  `(segment, offset)` order over a window of at least `readahead_window`, and
  reads each page once. A page shared by two windows must be kept between them.
  Without that the ratio grew with size, to 3.19× in Java (F-311).

**Prediction P8 — CONFIRMED on 2.0, at the sizes tried.** After random updates of
10× the database's size, a full scan costs **≤ 1.5×** the same scan on a fresh
database, and `value_reads_per_scanned_row` stays **below 0.3**.

*Measured* in pages read (RESULTS §12):

| | documents | aged / fresh | value reads per row |
|---|---:|---:|---:|
| Rust | 10⁶ | 1.08× | 0.080 |
| Java | 3×10⁶ | 1.09× | 0.079 |
| Dart, query scan | 10⁵ | 1.03× | 0.08 |

Not measured at 40 GB. Each job orders only its own victim, so the number of runs
grows with the database; the window has to stay ahead of it.

P8 is the failure mode that would otherwise be found by a user a year in,
reported as "the database got slow", and never traced. It is a **mandatory
conformance test** (`spec/11-conformance.md` §6), not merely a benchmark.

The 1.x design got this from promotion into a clustered tier and a bound on
"locality debt". It measured 1.00×, at the cost of a second write for every
surviving value. 2.0 removed both.

### 5.3 Latency, not just throughput

**Prediction P9.** Under sustained write plus forced compaction: write p99 stays
within **5×** p50 (the quadratic backpressure curve of
`spec/10-transactions.md` §6, plus compaction pacing), and on `mobile` **no
foreground operation exceeds 8 ms** (`spec/12-profiles.md` §4). *Measure:* a
latency histogram under a fixed offered load with compaction forced, on a real
mid-range Android device — not an emulator, whose thermal and scheduling
behaviour resembles nothing.

P9 matters more than any throughput number for the Flutter case: a dropped frame
is visible and a 10 % throughput difference is not.

### 5.4 Read tail

**Prediction P10.** `segments_probed_per_lookup` p99 ≤ 2 and p99.9 ≤ 3, at every
database size. *Measure:* the required metric of `spec/13-operations.md` §6 under
a uniform-random point-read load. This validates range-partitioned tiers and the
per-level filter allocation; if it fails, one of the two is not being
implemented.

P10 survived the filter correction of `spec/04-segments.md` §2.4 with room to
spare: at the measured 0.33 % blocked-Bloom rate the expected extra descents are
0.026, so p99 is 1 and p99.9 is 2.

**Measured, and CONFIRMED — with one condition the prediction did not state.**
`reference/dart/cryptand/bench/p10_read_tail.dart`, 20 000 uniform-random point
reads after random-order inserts plus updates over half the key space, at
`desktop` shape:

| documents | p50 | p99 | p99.9 | max | mean | level shape |
|---|---|---|---|---|---|---|
| 10 000 | 1 | 1 | 1 | 2 | 1.00 | L1: 4 seg / 2 groups |
| 25 000 | 1 | 1 | 2 | 3 | 1.01 | L0 3, L2 4 |
| 50 000 | 1 | 1 | 1 | 1 | 1.00 | L3 4 |
| 100 000 | 1 | 1 | 1 | 1 | 1.00 | L3 7 |
| 200 000 | 1 | 1 | 1 | 1 | 1.00 | L3 13 |

(All of this is 1.x; not repeated on 2.0. Re-measured in phase 9 after compaction became stepwise. The benchmark now
drains the level policy explicitly before probing — a `flush` does only
`compaction_step_bytes` of the cascade on the caller's thread, so the settled
shape has to be asked for. Draining is *not* `compact()`: it runs the level
policy to quiescence, which is what a real engine's background compaction does,
rather than flattening everything into the disjoint last level.)

**The condition is the early exit of `spec/04-segments.md` §4.** This
prediction's arithmetic counts filter false positives and nothing else, which
is the whole story only for a reader that stops at the first candidate holding
the key. A reader that examines every candidate — what §4 *requires* absent a
level-discipline proof — also probes every segment legitimately holding an
older version, and the same databases then measure p99 3 and p99.9 4 at 25 000
documents, outside the bound. P10 is a claim about a reader that takes the
early exit, and §4 now states the ordering that makes the proof available
(descending `segment_id` within a level).

**The sentence that followed was also wrong, and the control is what showed
it:** "it is range partitioning that bounds the tail, and the filter only has to
be good, not excellent." Measured the other way round at 2×10⁵ documents — with
range partitioning intact, removing the filter takes the mean from 1.01 to 3.91;
with the filter intact, removing range partitioning (`overlap_bound = tier_width`)
leaves it at 1.01. Range partitioning is worth 1.64 probes only once the filter
is gone, and one step of tail (p99 1 vs 2) when it is not.

**And the write load decides whether this is measurable at all.** The first
version of the benchmark inserted keys in ascending order and reported p99 = 1
for every shape, controls included — because sequential inserts give each
memtable flush a disjoint key range, so manifest pruning alone leaves one
candidate and there is no tail to bound. `spec/11-conformance.md` §6's
read-tail test therefore specifies the write load, not just the read load.

## 6. Space

**Encoding density**, per the assumed 20-field document, before page compression:

| encoding | estimate | measured |
|---|---|---|
| Java serialization | ~900–1400 B | — |
| bincode (`Value::Document`) | ~820 B | — |
| JSON | ~740 B | **661 B** |
| Hive adapters | ~600–700 B | — |
| Kryo (registered) | ~500–600 B | — |
| **CVE, every name inline** | ~730 B | **639 B** |
| **CVE with a per-tree name dictionary** | **~485 B** | **388 B** |
| **CVE + LZ4** | **~330 B** | on by default in 2.0; not measured on this document |

The win is that `"customerAddressLine1"` is stored once per *tree*, not once per
*document*: the dictionary alone recovers 251 B of a 639 B document, 39 %.

The measured column is `reference/dart/cryptand/bench/p4_p6_decode.dart` at the
document shape below (realized: 11.6 B names, 17.2 B values). Both absolutes
land ~20 % under the estimate because the realized values are slightly shorter
than the assumed 20 B; the **ratio** is the portable number, and CVE:JSON
measured **1 : 1.70** against a predicted 1 : 1.53. CVE is *relatively* denser
than the model claimed.

**Space amplification** (allocated ÷ live) is the one place Cryptand is
deliberately not best in class:

| engine | predicted |
|---|---|
| RocksDB, leveled | 1.1 – 1.3× |
| **Cryptand**, every profile | **up to 1.75×** live uncompressed bytes, plus three value-log segments. Measured 1.68–1.72× at 40 GB under steady overwriting |
| Fjall | 1.2 – 1.8× |
| MVStore | 1.3 – 2.0× |
| Hive | **unbounded** until `compact()` |

That is the price of the write path, and it is a knob: a lower
`space_budget_pct` buys space back with more collection, so it trades directly
against P2 (§3.1). The bound is on uncompressed bytes. Compression therefore
lowers writes first; under steady overwriting a compressible database still
fills its budget (68.8 GB for 40.3 GB live, RESULTS §13).

**Prediction P6.** Absolute file size for 10⁶ documents with 3 indexes:
**≤ 0.6× MVStore, ≤ 0.8× Fjall, ≤ 0.5× Hive after growth** — because the
encoding is 1.5–2.5× denser, which more than covers the higher amplification.
With a Zstd dictionary trained on the collection (`spec/01-container.md` §7),
**≤ 0.35× MVStore**; small structurally-similar documents are exactly the case a
dictionary is for, and exactly the case Nitrite stores.
*Measure:* `du` after load, after 10⁶ random updates, and after an idle period
long enough for compaction and GC to settle.

### 6.1 Encryption

Predictions, like everything else here.

| | effect |
|---|---|
| open latency | **+250 ms** (`mobile`) / **+500 ms** (`desktop`), once, from Argon2id at `spec/12-profiles.md`'s parameters. Dominates opening an encrypted database and is meant to |
| peak RSS at open | **+64 MiB** (`mobile`) / **+256 MiB** (`desktop`), transient. Note this is 16× `mobile`'s entire steady-state page-cache budget — it is the one moment an encrypted phone database is memory-hungry |
| sustained throughput | **~0 %** on any device whose storage is slower than 1–3 GB/s per core, which is every phone and every SATA SSD. On fast NVMe, expect single-digit percent |
| file size | **+0.4 %** from per-page tags; **+24 B** per separated value-log record (16-byte tag + 8-byte clear nonce), so ~5 % on a 500 B value. An encrypted file also stores values uncompressed (`spec/14-security.md` §7) |
| point read | unchanged in I/O count; one page decrypt added, ~1 µs at 4 KiB |
| filter probe on a cache miss | **a page decrypt instead of a 64-byte read** — the one place encryption changes an algorithmic property rather than adding a constant |
| vector search | zero-copy `mmap` unavailable; resident memory becomes the implementation's to bound (`spec/09-vector.md` §2) |

**Prediction P11.** With encryption enabled, sustained insert and point-read
throughput on a mid-range Android device and on a SATA SSD stay within **5 %** of
the unencrypted figures, and open latency rises by the Argon2id cost and nothing
else. On NVMe the throughput gap is **≤ 15 %**. *Measure:* the full §8 matrix
run twice, `cipher = 0` and `cipher = 1`, reporting open latency separately from
steady-state throughput — averaging them together is how an encryption overhead
number becomes meaningless.

P11 is the prediction most likely to be *pleasantly* confirmed: XChaCha20 is
faster than the storage under it on every device that matters, and the honest
cost of encryption here is a slower open, not a slower database.

**Partially measured — and the open half did not confirm.**
`reference/dart/cryptand/bench/p11_encryption.dart`, Apple M2 Pro, pure Dart,
single-threaded, with Argon2id verified against RFC 9106 §5.3:

| half | measured | against |
|---|---|---|
| open, `mobile` (t 3, m 64 MiB, p 1) | **405 ms** | "~250 ms on a mid-range ARM" |
| open, `desktop` (t 4, m 256 MiB, p 4) | **2183 ms** | "~500 ms" |
| steady state, per 4 KiB page | 53.9 µs encrypt, 53.5 µs decrypt — **73 MiB/s** | — |

The open half is a real miss and `spec/14-security.md` §3.2 now carries it: the
targets were costed against a native implementation with parallel lanes, and
`mobile` — the profile whose whole rationale is a phone UI, and the one most
likely to be running an interpreted or JIT runtime — is `p = 1`, so it has no
lanes to recover with. §3.2 now names the three conforming ways out, of which
using a hardware-backed platform keystore (`kdf = 0`) is the best on a phone and
removes the cost entirely.

The steady-state half is **not** measured against P11's terms and should not be
read as if it were. This implementation has no storage under it — extents are in
memory — so the ratio P11 predicts cannot be formed. 73 MiB/s is the cost of the
*primitive* in the slowest reasonable implementation of it (scalar Dart, no
SIMD); a vectorised ChaCha20 in Rust or Java runs several times faster. The
number's use is as the constant a real-device measurement will divide by, and on
that reading it is a warning: a pure-Dart SDK is cipher-bound rather than
storage-bound, which inverts P11's premise for that SDK specifically.

## 7. Memory

| engine | scales with |
|---|---|
| **Cryptand** | page-cache budget + memtable budget + filters for resident segments + manifest + name dictionaries |
| MVStore | page cache + live Java objects |
| RocksDB | block cache + memtables + resident index/filter blocks, all off-JVM-heap |
| Fjall | block cache + memtables |
| Hive | **every key of every open box**, plus every value in a non-lazy box |

**Prediction P7.** Resident set for a 10⁶-document database with a 16 MiB cache
budget stays within 25 % of that budget; Hive's grows linearly with document
count. *Measure:* RSS after opening and after a full scan, at 10⁴/10⁵/10⁶
documents. This is the prediction most likely to be a landslide, and the one
that matters most on a phone.

*Measured, P2 at 40 GB, `desktop`* (budget 64 MiB cache + 32 MiB memtable): peak
RSS 191–197 MB in Rust, 234–263 in Dart, 354–380 in Java. It does not grow with
the database, but it misses the 160 MB goal in all three (F-315).

## 8. Benchmark plan

Existing harnesses, extended rather than replaced:

| | harness |
|---|---|
| Java | `nitrite-java/nitrite-jmh` |
| Rust | `nitrite-rust/nitrite-bench` (criterion; already covers CRUD, index, spatial, FTS, concurrency, transactions, and comparison against SQLite/redb/sled) |
| Flutter | new; `benchmark_harness` over the same generated dataset |

**Same dataset in all three**, generated from one seed and exported once as a
Cryptand file, so all three SDKs measure identical bytes.

Matrix: `{ MVStore, RocksDB, Hive, Fjall, Cryptand(mobile), Cryptand(desktop),
Cryptand(desktop, encrypted) }
× { 10⁴, 10⁵, 10⁶, 10⁷ docs } × { 0, 1, 3 indexes } × { insert, point read,
range scan, paged scan, update, delete, mixed 80/20 } × { 1, 4, 16 writer
threads }`.

**Run the mobile matrix on a real mid-range Android device and a real iPhone,**
not an emulator or a simulator. Thermal throttling and big.LITTLE scheduling
decide whether the mobile profile is usable, and neither shows up on a desktop.

Two workloads exist specifically to test the claims added for sustained writes:

- **`random-write-8x`** — uniform-random updates over a dataset 8× the cache
  budget, run for 3× the dataset size so compaction and GC reach steady state.
  This is P2, and a short run will not show it.
- **`write-scale`** — 1…32 writer threads at a fixed dataset size. This is P3.
- **`aged-scan`** — load, scan, apply 10× random updates, scan again, with
  readahead on and off. This is P8, and it is also a mandatory conformance test.
- **`latency-under-compaction`** — a fixed offered load with compaction forced,
  reporting a full latency histogram and every foreground stall over 8 ms. This
  is P9.
- **`write-once-bulk`** — a sorted bulk load, which never needs collection.

Recorded per run: wall time, **bytes written to the device**, peak RSS, final
file size, space amplification, CPU seconds, and — for Cryptand — write
amplification decomposed into value / key-index / GC, because that decomposition
is what says *which* prediction failed.

Two rules taken from prior pain:

- **Never assert on a wall-clock ratio in CI.** Nitrite's timing-ratio guards
  are already flaky. Performance assertions go on plan shape or a store counter
  (page reads, bytes written); wall time is recorded and charted, not gated.
- **Measure on a real phone, not an emulator.** Thermal behaviour and storage
  characteristics on a mid-range Android device decide whether this is usable,
  and no desktop number predicts them.

## 9. Where Cryptand still loses

Shorter than it was, but not empty.

| workload | winner | why |
|---|---|---|
| Sustained random overwrites, wall time | RocksDB | 1 602 s against 3 504 (R), 8 684 (J) and 10 660 (D) at 40 GB, though it writes 2.6–2.9× the bytes (F-307) |
| Cold random reads of whole documents | MVStore / Hive | they inline values; Cryptand pays ~2 I/Os to their 1, in every profile |
| Space amplification | RocksDB leveled | 1.1–1.3× predicted against Cryptand's 1.75× bound. In P2 its file was still the larger one at the end, 93 GB against 69.5 |
| Write p99 under sustained load | MVStore | compaction exists; paced and bounded, but a copy-on-write B+tree has gentler tails |
| Multi-process **writing** | RocksDB / SQLite | not in 1.0; multi-process *reading* is supported (`spec/13-operations.md` §8) |
| Raw single-threaded point-get on a hot cache, C++ vs JVM/Dart | RocksDB | language, not format |

## 10. The `mobile` profile

`mobile` runs the same engine with smaller constants (`spec/12-profiles.md`): a
4 KiB page, 4 MiB of cache, a 2 MiB memtable, one shard, 4 MiB value-log
segments, `overlap_bound` 1, and compaction only when idle or charging. Its
read, write and space shape is the one above, two reads per document included.
CFF 1.x inlined documents there, at one read each and ~7× write amplification.

P2, P4 and P9 have not been measured on a phone.

## 11. Summary of predictions

| | claim | confidence |
|---|---|---|
| P1 | segment height ≤ 4 below 613 M docs; key-index interior ≤ 2 MiB per 10⁷ docs | high — arithmetic |
| P2 | **1.4–1.6× fewer device bytes than Fjall, 4–9× fewer than RocksDB, on sustained random writes ≫ RAM** | **measured: 2.6–2.9× fewer than RocksDB**, so the range is missed; Fjall has no complete run; the throughput half is refuted, §3.5 |
| P3 | **≥ 2× RocksDB and ≥ 3× Fjall at 16 writer threads** | own scaling measured in durable modes only (§4); the comparison is not |
| P4 | reads at parity on whole documents, ≥ 3× MVStore on projections, ≥ 5× on key-only scans | medium-high |
| P5 | paged scan ~1.0–1.2× full scan; Rust's 40.4× collapses | **high** — cause known, directly fixed |
| P6 | ≤ 0.6× MVStore file size | high — the name dictionary alone accounts for it |
| P7 | RSS bounded by the cache budget; Hive linear in keys | bounded, yes; within 25 % of the budget, no: 2× in Rust, up to 4× in Java at 40 GB (§7) |
| P9 | write p99 within 5× p50; no mobile foreground stall over 8 ms | medium — the mechanisms are specified, the constants are guesses |
| P10 | `segments_probed_per_lookup` p99 ≤ 2 | **CONFIRMED** at p99 1 / p99.9 2, 10⁴–2×10⁵ docs (1.x) — but only with §4's early exit, and it is the filter rather than range partitioning that delivers it |
| P11 | encryption costs ≤ 5 % throughput on phone/SATA, ≤ 15 % on NVMe; the real cost is a ~250–500 ms open | throughput half still unmeasured (needs real storage); **open half measured and MISSED** — 405 ms `mobile` / 2183 ms `desktop` in pure Dart, because the targets assumed a native KDF with parallel lanes |
| **P8** | **aged full scans ≤ 1.5× fresh, `value_reads_per_scanned_row` < 0.3** | **CONFIRMED** on 2.0: at most 1.09× and 0.080, up to 3×10⁶ documents (§5.2) |
| — | space amplification worse than leveled RocksDB | high, and deliberate |
| — | ~2 I/Os instead of 1 on cold whole-document reads | high, and deliberate |
| — | worse write and read p99 | high, and deliberate |
