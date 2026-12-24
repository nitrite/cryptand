# CFF-12 — Device profiles

**Normative.** Assumes `01-container.md`, `04-segments.md`.

Nitrite runs on phones, tablets, desktops and servers, and the right storage
engine for those is not the same engine. A phone has 200–500 µs random reads,
a few megabytes of memory to spare, a thermal budget, a battery, and a UI thread
that drops a frame if anything blocks for 16 ms. A server has 20 µs random
reads, gigabytes of cache, and cares about nothing but throughput.

A **profile** is a named set of tuning constants. It is recorded in the
superblock, it changes only *how a writer behaves*, and it changes **nothing
about how a file is read**. A file written under `mobile` and a file written
under `server` are the same format, mutually readable, and either can be
converted to the other by ordinary compaction.

---

## 1. The profiles

| | `mobile` | `tablet` | `desktop` | `server` |
|---|---|---|---|---|
| **superblock `profile`** | 1 | 2 | 3 | 4 |
| typical dataset | 10 MB – 1 GB | 50 MB – 4 GB | 100 MB – 100 GB | 1 GB – 10 TB |
| **`page_size`** | 4 KiB | 4 KiB | 8 KiB | 16 KiB |
| page cache budget | 4 MiB | 16 MiB | 64 MiB | 512 MiB |
| memtable budget (total) | 2 MiB | 8 MiB | 32 MiB | 256 MiB |
| **`memtable_shards`** | 1 | 2 | 8 | 32 |
| **`inline_max`** (MUST be ≤ `page_size`/4) | **64** | **64** | **64** | **64** |
| **`value_codec`** (0 when encrypted) | LZ4 | LZ4 | LZ4 | LZ4 |
| `blob_threshold` | 65536 | 131072 | 262144 | 262144 |
| **`l0_trigger`** | 2 | 4 | 4 | 8 |
| **`fanout`** | 4 | 6 | 4 | 10 |
| **`tier_width`** | 2 | 3 | 4 | 6 |
| **`overlap_bound`** | 1 | 2 | 2 | 3 |
| segment target size | 2 MiB | 8 MiB | 32 MiB | 128 MiB |
| **`vlog_segment_bytes`** | 4 MiB | 16 MiB | 64 MiB | 256 MiB |
| `page_codec` | **0** | 0 | 0 | 0 |
| filter bits, upper / last | 12 / 10 | 14 / 10 | 16 / 10 | 16 / 10 |
| **`space_budget_pct`** | 175 | 175 | 175 | 175 |
| **`maint_pace`** | 4 | 4 | 4 | 4 |
| **`compaction_jobs`** | 1 | 2 | 4 | 8 |
| **`readahead_window`** | 128 | 256 | 256 | 1024 |
| **`compaction_step_bytes`** | 256 KiB | 1 MiB | 8 MiB | 32 MiB |
| **`max_foreground_stall_ms`** | **8** | 8 | 25 | 100 |
| Argon2id `t_cost` / `m_cost_kib` / `parallelism` | 3 / 64 MiB / 1 | 3 / 128 MiB / 2 | 4 / 256 MiB / 4 | 4 / 256 MiB / 4 |
| compaction scheduling | idle / charging only | idle-preferred | continuous, paced | continuous, paced |
| durability default | `sync` | `sync` | `sync` | `sync` |

Bold rows are the ones where the profiles differ enough to change the engine's
character rather than merely its constants.

**`page_codec` is 0 in every profile**, and it used to be LZ4 in every profile.
`01-container.md` §7 carries the measurement: a page is a fixed-size slot, so a
compressed page occupies the same slot and is written with the same
`page_size`-byte write — identical bytes to device, identical page count,
identical file size, at 20 000 documents. It cost CPU and leaked
compressibility through the cleartext `payload_len` and saved nothing. The row
is kept rather than deleted because a writer may still set it deliberately, and
because **a reader MUST decode a compressed page whatever this row says**.

## 2. What each profile is optimising, and why

### 2.1 `mobile` — read latency, memory, and never dropping a frame

**CFF 2.0: every value over 64 bytes is separated, on phones too.** CFF 1.x
kept documents inline on `mobile` to save one random read per document fetch.
CFF 2.0 trades that read for write amplification and space under 1.75× live
(§2.5), which on a phone also means less flash wear and a smaller app footprint.
Whether `mobile` should keep a higher `inline_max` is an open question for N1
review; the format allows any value up to `page_size / 4`.

The rest follows from memory and thermals:

- **One memtable shard, one compaction job.** An embedded database on a
  phone usually shares its execution context with the UI, and on a runtime with
  no shared-memory threads there is nothing to shard *across* — sharding would
  cost memory and buy nothing. (Flutter is the worked example; the constant is
  chosen for the shape, not the framework.)
- **`overlap_bound = 1`** — tiered levels are fully range-partitioned, so a
  point lookup touches exactly one segment per level. Read tail over throughput.
- **Small segments (2 MiB) and small compaction steps (256 KiB)** so compaction
  is fine-grained and interruptible.
- **`max_foreground_stall_ms = 8`**, half a frame. See §4.
- **Compaction only when idle or charging.** See §5.
- **Argon2id at 64 MiB, not 256.** Password stretching is the one moment an
  encrypted `mobile` database wants far more memory than its whole steady-state
  budget — 64 MiB against a 4 MiB page cache — and it is transient, once per
  open, ~250 ms (`14-security.md` §3.2). Cost parameters live in the keyslot,
  not in the profile constant, so a file created on a phone still opens at phone
  cost after a desktop has written to it.

### 2.2 `tablet` — the same shape, with room

Larger datasets and a bigger battery, so a middle setting: two shards, two
compaction jobs, Zstd at the last level. Still
frame-budget-aware, because tablets run the same Flutter UI.

### 2.3 `desktop` — the balanced default

The profile the rest of this specification quotes. Eight memtable shards, up to
four compaction jobs at once, continuous paced maintenance, 8 KiB pages.

### 2.4 `server` — throughput

16 KiB pages, 32 memtable shards, aggressive tiering (`fanout = 10`,
`tier_width = 6`), a 1024-entry readahead window, and a 100 ms foreground stall
allowance because there is no frame budget to protect.

### 2.5 Separation at 64 bytes, compression on, file ≤ 1.75× live (CFF 2.0)

CFF 1.x put `vlog_min` at a quarter page in every profile, so documents stayed
inline and every compaction rewrote them: measured P2 steady WA 6.45 (R/J) and
10.3 (D) at 4 GB, 10.8 at 40 GB (`reference/bench/RESULTS.md` §9–§10), with the
file at ~2.8× live. CFF 2.0 (human decision 12-08) inverts the choice:

- values over `inline_max = 64` go to the value log, written once and moved
  only by collection (`04-segments.md` §6);
- value-log records are compressed (LZ4) unless the file is encrypted;
- the whole file is held at `space_budget_pct = 175` % of live logical bytes
  plus three value-log segments, a MUST (`04-segments.md` §6.7).

The model (`04-segments.md` §6.10) puts P2 1000 B at WA ≈ 1.6 incompressible and
≈ 0.85 for JSON-like documents. The price is a second read on a point lookup of
a separated value, which G4 (`PLAN.md`) holds to today's p50.

## 3. Profiles are a writer's choice, never a reader's

**Normative.** The superblock's `profile` field is **advisory metadata**. A
reader MUST NOT change its behaviour based on it, and MUST NOT refuse a file
because of it.

Every profile-dependent constant is either:

- recorded in the superblock as its own field (`inline_max`, `fanout`,
  `l0_trigger`, `tier_width`, `overlap_bound`, `page_size`, …), so a reader uses
  the *value*, never the profile name; or
- purely about the writer's runtime behaviour (thread counts, pacing, stall
  budgets), which leaves no trace in the file.

The consequence is the property that matters: **a database created on a phone
opens unchanged on a desktop, and vice versa.** Nothing about a profile is
baked in.

## 4. The foreground stall budget

**Normative for every profile.** An implementation MUST NOT block a caller's
thread for longer than `max_foreground_stall_ms` in any single operation that
the application did not explicitly request as a bulk operation.

This binds:

- compaction steps (`04-segments.md` §5.2);
- value-log garbage collection passes;
- clustering passes;
- `compact()` and other maintenance, which MUST be incremental and resumable;
- segment builds during a memtable flush.

On `mobile` the budget is **8 ms** — half of a 60 Hz frame — because an embedded
database on a phone frequently shares its execution context with the UI. An
engine that stalls 120 ms to finish a compaction is, from the user's side,
indistinguishable from a janky app, and no amount of throughput compensates. The
number comes from the frame, which every UI toolkit has; it is not a property of
any one of them.

Meeting the budget is what §5.2 of `04-segments.md` exists for: every long
operation in this format decomposes into bounded steps, because every long
operation writes immutable output that can simply be abandoned mid-way.

## 5. Host hints

An implementation SHOULD accept, and an application SHOULD supply, three hints:

| hint | meaning | effect |
|---|---|---|
| `idle` | no user interaction in progress | run deferred compaction, GC and clustering |
| `charging` | on external power | raise `compaction_bytes_per_sec`; allow full-file maintenance |
| `thermal_pressure` | device is hot or throttled | reduce compaction threads to 1 and pacing to a trickle; never stop entirely |

On `mobile` and `tablet`, non-urgent maintenance SHOULD be deferred until `idle`
or `charging`. "Non-urgent" means everything except what backpressure requires
to keep the write path healthy (`10-transactions.md` §6) — the engine must never
deadlock waiting for a hint that never arrives.

Compaction is the largest discretionary consumer of battery and thermal headroom
in an embedded database, and only the host knows when spending it is acceptable.
An engine that compacts hard while the user is scrolling has optimised the wrong
number.

**Thermal behaviour is measured, not modelled.** An implementation targeting
mobile SHOULD validate on a real mid-range device under sustained load, because
big.LITTLE scheduling and thermal throttling on such a device do not resemble
anything a desktop or an emulator will show.

## 6. Switching profiles

A file's profile can be changed. `set_profile(p)` writes the new constants into
the superblock; from that commit onward, new writes follow them.

Existing data converts **lazily, through ordinary compaction**:

| change | how existing data converts |
|---|---|
| `inline_max` lowered | values above the new threshold move to the value log as segments are rewritten; until then they stay inline, which is always valid |
| `inline_max` raised | values at or below the new threshold are re-inlined during compaction (the counters move as for a write, `04-segments.md` §6.7); the vacated records are collected |
| `space_budget_pct` | the next commits are held to the new bound; lowering it starts collection, with backpressure (`10-transactions.md` §6) |
| `fanout`, `tier_width`, `overlap_bound` | the next compactions produce the new shape |
| filter bits | new segments get the new rate; old segments keep theirs |
| `page_codec` | per page, so a mixture is normal |
| **`page_size`** | **cannot change.** It is fixed at creation. Changing it requires a full copy through `13-operations.md` §2. |

An implementation MAY offer `reprofile()` to force the conversion eagerly rather
than waiting for organic compaction. It MUST be incremental and resumable.

This is what makes the phone/desktop story real rather than theoretical: a
Flutter app writes a `mobile`-profile database, a desktop tool opens it, calls
`set_profile(desktop)`, and the file reorganises itself for the machine it is now
on — without an export, an import, or a moment where the data is unreadable.

## 7. Auto-detection

An implementation MAY select a profile automatically at creation. Reasonable
signals, in order of usefulness:

1. an explicit application setting — always wins;
2. the platform (`Platform.isAndroid`/`isIOS` → `mobile`, screen size or
   `isTablet` → `tablet`);
3. physical memory and core count;
4. measured random-read latency of the target directory, sampled once at
   creation — the most honest signal of all, and the one that correctly
   classifies an SD card, a network mount, or a desktop still on a spinning
   disk.

An implementation that auto-detects MUST record which profile it chose and MUST
let the application override it. Silent auto-tuning that cannot be inspected is
worse than a wrong default.

## 8. Custom profiles

`profile = 0` means "custom": every constant is read from its own superblock
field and no named profile is implied. Tooling SHOULD display the constants
rather than a name.

Nothing in the format privileges the four named profiles; they exist so that the
common cases have a good answer without the application tuning fifteen numbers.
