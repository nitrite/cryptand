# Cryptand reference implementation — phase 18 report

**Implementations:** pure Dart 3.12, `reference/dart/cryptand/`; a second one in
Rust that reads the vectors, `reference/rust/cryptand-conformance/` (phase 15);
and the write protocol plus multi-process readers,
`reference/rust/cryptand-write/` (phases 16–17)
**Spec under test:** `cryptand/spec/` (CFF v1.0), `cryptand/design/`
**Measured on:** Apple M2 Pro, macOS 26.6.2, Dart SDK 3.12.2 (native VM)
**Status:** **561 Dart tests green**, no skips, `dart analyze` clean; 212 Rust
tests green in both the debug and release profiles; conformance vectors
byte-exact; and the cross-language round-trip gate passing in **four**
directions — plaintext both ways and **encrypted** both ways.

**Read §-12 first.** Phase 18 is the phase in which this implementation stopped
being a reader of `14-security.md` and became a writer of it, and in which the
two implementations found eight defects in each other that neither could see
alone.

Earlier phase reports are superseded by this one; their findings are carried
forward. **Phase 4 was short and had one theme**: it was prompted by the question
"why does a portable format spec have implementation details in it, and why does
a feature need Rust?" — and the answer turned out to be one correction and one
audit, both of which are now in the documents. Section 0.1 is the whole of it.

---

## M5.1 — storage rewrite design (1.0, branch `dart-storage`)

**Today.** `DatabaseFile.open` copies the whole file into `PageStore.fromBytes`
(one `Uint8List` per page), reads every segment extent into `Engine.extents`
and every value-log extent into `VlogSegment._buf`. Nothing reaches the file
until `save()`, which writes the whole image again. RSS = file size; a crash
loses everything since the last save; `durabilityAchieved` is `sync` only
because `save` wrote with `flush`.

**Target: Rust's path, not a new design.** Each item names the Rust code it
copies, so a reviewer diffs two implementations, not an idea.

1. **One file-backed store.** `PageStore.onFile` (exists, unused) becomes the
   only mode for a file database; `fromBytes`/`toBytes` stay for in-memory
   databases and `backup`. Superblock slots, `readClear`/`read`/`write` and the
   cipher are unchanged: they already address pages by id. (Rust `Pager`.)
2. **Segments: a bounded, whole-segment LRU** keyed by `segment_id`,
   budget = profile `page_cache_bytes` (12 §1: 4 MiB mobile … 512 MiB server).
   `Engine.extents` (a `Map<int, Segment>`, 13 call sites) becomes
   `segment(SegmentRef)`: hit → touch; miss → `readSegment(start, pages,
   nonce)` → admit; evict least-recently-used until under budget, never the
   segment just admitted. Same rule and counters as Rust `Engine::admit`/
   `segment` (hits, misses, evictions). Open reads the manifest only.
   *Ponytail:* whole segments, not pages: mobile segments are 2 MiB, so a
   4 MiB budget holds 2. Page-granular reads (header + filter + node pages,
   PLAN 5.2) are the upgrade if M6's 10^7 Dart rung misses RSS; the Segment
   reader already fetches nodes by page index, so only its byte source changes.
3. **Value log: records written at their file offset.** A new segment gets
   its extent allocated when opened (not at save); `append` writes the record
   with one positioned write at `start_page*ps + DATA_OFFSET + tail` (Rust
   `append_into`); the head page is written when the segment opens and
   rewritten when it seals. Reads are positioned reads of `ptr.len` bytes
   (Rust `read_vlog`); `_buf` goes. Record encryption binding (segment,
   offset) is unchanged.
4. **Flush, compaction, GC, shrink write through.** A built segment is placed
   (`allocExtent` + `writeExtent`) when published, not at save; freed extents
   go to the free list at the current commit, as now.
5. **Commit = Rust `Engine::commit`.** `Database.commit(durability)`:
   publish tree-index root, write dirty tree-7 entries, persist the free tree,
   `sync` data per mode, write the superblock to slot `commit_id` parity,
   `sync` again. `none`/`os` skip the fsyncs; `full` uses
   `RandomAccessFile.flushSync` (Dart exposes no `F_FULLFSYNC`, so `full` is
   recorded as `sync`: 10 §7 forbids claiming more). `durabilityAchieved`
   records what was performed.
6. **`save()` stays** as `commit(sync)` plus the current "copy to another
   path" behaviour when the path differs (API compatibility, PLAN 5.4).
7. **Synchronous API kept** (5.5). README documents running the engine in a
   background isolate in Flutter; no async facade.

**Must survive the rewrite** (HANDOFF): F-127 `CONVERTING`, F-128
parent-recorded nonces, `_cmpU64`/`_addSaturating`, F-135/F-136 zeroing,
F-137 refusal, F-138 `uvar() < 0 ||` checks, `_writeOwnerOnly` (F-139), and
F-140 (`vlogMin` 2048 at 4096 pages) fixed on the way. F-132's per-record
probe goes once byte 39 is written (F-076).

**Order, each green before the next:** (2) segment cache on the existing
in-memory store, so the 655 tests prove the indirection; (1) open on
`onFile`; (3) value log; (4)+(5) write-through and commit; then M2.2's
1 000 kill -9 runs and the 10^7 RSS check (5.5 Verify).

---

## M9.1 — async write API and a background maintenance isolate (design, 12-05)

**Decided by the human (12-05):** Dart's writer stops running value-log moves
itself; they go to a background isolate, as Java's run on a background thread.
The write API becomes **async only**: no synchronous variants. The Nitrite
adapter is part of M9 (human 12-05): none exists yet, and Nitrite's
`NitriteStore`/`NitriteMap` are already async, so 9.5 builds
`nitrite_cryptand_adapter` on the async API.

**Why.** At P2 the writer spends ~60 % of overwrite time moving value-log
records (promotion F-237/F-239, space target F-241, §6.9 debt merges F-243):
~200 s per 1.98M overwrites against ~40 s for Rust and Java. Probe at 6M
(1f87b2f), inside a move: liveness lookups ~45 %, append ~25 %, scan ~12 %.
A lookup is ~1.5 us, so tuning cannot close the gap; moving the work can.
An isolate shares no memory and answers only through the event loop, which a
synchronous `put` loop never reaches: hence async first.

**API (9.2).** `Future<void> put/delete/commit` and every write entry point
of `Engine` and `Database`; reads stay synchronous (they never wait on the
worker). The writer `await`s once per paced step (`compaction_step_bytes`),
which is where it already calls `_promoteStep`/`_spaceStep`/`_clusterStep`;
between steps the event loop delivers the worker's batches. No behaviour
changes in 9.2: the steps still run inline, so the gate proves the API change
alone.

**Worker (9.3).** One long-lived isolate, started on open, stopped on close.
- *What it gets:* a job = victim segment ids with their extents, the key
  segments (ids + extents) of a snapshot taken when the job starts, and the
  file path and key material to open its own read-only handle and
  `VlogCrypto`. Key segments are immutable and ids are never reused (00 §7),
  so the snapshot needs no locking.
- *What it does:* scans the victims, decides liveness against the snapshot's
  key segments only (the memtable stays on the main isolate), sorts the
  survivors by key, and sends them back in batches of about
  `compaction_step_bytes` as `(pointer, user key, value, snapshot winner
  seq)`.
- *What the main isolate does per batch:* for each survivor, rechecks only
  what changed since the snapshot: the memtable and the key segments flushed
  or compacted after it. If none of those names the key, the snapshot's
  verdict stands, so the full `_winnerAt` is paid only for keys written
  meanwhile. Then it appends cold, publishes the pointer rewrite and marks the
  old record dead, exactly as `_moveIfLive` does now. Only the main isolate
  writes the file, so crash safety and every on-disk byte are unchanged: no
  format change, no new MUST.
- *Pinning:* `reclaimEmpty` and compaction free extents at once
  (`freeExtent`). While a job holds a snapshot, extents of its victims and of
  its snapshot's key segments are pinned: freed by the engine logically, but
  their pages join the free list only when the worker reports the job done or
  abandoned. Java F-240 shows the trap this avoids (a relocated extent walked
  and then freed: DOUBLE_ALLOCATION). `shrink()` waits for no job in flight.
- *One move job at a time,* as now (F-241): promotion, space and debt jobs
  queue for the one worker.
- *`compact()` and close* drain the worker; `compact()` keeps the inline path
  for an explicit request, and close abandons a job in flight (nothing it
  produced is published until the main isolate appends it).
- *Encryption:* the worker receives the data key, not the password; it lives
  only in that isolate's memory and is zeroed when the worker stops (as F-135
  zeroes it on the main isolate).
- *Failure:* a worker error or crash abandons the job, unpins its extents and
  falls back to the inline step; it never loses data, since nothing is
  published from the worker.

**Not changed:** the spec, the file format, the conformance vectors, Rust,
Java.

**Risks to check in 9.3:** event-loop starvation (a writer that never awaits
must still make progress: paced steps await, so a write loop does); memory of
batches in flight (bounded by one batch on each side); and the
snapshot-recheck rule, which has to be proved by tests that write, delete and
range-delete keys while a job is in flight.

## 0.-12 Phase 18 — encryption that happens, space that comes back, and a lock

Phase 18 has one shape: **every defect in it was invisible to the
implementation that held it, and visible the moment the other one looked.** Two
were found by the encrypted round-trip gate on its first run; three by giving
the Dart side a capability it had been declaring rather than having.

### ⚠⚠ Defect 58 — `14-security.md` §5.2's page encryption happened in neither implementation

An "encrypted" database encrypted its value-log records and nothing else. Every
inline value, every key, every index entry, every catalog descriptor and every
B+tree page sat on disk in the clear under `cipher = 1`. On `desktop`, where
`vlog_min` is 256 B, a probe that writes `TOPSECRETPAYLOAD` fifty times through
the ordinary `put` path found **50 of 50 in the clear**. On `mobile`, where
`vlog_min` is 1024 B, *most documents are inline* — so the profile aimed at the
device most likely to be stolen encrypted the least.

On this side it was worse than a gap in the engine: `DatabaseFile.open` threw
`UnsupportedFeatureException('this reader opens unencrypted files only')`. The
whole of chapter 14 was implemented as *primitives* — XChaCha20-Poly1305 against
RFC 8439, Argon2id against RFC 9106, HKDF, keyslots, the superblock MAC, a
`NonceAllocator` implementing §4.1 exactly — with **418 tests over them** and no
engine that used any of it. Having the primitives, and testing them well, is
what made their absence from the write path invisible.

Now: the cipher lives on `PageStore`, which is the one place both the
copy-on-write trees and the segment builder pass through; the value log encrypts
per record (§5.3); the superblock carries a real `sb_mac`; `DatabaseFile.create`
makes a database that is encrypted from its **first** page, which is the only
shape in which §4.1 rule 1 can hold — the floor must be durably published before
the first nonce is handed out, so the file has to exist before the first page is
encrypted.

Six new tests, all of which fail against the old code: an encrypted round trip
that refuses the wrong key, no needle in the clear, a separated value encrypted
per record, every data page carrying `flags.ENCRYPTED` with a distinct nonce, the
floor moving by 2²⁰ across three crashed sessions, and `cipher = 0` on a file
that still carries keyslots reported as **tampering** rather than corruption.

**The lesson, for a format with a security chapter: test what is *absent* from
the bytes, not what the API returns.** Encryption round-trips perfectly when it
does not happen.

### ⚠ Defect 62 — the `sb_mac` a writer keeps and the one it wrote

Found by the encrypted gate, in the direction that only exists because there are
two implementations: Rust opened a Dart-written encrypted file, read every
document correctly, and then failed its own `verify()` with "superblock MAC
mismatch". The Rust writer sealed the MAC into the image it wrote and left its
*in-memory* superblock holding the MAC parsed at open, so from the next write on
it compared a MAC of the current fields against a MAC of the previous ones.

Neither side could see it alone: the Rust test that runs `verify()` on an
encrypted engine asserts only that the **corruption** class is empty, and
tampering is deliberately a different class — while this side's verifier did not
check `sb_mac` at all. `01-container.md` §9 step 8 requires it, and
`verifyEncryption()` now does it, along with every page's AEAD tag and §4's
"no `(key, nonce)` pair twice".

### ⚠ Defect 63 — Rust's tree 1 was a log of everything ever freed

The moment this side started *reading* tree 1, it could no longer open a file
Rust had mutated: "the file does not hold orders". Rust's free tree only ever
inserted, so it was a strict superset of the real free list — invisible to the
writer, which keeps its own list in memory, and fatal to a reader, which
allocates a page tree 1 calls free while the live superblock still names it.

**This is the value of a round trip stated precisely: an internally consistent
lie stops being consistent the moment someone else reads it.**

### `01-container.md` §6 — the free tree, kept rather than declared

`cow.dart` had said, honestly, that freed pages were "recorded but not
reclaimed". `PageStore` now keeps §6's free tree, best-fits from it among
extents at or below `min_retained_commit`, extends the file only when nothing
fits, and persists it as tree 1 — which is what closed Rust's divergence 56 (33
leaks on the interop fixture, now 8, all of them tree 1's own pages, which is
defect 55 and a property of the format).

Two rules had to be stated where they are enforced rather than left to a caller:

- `min_retained_commit` is **one below** the minimum, not the minimum. Returning
  the current commit id makes a page freed by *this* commit immediately
  reallocatable while the previous superblock still names it — the one thing
  copy-on-write must never do.
- The allocator additionally refuses any extent freed at or above the current
  commit, so a bare `PageStore` with no engine over it cannot get this wrong.

And `save` now opens a commit (`beginPublish`), because publishing a superblock
*is* a commit and §6's reclamation rule is stated over commit ids; without it a
file written by `save` alone never advanced past commit 1 and no session could
ever reuse a byte.

### `01-container.md` §10 — the writer lock, tested with a real process

Neither implementation had it. Rust's is `File::try_lock`; this side's is
`RandomAccessFile.lockSync`.

The test is a **second process**, and that is not ceremony: Dart's `lockSync` is
a POSIX `fcntl` lock, which is held per *process*, so a second handle inside one
process is granted it. A same-process assertion would have passed while testing
nothing — the same conclusion `13-operations.md` §8's multi-process readers
reached, for the same reason. `tool/lock_probe.dart` is that process.

### ⚠ Defect 64 — `04-segments.md` §6.9 flagged a healthy database, twice

`cryptand verify` reported **45 %** locality debt on a file this implementation
had just written, and **100 %** on one Rust had. Both halves of §6.9's surplus
definition catch a database that is not sick:

- A hot run is unclustered *by construction* — §6.3 clusters a generation when
  it is **promoted** — so "not key-clustered is surplus regardless" flags every
  fresh database.
- A hot run is also the write path's *tail*, and **neither remedy §6.9 names can
  reach it**: promotion waits for the next last-level compaction, collection
  merges cold generations.

§6.9 now defines `ideal_runs` and the surplus set over the **cold tier** only,
denominator unchanged. P8's control still fails — 9.85× with promotion off — so
the bound did not become unfalsifiable, which was the thing to check.

### ⚠ Defect 65, and the promotion gate underneath it

Two more findings came out of chasing that 45 %:

- **`10-transactions.md` §2 step B says "seal/flush", and the two words are
  different things.** This engine sealed the open value-log run on every commit.
  Sealing is §6.2's *terminal* state, so that is one run per commit: 400
  documents in three commits gave three runs against an `ideal_runs` of one. Step
  B flushes a tail; sealing belongs at close and at open (§14 §4.3).
- **Promotion was not gated on the last level.** §6.3 promotes "during
  last-level compaction, which already runs in key order" — that gate *is* the
  mechanism, and it was missing here. Promoting during a tiered merge produces a
  cold run ordered by that merge rather than by key, and one that collection can
  never reach, because `collectWhileOverDebt` reclusters *last-level* segments
  and a database whose compactions never reach the last level has none. It
  accumulated one unreachable cold generation per compaction while collection
  ran and returned immediately, every time.

A test moved because of this: the checkpoint space-limit test passed only
because promotion ran everywhere, leaving dead bytes for the limit to refuse.
Its fixture now compacts, and asserts `checkpointWouldPin() > 0` first — a limit
test needs something to be over the limit.

### The readahead control could not fail, and had not been able to for six phases

P8's `no readahead` row measured **exactly** the same 0.100 v/row as `all three
on`. Over a clustered cold run the entries already arrive in value order, so
sorting a window is a no-op and disabling it changes nothing.

`04-segments.md` §8.1 has two halves — issue reads in `(segment, offset)` order,
**and** "MUST coalesce reads of records that fall in the same page" — and only
the first was being switched off; the page cache did the coalescing regardless.
Turning off both makes the control read **1.099**.

That in turn split the mandatory aged-scan test's controls, which is a
correction on its own: `aged/fresh` is about promotion and `v/row` is about
readahead, and measuring both against "everything off" degrades the *fresh* scan
by the same factor as the aged one, so the ratio reads 1.00× and says nothing.
Each bound now gets the control of the mechanism it depends on — the same
attribution error §4.1 taught this project in phase 3.

### Superblock fidelity, and three fields that were constants

`DatabaseFile.save` wrote `profile: Profile.desktop`, `durabilityAchieved: 2`
and a fresh `createdUtcMs` regardless of what the database was. A `mobile`
database saved as `desktop` reopens with another SDK reading `desktop`'s stall
budget and maintenance policy for a phone. It now writes the profile the engine
actually runs (or `custom` when its constants match no named one, which
`12-profiles.md` §1 provides for exactly here), the durability actually
performed, `min_retained_commit`/`min_retained_seq`, the keyslots, and the
nonce floor.

`05-catalog.md` §2's `$tree_index` descriptor is now written and read, which was
a leak per open on this side — Rust had already fixed the same one.

### What phase 18 did not change

The engine still never merges underfull copy-on-write pages, `04 §5.1`'s
parallel compaction still needs threads this runtime does not have, and tree 1
still leaks its own pages by one commit (defect 55). All three are recorded
rather than hidden, which is the only thing that makes them safe to leave.

---

## 0.-11 Phase 17 — multi-process readers, and two header fields no rule read

`13-operations.md` §8 was the last section of the specification with no
implementation anywhere. It is a protocol between **processes**, so no amount of
Dart or of single-process Rust could reach it; phase 17 built it in
`reference/rust/cryptand-write` and tested it with processes it spawns.

Twelve tests. The arithmetic — a live slot pins the retention floor, a stale one
does not, a reclaimed reader learns it from its own heartbeat, a claimer reuses
a stale slot — runs in-process, because it is about the protocol's rules rather
than its concurrency. Four tests spawn real reader processes: three claim
distinct slots and move the writer's `min_retained_commit` to the oldest commit
any of them pinned; one stops beating and is reclaimed, lifting the floor; and
twelve racing processes produce twelve distinct slots.

### Defect 47 — the header declared two fields and no rule read them

`writer_pid` and `writer_heartbeat_ms` are in §8's header diagram and appear
nowhere in its four rules. That is not a tidiness complaint, because rule 3
attributed slot reclamation to the writer alone, and the two gaps meet:

> The writing process dies — or was never there, which is two `dbinspect`
> sessions against a file no application currently holds. Nothing reclaims
> stale slots. They accumulate. After `slot_count` reader opens, **every later
> reader silently falls to volatile mode**, for a reason it cannot see, against
> a database where volatile mode is protecting against a reclamation that will
> never happen.

This is the chapter's own principle turned against it: rule 4 requires a
volatile reader to *report* the mode, exactly because reading without a pin is a
downgrade someone must know about. Fixed by making a stale slot a free slot **to
a claimer** (rule 1), and by giving the two header fields a stated job (rule 5).

### Defect 48 — one volatile mode, two ways in, one of them unwritten

Rule 4 said "a reader that cannot write the sidecar (read-only filesystem)". It
said nothing about a sidecar whose slots are all held by live readers, so error,
block and silent degradation were all conforming. Rule 4 now covers both and
requires the implementation to say **which** — which is why this implementation's
volatile mode carries a reason rather than a flag.

### Defect 49 — the sidecar is host-local and never said so

It depends on the platform's advisory file locking and on a clock shared between
the processes reading it. A network filesystem gives neither, quietly. §8 now
puts a database opened concurrently from two hosts outside `MULTIPROC_READ`.

### One clarification worth having

§8 says a reader claims a slot "with a compare-and-swap". A plain file has no
cross-process atomic word, so the claim's read-scan-write runs under an
exclusive advisory lock on the sidecar — taken once per reader open, never on
the heartbeat path. The spec's word is right; an implementer looking for a
`compare_exchange` will not find one, and now the reference implementation shows
what satisfies it.

---

## 0.-10 Phase 16 — P3, and a claim that belongs to the host

Phase 16 built `reference/rust/cryptand-write`: `10-transactions.md` §2's writer
and committer, §2.2's requirements, and §2.3's three ordering invariants, on
real files with real threads. It closes the item every report since phase 5 has
carried — **P3 could not be measured in Dart at all**, because Dart has no
shared-memory threads.

Twelve tests. The three that matter are the ordering invariants, because each
one produces a database that opens cleanly and is wrong:

- a reserved-but-never-written range **pins every later range below the
  watermark**, and filling the hole releases the whole prefix at once;
- a batch is invisible until the committer's barrier, and a `sync` write is
  never acknowledged before it;
- three simulated crashed sessions never reissue a nonce, and no allocated
  value ever reaches the durably published floor.

### P3 is confirmed, in a durable mode, and better than predicted

1 → 32 writer threads, 512-byte values, `sync`, disjoint keys: **388 → 5 749
batches/s, 14.80×**. Overlapping keys: **15.68×**, within 6 % of disjoint, so
memtable-shard collisions are not a factor at this width. p50 latency stays
between 3.0 and 5.6 ms across the whole sweep.

It does not plateau at the 8–16 threads the prediction expected. Flat latency
with 15× the throughput is §2.4's group commit: one barrier amortized over a
commit group that grows with the thread count.

### Defect 44 — the same prediction inverts without a durability mode

Run the identical protocol under `os`, with the barrier removed, and throughput
peaks at **two** threads and falls to 0.84× by 32. Both numbers honestly measure
"insert throughput versus writer threads". P3 named neither mode, so it had two
answers.

### Defect 45 — §2.1 credited the design with a property of the host

"*N* writers drive *N* independent append streams into the device" is written as
a consequence of having no write-ahead log. It is not; it is a statement about
the operating system's write path. Decomposed with no engine around it, on
macOS/APFS at 512-byte records:

| shared thing | 1 thread | 32 threads | |
|---|---|---|---|
| the one `fetch_add` | 11.1 ns | 59.9 ns (at 64) | not the ceiling |
| the committer handoff | 35 320 088 /s | 22 601 597 /s | 60–100× above the achieved rate |
| `pwrite`, one file | 380 757 /s | 97 542 /s | **the ceiling** |
| `pwrite`, **one file per thread** | 629 266 /s | 159 039 /s | the same ceiling |

The one-file rule of `00-conventions.md` §2 is **not** the cause — spreading the
identical writes over one file per thread degrades identically. On this host,
small buffered writes do not scale with threads whatever the layout.

This is defect 28's shape exactly. Phase 4 found a normative MUST written
against a *language*; this is a performance claim written against an *operating
system*, and §1.1's rule — state the obligation, let the implementation declare
what it achieved — was formulated for the first and applies unchanged to the
second. §2.1 now states the obligation (never route writers through a shared
buffer, a shared offset, or a group-commit leader) and separates what the format
guarantees everywhere from what the host may or may not provide.

**The no-WAL argument survives, for a different reason than the one written
down.** With no journal there is no offset to serialize on and no leader to
elect, so a commit group costs one barrier over *n* batches on every platform.
That is the 14.8×. The parallel streams are a bonus where the platform delivers
them.

### P3's own fragility, with a budget on it

The prediction warns that a committer building segments for many writers stops
scaling early. This crate builds no segments, so the benchmark **injects** the
cost rather than pretending it away — 1 versus 16 writers, `sync`: **9.23×** at
zero, 8.72× at 25 µs per batch, 6.68× at 100 µs, **3.49×** at 400 µs. Above
roughly 100 µs per batch, §2.1's parallel-flush mitigation stops being optional.

The first version of that sweep ran under `os`, where nothing scales, so every
row read about 1× and the knob looked inert — **a control that cannot fail, for
the fourth time in this project's benchmarks.** The sweep belongs in the
configuration that scales.

### What this crate is not

Not an engine: no B+tree, no manifest, no compaction, no L0 flush, no
backpressure, no isolation levels. `04-segments.md` §5.1's parallel compaction
and `13-operations.md` §8's multi-process readers remain unbuilt.

---

## 0.-9 Phase 15 — a second implementation, and what it caught

Phase 15 added no chapter. It built `reference/rust/cryptand-conformance`: an
independent Rust implementation of the format's byte layer — CKE, CVE, the
container headers, the blocked Bloom filter, the index key rules, the catalog
constants and the security derivations — written from `spec/` and run against
the vectors this Dart implementation generates. **41 tests, nine of the ten
vector groups, all green.**

The reason this was the highest-value remaining item is §6's fourth bullet,
which every previous report has carried unchanged:

> The conformance vectors are still generated by the implementation they test.
> Self-verifying and hash-pinned, which catches regression, not misreading.
> Only a second implementation catches misreading.

It caught misreading twice.

### Defect 42 — a vector field that promised more bytes than it carried

`filter/blocked_bloom.json` recorded `header_bytes` as `payload[0..16]`. The
filter page header of `04-segments.md` §2.4 is **20** bytes: `u32 magic`,
`u32 block_count`, `u16 bits_per_key`, `u16 probes`, `u64 distinct_keys`. The
recorded 16 stop four bytes into `distinct_keys`.

Nothing about the recorded bytes is wrong. What is wrong is the name: an SDK
that trusts a field called `header_bytes` to be the header lays its blocks out
starting at byte 16, four bytes early, and every probe then reads the wrong
bits. A filter that reads the wrong bits produces false **negatives**, and a
false negative is the one filter failure that loses a key silently — which is
why §2.4 is specified to the bit in the first place.

This is precisely the class of defect a self-generated vector set cannot
contain the fix for. The generator knew it was writing a prefix; the Dart test
knew it was comparing a prefix (`sublistView(f.encodePayload(), 0, 16)`); only a
reader with nothing but the JSON was in a position to be misled. Fixed: the
vector now carries all 20 bytes and a `header_note` naming every field and
stating that the blocks begin at byte 20.

### Defect 43 — a reject rule two implementations followed and neither had read

`03-key-encoding.md` §7 lists what a decoder MUST reject. It did not list an
**integer type code over an ordering region that is not an integer** — a
`m x 2^e` with a fractional part at that exponent, or an exponent above the
declared width. Truncating, rounding and refusing were therefore all conforming,
and they disagree about what the same bytes mean.

Both implementations already refused it, independently, with nearly the same
message. That is a coincidence of care, not portability: a third implementation
reading the same §7 would have been free to round. §7 now requires refusal and
says why.

### The result that is not a defect

Everything else reproduced on the **first run**, from the specification alone,
by a reader that never saw this package's source: CKE's escaped byte strings and
its complemented negative ordering region, the exponent bias, the three lossy
decodings, §1's two-clause order invariant over all 170 × 170 numeric torture
pairs, CVE's length-prefixed unknown tags, the document field table's
sort-by-resolved-name-bytes rule and its `name_ref` inline index, the superblock
and page-header offsets, CFH-64 and the 1000-key filter bit for bit, HKDF with
`database_uuid` as salt, the RFC 9106 Argon2id vector including its `H_0`, the
56-bit nonce offset, the index cartesian product with its `\.` field-path
escape, and a catalog descriptor's byte-exact re-encode.

That is the first evidence for `00-conventions.md` §1.1 — that naming an
algorithm is what makes a format portable — that does **not** come from the
implementation under test. Phase 4 argued it for Argon2id and phase 11 for the
Unicode analyzer; both were still this package checking itself against a
published corpus. This is a different implementation, in a different language,
reading the document and arriving at the same bytes.

### What the Rust implementation deliberately is not

It is not an engine. No segments, no manifest, no compaction, no transactions —
so it does **not** yet move `10-transactions.md` §2 and prediction P3, which
remain the highest-value items and still need threads. What it establishes is
the layer everything else sits on: that two languages agree on the bytes.

The `analyzer/std_v1` group is the one vector group not ported. It needs NFKC,
UAX #29 and `porter2` against the Unicode 15.1 tables — a phase, not a module.

---

## 0.-8 Phase 14 — the stemmer, and a version that was not pinned

Implemented `07-fulltext.md` §2.4's `porter2` stemmer — Snowball English, the
one thing every previous phase left as a deliberate refusal. Verified against
**Snowball's own 42 649-word vocabulary, zero failures**, on the first run. The
corpus is committed under `reference/conformance/snowball/`.

### The defect the corpus found

**§2.4 named an algorithm family, not a release.** It wrote `porter2:<lang>`
and justified it with "an unambiguous published algorithm" — which is true of a
given Snowball *release* and not of the name. The algorithm's own change log
records behavioural changes at 3.0.0 (`past`/`paste`, `universe`/`university`,
`lateral`/`later`, `emerge`/`emergency`, `organ`/`organic`, `-ogist` → `-og`)
and again at 3.1.0 — and one 3.1.0 entry **reverses** a 3.0.0 one:

> "Removed exception for skis as the algorithm gives the same stem without it!"
> — Snowball 3.0.0
> "Restored exception for skis which is needed." — Snowball 3.1.0

Two SDKs on different releases stem the same word to different terms, which is
an index that disagrees about what documents exist — the failure the chapter
opens by naming. §2.4 now stores `porter2:<lang>:<snowball version>`, requires
an implementation to record and check its release, and makes a new release a
new stemmer name.

**This is the most self-inflicted defect the project has found.** §2.2 of the
*same chapter*, two subsections earlier, gets it exactly right for Unicode:
pins 15.1, explains that a moved boundary silently changes what an index
contains, and requires `cryptand.std.v2` rather than a silent upgrade. §2.4 then
names a second versioned external algorithm and omits the same precaution.

The generalisation, since the format names four external algorithms: **every
dependency on an external specification needs its version in the file, not
merely its name.** RFC 8439 and RFC 9106 are safe by accident — frozen documents
rather than evolving projects — which is a property of those references, not a
rule the format can rely on.

### Two of my own test assertions were wrong, and the corpus caught both

- I expected `internal` → `intern`. The oracle says `internal`, and that is
  precisely what 3.1.0's `inter` R1 exception exists to do — the test now
  asserts the non-conflation rather than the stem.
- I expected `luxuriated` → `luxuriate`, quoting §2.2's worked example. That
  example is the *intermediate* after step 1b; later steps remove `ate` in R2,
  and the true stem is `luxuri`.

Both are worth recording because they are the same shape as the fixture bug in
phase 7: a plausible expectation, written from the prose rather than from the
authority, that a real corpus rejects immediately.

---

## 0.-7 Phases 12 and 13 — spatial, vector, and the end of the chapter list

Phase 12 built `spec/08-spatial.md`, phase 13 built `spec/09-vector.md`, and
**neither found a defect**. With them, **every chapter of the specification has
an implementation.**

### Spatial (`08`)

ISO WKB with EWKB rejection, the in-container R-tree of §2.1, a quadratic
split, and the exact predicates §4's two-phase rule requires. 21 tests.

Two rules are the ones that matter, because a plausible implementation of either
is silently wrong:

- **§1's EWKB rejection.** PostGIS sets high bits of the same type word ISO uses
  *additively* — "a `PointZ` is `1001` in ISO and `0x80000001` in EWKB, and a
  decoder that guesses wrong reads coordinates as garbage". A reader accepting
  both produces geometry that decodes cleanly and means nothing. All three flag
  bits are refused, with the reason in the error.
- **§4's two-phase rule.** "An implementation MUST NOT return box-level results
  as if they were exact." The test uses a triangle whose bounding box contains
  the origin and whose area does not: phase one returns it, phase two rejects
  it. A box-only implementation returns a wrong answer that looks entirely
  reasonable — which is why the rule is normative rather than advisory.

§2.2's structural invariants are verified rather than assumed: all leaves at one
depth, and every internal box the **exact** union of its children — "a box that
is merely a superset is a defect because it silently degrades every query".

§2.2 also declines to specify the split algorithm, and §2.3 says why that is
safe: "two implementations inserting the same documents will produce different
(equally valid) trees. A conformance test therefore compares **query results**,
never tree shape." So this implementation picks quadratic split and the tests
assert results.

### Vector (`09`)

The `VECTOR_REGION` layout, the adjacency record, the codebook, the two
slot↔document maps and §8's search contract. 20 tests.

The chapter's principle is why this is a few hundred lines rather than a vector
database: **"specify the durable layout, not the algorithm."** There is no HNSW
construction here, no Vamana, no recall tuning — none of that is in the format.
§8 is explicit: "Recall is not specified. Two conforming implementations may
return different neighbours for the same query."

Three things §9 *does* specify, all tested:

- **Deletes are correct immediately.** §6: removing both mappings makes a
  document disappear from search before consolidation touches the graph — "the
  FreshDiskANN property `nitrite-vector` already implements".
- **The brute-force fallback.** §8: an implementation that will not traverse a
  graph another SDK built "MUST then fall back to a brute-force scan of the
  vector region, which is always possible and always correct, rather than
  returning nothing". That is what lets a Flutter app open a database whose
  vector index only a Rust service maintains — §9's "specific interchange
  scenario this whole format exists for".
- **No mmap anywhere.** §2: "An implementation that cannot `mmap` reads
  positionally. Dart does exactly this... No part of this format requires mmap."
  The region here is read positionally and the layout is identical.

---

## 0.-6 Phase 11 — full text, checked against Unicode's own suites

Built `spec/07-fulltext.md`: the `cryptand.std.v1` analyzer, the three trees
(`term_dict`, `term_index`, `postings`), the §4.2 block layout, term and phrase
queries, and the `analyzer/` conformance vector set `11-conformance.md` §6
names. **No defects found.**

### The part that matters is what it was checked against

The chapter's first paragraph: "Full text is the hardest thing in this format to
make portable, and the reason is not the postings — it is the **analyzer**."
The top-level `README.md` calls full-text tokenization one of the **two
genuinely hard parts** of the whole proposition.

Dart's standard library supplies **none** of what §2.2 requires — no NFKC, no
UAX #29 word segmentation, no `Simple_Lowercase_Mapping`. `String.toLowerCase()`
is close, and close is precisely what produces two indexes that disagree about
what documents exist. So all three were implemented against tables generated
from the **Unicode 15.1.0 UCD** (the release §2.2 pins) and verified against
Unicode's published conformance suites:

| suite | cases | failures |
|---|---|---|
| `NormalizationTest-15.1.0` — NFC and NFKC | **19 074** | **0** |
| `WordBreakTest-15.1.0` — UAX #29 word boundaries | **1 826** | **0** |

Both on the first run. Both data files are committed under
`reference/conformance/unicode/`, so the check is reproducible rather than a
claim, and `test/fulltext_test.dart` runs them as ordinary tests.

**This is the strongest evidence this project has produced for
`00-conventions.md` §1.1** — that naming an algorithm is what makes a format
portable rather than what constrains it. Phase 4 showed it for Argon2id, where
the vector set is a handful of cases. Full text is where the argument is hardest
to believe, because the analyzer is eight steps over the entire Unicode
character database — and a language whose runtime offers none of the required
operations still reproduced all 20 900 published cases from the specification
alone.

### The three traps §2.2 names, each tested

- **Locale-sensitive lowercasing.** `I` → `i`, never `ı`, because the mapping
  is table-driven rather than `String.toLowerCase()`.
- **Full case folding is not simple lowercasing.** `STRAẞE` → `straße`, not
  `strasse`. The test asserts both the equality and the inequality.
- **Unicode version drift.** The tables report `15.1.0`, and
  `Analyzer.requireUnicode` refuses an index pinning anything else — §2.2's
  "MUST refuse to write an index whose analyzer pins a version they do not
  have".

### One design detail worth flagging to implementers

§2.2 step 8 makes a token's position "the index of the segment among the
segments emitted from step 3, **before filtering**". So dropping a stopword
leaves a **gap** rather than shifting everything after it — which is what makes
a phrase query mean the same thing whether or not a stopword list was
configured. It is easy to miss and impossible to detect later without
re-indexing, so it has its own test and its own conformance case.

### What is not implemented, and why that is the specified behaviour

`porter2` stemming (§2.4). Declaring it and not having it is not a gap to paper
over: §2.1 says an implementation that cannot reproduce the named analyzer
exactly MUST NOT write to the index, so `Analyzer(stemmer: 'porter2:en')`
**throws** rather than tokenizing approximately. That is the specified failure —
loud and specific — and it is tested as such.

---

## 0.-5 Phase 10 — chapter 13 finished

Built the rest of `13-operations.md` that a single-process implementation can:

| | |
|---|---|
| **§2 backup** | online full and incremental, with the uuid rule and the two encrypted modes (rewritten 12-23, F-300: it copied segments only and lost large values and the catalog) |
| **§5 space API** | `compactStep`, `collect`, `cluster`, `shrink`, `add_key`, `remove_key`, `crypto_erase` — all incremental, which §5's closing line requires and which phase 9's stepwise compaction made possible |
| **§7 change feed** | tree 9, per-tree opt-in, appended in the same batch as the mutation |

Nineteen tests, green on the first run, **no defects found**.

### Three MUSTs that are now enforced rather than described

Each is silent when violated, which is why they are tested rather than trusted:

- **A backup MUST NOT copy the source's `database_uuid`.** Not tidiness:
  `14-security.md` §3.4 derives every subkey with the uuid as HKDF salt, so two
  files sharing one **share a content key**, and a nonce repeating across them
  is a real collision. `Backup.full` gives every plaintext or re-encrypted copy its own.
- **The ciphertext copy is the exception, for exactly that reason** — it is the
  same cryptographic object, so it keeps the binding. The result carries the
  warning §2.1 requires: it MUST NOT be opened for writing while the source is,
  because two writers allocating from one `next_nonce` lineage collide.
- **An unencrypted backup of an encrypted database is a silent downgrade** and
  is refused unless asked for by name, then reported in the result.

### The incremental backup property, measured

§2.2: "an incremental backup's size is proportional to what changed, not to
what the changes touched." Tested directly — a second backup with nothing
changed copies **zero** segments, and after touching 20 of 600 documents the
delta copies strictly fewer segments than the full backup did. That is what
immutable segments give and an in-place B-tree cannot.

### A second clean chapter, and what the two have in common

This is the second time a chapter has gone in with no defects — phase 6's range
deletes and TTL were the first. Both are sections **written once and not revised
under review**. The chapters that have produced defects are the ones rewritten
between review rounds, which is where the unwritten assumptions entered.
`design/tradeoff-analysis.md` §8.9 records it as evidence rather than as a
theory.

### What is left of chapter 13

**§8, multi-process readers.** It cannot be built here in any meaningful sense:
the content is a lock sidecar coordinating *processes*, and this implementation
has no file under it. Modelling it in memory would test the data structure and
none of the property.

---

## 0.-4 Phase 9 — clearing the board

Phase 9 fixed what earlier phases had recorded rather than repaired. Two items,
and after them **no test is skipped and no mandatory conformance test this SDK
can run is failing**.

### The foreground stall budget: 22.3 ms → 3.10 ms

`12-profiles.md` §4 is normative for every profile and phase 8 measured this
implementation failing it at **22.3 ms against `mobile`'s 8 ms**, because a
`put` that filled the memtable ran the flush *and* the whole compaction cascade
synchronously on the caller.

Built `04-segments.md` §5.2: a compaction is now a resumable [CompactionJob]
that merges `compaction_step_bytes` and yields. §5.2's own argument is what makes
holding that state cheap — "the partially built output is just a prefix —
abandoning it costs the work done and nothing else, and no reader can see it" —
and a test now exercises exactly that, abandoning a part-done job mid-cascade
and asserting no reader can tell.

| | worst put | over an 8 ms budget |
|---|---|---|
| before (cascade on the caller) | 22.3 ms | many |
| **after, 256 KiB steps** | **3.10 ms** | **0 of 4000** |
| control: unbounded steps | 10.03 ms | 1 of 4000 |

The control matters: without it the test would pass on any fast enough machine
and prove nothing about the decomposition.

**One honest note.** The first measurement of the *fixed* engine still showed a
single 21.7 ms `put` — at index 199, the first flush, while the identical flush
a moment later cost 0.7 ms. That is Dart's JIT compiling the segment builder on
first execution, not the decomposition. Flutter ships release builds
AOT-compiled so it does not arise on the target, but on a JIT runtime the first
write of a cold process really does stall; the test warms the path deliberately
and says why, rather than quietly.

### An API boundary moved, and P10 improved because of it

A `flush` no longer drains the level policy — that is §4's bulk/foreground
distinction made real. Bounded work happens on the caller; a caller wanting the
shape settled calls `drainCompaction()`, the "explicitly requested bulk
operation" §4 exempts.

P10's benchmark had been relying on the implicit drain. Told to ask for it, P10
**improved**:

| documents | phase 8 p99 / p99.9 | phase 9 p99 / p99.9 | settled shape |
|---|---|---|---|
| 10 000 | 1 / 1 | 1 / 1 | L1: 4 seg, 2 groups |
| 25 000 | 1 / 2 | 1 / 2 | L0 3, L2 4 |
| 50 000 | 1 / 2 | **1 / 1** | L3 4 |
| 100 000 | 1 / 2 | **1 / 1** | L3 7 |
| 200 000 | 1 / 2 | **1 / 1** | L3 13 |

The settled shape is reached more cleanly than the old cascade-inside-flush
reached it. P8 is unchanged at 1.00× / 0.100, at 2×10⁴ and at 2×10⁵.

### Metrics that were reporting numbers nothing measured

`13-operations.md` §6 exists so that questions are answerable from outside, and
**a fabricated answer defeats that more thoroughly than a missing one**:
`page_cache_hit_rate` returned 1.0 and `unencrypted_pages` returned 0 from an
engine that measured neither. `page_cache_hit_rate: 1.0` reads exactly like a
perfect cache.

Four are now really measured — `page_cache_hit_rate` from the segment
node-access and page-read counters, `value_reads_per_scanned_row` from the last
scan, `compaction_backlog_bytes` from what the level policy still wants, and
`stall_events` from §4's own samples. The four that cannot be are **declared
unavailable by name**.

§6 now carries the rule, because "MUST expose" invites exactly the failure it
got here.

---

## 0.-3 Phase 8 — the verifier, repair, profiles, and a test that failed

| | |
|---|---|
| **the verifier** (`04` §11, `01` §9) | the invariants, including §11.6's disjointness check — the one that would have caught phase 5's worst defect — and §11.5's header-against-manifest agreement |
| **repair** (`13` §3) | the manifest rebuilt by scanning segment headers, which is §3's central bet |
| **profiles** (`12`) | the behavioural constants, host hints, `set_profile`, `reprofile` |

That closes the last two mandatory conformance tests this SDK can run — and one
of them fails.

### The verifier caught a live bug on its first run, in the repair path

`13-operations.md` §3: "A verifier MUST check header-against-manifest agreement
on every duplicated field, **or the redundancy rots unnoticed until the day it
is needed**."

It had rotted. **Every segment above the last level carried `group = 0` in its
header while its manifest entry recorded the real group.** The builder was
constructed before the group was chosen. Nothing had ever compared the two, so
nothing noticed.

The consequence is not cosmetic. `rebuildManifest` reads `group` back out of the
headers — that is the *only* reason `group` is in a header at all
(`04-segments.md` §2.1) — so a repair would have re-filed two disjoint runs into
one group, which then overlaps, which breaks §4's early exit. **A repair that
silently corrupts the level structure is worse than no repair.** Fixed: the
group is decided before the outputs are built.

Two things about this are worth stating. The spec predicted the failure mode
exactly, in the sentence quoted above. And the format's own redundancy design
was vindicated on the first occasion anything checked it.

### A second defect, made reachable by phase 7

**Scans sourced their cursors from the extent map rather than from the
manifest**, so they read segments the manifest had retired. Harmless while
compaction keeps the two in step — and wrong the moment they are not, which
checkpoints made reachable: after a `restore` the manifest points at an older
root while every later segment's bytes are still present, so a scan returned
exactly the data the restore was supposed to abandon. Verified before and after:
100 rows before the fix, 50 after, 50 expected.

Same shape as phase 5's defect 33 — a rule that held under an assumption nobody
wrote down, here "the manifest and the extent map agree".

### A spec contradiction the mandatory test exposed

`11-conformance.md` §6 required: "create under `mobile`, write, call
`set_profile(desktop)`…". `12-profiles.md` §6 says `page_size` **cannot
change** — and `mobile` is 4 KiB while `desktop` is 8 KiB. **The mandatory test
asked for the one conversion the format refuses**, and no conforming
implementation could have run it. §6 now requires the two profiles to share a
page size and names `mobile ↔ tablet` as the usable pair.

### The mandatory test this implementation failed — **fixed in phase 9**

`12-profiles.md` §4's foreground stall budget is normative for every profile,
and phase 8 measured this implementation failing it: **22.3 ms against
`mobile`'s 8 ms budget**, because a `put` that filled the memtable ran the flush
and the whole compaction cascade synchronously on the caller.

The cause was `04-segments.md` §5.2's stepwise, interruptible compaction, listed
as unbuilt since phase 3. Phase 8's contribution was to **measure** it against
the budget rather than note it as missing, and to write the mandatory test.
Phase 9 built §5.2 and the test passes at 3.10 ms (§0.-4).

The part of the write path that was already decomposed passed even then: a `put`
that did not trigger a flush stayed far inside the budget, which located the
problem precisely at the compaction cascade.

---

## 0.-2 Phase 7 — checkpoints, planner statistics, and the stale-version test

| | |
|---|---|
| **checkpoints** (`13` §1) | tree 8; a named retained snapshot, one small write, "an undo point around a migration for the price of one tree entry, which is not something the current storage backends can offer at any price" |
| **planner statistics** (`13` §9) | HyperLogLog `distinct_estimate` and an equi-depth histogram, completing what `06` §7.1 promised |
| **the stale-version test** | `11` §6's third mandatory test, now written |

### One defect: a bound stated over the wrong dimension

**§9 caps the histogram at 64 *buckets*, and that does not bound its size.**
Bounds are CKE keys, a CKE key runs to kilobytes, and `params.stats` lives in a
catalog descriptor — which is **one cell of a copy-on-write B+tree** and must
fit one page. Measured: 64 bounds over 300 string keys came to **4734 B against
a 4096 B page**, and the descriptor could not be written at all.

§9 now bounds it in bytes, with 64 as a maximum rather than a target, dropping
alternate buckets so the histogram stays equi-depth at twice the width. That is
safe for exactly one reason and §9 already stated it: statistics are advisory,
so a coarser histogram is a worse estimate and never a wrong answer.

This is the first defect here found by the format's **layering** rather than by
a measurement. Nothing about statistics is wrong and nothing about the
copy-on-write trees is wrong; the two chapters were each internally consistent
and disagreed only where they met. A single-chapter review cannot catch that.

### The mandatory stale-version test, and a fixture bug worth admitting

`11` §6 requires: "Build a file in which a segment at a *lower* level has a
higher `max_seq` than a segment above it, from an unrelated key, while both
cover the queried key." Written, and it passes.

The first version of it queried id 500 while its own padding loop wrote
`i * 10` for `i` up to 100 — so the fixture overwrote the key under test and the
assertion was measuring itself. Caught because the expected bytes did not match;
it would have passed silently had I chosen the padding differently. Same class
as phase 3's ascending-insert benchmark, and worth recording each time.

### What phase 7 did not find

Checkpoints went in from §1 with **no defects**, and both of the section's
load-bearing rules are now tested: `checkpoint_root` is deliberately not
captured, so a restore does not delete its own siblings; and a restore rolls
back roots but **never counters** — the one with a security consequence, since
rolling `next_nonce` back would reissue nonces against pages still in the file.

Worth naming why restore *works* here: the page store never reclaims freed pages
(a simplification recorded in phase 3 §5), so an old copy-on-write root stays
readable. A production implementation gets the same property from retention
instead — and a checkpoint pinning `min_retained_commit` is exactly what makes
that safe, which is §1's own argument.

---

## 0.-1 Phase 6 — chapter 04 finished, and the operational surface

Phase 6 completed `spec/04-segments.md` and built the part of
`spec/13-operations.md` that every conformance level requires:

| | |
|---|---|
| **range deletes** (`04` §2.5) | `clear()`, `drop()` and bulk-insert rollback become **O(1) writes** rather than O(n) tombstones |
| **time to live** (`04` §9) | per-entry `expiry_ms`, evaluated at read time so it is exact whenever compaction runs |
| **corruption containment** (`13` §4) | one damaged page no longer makes the database unreadable |
| **required metrics** (`13` §6) | the normative observability surface, in `lib/src/metrics.dart` |

**Two of these are mandatory conformance tests** (`spec/11-conformance.md` §6)
and both now exist.

The range-delete-under-filter test needs a specific construction to be worth
anything: the segment carrying the range delete must **not** hold the deleted
key as a point key, so its filter genuinely answers "absent" for it. The test
asserts `filter.mayContain(key) == false` *before* asserting the key is still
deleted — otherwise it would pass for the wrong reason, which is the same trap
as phase 3's ascending-insert benchmark.

The containment test corrupts a page in the middle of a mid-level segment and
checks all five of §4's steps: the segment is identified, its key range is
reported **from the manifest** (so the range is knowable without touching the
damaged extent — that is what makes containment cheap), every key outside is
still served, every key inside fails with `UnavailableRangeException` naming the
range rather than returning null, and the affected trees are marked so a planner
does not substitute an incomplete index scan. Measured: most of the database
survives one bad block.

### One defect, and it is a gap

**§4 mandates containment; §6's required-metric list had no way to observe it.**
A partially-available database was therefore indistinguishable from a healthy
one until a read happened to land in the hole — a caller could not ask "is this
database whole?", which is precisely the class of question §6 exists to make
answerable. `unavailable_ranges` is now in §6, with 0 as the normal state.

### And one non-finding worth recording

Range deletes and TTL were implemented straight from the chapter with **no
defects found** — fourteen tests, green first run. Those are among the oldest
and least-revised sections in the spec. It is mild evidence that this project's
defect density is concentrated in the parts that were *rewritten under review*
rather than spread evenly: a section revised three times has had three chances
to acquire an unwritten assumption, and §2.5 is nine lines that have had none.

---

## 0.0 Phase 5 — chapter 10, and the worst defect this project has found

Phase 5 implemented `spec/10-transactions.md` apart from §2, the concurrent
write protocol, which needs threads Dart does not have. Everything else in the
chapter is independent of thread count and is now built and tested: snapshots
(§1), the commit and its ordering invariants (§2.3), transactions with all four
isolation levels, conflict detection and savepoints (§3), the normative
backpressure curve (§6), durability reporting (§7), retention watermarks (§8),
store events (§9) and close (§10).

That split matters: a single writer still has to get **atomicity, visibility,
conflict detection and retention** right, and those are where a database returns
wrong answers rather than slow ones. Which is exactly what happened.

### The last level had quietly stopped being disjoint

`spec/04-segments.md` §3.1 says the last level's "segments partition the key
space with no overlap". The compaction's overlap test compared whole **internal**
keys — and an internal key is `tree_id ‖ CKE(key) ‖ ~seq ‖ op`. Two segments
holding *different versions of the same user key* therefore occupy **disjoint**
internal-key ranges: one holds `~11 … ~5`, the other `~4 … ~1`. The test
reported "no overlap", the merge left both in place, and the level stopped being
disjoint.

Everything structural still passed. `min_key` and `max_key` were right,
`subtree_entries` was right, every checksum verified, the manifest was
consistent. What broke was the read: §4's early exit rests on at most one
segment per group covering a key, so a lookup stopped at whichever of the two it
reached first and **returned a stale version** — version 8 of 11, in the test
that caught it.

**It had been there since phase 3, under 338 passing tests**, including a
read-tail benchmark whose entire subject is which segments cover a key. It
stayed hidden because an engine that drops every superseded version at the last
level has exactly one entry per user key there — so internal-key and user-key
disjointness *coincide*, and the test is accidentally correct. It only diverges
once versions are genuinely retained, which needs a live snapshot, which is what
§5's condition 2 does, which is what phase 5 added.

`04` §3.1.1 is new and states the rule; `01` §9 step 3's verifier check now says
user keys too.

### Two more, both about retention

- **`min_retained_seq` floors at `visible_seq`, so a watermark that never
  advances makes retention unbounded.** Compaction can then never satisfy §5's
  condition 2, keys never collapse, and the key index grows without bound while
  the value side looks perfectly healthy — measured as the aged scan's key pages
  going **34 → 369** with its value-page count unchanged. `10` §8 now says the
  watermark advances whenever a batch's records become durable.
- **`pinned_by_snapshots` is not `allocated − live`.** A snapshot's effect is to
  stop superseded versions from *becoming* dead, so the bytes it pins never
  enter that difference, and the obvious derivation reads **0** on a database
  holding a large pinned set. `13` §6 listed the metric without saying how to
  derive it; it now says to accumulate it at the retention decision itself.

### What §2 costs to skip

`spec/10-transactions.md` §2 is not implemented and **prediction P3 remains
unmeasurable here**. That is the whole of what `Level 0 (single-writer)` gives
up (`11` §1.1), and it is worth being exact about what is *not* given up: the
files this implementation writes are byte-identical to a concurrent writer's,
and every rule in §1, §3, §4, §5, §6, §7, §8, §9 and §10 is exercised.

---

## 0.1 Phase 4 — language independence, audited and tested

The question was whether the spec is truly implementation-language independent,
with Argon2id offered as the example of a "Rust-specific detail".

**On Argon2id the premise was wrong, and this phase disproves it with running
code.** Argon2id is RFC 9106, the Password Hashing Competition winner, with
implementations in every mainstream language. It is now implemented **in pure
Dart, in `lib/src/argon2.dart`, with no dependency**, together with the BLAKE2b
it is defined over, and both reproduce their RFCs' published vectors byte for
byte — RFC 9106 §5.3's pre-hashing digest **and** its 32-byte tag, and RFC
7693's `BLAKE2b-512("abc")` digest plus **all thirteen** of the working vectors
Appendix A prints around its twelve rounds. That closes the item that has been
open since phase 1. It was never a language matter: the reason it waited was
that a memory-hard KDF whose output has not been checked against published
vectors must not ship, because a subtly wrong KDF still "works" and every SDK
that copies it reproduces the error.

`spec/00-conventions.md` §1.1 is new and states the rule the spec follows, so
this question has a written answer next time:

> the bytes → normative and fully specified, algorithms named to the parameter;
> the host runtime → a **declared capability**, never a bare MUST;
> why a rule exists → non-normative.

**On the general point the question was right, and the audit found four real
leaks** — none of them an algorithm, all of them requirements about the *host*
rather than the bytes. All four are fixed:

| where | was | now |
|---|---|---|
| `10` §7 | "**A Dart implementation** cannot reach `F_FULLFSYNC` without FFI and MUST therefore report `sync` on Darwin" | two language-neutral MUSTs — use the strongest primitive the platform provides, record what you actually performed. The syscall table is demoted to non-normative guidance |
| `10` §7 | the platform table was normative, and one of its entries (`FileChannel.force`) is a *Java API*, not an OS primitive | non-normative |
| `11` §1.1 | "A single-isolate **Dart** implementation MAY declare `Level 0 (single-writer)`" | written against the capability — "a runtime without shared-memory threads" — with Dart and JavaScript as worked examples |
| `11` §7 | "One reference implementation, **in Rust**" | marked non-normative; the reference's language is a project decision, and §7 already said the reference is not normative |
| `14` §11 | a normative table with **Java / Dart / Rust** rows | rules keyed to language *properties* (immutable strings, moving collectors, deterministic destruction); the three SDKs move to a non-normative note |
| `04` §5.2, `12` | MUSTs justified by "on Flutter … a 16 ms frame budget" | the MUSTs stand; the justification is generalised, and the bound was already a profile constant |

**One claim in my own audit was wrong and is worth recording.** I said Level 0
was unreachable for a single-threaded runtime. It is not: `11` §1.1 already had
the carve-out and `11` §1.2 already had a `single-writer` reduced write profile.
The mechanism was right; only its wording named a language.

A re-scan for "a requirement keyword on the same line as a language or platform
token" now returns five hits, all correct: the struck-through counter-example in
the new §1.1, the `JavaScript`/`BigInt` rule (which binds *a class of languages*
and names one as an instance — the pattern §1.1 explicitly endorses), and two
rules in `03` that constrain **bytes** while naming the SDK construct being
retired.

### Phase 4 also measured P11, and its open half missed

With Argon2id present, prediction P11 became measurable for the first time. Its
two halves are reported separately, because `performance-model` §5 says
averaging them is how an encryption overhead number becomes meaningless.

| half | measured | against |
|---|---|---|
| open, `mobile` (t 3, m 64 MiB, p 1) | **405 ms** | "~250 ms on a mid-range ARM" |
| open, `desktop` (t 4, m 256 MiB, p 4) | **2183 ms** | "~500 ms" |
| steady state, 4 KiB page | 53.9 µs encrypt / 53.5 µs decrypt — 73 MiB/s | not comparable; see below |

The KDF is not slow for a reason worth fixing: its memory-filling core runs at
**~473 MiB/s**, about 3–6× off a native implementation, which is ordinary for a
scalar VM. **The targets are what missed** — they were costed against a native
Argon2id with parallel lanes, and `mobile` is `p = 1`, so it has no lanes to
recover with and is also the profile most likely to be running an interpreted
runtime. `spec/14-security.md` §3.2 now says so and names the three conforming
ways out, of which "use a hardware-backed platform keystore via `kdf = 0`" is
the right answer on a phone and removes the cost entirely.

**The steady-state half is not measured against P11's terms and must not be read
as if it were.** There is no storage under this implementation, so the ratio P11
predicts cannot be formed. 73 MiB/s is the cost of the primitive in the slowest
reasonable implementation of it. Its use is as the constant a real-device
measurement divides by — and on that reading it is a warning: a pure-Dart SDK is
**cipher-bound rather than storage-bound**, which inverts P11's premise for that
SDK specifically.

### One more defect, found by a test that had rotted

`test/conformance_test.dart` asserted that XChaCha20-Poly1305 and Argon2id were
**not implemented**, reading a `not_implemented` list out of the security
vector. The AEAD landed in phase 2. The assertion kept passing for a whole phase
because the generator's list went stale and the test enforced the staleness. **A
test that asserts what is absent rots into asserting what is present.** It now
asserts the list is empty and that each primitive reproduces a published vector.

---

## 0. What phase 3 did

Phase 2 ended with five outstanding items. Two are now closed, one is closed
better than it was asked for, and two still need another language.

| phase 2 said | now |
|---|---|
| "Port `test/conformance_test.dart` to Rust and Java" | still not done; needs those toolchains. The suite it would port is larger — `index/entries` and `catalog/trees` are new (§4) |
| "Add Argon2id, then measure P11" | still absent — for want of verified vectors, not for want of a language (§6) |
| "**Build the tiered levels and range partitioning, then measure P10** — the bounded read tail is the one structural claim with no measurement at all" | **built and measured. P10 is CONFIRMED — but only for a reader that takes §4's early exit, which the prediction never said** (§1) |
| "Measure P2 and P3 in Rust, against Fjall and RocksDB, with threads" | not possible here |
| "Re-run the aged-scan test at 10⁶ documents" | **done — and it failed at 2×10⁵ first**: 1.35× and 25.6 % locality debt against a 20 % bound. The cause was a real gap in when collection is triggered; fixed, and 2×10⁵ now measures 1.00× / 0 % and **10⁶ measures 1.04×** (§3.1) |

Chapters `05-catalog` and `06-indexes` went from "not started" to complete, and
the manifest became what §3.2 says it is — a copy-on-write B+tree — rather than
two lists in memory.

Five more defects, on top of phase 1's nine and phase 2's five.

---

## 1. P10 — the bounded read tail: CONFIRMED, with a condition the prediction did not state

`design/performance-model.md` §5.4 predicted `segments_probed_per_lookup`
p99 ≤ 2 and p99.9 ≤ 3 at every database size. Measured over 20 000
uniform-random point reads, `desktop` shape:

| documents | p50 | p99 | p99.9 | max | mean | level shape |
|---|---|---|---|---|---|---|
| 10 000 | 1 | 1 | 1 | 2 | 1.00 | L1: 4 seg / 2 groups |
| 25 000 | 1 | 1 | 2 | 3 | 1.01 | L0 3, L1 2, L2 3 |
| 50 000 | 1 | 1 | 2 | 2 | 1.00 | L0 2, L2 3, L3 3 |
| 100 000 | 1 | 1 | 2 | 2 | 1.01 | L0 3, L3 7 |
| 200 000 | 1 | 1 | 2 | 2 | 1.01 | L0 2, L1 2, L3 13 |

Comfortable. Three things about it are worth more than the table.

### 1.1 The bound belongs to the early exit

P10's arithmetic is `expected extra descents ≈ 0.026`, which is the blocked-Bloom
false-positive rate times the candidate count. **It counts false positives and
nothing else.** That is the whole story only for a reader that stops at the first
candidate holding the key. A reader that examines every candidate — which is what
`spec/04-segments.md` §4 *requires* absent a level-discipline proof — also probes
every segment legitimately holding an *older* version of the key, and those are
not false positives. Same databases, same reads, early exit off:

| documents | p99 | p99.9 | max |
|---|---|---|---|
| 10 000 | 2 | 2 | 2 |
| **25 000** | **3** | **4** | **5** |
| 50 000 | 3 | 3 | 4 |
| 100 000 | 2 | 3 | 3 |
| 200 000 | 2 | 2 | 3 |

Outside the bound at two of the five sizes. The prediction is not wrong; it is
about a read path it never named. Both `04` §4.1 and `performance-model` §5.4 now
say which one.

### 1.2 §4's discipline sentence predates §3.1's groups, so the early exit was not actually available

§4 permits the early exit "only when it can prove no unexamined candidate can
hold a newer version of *this* key — the standard proof is level discipline: L0
newest-flush-first, then strictly increasing level."

That sentence gives no order **inside** a level. With range-partitioned tiers a
level holds up to `overlap_bound` runs and a key may sit in more than one of
them, so "strictly increasing level" does not order two candidates at the same
level, and the proof does not close. `max_seq` cannot supply the order either —
§4 disqualifies it two paragraphs earlier, for the same reason.

`segment_id` supplies it at no cost, and the format already records it in the
manifest entry: globally unique, never reused, allocated from the superblock's
`next_segment_id` (`00-conventions.md` §7). A higher id was written later, and a
later run at a level was compacted from later data than the run beside it. The
discipline in full is **L0 by descending `segment_id`, then levels ascending,
each by descending `segment_id`** — now written into §4.

`test/engine_test.dart` checks the two paths agree on 500 random keys, because
an early exit that disagrees with the conservative rule is not an optimization,
it is a reader returning stale versions.

### 1.3 §4.1 credited the wrong mechanism

§4.1 read: "the bounded-read-tail property comes from range-partitioned tiers and
manifest pruning; the filter is what stops the residue." Measured at 200 000
documents, mean segments probed per lookup:

| | filter on | filter off |
|---|---|---|
| range-partitioned (`overlap_bound` 2) | **1.01** | 3.91 |
| plain tiered (`overlap_bound` = `tier_width` = 4) | 1.01 | 5.55 |

With the filter on, range partitioning is worth **nothing** in the mean and one
step in the tail (p99 1 vs 2, max 2 vs 3). With the filter off it is worth 1.64
probes. At `tier_width = 4` it is manifest pruning and the filter that produce
the bound; range partitioning is the residue, which is the reverse of what was
written. It earns its keep as `tier_width` grows — a `server` profile, or a
filterless build — and §4.1 now says that instead.

The control that showed this is free, and that is worth recording too: **plain
tiering is this policy with `overlap_bound = tier_width` and nothing else
changed.** No switch in the engine, one superblock field.

### 1.4 The first version of this benchmark measured nothing

It inserted keys in ascending order and reported p99 = 1 for every shape
**including both controls**. Sequential inserts give every memtable flush a
disjoint key range, so manifest pruning alone leaves one candidate and there is
no tail to bound. A control that cannot fail has not controlled anything.

`spec/11-conformance.md` §6 now carries a mandatory read-tail test whose **write
load is normative** — random insertion order, then updates — for exactly this
reason. It is the same class of error as phase 2's `locality_debt`: a number that
looked fine because the thing it measured could not go wrong in the harness.

---

## 2. Defects found, phase 3

Five, all listed in `design/tradeoff-analysis.md` §8.2. Three are described
above (§1.1, §1.2, §1.3). The other two:

### 2.1 §3.1 gave no rule for output segment size, and both its bounds cannot hold without one

§3.1 wants a tiered level to hold up to `tier_width` **size-similar** segments
arranged in `overlap_bound` disjoint runs. It never says how big an output
segment should be, and the two bounds are not independent: a run occupies
`tier_width / overlap_bound` segments, so the run size fixes the segment size at
every level.

The first implementation used one fixed output size everywhere. Every tiered
level then crossed `tier_width` after its **second** run and compacted
immediately, so no level ever held more than one run — and the P10 control could
not have shown anything even with the write load fixed. §3.1 now states the
derivation as a writer rule (a reader depends on none of it).

### 2.2 `get` did not consult the memtable

Phase 2's read path walked segments only, so **every write since the last flush
was invisible to a point read**. An implementation defect rather than a
specification one — `spec/10-transactions.md` §2 step 5 is unambiguous — but it
survived 259 tests, because every test that read anything called `compact()`
first. Now fixed, with a test that reads back an unflushed write, and the
memtable is a source in `scanTree` as well.

---

## 3. Measured against the claims

### 3.1 P8 — aged scan: the 20 000-document result was optimistic, and the bound was not being enforced

Phase 2 measured 1.00× and `v/row` 0.100 at 20 000 documents, and phase 2's
report asked for 10⁶ because "P8 is a claim about databases that get old and
large, and only one of those two has been tested." It was right to ask. At
**200 000 documents** — ten times the size, ten times the updates — the phase 2
code measured:

| | documents | aged/fresh | v/row | ending locality debt |
|---|---|---|---|---|
| phase 2 code | 2×10⁵ | **1.35×** | 0.139 | **25.6 %** |
| after the fix | 2×10⁵ | **1.00×** | **0.100** | **0.0 %** |
| after the fix | **10⁶** | **1.04×** | **0.104** | not captured — that run measures the `all on` row only, at ~45 min |

1.35× is still inside P8's 1.5×, but 25.6 % is **outside** `locality_debt_pct`,
and that is the real result: the bound was not being enforced.

At 10⁶ documents and 10⁷ updates — fifty times phase 2's dataset — the aged scan
costs **1.04×** a fresh one at `v/row` **0.104**, against bounds of 1.5× and 0.3.
The 4 % is not noise and not a failure: it is the residue of the collection
window above, now bounded to one generation instead of accumulating. P8 holds at
every size this SDK can reach.

The cause is a window, not a mechanism. Collection is triggered when a
compaction *starts* over the bound. A merge that begins inside the bound
promotes a fresh generation into its own cold run without collecting, and can
therefore *end* above the bound — where nothing looks again until the next
compaction happens to. At 20 000 documents the window never opened; at 200 000 it
is where the measurement lands. The fix is to re-check after the merge and
collect until the debt is back inside — `Engine.collectWhileOverDebt`.

The floor case rose with size too: **10.14×** with the mechanisms off, against
9.61× at 20 000 and a predicted ≥ 6×.

### 3.2 P1, P4, P5, P6 — unchanged

Re-run after the level and filter work, to confirm nothing regressed:

| | phase 2 | phase 3 |
|---|---|---|
| P1 height ≤ 4 below | 619 M docs | **619 M** |
| P1 interior at 10⁷ | 1.88 MiB | **1.88 MiB** |
| P5 paged/full node accesses | 1.07× | **1.07×** |
| P4 one field / two fields | 11.2× / 6.4× | **11.06× / 6.45×** |
| P6 CVE : JSON | 1 : 1.70 | **1 : 1.70** |

The page encoder is now shared between `SegmentBuilder` and the copy-on-write
trees (`encodeNodePage`), and the conformance vectors are byte-identical across
that refactor, which is what makes "one format, two writers" a checked claim
rather than an intention.

### 3.3 Filter false-positive rate

Measured **0.255 % – 0.62 %** over admitted probes on a mixed-level database,
against §2.4's ≈ 0.33 % above the last level and ≈ 1.7 % at it. In range, and the
per-level allocation (16 bits above, 10 at the last level) is now in the file
rather than in a comment: `filter_page` and `filter_bits_per_key` are written,
and the filter pages live in the extent.

### 3.4 Still not measurable here

| | why |
|---|---|
| **P2** write amplification vs Fjall/RocksDB | needs those engines |
| **P3** write concurrency | Dart has no threads — the one real flaw in "implement in the weakest SDK first" |
| P7 memory, P9 latency | need real page-cache budgets and a real device |
| P11 encryption cost | the AEAD exists, Argon2id does not; not benchmarked |

---

## 4. What is implemented

| chapter | status |
|---|---|
| `00-conventions`, `01-container`, `02-value-encoding`, `03-key-encoding` | complete |
| `04-segments` §1, §2 (filter and **range deletes**), §8, **§9 TTL** | complete |
| `04-segments` §3 — level policy, manifest as a copy-on-write tree, internal trees | **complete** |
| `04-segments` §4 — read resolution, manifest pruning, filter pruning, early exit, **`rd_sources`** | **complete** |
| `04-segments` §5 — compaction, entry dropping, tombstone dropping, **retention**, **§5.2 stepwise interruptible steps** | complete except §5.1 parallelism, which needs threads |
| `04-segments` §6 — two-tier value log, promotion, collection, debt | complete |
| **`05-catalog`** | **complete** — descriptors with unknown-field preservation, reserved trees, the §11 enumerations, attributes, store metadata |
| **`06-indexes`** | **complete** — the §1 layout, §3 null/sparse, §4 arrays and the 1024 cap, §5 field paths, the §7 scans, §8 same-batch maintenance |
| `14-security` | **complete**, Argon2id included and vector-verified |
| **`10-transactions`** | **complete except §2** — the concurrent write protocol needs threads Dart does not have |
| **`13-operations`** | **complete except §8**, multi-process readers, which needs real files and processes |
| **`12-profiles`** | **complete**, §4's budget measured and **met** (§0.-4) |
| **`01-container` §9 / `04-segments` §11** — the verification pass | **complete** for the invariants this engine can express |
| **`07-fulltext`** | **complete**, `porter2` included and verified against Snowball's 42 649-word vocabulary |
| **`08-spatial`** | **complete** — WKB, the R-tree, the §4 queries and their exact phase |
| **`09-vector`** | **complete** — the durable layout of §2–§6 and §8's search contract; the graph *algorithms* are explicitly not part of the format |

New in phase 3: `lib/src/cow.dart` (copy-on-write B+trees),
`lib/src/manifest.dart` (tree 6), `lib/src/catalog.dart`, `lib/src/index.dart`,
`lib/src/database.dart`, `bench/p10_read_tail.dart`, and the
`index/entries.json` and `catalog/trees.json` vectors.

New in phase 14: `lib/src/porter2.dart`, `test/porter2_test.dart`, and
Snowball's vocabulary under `reference/conformance/snowball/`.

New in phases 12 and 13: `lib/src/wkb.dart`, `lib/src/geometry_ops.dart`,
`lib/src/rtree.dart`, `lib/src/vector.dart`, `test/spatial_test.dart`,
`test/vector_test.dart`.

New in phase 11: `lib/src/unicode.dart`, `lib/src/unicode_tables.dart`
(generated), `lib/src/analyzer.dart`, `lib/src/fulltext.dart`,
`test/fulltext_test.dart`, the `analyzer/` vector set, and the two Unicode
conformance files under `reference/conformance/unicode/`.

New in phase 17: `multiproc.rs`, `src/bin/mp_reader.rs` and
`tests/multiproc.rs` in `reference/rust/cryptand-write/`. Nothing in this
package changed.

New in phase 16: `reference/rust/cryptand-write/` — `engine`, `vlog`, `prefix`
and `nonce`, `tests/protocol.rs`, and the two benchmarks `p3_write_scale` and
`p3_bottleneck`. Nothing in this package changed.

New in phase 15: the second implementation,
`reference/rust/cryptand-conformance/` — nine modules and
`tests/conformance.rs`, the port of `test/conformance_test.dart`. Nothing in
this package changed except `tool/generate_vectors.dart`'s filter block (defect
42) and the two string literals that held raw NUL bytes.

New in phase 10: `lib/src/backup.dart`, `lib/src/changefeed.dart`,
`lib/src/spaceapi.dart`, `test/backup_feed_test.dart`.

New in phase 9: `CompactionJob` and the stepwise driver in `lib/src/engine.dart`,
plus honest reporting in `lib/src/metrics.dart`.

New in phase 8: `lib/src/verify.dart`, `lib/src/repair.dart`,
`lib/src/profile.dart`, `test/verify_repair_test.dart`, `test/profile_test.dart`.

New in phase 7: `lib/src/checkpoint.dart`, `lib/src/stats.dart`,
`test/checkpoint_stats_test.dart`, and `Collection.analyze` / `statsOf` /
`mostSelective` — the evidence-based index choice `06` §7.1 asks for.

New in phase 6: `lib/src/metrics.dart`, `test/rangedelete_ttl_test.dart`,
`test/operations_test.dart`, and `Segment.rangeDeletes` — §4's in-memory
range-delete summary, built only for a segment whose header carries
`HAS_RANGE_DELETES`, so the normal case pays nothing.

New in phase 5: `lib/src/txn.dart` (snapshots, transactions, backpressure,
durability, events) and `test/txn_test.dart`.

New in phase 4: `lib/src/blake2b.dart`, `lib/src/argon2.dart`,
`bench/p11_encryption.dart`, the `argon2id` and `profile_costs` blocks in
`conformance/vectors/security/derivation.json`, and `deriveKek` /
`unlockWithPassword` in `lib/src/security.dart`.

**546 tests**, up from 259 at the end of phase 2. **No skips.** Every chapter of
the specification now has an implementation.

---

## 5. Two things the new code deliberately does not do

- **Freed pages are recorded, not reclaimed.** The free tree
  (`01-container.md` §6) is keyed by `commit_id` and only becomes interesting
  once `min_retained_commit` does, which needs the snapshot set of
  `10-transactions.md` §8 — and there are no snapshots here.
  `PageStore.freedPages` makes the cost visible instead of hiding it.
- **An underfull copy-on-write page is never merged with a sibling.** Only an
  empty page is unlinked and a one-child root collapsed. Both are space effects
  and neither is a correctness one, and a reserved tree is small by
  construction (§3.3).

---

## 6. Honest limits, carried forward and added to

- **Argon2id is implemented and verified** (§0.1), in pure Dart, against RFC
  9106 §5.3. The password keyslot path of `14` §3.2–§3.3 is exercised end to
  end for the first time. What remains unproven about it is only what a vector
  cannot prove: that the *cost* is right on a real device, which §0.1 shows it
  is not, for `mobile`, in this runtime.
- **`spec/10-transactions.md` §2 is untested *in Dart*, and only §2.** Dart has
  no shared-memory threads, so this implementation declares
  `Level 0 (single-writer)`, which `11` §1.1 defines, and writes byte-identical
  files. Since phase 16 the chapter's §2 is built and measured in Rust
  (`reference/rust/cryptand-write`, §0.-10), so P3 is no longer unmeasured — it
  is measured somewhere else.
- **Extents are in memory.** The manifest and the reserved trees now live in a
  real `PageStore` with page identity and page-granular counters; segment
  extents do not. Only the counter-based results are portable.

  **This is also why `12-profiles.md` §1's page cache budget is not honoured
  here**, and the two are the same limitation rather than two. A budget is
  enforceable only if a cache miss has somewhere to read from; with no extent
  in the page store there is nothing to evict *to*, so the resident set is the
  database rather than the 4 MiB `mobile` states. Rust bounds its own cache
  (`Engine::admit`) because its extents go through the pager before they are
  cached. Moving Dart's extents into the `PageStore` is the prerequisite, and
  it is a storage-layer change rather than a hardening one.

  What was fixed instead is the *reporting*: an engine that has fetched no page
  reported `page_cache_hit_rate: 1.0`, which `13-operations.md` §6 names by
  name as the answer that "reads exactly like a perfect cache". It is now
  declared unavailable. The budget gap is a stated limit; a fabricated metric
  would have hidden it.
- **The conformance vectors are generated by one of the two implementations
  that read them.** Since phase 15 a Rust implementation that did not generate
  them passes nine of the ten groups (§0.-9), which is what turned "portable"
  from a claim into a measurement. The `analyzer` group is still read only by
  its generator.
- **`dart2js` is unsupported**, unchanged: `int` is a double on the web.

---

## 7. What phase 4 should do first

1. ~~**Port `test/conformance_test.dart` to Rust.**~~ **Done** (§0.-9), except
   the `analyzer` group. Nine of ten vector groups now pass in a second
   implementation, and porting them found two defects — one of which
   (a vector field name that lies about its own width) no self-generated vector
   set could have surfaced.
2. ~~**Measure P3 in Rust.**~~ **Done** (§0.-10). Confirmed at 14.8× over 32
   writer threads in a durable mode, and it found three defects — including a
   headline claim that turned out to belong to the operating system rather than
   to the design.
3. ~~Add Argon2id, then measure P11.~~ **Done** (§0.1). What is left of P11 is
   its steady-state half, which needs real storage.
4. **Measure P2 against Fjall and RocksDB.**
5. **Re-run the aged scan at 10⁶ on a real device.** 2×10⁵ found a real defect
   that 2×10⁴ did not; there is no reason to assume that stops.
6. ~~Range deletes and TTL.~~ **Done** (§0.-1). ~~Checkpoints and planner
   statistics.~~ **Done** (§0.-2). What is left of `13` is backup, repair, the
   compaction API, the change feed and multi-process readers; chapters `07`–`09`
   are untouched. ~~`04` §5.2's stepwise compaction.~~ **Done** (§0.-4).
   ~~The rest of `13`.~~ **Done** (§0.-5) except §8. The highest-value remaining
   items are now the three that need something this runtime does not have:
   `10-transactions.md` §2 with prediction P3 (threads), `13-operations.md` §8
   (processes), and `07-fulltext.md` §2.4's `porter2` (a published algorithm
   deliberately declared rather than approximated).

---

## Appendix — reproducing

```bash
cd reference/dart/cryptand
dart pub get
dart analyze                              # clean
dart test                                 # 546 tests, no skips

dart run tool/generate_vectors.dart       # regenerates ../../conformance/vectors
dart test test/conformance_test.dart      # verifies them

dart run bench/p1_height.dart
dart run bench/p5_paged_scan.dart
dart run bench/p4_p6_decode.dart
dart run bench/p8_aged_scan.dart          # 20 000 docs
dart run bench/p8_aged_scan.dart 200000   # the size that found the defect
dart run bench/p10_read_tail.dart         # ~75 s
dart run bench/p11_encryption.dart        # ~10 s; Argon2id costs dominate
dart run bench/filter_fpr.dart
```

The Rust workspace — the second implementation, which reads the same vectors,
and the write protocol:

```bash
cd reference/rust
cargo test                                     # 41 + 24 tests

cd cryptand-write
cargo run --release --bin p3_write_scale       # P3; the sync rows take minutes
cargo run --release --bin p3_bottleneck        # where scaling actually stops
```

`tool/experiments/` holds the one-off scripts phases 1 and 2 cite as evidence.
