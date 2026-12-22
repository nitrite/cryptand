# CFF-10 — Sequencing, concurrent commit, durability, recovery

**Normative.** Assumes `01-container.md`, `04-segments.md`.

This chapter specifies how many threads write at once and how a commit becomes
durable. It is where the write-concurrency claim lives.

---

## 1. Snapshot

A **snapshot** is a sequence number plus the structural state at one commit:

```
Snapshot := ( seq, commit_id,
              catalog_root, freelist_root, attributes_root,
              manifest_root, vlog_stats_root,
              checkpoint_root, changefeed_root )
```

**All nine superblock roots, not a subset.** A snapshot that omits one is not a
consistent view of the database: a reader restored to it would see the current
change feed against an older manifest. `13-operations.md` §1 stores exactly this
tuple for a checkpoint, for the same reason.

A read at snapshot *S* sees exactly the records with `seq ≤ S.seq` that were not
superseded or deleted by a record with a seq also `≤ S.seq`. Because segments
are immutable and every version carries its own seq (`04-segments.md` §1), a
snapshot needs no locks, no copying and no coordination with writers.

There are two values of `visible_seq` (CFF 2.0). **In the writer's process** it
advances at step G of every commit, in every durability mode, to the last seq
the commit covers: a snapshot taken after a commit returns sees that commit,
memtable included, and `min_retained_seq` floors at it. It advances the same way
at every step-D flush, including one outside a commit such as the forced flush
of `compact()` (§6.2). A flush covers complete batches only (§2.3), so neither
advance can expose part of a batch. **In the superblock** it
is the greatest seq such that every record at or below it can be reached from
that superblock's roots, i.e. the last step-D flush it carries; under `none` and
`os` it can lag behind. A reader in another process takes the superblock's. The
superblock's `min_retained_seq` is never above its `visible_seq`.

## 2. Concurrent write protocol

This is the core of the design. Multiple application threads write at once and
contend on one atomic counter.

```
writer thread (any number of them):

  1. begin        S = current visible_seq                    -- read snapshot
  2. buffer       build the write batch in thread-local memory
  3. sequence     seq_base = next_seq.fetch_add(batch_size)  -- one of the two
                                                             --  global points;
                     -- an encrypted writer also does one fetch_add on
                     -- next_nonce per page or record (14-security.md §4.1)
  4. values       for each value longer than inline_max (04 §6.5):
                     compress it unless the file is encrypted (04 §6.2);
                     reserve a range in the WRITE stream's open segment
                     (one fetch_add on its tail offset), pwrite the batch's
                     records there, each carrying its seq; keep 16-byte pointers
  5. publish      insert into memtable shard h(key) % shards
                     -- each shard is an independent concurrent sorted
                     --  structure; writers to different shards never meet
  6. enqueue      register (seq_base, seq_base+batch_size) with the committer
  7. wait         until visible_seq ≥ seq_base + batch_size
                     -- per the durability mode; `none`/`os` return immediately
```

```
committer (one, background):

  A. collect      all batches whose records are fully written
  A'. account     in seq order over the collected batches, for each write
                  (and each applied vlog_move, 04 §6.8): look up the key's
                  newest entry with a lower seq; if it is a VLOG pointer,
                  subtract that record from its segment's tree-7 counters;
                  add the new record to its own (04 §6.7). One thread, seq
                  order: exact, and the same in every implementation.
  B. flush        flush the open value-log segments' tails -- a durability
                  barrier over the bytes appended so far, NOT a seal
  C. barrier      one fdatasync covering every write since the last commit
  D. flush        any memtable shard over its budget → bulk-build ONE L0
                  segment (04 §2.3) from all of them, append it, and edit the
                  manifest tree. Every version resident in the memtable is
                  written; collapsing versions is compaction's job (04 §5)
  E. barrier      fdatasync
  F. superblock   write the slot not holding S (01 §1) with commit_id+1,
                  visible_seq = the highest seq its roots reach (§1),
                  next_seq, and the new roots
  G. barrier      fdatasync; wake every writer waiting at or below visible_seq
```

### 2.1.1 Step D is gated, and it produces one segment

**Normative.** Two requirements, and both were learned by writing an
implementation that met neither.

**A memtable shard is flushed when it is over its budget, not when a commit
happens.** The committer runs on every commit; the flush does not. An
implementation that builds a segment out of whatever is resident whenever the
committer wakes turns a memtable into a write-through buffer: one L0 segment per
committed batch, so a workload committing one document at a time gets one
segment per document. The reference implementation measured **525 flushes and 42
compactions for 20 000 mixed operations of which 5 000 were writes — 119 MB to
device for 3.2 MB of documents, and 648 ms of its 866 ms wall clock spent
stalled in backpressure that its own flushing had created.** The budget is the
whole point of the structure; a memtable emptied on every commit is not a
memtable.

**One flush produces one L0 segment, whatever `memtable_shards` is.** The shards
partition the key space by hash, so their contents are disjoint and each is
already in internal-key order: merging them is a bounded heap over
`memtable_shards` sources and the output is a single sorted run. Emitting one
segment per shard instead puts `memtable_shards` runs into L0 at once — on
`desktop` that is 8 against an `l0_trigger` of 4, so **a single flush cycle
overshoots the trigger by 2× on its own** and the next write is stalled waiting
for a compaction the flush just made necessary. `l0_trigger` counts runs, and
these two profile constants are not independent: the one that gives is this one.

The consequence for durability is stated where it belongs, in §7 and §8: a value
of at most `inline_max` bytes lives nowhere but the memtable until step D runs, so a mode
that acknowledges only after the write is on the device MUST force the flush
rather than wait for the budget: a user commit in `sync` or `full` mode, and a
checkpoint, run step D whatever the memtable holds; `none` and `os` never force
it. Maintenance publishes (a flush, a compaction, a GC move step) never force
it in any mode, except a collection job's final publish and the direct free of
an empty value-log segment (04 §6.8). A forced flush is an ordinary flush (ids from `next_segment_id`); it adds
no credit beyond the batch's own and `maintain()` runs after step G as usual. `none` and `os` acknowledge in the writer,
before the committer has run at all, and §7's table says what that means.

**Step B flushes; it does not seal.** An earlier draft called it "seal/flush",
and the two words name different things. Sealing is `04-segments.md` §6.2's
terminal state — no further appends, ever — and doing it per commit retires the
open run every time, so a database gets **one value-log run per commit**. That
is precisely the surplus §6.9 bounds: a reference implementation that sealed at
commit loaded 400 documents in three commits, produced three runs against an
`ideal_runs` of one, and read **45 % locality debt on a freshly written
database**. A segment is sealed at close, and on open for a segment a previous
session left open (`14-security.md` §4.3) — not on the commit path.

### 2.1 Why this scales

| shared thing | cost |
|---|---|
| `next_seq` | one `fetch_add`; measured 11 ns at one thread and **60 ns at 64** — 0.02 % of a batch's cost, and flat from 8 threads up. (An earlier draft said "~20 ns even at 64 threads", which was 3× optimistic.) |
| `next_nonce` (encrypted files only) | one `fetch_add` per encrypted page or record, same cost, plus one extra superblock write per 2²⁰ allocations (`14-security.md` §4.1) |
| value-log segment tail | one `fetch_add` to reserve a byte range, then a `pwrite` straight to the reserved offset — no shared buffer, no lock, and no two writers touching the same bytes |
| memtable shard | independent per shard; a concurrent skip list or a sharded map |
| committer | one thread, amortized over a whole commit group |

Open value-log segments are bounded by the number of **streams** (two), not by
the number of writers (`04-segments.md` §6.2), so write-path memory does not
grow with concurrency.

**There is no single write-ahead log.** A conventional LSM funnels every writer
through one sequential journal file, so writers serialize on that file's offset
and on the group-commit leader. Cryptand's durability records are the value-log
segments and the L0 segments themselves. The obligation this places on an
implementation is the normative part, and it is the whole of it:

> An implementation MUST NOT route concurrent writers through a shared write
> buffer, a shared file offset, or a group-commit leader. A writer reserves a
> disjoint byte range and writes into it (`04-segments.md` §6.2).

**Two consequences, and they are not equally portable.** The first is a property
of the format and holds everywhere: a commit group costs **one barrier over *n*
batches**, however many threads produced them, because there is no journal to
serialize on and no leader to elect. Measured on the reference write-protocol
implementation, that is 1 → 32 writer threads at **14.8×** with p50 latency
flat.

The second — that *N* writers thereby drive *N* independent append streams into
the device, which on NVMe is the difference between using the hardware and not —
is a property of the **host's write path**, not of this document, and
`00-conventions.md` §1.1 forbids stating it as a bare fact. It is false on at
least one mainstream platform: on macOS/APFS at 512-byte records, concurrent
positional writes at disjoint offsets fall from 380 757/s at one thread to
97 542/s at 32, and spreading the identical writes over one file per thread
degrades the same way — so the container's one-file rule is not the cause and no
file layout recovers it. Where the write path does scale, the design is in a
position to use it; where it does not, the first consequence still stands. An
implementation SHOULD report which it observed.

### 2.2 Requirements

An implementation claiming Level 0 MUST:

- allow concurrent `put`/`remove` from multiple threads with no
  database-wide lock on the write path;
- shard the memtable (`memtable_shards`, default 8);
- route value-log appends through the **reserve-then-`pwrite`** protocol of
  `04-segments.md` §6.2, so that writers do not serialize on a shared buffer or
  a lock. Note what this requirement is *not*: open value-log segments are
  bounded by the number of **streams** (two), not by the number of writers.
  Writers do not contend even while sharing a segment, because each takes a
  disjoint byte range with one `fetch_add` and writes into it directly. An
  earlier draft asked for a segment per writer, which would have made write-path
  memory scale with thread count for no benefit
  (`design/tradeoff-analysis.md` §8, defect 2);
- run the committer off the writer threads;
- run compaction concurrently with writes and with other compactions on disjoint
  key ranges (`04-segments.md` §5.1).

An implementation MUST NOT make a `put` wait for a compaction except through
explicit backpressure (§6).

**Serialized publish.** An implementation MAY serialize steps 4–6 of §2 — the
`next_seq` fetch, the memtable publish and the enqueue — under one lock, so
that batches publish and complete in `seq` order, provided step 3 (value-log
reserve-then-`pwrite`) and step 7 (the durability wait) stay outside that lock.
The lock covers no I/O, so it is not a database-wide lock on the write path in
the sense of the first requirement, and group commit is unchanged. The Java
reference implementation does this; measured on macOS/APFS (M1) against its
fully concurrent path, 1–16 writer threads, `os` and `sync`, 100 B and 4 KiB
values, the two stayed within about 10 % of each other in either direction
(worst cell −16 %). An implementation that serializes step 3 or step 7 as well
is a serialized writer under `11-conformance.md` §1.1.

### 2.3 Atomicity

A batch is atomic because `visible_seq` advances past its seq range only after
**every** byte of it — value-log records, memtable entries that have been
flushed, and the manifest edit — is durable. A partially written batch is
invisible: its records have `seq > visible_seq` and every reader ignores them.

This holds even though the batch's writes are scattered across several value-log
segments and several memtable shards. There is no commit record and no two-phase
protocol; the watermark is the commit.

A **third** invariant applies to an encrypted file, and it is of the same
kind — an ordering rule whose violation produces a file that opens cleanly and
is wrong:

3. **A writer MUST advance and durably publish `next_nonce` before allocating
   any nonce — on open, and again whenever allocation reaches the published
   value** (`14-security.md` §4.1). Without the publish-first half, a crashed
   session leaves the watermark unmoved and the next session reissues its
   nonces; a stream cipher reusing a nonce discloses both plaintexts and the
   authentication key. No checksum and no tag catches it — every affected page
   verifies perfectly.

**Two ordering invariants, both MUST.** They are the price of having no
write-ahead log, and violating either produces a database that opens cleanly and
is wrong:

1. **A superblock MUST NOT name a segment whose value-log records are not
   already durable.** The committer's barrier over the value-log tails (step C)
   precedes the segment write (D) and the superblock (F). Reversing them yields
   a key index pointing into bytes that were never written — a dangling pointer
   that no checksum catches, because the key side is intact.
2. **The `bytes` watermark in a value-log segment's tree-7 entry
   (`04-segments.md` §6.2, §6.7) MUST advance only over a contiguous prefix of
   completed reservations.** A writer that reserved a range and died leaves a
   hole; advancing past it publishes garbage as a live record. The watermark
   lives in tree 7 — a copy-on-write tree written through the ordinary commit
   path — and not in the segment's head page, which is written once and never
   rewritten.

A batch spanning many trees — a document insert plus its five index
updates — is therefore atomic by construction. Today only the Fjall backend gives
Nitrite that.

### 2.4 Group commit

Batches arriving within one commit window share the committer's barriers. Under
load the per-batch fsync cost approaches zero while per-batch latency stays one
commit window. An implementation MUST NOT acknowledge a batch before the barrier
its durability mode requires.

## 3. Transactions

| level | how |
|---|---|
| **Snapshot isolation** (default) | reads at the start snapshot; writes are buffered and sequenced at commit; write–write conflicts against batches sequenced in between are detected by key |
| **Read committed** | each statement takes a fresh snapshot |
| **Serializable** | the transaction additionally records its read set and validates it at commit |
| **Read-only** | pins a snapshot; cannot conflict; never blocks and is never blocked |

Conflict detection compares the transaction's written key set against keys
written by batches with `seq` in `(start_seq, commit_seq)`. Segment filters and
the memtable make this cheap. On conflict the transaction aborts; the format
does not define automatic retry.

**Savepoints** discard buffered entries after a mark. Nothing durable is written
before sequencing, so rollback is free and leaves no trace — unlike the undo-log
approach all three SDKs use today, which writes and then reverses.

Value-log records written by a transaction that then aborts are garbage, not
corruption: nothing points at them, and GC reclaims them.

### 3.1 Relationship to Nitrite's existing transaction layer

Nitrite implements transactions above the store in all three SDKs
(`TransactionalMap` + journal + undo entries). That layer can sit on Cryptand
unchanged. It should not: engine snapshots are correct under concurrent readers,
free to roll back, atomic across maps, and do not serialize writers. See
`adoption/rollout.md` phase 3.

## 4. Recovery

There is no log to replay.

```
1. read superblock slots A and B
2. discard any slot failing magic / CRC / version checks
3. pick the survivor with the greater commit_id; if it is unsynced, check
   what was written since the synced one, or use that one (01 §2.2)
4. treat everything at or past its page_count as debris
```

That is the whole procedure, O(1) in database size (step 3's check is bounded
by `sync_window`, §7). Compare: MVStore scans chunk
headers, RocksDB and Fjall replay a journal, Hive reads every key of every box
into memory.

**What a crash loses**: batches whose seq range had not reached `visible_seq`.
What a crash *cannot* do, at any durability setting, is produce a structurally
invalid database — no write ever overwrites a page a live superblock references.

Debris (value-log records and segments written but never published) is
unreferenced. An implementation MAY truncate to `page_count` on open; it MUST NOT
require truncation to be correct. A value-log segment whose tail was being
appended when the process died is **sealed** at the last durable `bytes`
watermark in its tree-7 entry (`04-segments.md` §6.7); new writes go to a fresh
segment. The debris past the watermark is never overwritten in place, because on
an encrypted file that would reuse a nonce (`14-security.md` §4.3); it is
reclaimed with the rest of the segment by ordinary GC.

## 5. Publishing a manifest edit

Compactions and memtable flushes both end by editing the manifest tree (tree 6).
The manifest is a plain copy-on-write B+tree, so an edit copies a root-to-leaf
path and produces a new root.

Concurrent editors serialize only here:

```
lock(manifest)                 -- short: microseconds
  re-read the current manifest root
  apply this job's edit (add output segments, remove input segments)
  write the copied pages
  new_root = ...
unlock(manifest)
```

A job whose input segments were removed by another job in the meantime MUST
abort and be rescheduled; because parallel compaction jobs are chosen on
disjoint key ranges, this is rare by construction rather than by luck.

Input segments removed from the manifest are added to the free tree at the
publishing `commit_id`, and become allocatable once `min_retained_commit`
passes them (`01-container.md` §6).

**A publish inside the maintenance loop (§6.2) writes no superblock of its own
(CFF 2.0).** The edit takes effect in the engine's state at once, and the next
commit, checkpoint or close carries it to the file under its own barriers.
Three MUSTs:

1. Everything one publish changes is carried by one superblock: a forced step-D
   flush and the free it protects (`04-segments.md` §6.8) never split.
2. An extent the edit frees MUST NOT be allocated until the superblock carrying
   the edit has been written: until then the live superblock still names it.
3. A writer waiting at the space bound (§6) commits the pending edits, or the
   space it waits for never becomes allocatable.

A crash before that commit loses the job's work and nothing else. The loop MUST
NOT instead write a superblock with weaker durability than the user's commits
ask for: the last synced superblock would survive it (`01-container.md` §1), but
a `sync` user's acknowledged commit could then need the check of
`01-container.md` §2.2 to be reached. An fsync per job is safe but
breaks the foreground stall budget (`12-profiles.md` §4).

## 6. Backpressure

An implementation MUST bound each of these and MUST slow writers rather than
exceed them indefinitely:

| bound | soft | hard |
|---|---|---|
| L0 segment count | `l0_trigger` | `l0_trigger` × 4 |
| runs per tiered level (`04-segments.md` §3.1) | `tier_width` | `tier_width` × 2 |
| total memtable bytes | profile budget | 2 × budget |
| file space, `used` (`04-segments.md` §6.7) | (`space_budget_pct` − 10)/100 × max(L, space_floor) | `space_bound` |

**The backpressure curve is normative.** Let `x` be the worst normalized
overshoot across the bounds above:

```
x = max over bounds of  (current − soft) / (hard − soft),  clamped to [0, 1]
delay_ms = max_delay_ms × x²
```

with `max_delay_ms` defaulting to 100. Quadratic, so it is imperceptible while
the engine is merely busy and firm before it is in trouble.

An implementation MUST NOT stall at the hard threshold without having applied
increasing delay before it — a cliff turns a throughput problem into a hang, and
that is the failure users report. It MUST expose the current delay and the bound
that caused it (`13-operations.md` §6).

The space row is the one bound whose hard threshold is also a MUST
(`04-segments.md` §6.7): a writer that finds `used` over it before writing
its batch MUST wait for collection steps to free space, a running collection job
included, unless no eligible victim exists. Space pinned by a snapshot is not
`used`, so a reader never causes this wait. The quadratic delay
before it is what keeps that wait rare.

### 6.1 Pacing is by bytes, not time

Maintenance is paced by **credit**: every committed batch adds
`maint_pace × (its logical bytes)` to a credit counter, and the maintenance
loop (§6.2) spends credit in steps. `maint_pace` is a superblock field
(`01-container.md` §2; 4 in every profile). Because credit is counted in bytes
written, not in elapsed time, the same operation sequence runs the same steps
in every implementation, which the trace vectors check (`11-conformance.md`).
A bound in overshoot (§6) lets the loop run on negative credit up to one
`compaction_step_bytes` per commit, so collection and compaction catch up
instead of falling further behind.

**Byte measures — normative.** Each quantity the schedule reads is defined
in bytes of the format, never of a language's in-memory representation, so
every implementation counts the same:

- **Memtable bytes** = Σ over every entry in every shard of
  `len(internal key) + len(cell)`, where the internal key is 04 §1's encoding
  and the cell is the leaf cell the entry will become when flushed (an inline
  value, a `VLOG` pointer, a tombstone or a range-delete cell). A superseded
  entry still resident counts until flushed. "Over its budget" in §2 step D and
  in §6.2 means **total** memtable bytes > the profile's memtable budget
  (`12-profiles.md`, "memtable budget (total)"); the flush then drains every
  shard into one L0 segment (§2.1.1). The shard count does not appear in the
  schedule.
- **Logical bytes of a batch** = Σ over its operations of
  `len(CKE key) + len(raw value)` for a put (raw = before compression and
  encryption), `len(CKE key)` for a delete, and `len(CKE start) + len(CKE end)`
  for a range delete; writes to index and other internal trees count the same
  way. A batch committed by a collection job (`vlog_move`, 04 §6.8) adds **no**
  credit, does not run `maintain()` itself, does not force step D (only the
  job's final publish does, 04 §6.8) and emits no trace line.
- **Step bytes** `n`, returned by `job.step(budget)`:
  - compaction: bytes of input records read (internal key + cell) plus bytes
    of output records written. Checked after each input record is consumed
    (written or dropped): the step ends as soon as `n ≥ budget`, whatever the
    state of the open output leaf (the job keeps it across steps). So `n` MAY
    exceed `budget` by one record, and the overshoot is counted in full.
  - collection: in the SCAN phase, `scan_step(budget)` and `n` = record bytes
    read; in the MOVE phase, `move_step(budget)` and `n` = record bytes moved
    (Σ `e.len`). One phase per step; the step that finishes the scan does not
    start moving.
- **Credit** is not persisted. It is 0 when a database is created or opened,
  and `maint_pace × logical bytes` of each batch is added after step G, before
  `maintain()` runs. `spent_this_commit` is 0 at each entry to `maintain()`.
- **The collection trigger** reads `V` = Σ `pages × page_size` over every
  value-log segment tree 7 holds, `K` = the same sum over every segment in the
  manifest (unpublished job outputs excluded), and `L` and `space_floor` of
  04 §6.7. An open value-log segment counts its whole extent, a sealed one what
  its seal trim left (04 §6.2): counting only written bytes let a small database
  reach the hard bound before collection began. All four follow from the records
  written, so the trigger is the same in every implementation; `used` is not,
  because copy-on-write tree packing is not normative. `V` counts stored bytes
  and `L` uncompressed ones, so compression directly buys the collector room.
  Victim choice still uses `bytes` and `live_bytes` (04 §6.8).
- **`overshoot()`** is true when `x > 0` in §6 for the L0, runs or memtable
  row, or when `V + K > (space_budget_pct − 10)/100 × max(L, space_floor)`. The
  page-based space row still sets the write delay and its hard bound still holds
  (04 §6.7), but it does not enter the schedule: a writer that waits at the hard
  bound is outside trace determinism, and a conformance vector MUST NOT reach it.

Host hints (`12-profiles.md` §5) may defer non-urgent steps (credit carries
over); a run with hints is not trace-deterministic, and conformance traces
run without them.

### 6.2 The maintenance loop — normative

One loop, run by the committer after step G of §2. Java's background threads,
Dart's isolates and Rust's caller thread all run *this* loop. The loop is the
**logical schedule**: an implementation MAY execute a job's I/O on other
threads ahead of it, but MUST publish each job at the point the loop says.

```
maintain():
  while credit > 0 or (overshoot() and spent_this_commit < compaction_step_bytes):
    if memtable over its budget:                   -- ahead of any running set:
      publish(flush()) ; continue                  -- §2 step D, ids from next_segment_id
    if running is empty:
      if (set = pick_compaction_set()) ≠ []:       running = set         -- 04 §5.4
      elif V + K > (space_budget_pct − 10)/100 × max(L, space_floor):   -- §6.1
        v = pick_victim()                       -- eligible victims only, 04 §6.8
        if v is none: break
        if v.live_bytes == 0: free(v); continue              -- forces step D
        running = [collection(v)]
      else: break
    for job in running, in pick order:             -- one step each, round robin
      n = job.step(compaction_step_bytes)          -- bytes read + written
      credit −= n ; spent_this_commit += n
    while running ≠ [] and running[0].done:
      publish(running[0]) ; running.pop_front()    -- in pick order; carried by the
                                                   --  next commit (§5). A collection
                                                   --  job's publish frees its victim
```

A job's step sizes depend only on its inputs, so the iteration at which each
job is done is fixed; a thread that finishes its job early holds the result
until the loop reaches it, and a job that finishes late makes the loop wait.
Jobs publish strictly in pick order: one done ahead of an earlier one waits
behind it.

Priority is fixed: flush, then compaction, then collection. A flush runs
whenever the memtable is over budget, even while a set is running: it only adds
L0 segments, and a running job's inputs were fixed when it was picked, so it
cannot change any job's result, and a long last-level job never holds writers
behind a full memtable. A new set is picked only when the running one has fully
published, so compaction and collection never interleave outputs. Collection runs one job at a time: it is
bounded by the space budget, not by throughput. Tie-breaks are 04 §5.4's and
§6.8's; nothing in the loop reads a clock, and the thread count of the host
does not appear in it (`compaction_jobs` is a superblock field).

`compact()` and `collect()` (`13-operations.md` §5) are not the loop. Both
first seal every open value-log segment (`sealed_seq = next_seq`). `compact()`
then forces the step-D flush, so its merge cannot drop an expired entry while a
newer write is only in the memtable (F-099), and runs one compaction job with every segment as input and the last level
as target (04 §5.4 `job`, ids reserved as for a set), and then collects as
`collect()` does. `collect()` runs collection jobs one at a time with
unlimited credit, ignoring the trigger, picking victims by 04 §6.8 among
sealed segments with `live_bytes < bytes`, until there is none. Each job's
publish forces the step-D flush (04 §6.8); beyond these flushes and
`compact()`'s merge neither touches the LSM. Neither runs `maintain()`. Each of
their jobs, and each direct free, ends with a commit of its own.

## 7. Durability modes

| mode | after data | after superblock | acknowledged data survives |
|---|---|---|---|
| `none` | — | — | process crash, not power loss |
| `os` | — | — | process crash, not power loss |
| `sync` *(default)* | `fdatasync` | `fdatasync` | OS crash and power loss on hardware that honours the flush |
| `full` | full-device flush | full-device flush | power loss, unconditionally |

**The normative rule is an obligation, not a syscall** (`00-conventions.md`
§1.1). Two MUSTs, and they are the whole of it:

1. An implementation MUST use the **strongest durable-flush primitive its
   platform and runtime actually provide** for the requested mode.
2. It MUST record in `durability_achieved` **what it performed**, never what was
   requested. An implementation that cannot reach a mode reports the mode it
   reached and is conforming; one that claims a mode it did not reach is not.

That second MUST is the load-bearing one, because the failure is silent: a file
whose `durability_achieved` says `full` when only a page-cache flush happened
looks perfect until the power goes out. Requesting `full` and recording `sync` is
correct behaviour on any platform or runtime that cannot do better — including
one whose standard library exposes no device-level flush at all.

*Non-normative — the platform mapping as of writing.* Implementations are
expected to consult their own platform documentation; this table is guidance and
will age.

| platform | `sync` | `full` |
|---|---|---|
| Linux | `fdatasync(2)` | `fdatasync(2)` — Linux exposes no stronger portable call, so `full` and `sync` coincide, and `durability_achieved` should read `sync` |
| macOS / iOS | `fsync(2)` | `fcntl(fd, F_FULLFSYNC)` — **`fsync` alone does not flush the drive cache** |
| Windows | `FlushFileBuffers` | `FlushFileBuffers` reaches the drive on a handle opened **without** `FILE_FLAG_NO_BUFFERING`; `full` and `sync` coincide here too |
| Android | `fsync(2)` | `fsync(2)`, plus whatever device-level flush the runtime exposes |

A runtime that reaches these primitives only through a foreign-function
interface, or not at all, reports the mode it reached under rule 2. That is a
capability difference, not a conformance failure, and no requirement here is
written against a particular language.

`os` and `none` never risk structural corruption; they risk losing recent
batches. After a process crash, what had reached the file is kept; after a power
cut or OS crash the database may return to its last synced superblock. That
property comes from three rules together: the last synced superblock is never
overwritten (`01-container.md` §1), nothing it references is reused (§6 there),
and an unsynced one is checked before use (§2.2 there).

**The sync window (CFF 2.0).** Let `w` be the bytes written to the file since the
last synced superblock, superblocks excluded. `sync_window` is
`vlog_segment_bytes`. A `none` or `os` commit that finds `w ≥ sync_window` MUST
run its barriers and publish as `sync` does; it does not force step D. `w` is
read once everything else the commit writes is in the file, just before its
superblock: the commit's own value-log bytes and tree pages count. A commit the
maintenance loop makes (§6.2, a collection job's moves) takes the mode asked for
by the commit that ran the loop, not the `durability_achieved` a window sync gave
it, and is held to the same window. A commit that carries a collection's free
is synced too (`04-segments.md` §6.8). This
bounds the check on open, the space held for the last synced state, and how much
a power cut can lose. The writer that triggers it is not made to wait for more
than its own mode promises.

**What "recent batches" means here, exactly.** This format has no write-ahead
log (§2.1), so a value's first durable home depends on its size:

- a value **longer than `inline_max`** is written to the value log during step 4,
  on the writer's own thread — so it is in the file the moment the batch is
  acknowledged;
- a value **of at most `inline_max`** bytes (64 in every profile) is inline,
  and inline means *in the memtable* until step D builds it into an L0 segment.

`sync` and `full` acknowledge only after the barrier of steps E–G, so both are
durable in the sense their row claims. `none` and `os` acknowledge in the writer
and therefore acknowledge before either has necessarily reached the file. The
window is bounded by the memtable budget, and an implementation MUST NOT close
it by flushing on every commit — §2.1.1 measures what that costs. Since CFF 2.0
separates every value over 64 bytes, a document's value is normally in the file
at acknowledgement; what a crash under `none`/`os` can lose is its index entry,
and with it the value's reachability.

## 8. Reclamation and long readers

`min_retained_commit` bounds page reuse; `min_retained_seq` bounds version
collapsing in compaction. Both are computed from the live snapshot set and
persisted every commit.

**Both floor at `visible_seq`, and that watermark has to keep moving or
retention is unbounded.** With no live snapshot the floor *is* `visible_seq`, so
an engine whose watermark never advances retains every superseded version
forever: compaction can never satisfy §5's condition 2, keys never collapse, and
the key index grows without bound while the value side looks healthy. The
reference implementation measured exactly that shape — an aged scan's key-page
count rising from 34 to 369 with its value-page count unchanged — when the
watermark advanced only on an explicit commit and the workload never issued one.
A conforming implementation advances the in-process `visible_seq` at every
commit (§1), and compaction uses that one.

A long-lived reader **pins space and pins versions** — and now also pins
**value-log segments**, which a garbage collector would otherwise have freed. A
reader held open across a heavy update burst can therefore hold far more space
than its own data, and the amount is not obvious from the outside. Named
checkpoints (`13-operations.md` §1) and reader processes
(`13-operations.md` §8) pin in exactly the same way. An implementation MUST:

- expose the retention watermarks and the age of the oldest live snapshot;
- warn when a snapshot has pinned more than a configurable amount of otherwise
  reclaimable space (default 64 MiB);
- never break a live snapshot to reclaim space.

Abandoned cursors are the realistic failure mode — an undrained Dart `Stream`, a
Rust iterator held too long. The diagnostic exists so the cause is findable.

## 9. Store events

| event | fires |
|---|---|
| `opened` | after the superblock is chosen |
| `commit` | after step G, carrying the new `commit_id` and `visible_seq` |
| `flushed` | when a memtable shard becomes an L0 segment |
| `compacted` | when a compaction publishes, carrying levels and bytes |
| `backpressure` | when the applied write delay changes materially |
| `closing` / `closed` | around release of the writer lock |

Events are delivered after durability, never before.

## 10. Close

```
1. finish or abort in-flight transactions; abandon running maintenance jobs
   (their unpublished outputs are debris, §4) and publish nothing more
2. seal open value-log segments (`sealed_seq = next_seq`)
3. flush memtables (policy; default: yes): one step-D flush, outside
   `maintain()`, adding no credit
4. write a final superblock, synced; if the other slot's `page_count` is greater
   than this one's, write one more synced superblock with the same content and
   the next `commit_id` to that slot, then truncate the file to `page_count`
   (01 §6). It carries no batch and runs no step D, credit or `maintain()`
5. release the writer lock; delete the lock sidecar **only if no reader slot in
   it is live** (`13-operations.md` §8) — a reader process still holding a slot
   needs the file to keep publishing its pinned `commit_id`
```

An unclean close is not a special case — the file is valid at every commit, and
reopening after a kill takes the same path as after a clean close. There is no
recovery mode and no repair prompt.
