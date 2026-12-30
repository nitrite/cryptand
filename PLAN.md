# Cryptand 2 — one algorithm, write amplification 1.x

Decided by the human on 2026-12-08. The 1.0 plan (M0–M9, all history) is in
`reference/PLAN-1.0.md`. Cryptand is unreleased: the format, spec and
conformance vectors may change. **Format changes in this plan are pre-approved
only as far as the design below states;** anything beyond it goes to the human.

## Goals (each a number, each measured in R, J and D)

| | target | measured by |
|---|---|---|
| G1 write amplification | P2 total WA **≤ 1.5** (compressible docs), **≤ 2.3** incompressible or encrypted at 4 GB (human 12-22, was 2.0; the 40 GB run may be higher and goes back to the human); load WA **≤ 1.2**; 1000 B and 4096 B values | `p2` at 40 GB, device bytes / logical (uncompressed) bytes, with both a JSON-like doc corpus and random bytes |
| G2 space | file **≤ 1.75x live uncompressed bytes + 3 value-log segments** (human 12-24, was 1.5x + 3 segments; the extra is fixed, 201 MB on `desktop`), the engine's own hard bound on used pages, held at every point of the run. N6 checks that free gaps do not grow with size at 40 GB | same run, `file` vs live, sampled every batch |
| G3 memory | peak RSS ≤ page cache + memtable budget + 64 MB, flat over time, no O(n) structure | P2 + read rungs at 10^8 |
| G4 speed | P2 wall time ≤ RocksDB's (1602 s at 1000 B); point read p50 ≤ today's | P2, read rungs |
| G5 one algorithm | the same inputs give the **same file layout** in R, J and D (deterministic trace vectors, N2) | interop gate |

Where today stands (RESULTS §9, HANDOFF): Rust 1000 B inline WA 9.56, vlog
2.91 but 2.6x slower; Dart P2 at 39.6M ran to 116 GB for ~40 GB live with
~1.8 GB RSS; Java and Dart grew their own job schedulers, caches and liveness
walks (F-240..F-251), so the three no longer run the same algorithm.

## Design decisions (human, 12-08)

1. **File ≤ 1.75x live (human 12-24, was 1.5x: WA 2.69 at 40 GB), with value compression on by default** (human 12-08, after
   the GC simulation: uncompressed uniform overwrites at 1.5x cost WA ~2.0,
   skewed ~1.8; compression is the lever that brings it under 1.5).
   `space_budget` stays a profile knob.
   **Encrypted databases never compress** (human 12-08: no length leak). They
   hold the same 1.5x bound uncompressed, at WA ~1.8-2.0; G1's incompressible
   row is their target.
2. **One value log, two append streams.** Drop the HOT/COLD tiers, promotion,
   heat classes, locality debt (spec 04 §6.3, §6.6, §6.9). New writes append to
   the write stream; GC survivors append, in key order, to the survivor stream.
   That split is what scan locality comes from, and it cut simulated WA at
   80/20 skew from 1.96 to 1.69 at 1.5x. No in-memory key map (O(n) memory).
3. **No lead implementation.** The algorithm is written in the spec as
   normative pseudocode first; all three implement it from the spec.

## The design, in one page (spec text lands in N1)

- **Values.** Every value larger than `inline_max` (small, e.g. 64 B — a profile
  constant) is compressed per record (LZ4 default, Zstd option; a record that
  does not shrink is stored raw) and appended once to the value log; the record
  carries `(tree_id, key, seq)`. The record is the durability record (no WAL).
  Page compression stays off (01 §7: fixed slots save nothing).
- **Index.** An LSM of keys → (inline value | 16-byte pointer). Entries are
  small, so index WA is a small fraction of logical bytes. Tiered upper levels,
  levelled disjoint last level (today's §3.1, kept).
- **GC.** Runs continuously, paced to keep file ≤ `space_budget` × live; writers
  get backpressure before the bound is crossed. Victim = best cost-benefit
  (`(1-u)·age / (1+u)`) by per-segment dead counters. Freed extents are reused
  before the file grows; the file is truncated when its tail frees. Liveness of
  a record = index lookup returns the same `(seq, pointer)`. Survivors written
  sorted by key into a fresh segment; pointer updates are **conditional**
  (applied only if the index still points at the old location), so GC never
  shadows a newer write. Bounded step size; one job type, one scheduler.
- **Dead counters, at write time.** An overwrite or delete looks up the old
  pointer (memtable, cached upper index levels, filters) and adds its length to
  that segment's dead count in the same commit, so the space bound is not
  hostage to index-compaction lag. Live may be overstated, never understated.
- **Memory.** Every cache has a byte budget from the profile; no per-key or
  per-segment-of-the-whole-db in-memory maps; job buffers reused (F-226 lesson).
- **Scheduling.** One deterministic maintenance loop, written as pseudocode:
  flush → compaction pick → GC pick, each a bounded step between commits. Same
  pick functions, same thresholds, same tie-breaks in all three.

## Milestones

| | milestone | status |
|---|---|---|
| N0 | Baseline + divergence map | done |
| N1 | Spec v2: format + normative pseudocode **[H approve]** | done (approved 12-08) |
| N2 | Deterministic trace conformance (G5 harness) | done |
| N3 | Implement in R, J, D from the spec | done (12-23) |
| N4 | Delete the old machinery | done (12-23) |
| N5 | Correctness: vectors, interop, fuzz, crash torture | done (12-24) |
| N6 | Measure G1–G4 at 40 GB, tune | done (12-26, RESULTS §13); G3 and P2 wall time missed: F-315, F-307 |
| N7 | Re-run scale and soak rungs | in progress (all three soaks and patho rerun on eed0cc9) |
| N8 | Fix the misses: F-318, F-315, F-307 | done (12-30): F-318 fixed; G1, G2 met; G3, G4 missed, accepted by the human: F-315, F-307 |

### N0 — Baseline and divergence map
- 0.1 One P2 workload tool per language with identical output lines (Rust `p2`,
  Java, Dart `tool/p2.dart` exist; align them). Run each at 4 GB on remote.
  **Verify:** a table in RESULTS §10 with WA, file/live, peak RSS, wall for R/J/D.
- 0.2 `reference/DIVERGENCE.md`: per subsystem (write path, flush, compaction
  pick, vlog GC pick/move, liveness, caches, scheduler, recovery), what each of
  R/J/D does today, one line each. **Verify:** every F-2xx perf fix of the last
  month is placed in a row.

### N1 — Spec v2 [H]
- Rewrite `spec/04` (value log §6, compaction §5, GC), `12` (profile: add
  `space_budget`, `inline_max`; drop tier/heat/debt constants), `10` (maintenance
  loop), `01` superblock fields. Pseudocode for: put, commit, flush, compaction
  pick + merge, GC pick + move + conditional update, counter maintenance,
  recovery. Bump format to CFF 2.0.
- **Verify:** human approves the diff; a back-of-envelope model in the spec
  shows G1/G2 for uniform 1000 B overwrites.

### N2 — Trace conformance
- A trace vector = op script + profile + expected manifest/segment layout after
  each commit (ids, levels, key ranges, vlog segment ids and byte counts).
  Runner in all three, in the interop gate.
- **Verify:** a deliberately changed tie-break in one implementation fails it.

### N3 — Implement (per language, may run as parallel sessions, one per
language, each in its own worktree)
- **Verify per language:** unit suite green, N2 traces pass, P2 at 4 GB meets
  G1/G2.

### N4 — Delete
- Remove promotion, cold tier, heat classes, locality debt, Dart's move isolate
  if the new GC step makes it unnecessary, per-language one-off schedulers.
- **Verify:** `DIVERGENCE.md` rows all read "same"; gate quick green.

### N5 — Correctness
- Regenerate corpus and vectors; interop gate; fuzz regressions; crash torture
  (1000 kills per language, 3000 fault seeds); GC liveness model test.
- **Verify:** `tools/gate.sh full` green, torture 0 failures in R/J/D.

### N6 — Measure (remote)
- P2 40 GB, 1000 B and 4096 B, R/J/D, beside RocksDB. Also the 11 §6 aged scan; restate its thresholds in the spec (human 12-08). **Verify:** G1–G4 met
  or a finding per miss.

### N7 — Rungs
- Read rungs at 10^8, patho 10^6, soak 24 h per language. **Verify:** results
  in RESULTS.md, no regression past 1.0's numbers without a written reason.

### N8 — Fix the misses (human 12-29; done before the N7 soaks restart)
- 8.1 F-318: R and D `verify` check value-log records no row references, as J does. **Verify:** a damaged unreferenced record fails
  `verify` in all three (the test fails without the fix); interop and trace gates green.
- 8.2 F-315: split up the peak RSS in R, J and D, then bring it down. **Verify:** P2 at 40 GB, max RSS <= 160 MB (G3). The JVM alone
  takes 141-247 MB, so J's limit goes to the human with the measured split.
- 8.3 F-307: profile the steady phase first, then cut the wall time. **Verify:** P2 at 40 GB, 1000 B random, wall <= 1,602 s (G4),
  G1 and G2 still met; what stays missed goes to the human with its cause and number.
- A change to bytes on disk, a MUST or a vector goes to the human first.

## Out of scope
- Publishing or tagging releases (human).
- Nitrite SDK adapters.
- New features (indexes, full-text, spatial, vector keep their semantics; only
  their storage under the new core changes if it must).
