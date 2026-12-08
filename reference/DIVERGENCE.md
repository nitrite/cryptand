# DIVERGENCE — what R, J, D do today (PLAN N0.2, 2026-12-08)

Baseline for N1/N4: each row is one mechanism, one line per implementation.
N4's Verify is every row reading "same". Sources: FINDINGS F-2xx rows, code
names cited there; "not read" means nobody has checked that cell in code yet.

| subsystem | Rust | Java | Dart | findings |
|---|---|---|---|---|
| write path / threads | `put` on caller; compaction work runs inline from `maybe_compact` (paced with puts) | writer + `cryptand-committer` thread (`awaitVisible`) + background `cryptand-compactor`; `writeGate` parks writers for some walks | async API (M9.2); writer isolate does compaction steps inline; value-log scans may run in a read-only isolate (`DatabaseFile._scanIn`, M9.3) | F-213, F-240, M9 |
| flush | memtable flush on barrier/commit | committer thread | flush also drives one move/promotion step | F-237, F-239 |
| compaction pick | levels by size, desktop fanout 4, F-189 last-level hold (`pick_compaction`) | same policy (`Engine`) | same policy (`_pickCompaction`, `_levelCache`) | F-231, F-233 |
| inline compaction WA (measured, N0) | steady 6.45 at 4 GB | 6.46 | 10.32: cause not found yet | RESULTS §10 |
| compaction step bound | `compaction_step_bytes`, promoted value bytes counted | background compactor, no step cap on caller (unmeasured, F-235) | `bytesMerged` + `DeadTally.moved` | F-235 |
| vlog tiers | hot + cold tier, promotion after last-level compaction | same | same | F-237 |
| promotion | resumable `MoveJob`/`move_step`, one segment per `maybe_compact` | `promoteHot` per `maintain`, skipped under live snapshot | `_promoteStep` from flush and paced put; waits for a commit when its scan is offloaded; yields to a queued space pass | F-237, F-239, F-249 |
| GC pick (space target) | `collect_over_space_target`: resumable step job after a compaction; `compact()` runs a whole pass | `collect0`: <= 4 victims below 50 % live, compactor thread | step job as R; a job waiting one segment's worth of steps scans inline | F-236, F-241, F-249 |
| GC move order | liveness in segment order | liveness in segment order | victims read whole, sorted by key, liveness in key order | F-250, F-251 |
| one move job at a time | yes (promotion / space alternate) | clustering not run beside promotion | yes (promotion / space / debt) | F-241, F-240, F-243 |
| locality debt / clustering | debt pass only in `compact()` | clustering is a resumable `MoveJob` | `_clusterStep` step job, F-209 guard restored; bound refreshed per flush/job end, not per step | F-209, F-243, F-244, F-246 |
| liveness counters | incremental (`release_if_vlog`) | incremental `recordDead`; exact walk only on `compact()` | incremental (`vlog.dart`) | F-240, F-212 |
| vlog segment free guard | free without a walk | free without a walk | `referencedVlogSegments` cached per key segment id | F-055, F-242 |
| cold extent sizing | not checked | not checked | per-job planned cold bytes; rollover gets the rest (still ~1.8x reserve) | F-248 |
| filter layout cache | `OnceLock` on segment (eviction cost not checked) | field on segment (not checked) | kept by segment id past eviction | F-245 |
| segment / page cache | segment cache in engine; profile page cache | `segmentCache` map + `pageCacheBytes` (12 §1) | `_levelCache`; page cache probe 512 MB tried (F-250 notes) | F-245 |
| sync / durability on P2 | `Durability::Os` | `Durability.OS` | default of `DatabaseFile` (not read) | F-232 |
| recovery | not read; spec 01/13 govern | not read | not read | — |

## Outside the engine rows

- F-230: diagnosis (inline vs value log at 1000 B), no code row.
- F-232: harness only (whole-disk counter), now in all three P2 tools (N0.1).
- F-226: Rust `rotate_output` RSS spikes (soak), memory only, fixed R.
- F-234: open verify disagreement, not a perf row.
- F-238: Dart verify dead-cell exemption, correctness only.
