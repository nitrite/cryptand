# HANDOFF — Cryptand 2 (one algorithm, WA 1.x)

## State (2026-12-22)

- N3 under way in three worktree sessions (branches `claude/n3-rust-4d596d`,
  `claude/n3-java-97caf4`, `claude/n3-dart-bdb0dd`); nothing merged yet. Spec for all: 49665d3.
  F-261 (tail truncation) fixed in R b4a220f, J 0364d96, D 5861f03; all must keep both slots' page_count.
  Vectors at D 29863cb: R (2d43b84, also its own 3) and D (8bb5892) replayed here, all pass; J reports all 8 pass (11de2ed).
- NEW in N3 (human 12-22): `os`/`none` must survive a power cut (01 §1, §2.2, §6; 10 §7; 04 §6.2 `crc_seed`): last synced
  superblock never overwritten nor its extents reused, check on open, `sync_window`, commit-id jump; four more
  rules in ceff981. Done in all three: R 2d43b84 (12 power-cut tests run here),
  J a3b7c46, D cae1258. Vector rules and F-263..F-269 done; FINDINGS numbers of J and D must agree before a merge.
- P2 4 GB at plain `os` (12-22; L = 4.072 GB, limit 6.309 GB; R d73ad6a, J a3b7c46, D c092a60). Compaction bytes identical in
  R/J/D: 4,743,143,424 random, 1,670,496,256 JSON. R's and J's tools forced a flush per barrier before d73ad6a / a3b7c46.
  random: WA R 2.285, J 2.231 (engine counters), D 2.275; peak file R 6.186, D 6.253, J 6.320 GB (OVER); RSS 909 / 785 / 466 MB; 452 / 557 / 1203 s.
  JSON: WA R 0.855, J 0.827, D 0.855; peak file 6.165, 6.201, 6.165 GB; 267 / 562 / 920 s.
  J breaks 01 §6's best-fit tie order (Pager.allocateUntracked). JSON GC: D 1,021,160,848, R and J 1,021,172,796: D sized segments
  by an estimate, not the framed record; fixed 44d560c, to be confirmed by its next JSON P2.
- Human 12-08: WA, memory and speed must be optimized hard in R+J+D (WA 1.x), and the
  three must run the same algorithm. Format/spec may change (unreleased). Decisions:
  file <= 1.5x live with value compression on by default, one value log with a write stream and a key-ordered GC-survivor stream (drop tiers/promotion/locality debt), algorithm
  written as spec pseudocode first with no lead implementation. New `PLAN.md` (N0-N7);
  1.0 plan archived at `reference/PLAN-1.0.md`, its history in git (<= 67d3cb9).
- Remote D P2 39.6M (runs/p2i) stopped by hand 12-08 at 47.5M overwrites: file 116 GB,
  RSS 1.35 GB (max 1.83), valloc 87 GB for 46.6 GB vlive. Db deleted; remote 106 GB free.
- 1.0 state still true: gate green on 67d3cb9, CI 26/26 on 98b7ce4; P2 numbers in RESULTS §9.

## Must-keep (any Dart rewrite or refactor)

F-127/F-128 format bits; `_cmpU64`/`_addSaturating`; F-135/F-136 zeroing;
F-137 key-on-plaintext refusal; F-138 `uvar() < 0 ||` checks; `_writeOwnerOnly`
(0600); code that moves an extent keeping its segment id MUST evict it (F-156).

## Remote and traps

- Remote `anindya@207.254.39.186`: ONE clone `~/Documents/codebase/cryptand`
  (consolidated 11-01 at the human's request; old dirty diffs saved in
  `~/cryptand-patches`). Jazzer needs JDK 21. Databases go in `~/soakdb`.
- Corpus regen: `dart run tool/generate_corpus.dart`, then Rust
  `convert_test make_converting_vector` and `replay_test make_replay_vector` (`--ignored`).
- Corpus test needs `--features harness`; Rust `stall_test` fails while
  another job fsyncs; never build Java in a clone where a long job runs.
- Rungs: Rust `rss_scale PATH N <mode>`, Java `RssScale PATH N <mode>`,
  Dart `scale <mode> PATH N`; modes read/index/text/spatial/vector.

## Decisions in force (human)

- 11 §6 aged-scan thresholds (1.5x, 0.3) stay "under review" until N6 measures CFF 2.0 (human 12-08).

- Scope = three engine packages; Dart ships 1.0.0 (go 10-27). Freeze/tag dates
  (10-27/10-30) passed; schedule for 6.6–6.8, M7, M8 to be set by the human.
- Java `--release 11` on JDK 17. F-072 all of 13 §5 in all three. F-103 value
  log, no put-time BLOBs. Spec 05/09: vector_graph is a CoW B+tree.
- Push every commit; one finding per commit. CPU-heavy work on remote only.

## Open questions for the human

- None.

## Next action

1. N3: all three add the close rule (10 §10 step 4); J fixes the tie order; find where file placement and D's JSON GC bytes
   first differ. New ninth vector `half-layout-os` (trace README, header options): R records, J and D must match. Then one last P2 per language on its final commit, review the branches, ask the human about merging.
   N5 must re-enable the tests each session disabled as "1.x vectors until N5".

## Log
- 12-23 09:10: R 534e9a9 checked here: debug and release suites pass (`--features harness` is needed for the interop binary), its 12 vectors agree.
  R P2 4 GB `os`, whole disk: random 2.265 (load 1.114), peak 6,186,074,112, 439 s; JSON 0.847, peak 6,165,102,592, 265 s: G1, G2 pass.
  (R's first random run, 2.580, shared the disk with a D run and does not count; disk tests on the remote now take `~/disk.lock`.)
  D is done at 132f736 (F-267 checked, test only). Left before the merge: J (finishDecrypt seal, load WA 1.280, both P2 runs); R's sync counts and FINDINGS rows.
- 12-23 08:45: D d9e3d05 verified here (787 passed, 46 skipped, analyze clean, 12 vectors against the scratch-fixed R).
  J traced its G1 miss to load-phase syncs and asked to change 01 §6 allocation or accept 2.319. Both declined: with the same allocation
  order R loads at WA 1.110 (J 1.280, D 1.111; load limit 1.2). J compares its syncs with R's; if R skips required syncs, all WA figures are reopened.
- 12-23 08:40: J's last vector difference (s3) is a seal in finishDecrypt() that 14 §8.3 does not have; not the backup, as the 01:10 line says.
  With scratch fixes to R (conversion start) and J (that seal), R, J and D give the same traces on all 12 vectors. Neither fix is committed yet.
- 12-23 08:20 (recommended option, human away): 14 §8.3 how encrypt()/decrypt() start: one ordinary `sync` commit, finish running jobs, seal,
  switch. R used the 1.x drain_compaction(), which breaks 04 §5.4's id reservation; J and D do not finish the running jobs yet.
  With it, a scratch R passes all 12 vectors with n3-mobile-s1..s3 re-recorded, and D f6cf5ce gives the same traces.
  P2 4 GB `os`, whole-disk WA (G1's measure): D 57e7371 random 2.266, JSON 0.880: G1 and G2 pass. J fe5cbc0 random **2.319: misses G1 (2.3)**,
  JSON 0.861, peaks 6,185,828,352 / 6,164,938,752: G2 passes. J's 2.231 reported before was the engine's own count, not the disk's.
  J's disk count rose 0.68 GB between its 15:24 and 21:03 runs on 12-22 with the engine's counts unchanged. R's final P2 not run yet.
  D f6cf5ce checked here: 785 passed, 46 skipped, analyze clean, 8 vectors.
- 12-23 01:10 (recommended option, human away): two spec gaps found by running R's n3-mobile vectors in J and D. Key rotation starts with an
  ordinary `sync` commit, then closes (R skipped maintain()); a backup seals nothing in the source (J did). 13 §2.1, §5.
  R re-records n3-mobile-s1..s3 after its fix; the eight shared vectors and half-layout-os must not change.
  Checked here: J fe5cbc0 mvn verify 485 tests, 0 failed, 13 skipped, 8 vectors; D 57e7371 8 vectors; both match half-layout-os.
  D random P2 on 57e7371: WA 2.266, peak 6,185,238,528, 478 MB, 1011 s.
- 12-23 00:40: human away; decisions go to the recommended option and are logged here. Closing lists sent to all three; P2 order J, R, D.
  J's whole-tree rewrites: 85 MB of ~36 GB at 4 GB random, left as is; N6 checks them at 40 GB. D's 6094986 checked here.
- 12-23: human: the superblock carrying a collection's free is synced (04 §6.8), so its extent is reusable at once; G2 stays 1.5x + 3.
  Cause of J's 9 MB: freed segments wait for the next sync. Scratch Rust, 1 GB: peak 4 MB under the limit to 38 MB under, 132 to 173 syncs.
  A commit larger than a segment on a small database can still go over. J JSON P2: WA 0.827, peak 6.201 GB.
  Next: all three land this and d713b83, then the last P2 each.
- 12-23: J random P2 with the tie fix: WA 2.231, page_count peak 6,318,227,456, still 8.9 MB over G2 (one 64 MB segment added at ~11M ops
  with ~580 MB free). J is finding out why; R and D are one segment from the limit too. D filter bits fixed (F-271, 9b36273, checked).
- 12-23: human: the new vector prints extent page counts, not positions (exact positions matched R/D for 60 commits, not 400; tree packing
  is free, Java rebuilds its trees whole). `w` is read just before the superblock; loop commits take the asked mode (R and D resynced
  after a window sync: ids 30, 31, 32). Spec d713b83. R and D change the sync point; J already reads `w` there. Tie order: unit test in each.
- 12-22: R and D pace collection alike (60-commit os run, same ids, S and GC bytes; Dart's 9x was signed keys in tool/alloc_trace.dart).
  Two causes of placement drift: R writes tree 7 twice at a seal; D hard-codes 16 filter bits instead of the superblock's (mobile 12).
  With both fixed in scratch copies all 578 alloc_trace lines match, start pages included. R and D to land the fixes; J to compare.
- 12-22: human: add one vector with compressible values, `os` commits and extent positions; the eight old ones stay. D has the close rule (92769a7).
- 12-22: human: a clean close writes one more synced superblock when the other slot names pages past the end, so the file shrinks (10 §10).
- 12-22: D fixed F-266 (9dfeabd): a nonce raise overwrote both superblock slots before one sync. JSON corpus hash confirmed, so D's P2 stands.
- 12-22: human: G2 is judged as file <= 1.5x live + 3 vlog segments. D's final P2 meets it (random peak 6.253 of 6.309 GB).
- 12-22: human: in-process visible_seq also advances at a step-D flush (10 §1, text only). R passes all vectors.
- 12-22: human: a changed vector takes a new slot, never overwritten in place; commits that write vectors are always synced (09 §6). Found from D's report; all three to fix.
- 12-22: all three sessions stopped on the usage limit about 16:15; restarted 18:20, no work lost.
- 12-22: human: snapshots see every commit; four holes in the power-cut design closed (synced nonce raises, session publish, no double reuse, jobs across a sync).
- 12-22: human: shrink() always starts with one sync commit (1769917). JSON P2 corpus agreed (FNV 0x8dee23ee71036b68).
- 12-22: human: make unsynced commits power-cut safe inside N3, with check-then-fall-back and a record checksum seed (format change). F-261: tail truncation was missing in all three.
- 12-22: human: G1 incompressible relaxed from 2.0 to 2.3 at 4 GB; file goal stays 1.5x. R and D write the same bytes, so the miss is the design's.
- 12-22: human: pinned free space is not `used`; one commit may pass the bound by its own size (16841d6). First R/J/D vector comparison: 2 Dart bugs. Mobile space peaks must be re-measured.
- 12-22: human: hard space bound = 1.5x + 3 vlog segments, trigger unchanged (ab1db49); page-based trigger alone still let seed22-mobile hit the bound.
- 12-22: human: the GC trigger counts reserved value-log pages, not bytes (D F-258: seed22-mobile hit the hard bound before collection began). D's double write was F-254 (zero-fill): WA 3.35 -> 2.24.
- 12-22: human: loop publishes ride the next commit, no superblock or fsync of their own (83b9c5c; R stall test 9-24 ms vs 8). Unsynced publishes rejected: they overwrite both slots.
- 12-22: human ruled Java gaps 8-15 and the GC trigger (6d30513): exact drop rules, V + K trigger with 1/8-dead victims, forced flush on empty-segment free and compact(), capped neighbours in tiered levels. Sessions restarted.
- 12-20: conversion leaves pinned versions (36a2642); sessions stopped on the usage limit.
- 12-08: N3 started as 3 sessions (n3-rust/java/dart worktrees). Spec gaps they found fixed in 0a29d63 (human chose): byte measures 10 §6.1, GC trigger on tree-7 V/V_live, greedy segment packing, best-fit tie-break, normative LZ4 encoder for vlog records, seq||rflags in vlog AAD, 01 §2.1 typo. Rust adds LZ4 encoder vectors.
- 12-08: N2 done: trace format (`reference/conformance/trace/README.md`), `--trace` runners in R/J/D oplog checkers, `trace/run.sh` in the interop gate (0 vectors until N3). Verify: Rust-recorded probe passes R; flipped L-tie-break in R fails at line 56. 1.x R/J/D differ at the first commit.
- 12-08: human: aged-scan thresholds under review until N6.
- 12-08: N1 approved by the human; 09/11/13/14 swept; spec-v2-draft merged (20b410e).
- 12-08: N1 draft: human chose deterministic parallel compaction over one job at a time.
- 12-08: N1 draft on `spec-v2-draft` (4ea337b); model: uniform 1.5x vlog WA 1.70 raw, 1.11 at 0.6 ratio.
- 12-08: N0 done. RESULTS §10 baseline 4 GB: steady WA R 6.45, J 6.46, D 10.32; file/live ~2.8 all; RSS R 274 MB, J 3.4 GB, D 208 MB.
- 12-08: N0.1 P2 tools aligned (8554b67: logical/device/wa in J+D); 4 GB baseline running on remote. N0.2 `reference/DIVERGENCE.md` written (all F-226..F-251 placed).
- 12-08: human: encrypted databases never compress.
- 12-08: human chose 1.5x file bound with compression (GC sim: uniform 1.5x WA ~2.0 uncompressed); PLAN updated.
- 12-08: human reset goals (WA 1.x, one algorithm); new PLAN.md; remote D P2 stopped.
- 12-08: human accepted F-250 cost; D P2 39.6M launched (runs/p2i).
- 12-08: F-251 forward-cursor liveness tried, 6M 819 -> 823 s, no gain; reverted and logged.
- 12-07: F-250 re-profiled; 512 MB page cache probe 819 -> 699 s (late batches ~51 s); merge chosen as next step.
- 12-06: F-250 (D): move-job liveness in key order; 6M 970 -> 819 s, space unchanged. Gate green.
- 12-06: F-249 (D): space pass starved by one-move-job-per-commit; space jobs fall back inline, promotion yields to a queued pass. 6M file 26.8 -> 19.4 GB flat, run 562 -> 970 s. Gate green.
- 12-06: F-248 (D) cold rollover sizing: 6M final file 39.3 -> 26.8 GB; vlog dead bytes still unreclaimed in overwrite (valloc 3.5x live).
- 12-05: D P2 on 2807fb7: overwrite ~5x faster (avg 77 s/batch, no stall) but ENOSPC at 51.5M overwrites, file 155 GB vs R 83.5 GB. F-246 bounds debt cache, gate green.
- 12-05: 39.6M profile: real cost was filter-layout rebuild on segment-cache miss (58 %), not localityDebt. F-245 fixed (D), gate quick green; rerun profile: overwrite ~4.5x faster, ~3.3x R.
- 12-05: M9.4 D P2 on 7cbd25d FAIL (overwrite ~14x R), stopped; 6M VM-service CPU profile: bounds+localityDebt 27 % of writer, scale-dependent suspect; 39.6M profile running.
- 12-05: M9.3 fast path: the touched-key set is cleared when a scan starts (was only at a commit with no job pending, so never under load: every survivor took the lookup). 6M probe: ~99 % of moves fast, writer move time about halved. Gate green, 1000 kills 0 failures. D P2 restarted on it.
- 12-05: M9.3 verified (gate green, `torture.py dart 0 1000` 0 failures, 3000 fault seeds). Seed 843 had failed on a harness gap: Dart replayed `batch` as plain writes recorded once, and a flush inside it (a job finishing) put `visibleSeq` mid-batch; now each write is recorded at its own seq.
- 12-05: M9.3 Dart value-log moves scanned in an isolate (`DatabaseFile._scanIn`: read-only open pinned by its sidecar slot) for plaintext file writers; job waits for the next commit, keys written since go through the full lookup, compact/close/debt loop stay inline. 786 tests.
- 12-05: M9.2b file/admin/maintenance write ops async (DatabaseFile, KeyApi, ConvertApi, create*, EngineSpaceApi, createCheckpoint); returnsNormally on async commits replaced by await. 785 tests.
- 12-05: M9.1 approved; M9.2 data write path async only (Engine, Collection, Transaction; EngineSync for lib internals; lints discarded/unawaited futures + avoid_void_async caught fire-and-forget helpers in tests and interop tools). 785 tests, gate quick green before commit.
- 12-05: probe inside moveStep (lookups ~45 %, append ~25 %); human chose async API + background isolate for Dart moves: PLAN M9 added, 9.1 needs approval. D P2 on 1f87b2f still running.
- 12-05: F-244 (D): F-209 guard back in stepped debt pass, one lookup per moved record (6M probe: 7.2M overwrites 2772 s vs 3815 s). Space trigger same as R; D vlog sits at 1.86x live in overwrite, R/D difference not found. Gate green; D P2 relaunched on 1f87b2f.
- 12-04: F-243 (D): debt passes ran whole in finishCompaction (17 s commit, overwrite 18x R); stepped job as J F-240; gate quick green; D P2 relaunched on b6f66fd.
- 12-04: F-242 (D): reclaim walked the whole key index per promoted segment, load quadratic; cached per key segment; gate quick green; D P2 relaunched on 2018e7a.
- 12-04: J P2 PASS on 14751a1; D P2 stalled (F-241: space-target pass 580 s on the writer), stopped; bisect + probe; F-241 fixed R+D (resumable space job, one move job at a time); gate quick green; D P2 relaunched (`~/p2d.sh`).
- 12-04: F-240 (J): P2 Java stalled (whole-vlog liveness walk under writeGate, O(n^2)); incremental liveness,
  step-bound clustering, job stats refreshed per step; gate quick green; P2 J+D relaunched (`~/p2j.sh`).
- 12-03: F-239 Java test via maintain() (hooks private); Java P2 harness; p2g stopped, P2 R+J+D relaunched fresh (runs/p2h).
- 12-03: F-239 promotion resumable R+J+D (spec 04 §6.3: bounded steps, paced, liveness rechecked at write); gates green.
- 12-03: F-237 promotion per hot segment, sequential (R+J+D, spec 04 §6.3); F-238 Dart verify dead-cell exemption; gates green; Java crash sweep (every write, seeds 0..40) clean; P2 rerun on f18e3d9 (runs/p2g).
- 12-03: F-236 debt pass bounded R+J+D (streaming cold-run merge; Dart's whole-level recluster replaced); gates green.
- 12-03: F-236/F-235 fixed R+D (bounded vlog GC pass, Dart per-segment dead tally, promotion charged to step); P2 verify rerun launched (runs/p2fix).
- 12-03: P2e results in RESULTS §9, README, performance-model; RocksDB 4096 ENOSPC, fjall 4096 hung, fjall 1000 killed.
- 12-01: F-233 closed at levels by size (human: no segment push); P2 final rerun launched (runs/p2e).
- 12-01: F-233 levels by size in R+J+D (40 GB steady 12.8 -> 10.6); F-234 filed (Dart verify after Java mutate).
- 12-01: F-233 in-place cap tried at 40 GB: worse (12.8 -> 18.8, cost moved to L2->L2), reverted. Fixed-harness base: 40 GB steady 12.8, 8 GB 7.35 vs fjall 6.08.
- 11-30: P2 runs done. F-232 fixed (harness read process disk bytes; Darwin misses unsynced writeback). F-233 filed: inline WA 1.8x fjall; L1-push-down variant worse, reverted.
- 11-29: F-231 fixed (human: desktop fanout 8 -> 4, R+J+D + spec 12): 7.7x -> 4.6x at 4 GB; gate quick green; Cryptand P2 rerun queued (`~/p2c.sh`, `runs/p2c/`).
- 11-28: F-231 filed: inline WA is the all-or-nothing last-level push (L2->L3 ~6.9x of the total).
- 11-28: F-230 diagnosed (inline values, not a defect); P2 rerun at 40 GB, two rows, launched.
- 11-28: 6.8 launched (p2 harness, adapter RocksDB config); Cryptand P2 failed, F-230 filed.
- 11-28: F-229 fixed (D phrase gap = J/R rule, spec 07 §3); gate quick green on remote.
- 11-28: remote cleaned (129 GB free); A1.4 done (Rust full-text, step 14), F-227 fixed, F-228/F-229 filed; gate quick green.
- 12-03: P2 vlog_min=512 run: steady WA 3.19 (RESULTS §9); F-235, F-236 filed; Dart tool/p2.dart run queued.
- 11-27: soak6 PASS (F-226 fixed); 6.7 ticked, soak results in RESULTS.md §8.
- 11-12: F-225 (Dart free tags = published id, 01 §6 note); F-224 residual documented; gate quick green on remote; soak3 R->J->D launched.
- 11-12: review of F-205..F-221: F-222 (claim/floor race) and F-223 (failed commit lost catalog edits) found and fixed; F-212 re-fixed; CI failures read and fixed; CI 26/26 green (A1.3 done). F-224: Dart periodic beat (clock isolate), gate green, CI 26/26 (run 43141265762). A push run can stick queued with no jobs: `gh workflow run CI --ref dart-storage`.
- 11-11: F-211 redesign R+D (deferred reserved trees) + F-221 in R; F-221 fixed (D); F-211 Dart 4x; soak2 found dead (ENOSPC).
- 11-11: F-220 fixed R+J+D (reader page checks, no format change); F-221 filed (Dart CoW commit_id 0).
