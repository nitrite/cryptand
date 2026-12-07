# HANDOFF — Cryptand 1.0 release

## State (2026-11-28)

- Branch `dart-storage` (pushed). Manifests 1.0.0, nothing published, no tags.
  Done: M0, M4; M1–M3, M5 per PLAN status table. M6 6.5 rungs (index,
  full-text, spatial, vector) PASS R+J+D at 10^6 (10^7 for index/text/spatial).
- Vector 10^6 (v6, pre-F-205, ef 100), bar 448 MB, all sound, recall 0.824:
  R build 5339 s, 2.52 GB, peak 172 MB; J 4841 s, 2.33 GB, 370 MB;
  D 7421 s, 2.88 GB, 405 MB. F-205 (per-search beam) committed after.
- 6.6 PASS (11-01, remote, 72e7823): patho at 10^6, 8 workloads x R+J+D, all
  verify sound, bad=0. Wall: R 106 s, J 95 s, D 807 s. bigdoc R 1.71 / J 2.35 /
  D 2.10 GB; colls R 47 s / J 2.4 s / D 112 s. J process peak 4.4 GB (one JVM
  for all 8; per-workload RSS not split). Logs: remote bench/runs/p66.
  Rungs: Rust `rss_scale PATH N patho [W]`, Java `RssScale PATH N patho [W]`,
  Dart `scale patho PATH N [W]`.

- 6.7 Rust soak PASS (11-03 run, remote `reference/bench/runs/soak-11-03/`): 69 cycles at 10^8,
  all sound, RSS 1312 -> 1262 MB, fds 8, bytes flat 90.2 GB. Not yet in RESULTS.md.
- 6.7 Java soak 11-09 FAILED on harness, not engine: 65 cycles all sound, but the Java
  soak fsynced every op (~20 ops/s vs Rust's 1000-op commits), an uncapped JVM heap read as
  RSS growth, and the deadline cut the last cycle (acked 0). Fixed in 4991082 (Java batches
  1000 ops, -Xms=-Xmx 3g, no truncated cycle) + Dart soak mode (human 11-11: Dart soaks too).
  Smoke at 2e4: R ~140k, J ~100k, D ~80k ops/s. Old run: remote `runs/soak-11-09-java-fail`.
- RERUN launched 11-11 00:50 IST (`~/soak67jd.sh`) DIED: remote disk full, Java soak hit ENOSPC
  (`runs/soak2/java.out`). 11-11 cleanup deleted `~/soakdb/j.cff`, all Ollama models and sheaflet
  GGUFs; remote now ~146 GB free. Rerun needs a fresh Java 10^8 build before the 24 h soak.

- Audit 11-11 (PLAN A1): F-215 (blob read, R+D), F-216 (Dart postings `first_doc`, human go),
  F-217 (postings decode, R+J) fixed, each with a test that fails reverted. F-218: CI had not
  run since 10-12 (trigger lacked `dart-storage`) and was red on Windows; test fixed, branch
  added, **first run not yet read**.
- F-219 (A1.5) wired 11-11 in R+J+D: writer sidecar + heartbeat + slots in each commit's floor,
  reader claim/re-pin/heartbeat/release, volatile with reason. Spec 13 §8 now names magic
  "CLK1", the claim lock (1 byte at 2^40) and a reader creating a missing sidecar (human 11-11).
  Gate stage `multiproc (3x3)` = `reference/conformance/interop/multiproc.py`. Readers now leave
  `*.cryptand-lock` beside files they open (gitignored; corpus digests skip them).
  Dart beats on its own ops only (a Dart timer kept never-closed handles' processes alive): an
  idle Dart reader >6 s is reclaimed and its next read says reopen; R/J beat on a thread.
  F-220 fixed 11-11 R+J+D: a reader rejects pages newer than its snapshot, segment pages off
  their head's commit, a segment head naming another `segment_id`, a CoW page of another tree.
  F-221 fixed 11-11 R+D (human go): CoW pages carry their commit (R catalog/attributes had 0 too);
  Dart hostile_test no longer rewrites the fuzz-regress corpus in place.
- F-211 fixed 11-11 R+D: catalog/tree 3/attributes held in memory, flushed before any page/root read
  (J's design; R `snapshot()` and `Transaction::begin` now return Result). colls 10^5 R 5.7 s, D 6.5 s,
  J 2.4; costs file +20-40% and R RSS 321 -> 614 MB.
- Review 11-12 of F-205..F-221 (committed, gate quick green on remote):
  F-223 (S0, R+D): F-211's `flush` dropped held catalog edits before writing them, so a commit
  retried after ENOSPC/EIO lost new collections; fixed, tests fail reverted. F-222 (S2, R+J+D):
  a reader claim could land between the writer's slot read and its superblock; the writer now
  holds the claim lock across both. F-212 re-fixed (reset was conditional). F-218: first CI runs
  read, 7/26 red: Dart Windows `_close` re-lock (product bug), Windows test teardown, two 3.5.0
  lints, F-220 test race, F-212; all fixed, plus an unclosed db in `hostile_test`. **CI 26/26 green on 98b7ce4** (run 43116666856).
- Remote has Dart at `~/dart-sdk/bin` (not on the default PATH; the gate needs it). The gate now
  raises `ulimit -n`: at 256 the Dart runner died of EMFILE in the 65-reader test and hung.
  F-222's MUST is in 13 §8 (human 11-12).

- 11-12: F-225 (D): frees tagged with the published commit id, as R/J; 01 §6 says so. F-224
  residual accepted for 1.0 (desktop-only, fails safe), documented in the Dart README.
- Soak 6.7 rerun launched 11-12 (`~/soak67.sh`, remote): R, then J, then D, 24 h each on a
  fresh 10^8 base each (deleted after). Out: remote `reference/bench/runs/soak3/` (`<lang>.out`,
  `<lang>.rc`, `done`).
- soak3 result: J 62 cycles PASS, D 59 PASS, R 69 FAIL on "RSS GREW". Not a leak (each cycle is
  a fresh process): per-cycle peak sits 300-670 MB, with 3 spikes ~1.2-1.3 GB at cycles 38/47/63,
  already there 30 s after verify (verify RSS itself ~100 MB). Two spikes landing in the last third
  tripped the thirds heuristic. Tracked as F-226 (FINDINGS.md).
- F-226 hunt (11-20/21, remote, uncommitted remote edits in engine.rs COMPACT print + rss_scale.rs):
  soak4 (Rust, rss per phase) was stopped by hand at cycle 24 (driver killed, child EPIPE), peak
  ~550 MB. trace5 (MallocStackLogging, fresh base) caught 720 MB once, seed 119, footprint inflated
  by stack logging. trace6 (CRYPTAND_HWM live-heap counter, seeds 201-260, 20 min each): live heap
  never past 217 MB, so the spikes are not live Rust heap: suspect allocator retention or non-heap
  memory, and the spike needs an aged db (soak3 cycles 38+), which trace runs on a fresh base lack.
- soak5 (11-22/23, remote `runs/soak5/`, `~/soak5.sh`): Rust 24 h on the aged db, CRYPTAND_HWM + 1 s
  RSS samples. 72 cycles all sound, fds 10, bytes flat; RSS FAIL again (thirds 1158 -> 1328 MB, top
  process peaks 951-1343 MB) while live-heap HWM never past 203 MB in any cycle. Spikes are
  allocator retention / non-heap, not engine-held memory.
- F-226 root cause + fix (11-26, 91b7383, gate quick green on remote): each compaction output was a
  fresh ~33 MB Vec, freed after write; macOS malloc keeps freed large blocks resident (vmmap
  `MALLOC_LARGE (empty)`). Engine now reuses one `extent_buf`. **soak6 running** (launched 11-26,
  `~/soak6.sh`, main clone at 91b7383, aged db): out `runs/soak6/` (`rust.out`, `rust.rc`, `done`,
  `rss1s.csv`); done ~11-27 evening IST. PASS = rss thirds no longer GREW. Probe diff saved in
  `~/cryptand-patches/f226-probes-11-26.diff` and `git stash` on remote.
- soak6 PASS (11-27): 70 cycles all sound, RSS thirds 309 -> 275 MB, fds 9, bytes flat. 6.7 done
  R+J+D (J/D from soak3), in RESULTS.md §8.
- A1.4 done 11-28: Rust gained a maintained full-text index (`text.rs`, F-228); interop step 14 (text
  write/mutate/search, 3 writers x 3 mutators x 3 readers) green in gate quick on remote; fails 23/36
  with D's F-216 fix reverted. F-227 (J `blockFor` inclusive bound) fixed. F-229 fixed (D, human: J/R rule, 07 §3):
  a stopword dropped from a phrase query leaves no gap; step 14 phrases include stopwords.

- 6.8 (11-28, remote, `~/p2.sh`, out `runs/p2/`): new `cryptand-compare` bin `p2`, RocksDB with the
  nitrite-rocksdb-adapter config. Cryptand FAILED: load WA 1.6 -> 6.0, file 131 GB for 64 GB, ENOSPC (F-230). Diagnosed: 1000 B
  values sit under desktop vlog_min 2048 (inline, key-index WA 5.4x at 8 GB); separated 4 KB values give 2.6x
  as P2 predicts. P2 text still assumes vlog_min 256.
  fjall load WA 2.09, overwrite ~8 and climbing; RocksDB runs after it. 64 GB leaves too little
  disk headroom (125 GB free): rerun Cryptand after F-230.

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

- Scope = three engine packages; Dart ships 1.0.0 (go 10-27). Freeze/tag dates
  (10-27/10-30) passed; schedule for 6.6–6.8, M7, M8 to be set by the human.
- Java `--release 11` on JDK 17. F-072 all of 13 §5 in all three. F-103 value
  log, no put-time BLOBs. Spec 05/09: vector_graph is a CoW B+tree.
- Push every commit; one finding per commit. CPU-heavy work on remote only.

## Open questions for the human




- Schedule (human, 11-01): 6.7, 6.8, M7, M8 sequentially, ASAP.

## Next action

1. M9.4 still open. Space: F-249 (D) fixed overwrite growth (6M final file 26.8 -> ~19.8 GB, flat; R ~15 GB).
   Its cost: inline space scans on the writer. F-250 (key-ordered liveness) cut 6M 970 -> 819 s, late
   1.2M-op batches ~108 -> ~70 s; pre-F-249 was 562 s with ~30 s batches.
   F-250 profile (`runs/p2prof6b/`, late batches): space step 55 % of writer, `_isLive`/`_winnerAt` 37 %,
   `seekCeiling` 20 %, page reads 20 %, CRC 25 %. Page-cache probe (12-07, 512 MB vs desktop 64 MB, harness-only
   `P2_CACHE_MB`, not committed, `runs/p2cache/`): 819 -> 699 s, late batches ~70 -> ~51 s, peak RSS 933 MB.
   So cache misses are ~1/4 of it; per-record searches are the rest, and 64 MB is the spec'd desktop budget.
   F-251 (12-08): forward cursors per segment in the liveness loop gave nothing (819 -> 823 s, RSS 560 -> 699 MB),
   reverted. **Next: cut lookups, not their cost**: one sorted walk per level over the victims' key range,
   test against `_isLive` (same survivors), then 6M space run (`~/p2space3.sh` pattern) + gate, then P2 at 39.6M.
   Also open: cold segments reserve ~1.8x written. Check F-245/F-246/F-248/F-250 in R and J.

## Log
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
