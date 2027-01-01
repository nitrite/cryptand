# HANDOFF — Cryptand 2 (one algorithm, WA 1.x)

## State (2026-12-30)

- N3 is done and merged into `dart-storage`: R 534e9a9, J 60c38ab, D 132f736. `tools/gate.sh quick` green on the merge
  (6c05836), interop, 3x3 multiproc and op-log hops included.
- All 12 trace vectors (8 seeds, n3-mobile-s1..s3, half-layout-os) pass in R, J and D.
- P2 4 GB, `os`, whole-disk counter, all pass G1/G2 (random <= 2.3, JSON <= 1.5, load <= 1.2, file <= 6,309,326,592):

  | | WA random (load) | WA JSON | peak file random / JSON | s random / JSON | max RSS random |
  |---|---|---|---|---|---|
  | R 534e9a9 | 2.265 (1.114) | 0.847 | 6,186,074,112 / 6,165,102,592 | 439 / 265 | 978 MB |
  | D 57e7371 | 2.266 (1.111) | 0.880 | 6,185,238,528 / 6,164,971,520 | 1012 / 874 | 478 MB |
  | J 60c38ab | 2.261 (1.112) | 0.847 | 6,186,074,112 / 6,165,102,592 | 567 / 562 | 783 MB |

- N4 is done: promotion, tiers, heat classes, locality debt, D's move isolate and the per-language schedulers are gone from all
  three (net about -4,400 lines). `reference/DIVERGENCE.md` reads "same" in every row. No byte on disk, MUST or vector changed.
- N5: corpus, vectors and the 11 fuzz-regress files are CFF 2.0; every test skipped "until N5" runs again. `verify` now recounts
  tree 7's live counters exactly (04 §11 invariant 10), so each torture, fault and op-log run tests GC liveness. That check found
  F-291 (S0): counts of unflushed rows were published and outlived a crash. `tools/fuzz.sh` found F-297 and F-298.
- Backup is rewritten in all three (F-300): a copy of the last commit's pages plus a new superblock. The op-log checkers open and
  compare every backup.
- FINDINGS: in F-252..F-324 only F-322 (`verify` slows as a file ages) is open; F-307 (P2 40 GB wall time) and F-315 (peak RSS) are accepted misses; 16 older rows (F-003..F-234) still read open or suspect.

## Must-keep (any Dart rewrite or refactor)

F-127/F-128 format bits; `_cmpU64`/`_addSaturating`; F-135/F-136 zeroing;
F-137 key-on-plaintext refusal; F-138 `uvar() < 0 ||` checks; `_writeOwnerOnly`
(0600); code that moves an extent keeping its segment id MUST evict it (F-156).

## Remote and traps

- Delete database files after every test run, here and on the remote (human 12-24). Keep the logs (remote `~/n5-logs`).
- Remote `anindya@207.254.39.186`: ONE clone `~/Documents/codebase/cryptand`
  (consolidated 11-01 at the human's request; old dirty diffs saved in
  `~/cryptand-patches`). Jazzer needs JDK 21. Databases go in `~/soakdb`.
- Corpus regen: `dart run tool/generate_corpus.dart` (it runs Rust's two generators itself).
- Corpus test needs `--features harness`; Rust `stall_test` fails while
  another job fsyncs; never build Java in a clone where a long job runs.
- Rungs: Rust `rss_scale PATH N <mode>`, Java `RssScale PATH N <mode>`,
  Dart `scale <mode> PATH N`; modes read/index/text/spatial/vector.

## Decisions in force (human)

- G3 (160 MB) and G4 (1,602 s) stay as targets; the misses are recorded and N8 goes no further on them (human 12-30).
- `tools/soak.py` judges file size by `space_bound` (1.75x live + 3 segments), not by 10 % growth (human 12-29).
- `tombstone_count` counts DELETE only (04 §2); after corruption, background maintenance stays stopped until reopen, fine for 1.0
  (F-283, 13 §4) (human 12-23).
- 11 §6 aged-scan limits stay 1.5x and 0.3, no longer under review (human 12-26).

- Scope = three engine packages; Dart ships 1.0.0 (go 10-27). Freeze/tag dates
  (10-27/10-30) passed; schedule for 6.6–6.8, M7, M8 to be set by the human.
- Java `--release 11` on JDK 17. F-072 all of 13 §5 in all three. F-103 value
  log, no put-time BLOBs. Spec 05/09: vector_graph is a CoW B+tree.
- Push every commit; one finding per commit. CPU-heavy work on remote only.

## Open questions for the human

- Review the rules chosen while you were away (12-23): key rotation and backup (13 §2.1, §5; 5c5515e), start of encrypt()/decrypt()
  (14 §8.3; 49665d3).
- 04 §5.4 "not available as a target" can be read two ways (F-282). R, J and D now all stop picking there; the text could say so.


## Next action

1. N6: measured and written up in RESULTS §13. G1 and G2 met in all 12 rows and read p50 met; G3 (F-315) and P2 wall time (F-307) missed.
   `design/`, `adoption/rollout.md` and README describe CFF 2.0. Crash tests on 29be2a9 clean 12-26 (`~/n6-logs/crash2`).
   The full gate on aa627e0 found F-317 (Dart), fixed; every other stage was green, 200 kills per language included.
   N6 done: 11 §6 keeps 1.5x and 0.3 (human 12-26).
2. N7: rungs done 12-26 (RESULTS §11). The 12-28 soaks (f57c575) are replaced by new ones on a1b97c3, R, J, D, 24 h each. Running on the
   remote since 12-30 13:37: `~/n8final.sh a1b97c3`, status and logs `~/n8-logs/final-a1b97c3` (`STATUS`, `crash/`, `soak/`): crash tests
   (3,000 fault seeds, 1,000 kills per language), then the soaks in `~/n8`, then patho 10^6 in R and J, 1.0 against a1b97c3 (`~/patho-logs`).
   The first try, on eed0cc9, had 1 failure in all its crash tests (J, F-324, fixed in J and D). On a1b97c3 they are clean (0 failures).
   Soaks there: R passed 12-31 (61 cycles, peak 44.4 GB of 64.0 allowed), J passed 1-1 (40 cycles, 75.7 of 97.0), every `verify` sound;
   D started 1-1 17:37. About 4 days. Then fill the RESULTS §11 soak table, give the patho reason, update F-319, tick PLAN, close N7.
3. P2 at 40 GB with F-316's fix: done 12-29, all 8 R and D rows (RESULTS §13). 1000 B random: R WA 2.060 to 1.870 in 3,352 s, D 1.982 to
   1.867 in 10,203 s. G1 and G2 still met; G3 (F-315) and P2 wall time (F-307) still missed.
4. N8 done 12-30: F-318, F-320, F-321, F-323 fixed. P2 40 GB 1000 B random on eed0cc9 (RESULTS §13): R 2,660 s / 166 MB, J 8,457 / 347,
   D 9,491 / 268; G1 and G2 met. G3 and G4 missed; the human kept both targets and accepted the misses (12-30). F-322 is open, S4.
   F-323 left R's compaction 2.9 GB more to write at 40 GB (WA 1.873 to 1.886), cause not traced.

Carried to later milestones:
- G3 is judged by the OS's max RSS, not the JVM's figure; R syncs with F_FULLFSYNC on macOS, J with fsync (10 §7), so times are not like for like;
  J's whole-tree rewrites at 40 GB.

## Log (older entries: git log -p HANDOFF.md)

- 12-30: crash tests on eed0cc9 found F-324 (J, D: a refused file growth leaked its pages); fixed, quick gate green, crash tests and soaks restarted on a1b97c3.
- 12-30: N8 closed; fuzz (60 s per target) clean on eed0cc9; J and D under the size bound again; crash tests, soaks and patho started on eed0cc9. CI red only for want of macOS runners.
- 12-30: P2 40 GB on 9c47404 read: R, J and D all miss G3 and G4, and missed G2 (F-323, fixed; every quick-gate stage green).
- 12-29: N8: F-318, F-315, F-320, F-321 fixed; F-307 CPU cuts; every quick-gate stage and the attack test green. P2 40 GB reruns started.
- 12-29: P2 40 GB rerun written up (R, D). A first R run was slow, probably because the remote Mac was in other use; its repeat was not.
- 12-29: soaks read: D passed, R sound but grew, J leaked pages (F-319, fixed in J; R and D already did it right).
- 12-27: F-316 fixed in R and D: tree 7 is written once per commit, not once per changed segment. P2 at 40 GB queued on the remote behind the soaks and crash tests.
- 12-26: N6 written up: RESULTS §13, F-315, F-316; design docs, rollout and README rewritten for CFF 2.0.
- 12-26: F-310 timed fairly, old and new in turn: R's slow periods gone, J a little faster, D a little slower in good periods (gap now 16 KB).
- 12-26: F-310's value reads (R, J, D), F-311 (R, J) and F-312 (R) fixed; every quick-gate stage green. F-313 (Dart scans read values one
  at a time) and F-314 (Dart `verify` never compared keys) found and fixed.
- 12-26: N6 aged scan run beside the soaks; Java bench `P8AgedScan` added; F-311 and F-312 found.
- 12-26: F-310 partly fixed in R, J and D (soak cycles 1 to 6 still grow from 90 to 417 s: value reads in key order; `verify` counts live rows in one merge: 4,450 to 117 s on Rust's aged file); quick gate green; soaks restarted.
- 12-26: F-309 fixed in R, J and D (range deletes no longer quadratic in scans, point reads, compaction); every quick-gate stage green. F-310 found.
- 12-24: F-304..F-306 (writes that fail on a full disk) fixed. `gate.sh`, `fuzz.sh` and `torture.py` delete their temporary files.
  N5 done: full gate green, 3000 fault seeds and 1000 kills per language with 0 failures on 451cac8's code.
  Never run two `torture.py` on the same seeds at once: they share file names.
- 12-23: F-300 backup rewritten; F-296 and F-299 fixed; F-301 (D) and F-302 (J) handle leaks; F-303: the fault harnesses and the
  attack tool could pass on nothing.
- 12-23: N5 code: F-281, F-283..F-295, F-297, F-298 fixed; full gate now runs fuzz and 200 kills per language. No writer makes blobs yet,
  so D's blob check (F-263) has nothing to test. Index handles opened before a checkpoint restore must be reopened.
- 12-23: N4 done. The deletion turned up F-279 (J: pinned bytes never counted), F-280 (a checkpoint restore could bring back later rows,
  all three) and F-282 (D's parallel pick).
- 12-23: F-278 (D: an encrypted file could refuse to open after a power cut; J's length floor raised). 640 fault seeds green in D.
- 12-23: CI then found F-277 (J: commit() could return success for a batch whose save failed) and F-276 (D: create ignored vlogSegmentBytes);
  R's Store commits what a failed cycle left (F-275). Dart's fault tests no longer fsync for real: Windows ran past 30 min.
- 12-23: CI repaired after the merge: F-275 (R's `Store` could report a commit before every finished write was in it), serde advisories, Dart 3.5.0 lints,
  trace check on Windows, fault_test's 218 GB of temp files. Gate stages green locally; Windows and Dart 3.5.0 are only checked by CI.
- 12-23: N3 merged, gate quick green. Last fixes: R's old compaction path at a conversion's start, J's seal at decrypt's finish (F-273),
  J grows the file ahead (load WA 1.280 -> 1.112), R's pending tail cut (F-274), R's hop runner clock (test tool).
- 12-23: disk tests on the remote take `mkdir ~/disk.lock` first; an overlapping run spoiled one of R's.
- 12-22: human rulings: G1 2.3 incompressible at 4 GB; G2 1.5x + 3 segments; `os`/`none` survive a power cut; vectors compare sizes, not positions.
