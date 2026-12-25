# HANDOFF — Cryptand 2 (one algorithm, WA 1.x)

## State (2026-12-25)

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
- FINDINGS: in F-252..F-307 only F-307 (P2 40 GB speed, WA, RSS) is open; 16 older rows (F-003..F-234) still read open or suspect.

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

- `tombstone_count` counts DELETE only (04 §2); after corruption, background maintenance stays stopped until reopen, fine for 1.0
  (F-283, 13 §4) (human 12-23).
- 11 §6 aged-scan thresholds (1.5x, 0.3) stay "under review" until N6 measures CFF 2.0 (human 12-08).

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

1. N6 is running on the remote (`~/n6.sh run`, state in `~/n6-logs/STATUS`), restarted 12-25 on the commit that packs J's and D's
   memtable (F-307; human: fix J and D memory before N7). Row order: R 4096 B, RocksDB, D, then J. R's two 1000 B rows are kept from
   637d3c0 (`~/n6-logs/keep`): random 3,505 s, WA 2.06, 197 MB; JSON 2,544 s, WA 1.03, 197 MB. J's and D's old rows there are
   superseded. J's rows run with `-Xmx192m` on the later commit that charges J's
   point index to the page cache; `~/n6.sh` holds before them (`~/n6-logs/HOLD-JAVA`);
   then stop it, build that commit in `~/n6` and run `~/n6j.sh run`.
   Still to run on the new J and D code: 3000 fault seeds and 1000 kills. The full gate last ran on 3986054.
   When the rows end: the 11 §6 aged scan (Java has no p8), RESULTS.md against G1-G4 with a finding per miss, full gate.
2. N7 as soon as N6's D and J rows and the crash tests on the new code are clean (human 12-25). On the remote: clone the commit to
   `~/n7`, `bash ~/n7.sh build`, then `rungs` (patho 10^6; build, settle, read at 10^8; J at `-Xmx192m`, patho 512m), then `soaks`
   (24 h each). Logs `~/n7-logs`. Smoke-tested at 10^5 in all three. `examples/rss_scale.rs` was deleted by b05c0a5; restored for this.

Carried to later milestones:
- N6: `design/` and `adoption/rollout.md` still describe 1.x promotion and `locality_debt`; rewrite them with N6's numbers.
- N6: G3 by the OS's max RSS, not the JVM's figure; R syncs with F_FULLFSYNC on macOS, J with fsync (10 §7), so times are not like for like;
  J's whole-tree rewrites at 40 GB.

## Log (older entries: git log -p HANDOFF.md)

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
