# HANDOFF — Cryptand 2 (one algorithm, WA 1.x)

## State (2026-12-23)

- N3 is done and merged into `dart-storage`: R 534e9a9, J 60c38ab, D 132f736. `tools/gate.sh quick` green on the merge
  (6c05836), interop, 3x3 multiproc and op-log hops included.
- All 12 trace vectors (8 seeds, n3-mobile-s1..s3, half-layout-os) pass in R, J and D.
- P2 4 GB, `os`, whole-disk counter, all pass G1/G2 (random <= 2.3, JSON <= 1.5, load <= 1.2, file <= 6,309,326,592):

  | | WA random (load) | WA JSON | peak file random / JSON | s random / JSON | max RSS random |
  |---|---|---|---|---|---|
  | R 534e9a9 | 2.265 (1.114) | 0.847 | 6,186,074,112 / 6,165,102,592 | 439 / 265 | 978 MB |
  | D 57e7371 | 2.266 (1.111) | 0.880 | 6,185,238,528 / 6,164,971,520 | 1012 / 874 | 478 MB |
  | J 60c38ab | 2.261 (1.112) | 0.847 | 6,186,074,112 / 6,165,102,592 | 567 / 562 | 783 MB |

- FINDINGS F-252..F-274 have a status in all three engines.
- Skipped tests: R 17-18, J 13, D 46; most are "1.x vectors until N5" or 1.x machinery to delete in N4.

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

- Review the rules chosen while you were away (12-23): key rotation and backup (13 §2.1, §5; 5c5515e), start of encrypt()/decrypt()
  (14 §8.3; 49665d3).

## Next action

1. N4: list the 1.x machinery left in each engine (promotion, tiers, heat, locality debt, D's move isolate, R `publish_if_due` and
   `memtable_entry_limit`) against `reference/DIVERGENCE.md`, then delete it.

Carried to later milestones:
- N5: re-enable every test disabled "until N5" and R's two interop tests waiting for this merge; CFF 2.0 superblock round trip in J; test D's
  open check of blobs (F-263); test J's F-258 victim held by a running job; R's value-log record parse mutation is uncaught.
- N6: G3 by the OS's max RSS, not the JVM's figure; R syncs with F_FULLFSYNC on macOS, J with fsync (10 §7), so times are not like for like;
  J's whole-tree rewrites at 40 GB.

## Log (older entries: git log -p HANDOFF.md)

- 12-23: F-278 (D: an encrypted file could refuse to open after a power cut; J's length floor raised). 640 fault seeds green in D.
- 12-23: CI then found F-277 (J: commit() could return success for a batch whose save failed) and F-276 (D: create ignored vlogSegmentBytes);
  R's Store commits what a failed cycle left (F-275). Dart's fault tests no longer fsync for real: Windows ran past 30 min.
- 12-23: CI repaired after the merge: F-275 (R's `Store` could report a commit before every finished write was in it), serde advisories, Dart 3.5.0 lints,
  trace check on Windows, fault_test's 218 GB of temp files. Gate stages green locally; Windows and Dart 3.5.0 are only checked by CI.
- 12-23: N3 merged, gate quick green. Last fixes: R's old compaction path at a conversion's start, J's seal at decrypt's finish (F-273),
  J grows the file ahead (load WA 1.280 -> 1.112), R's pending tail cut (F-274), R's hop runner clock (test tool).
- 12-23: disk tests on the remote take `mkdir ~/disk.lock` first; an overlapping run spoiled one of R's.
- 12-22: human rulings: G1 2.3 incompressible at 4 GB; G2 1.5x + 3 segments; `os`/`none` survive a power cut; vectors compare sizes, not positions.
- 12-08: N0, N1, N2 done; goals reset by the human.
