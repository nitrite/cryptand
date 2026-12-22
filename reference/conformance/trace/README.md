# Trace vectors (PLAN N2)

`spec/11-conformance.md` §1.3: a full Level 0 writer follows the normative
compaction pick (04 §5.4), collection (04 §6.8) and maintenance loop (10 §6.2),
so the same operations give the **same file layout** in every implementation.
A trace vector checks it.

## A vector

- `vectors/NAME.jsonl` — an op-log v1 (`../oplog/README.md`), unchanged.
- `vectors/NAME.trace` — the layout after every `commit`, `checkpoint`,
  `compact`, `gc`, `shrink` and `reopen` line, one line each:

```
@LINE lsm ID:LEVEL.GROUP:MINKEY-MAXKEY:ENTRIES ... vlog ID:BYTES:LIVE ...
```

`LINE` is the 1-based op-log line just applied. `lsm` lists tree 6 in its key
order: segment id, level, group, min and max internal key (lowercase hex),
entry count. `vlog` lists the value-log segments not yet collected, by
id: bytes appended and live bytes, from the engine's in-memory state (an open
segment and uncommitted overwrites included), not from the last commit. Decimal integers, one space
between items, `\n` after each line. A runner prints exactly this; the gate
compares bytes.

## Header options (human approved 12-22)

Two optional keys in the op-log's header line; absent means off, so a vector
without them reads and prints exactly as above.

- `"half":1` — compressible values. Let `V` be the op-log v1 bytes of a value.
  Byte `i` is `V[i]` when `floor(i / 32)` is even and `V[i - 32]` when it is odd,
  so every second 32-byte block repeats the one before it. The length is unchanged.
- `"layout":1` — the trace also prints extent sizes. Each `lsm` and `vlog` item
  gets `:PAGES` appended: the page count of its extent, after any seal trim, from
  the in-memory state after the op, as `vlog` counters are. Start pages and the
  file's page count are left out: copy-on-write tree packing is not normative
  (04 §2.3), so positions differ between engines once those trees grow. The
  best-fit tie order (01 §6) is checked by a unit test in each engine.

## Op meanings (all three harnesses)

- `commit`: an engine commit at the line's durability, no explicit flush
  (step D runs only as 10 §2.1.1 says: over budget, or forced by `sync`/`full`).
- `checkpoint`: flush + full commit.
- `reopen`: sync commit, close (10 §10), open.
- `gc`: `collect()`; skipped while a snapshot is open.
- `shrink`: `shrink()` as 01 §6 orders it: always one `sync` commit first.

## Runners

`oplog_check --trace LOG` in Rust, `OplogCheckTest --trace LOG` in Java,
`test/oplog_check_test.dart --trace LOG` in Dart (all three are the M1.2 model
checkers, so a trace run also checks every read).

`run.sh` checks every vector in all three; `run.sh --record IMPL` writes the
`.trace` files from one implementation. Vectors are recorded from the first
CFF 2.0 implementation in N3 and must then pass in the other two; before N3
the directory is empty (the 1.x engines diverge from each other at the first
commit, and Java and Dart are not deterministic run to run).
