# Adoption and migration

How three shipped SDKs and four existing storage backends get to one format
without a flag day.

**Where this stands, 2026-12-26.** The three engines exist and read and write
each other's files, on CFF 2.0. They are being measured (`PLAN.md` N6, N7) and
nothing is published. No SDK adapter and no `cryptand import` exists yet.

---

## 1. Shape of the work

Cryptand plugs in at `NitriteStore` / `NitriteMap`, the seam all three SDKs
already have. Nothing above the store layer needs to change to *use* it — the
collection, repository, filter, index and transaction code all keep working.

The three engines (`cryptand` for Rust, Java and Dart, in `reference/`) are the
foundation. Each SDK then needs one thin adapter in its own repository:

| | |
|---|---|
| `nitrite-cryptand-adapter` (Java) | over the pure-Java engine, no JNI |
| `nitrite_cryptand_adapter` (Dart) | over the pure-Dart engine |
| `nitrite_cryptand_adapter` (Rust) | thin bridge from the crate to `NitriteStoreProvider` |

**Pure implementations, not bindings.** A JNI or FFI binding to the Rust crate
would be faster to ship and would recreate exactly the problem Nitrite has with
RocksDB today: per-op crossings, platform-specific build breakage, and a
`.so`/`.dylib` that has to be shipped for every ABI. It also would not work in
Flutter web at all. Three independent implementations validated against shared
vectors is more work up front and is the thing being asked for.

There is prior evidence for the binding trap in this project: profile APKs once
shipped with no ggml/llama `.so` at all because a build plugin silently dropped
the `jniLibs` for that profile. Native artifacts fail quietly.

## 2. Phasing

### Phase 0 — freeze the semantics (no new code)

The divergences in `research/nitrite-survey.md` §6 are bugs today, independent of
Cryptand. Fix them in the existing SDKs first, so that the shared behaviour is
already proven on the existing engines before a new format depends on it.

- [ ] One set of index type strings across the three SDKs (`spec/05-catalog.md` §10)
- [ ] One catalog tag set (Rust's `TAG_COLLECTION` singular vs `collections`)
- [ ] One cross-type numeric equality rule — Dart currently has none
- [ ] One index layout: flat composite keys everywhere; retire Java's nested
      `NavigableMap` compound layout
- [ ] A cross-SDK behavioural test suite driven from one data file, running in
      all three CIs

Phase 0 has value even if Cryptand is never built.

### Phase 1 — the engines: built, being measured

All three implement every chapter of the spec, encryption and the index modules
included. No implementation leads: the spec is normative, and a defect found in
one is checked in the other two (`FINDINGS.md`).

Exit criterion: `PLAN.md` N6 and N7 done. The state of the measurements at 40 GB
(`reference/bench/RESULTS.md` §13):

| goal | result |
|---|---|
| write amplification ≤ 2.3 random, ≤ 1.5 compressible, load ≤ 1.2 | met in all three |
| file ≤ 1.75× live + 3 value-log segments | met in all three |
| memory ≤ 160 MB on `desktop` | missed: 191–197 MB Rust, 234–263 Dart, 354–380 Java (F-315) |
| overwrites as fast as RocksDB | missed: 2.2× Rust, 5.4× Java, 6.7× Dart (F-307) |
| point read p50 no worse than 1.x | met in all three |

The two misses do not block an adapter. They do bear on phase 5.

### Phase 2 — three adapters, read-only

Each SDK opens and queries a Cryptand file. Read-only separates mapping bugs
(names, types, index layouts) from write bugs.

Exit criterion: every SDK reads every golden file and agrees, byte for byte, on
every query result in `manifest.json`.

### Phase 3 — writing and engine-level transactions

Each SDK writes. The round-trip test (`spec/11-conformance.md` §6) becomes a CI
gate in all three repos, as it already is here for the engines.

Also in phase 3: replace the SDK-level transaction machinery
(`TransactionalMap` + journal + undo entries, present in all three) with engine
snapshots. Engine snapshots are correct under concurrent readers, free to roll
back, atomic across maps, and — unlike the current layer — they do not serialize
writers.

**Measure on a real phone in this phase, before anyone depends on it.** CFF 2.0
separates every value over 64 bytes on phones too, so a document fetch costs two
random reads where 1.x cost one. Nothing has measured that on a device. If it is
felt, `inline_max` can be raised to a quarter page for `mobile` with no format
change (`spec/12-profiles.md` §2.1, §6). Measure the 8 ms stall budget and an
encrypted open in the same run.

Exit criterion: `java → dart → rust → java` round trip through the SDKs with
mutations at each hop, on a file exercising every conformance level, and the
phone numbers written down.

### Phase 3.5 — security

The engines have encryption, keyslots, the nonce discipline and conversion. What
is left is exposing them in each SDK:

1. Opening with a password or a platform keystore key, and the typed security
   errors of `spec/14-security.md`.
2. `encrypt()`, `decrypt()`, `rotate_master_key()` and `crypto_erase()`.
3. A warning when a Nitrite user is created on an unencrypted file (§10 there).

Exit criterion: the round trip of phase 3 passes again on an encrypted file.

**An open costs more than planned in pure Dart**: 405 ms with the `mobile`
parameters and 2 183 ms with `desktop`'s, measured on an M2 Pro. A phone will be
slower. The way out on a phone is a key from the platform keystore (`kdf = 0`),
which skips Argon2id. Lowering the cost parameters is not one
(`spec/14-security.md` §3.2). Encrypted files are also not compressed, so they
write more: expect the random row of the table above, not the compressible one.

### Phase 4 — modules

Text (Level 2), spatial (Level 3), vector (Level 4), one at a time. The engines
have all three; this phase connects them to each SDK's index API. Spatial in Java means WKB via JTS instead of the current
WKT round-trip; vector in Java and Dart is new capability, not a port.

### Phase 5 — default

Cryptand becomes the default store for new databases. MVStore, RocksDB, Hive and
Fjall adapters remain supported for existing files and for workloads where they
genuinely win (`design/performance-model.md` §9). Today that includes sustained
random overwriting far past RAM, where RocksDB is faster.

## 3. Migrating existing databases

`cryptand import` and a matching API in each SDK: open the old database through
its existing adapter, stream every map into a new Cryptand file, verify, swap.

Per-engine notes:

| from | notes |
|---|---|
| **MVStore** | values arrive as live Java objects. Anything the mapper cannot express in CVE becomes `OPAQUE` with `origin = "java"` — it round-trips but is not queryable from Dart or Rust. **Report the count.** A migration that silently produces 40 % opaque documents has not migrated anything. |
| **RocksDB** | same, through Kryo. Kryo's registration ids are not in the file, so a migration must run with the same registrations the database was written with. |
| **Hive** | keys must be base64-decoded and Hive-decoded before re-encoding as CKE. Straightforward; the Dart adapters already know every type. |
| **Fjall** | the cleanest path. `Value` maps onto CVE almost one-to-one, and `ordered_key.rs`'s layout is close enough to CKE that the mapping is mechanical (the difference is the number encoding, `spec/03-key-encoding.md` §4). |
| **Tantivy FTS** | not migratable — Tantivy's tokens are not `cryptand.std.v1`'s. The index is **rebuilt**, and the rebuild is the migration. |
| **Rust `disk_rtree`** | rebuilt from the documents' geometry; geometry itself converts to WKB. `Circle` geometries must be polygonized (`spec/08-spatial.md` §1). |
| **`nitrite-vector`** | vectors copy into a vector region; the graph is rebuilt. Rebuilding is what `nitrite-vector` already does on torn state, so the code path exists. |
| **any encrypted source** | none of the four engines encrypts today, so every migration source is plaintext. A migration MAY produce an encrypted Cryptand file directly — write the keyslot first, then stream — which is strictly better than importing plaintext and converting, because it never lands a plaintext copy on disk. An implementation that converts afterwards MUST say so, since the plaintext intermediate is recoverable from the free space until it is overwritten. |

Migration MUST be **non-destructive**: write the new file beside the old one,
verify it, and only then swap. Never in place.

`schema_version` (`spec/05-catalog.md` §7) carries over unchanged, so Nitrite's
application-level migration framework keeps working across the storage change.

## 4. Test releases and release mechanics

Two rules carried in from this project's history:

- **Test builds use `-rc` tags.** Never spend a real version number on a
  throwaway build; the gap is permanent and visible forever.
- **Push at most three release tags at a time.** Six tags in one push has already
  produced *zero* publish workflow runs on the Flutter side. A five-artifact
  Cryptand release is exactly the shape that trips this.

And a third, specific to this project:

- **The three SDKs release `format_version` support in lockstep**
  (`spec/11-conformance.md` §9). An SDK that ships a new required feature bit
  before the other two can read it has broken the product's one promise. The
  release checklist must make that impossible by accident, not merely
  discouraged.

Derive release artifact lists from the workspace, never hardcode them — every
pipeline in this project has at some point had a hardcoded list with something
missing from it. And make publishes resumable: skip versions already on the
registry, and always set a timeout, because a missing credential hangs rather
than fails.

## 5. Risks

| risk | mitigation |
|---|---|
| Three implementations drift | Conformance vectors are the contract; round-trip tests gate every SDK's CI. The reference implementation is explicitly non-normative so "whatever Rust does" cannot become the spec. |
| Sustained overwriting is slower than RocksDB | F-307, measured at 40 GB. A document database rarely overwrites three times its size without a pause, but whoever moves from RocksDB for a write-heavy workload should measure first. Keep the RocksDB adapter. |
| A second read per document is felt on phones | Measured in phase 3, before the default changes. `inline_max` is the way back, per file. |
| Memory is above its goal | F-315. Java's floor is the JVM's own; size its heap with `-Xmx` (P2 at 40 GB ran at 192 MB). |
| The analyzer is not reproducible | `cryptand.std.v1` pins Unicode 15.1 and stores stopwords in the file. Any SDK that cannot run it refuses to write the index rather than corrupting it. |
| Dart is too slow to be a first-class writer | Measured. Loading 10⁸ documents it reaches 26,000 a second, against 104,000 in Rust and 70,000 in Java, and sustained overwriting takes 3× Rust's time. If an application needs more, the fallback is an FFI fast path for the codecs only, with the pure-Dart path kept as the correctness reference. |
| Dart cannot use threads, so it forfeits the write-concurrency win | Declared rather than hidden: `single-writer` in `spec/11-conformance.md` §1.2. |
| Value-log collection is the new write amplification | One normative rule decides what is collected and when, and it holds the file to a budget. `space_budget_pct` trades space against writes without a format change, and the required metrics split writes into value, key index and collection, so a regression can be traced. |
| Profiles multiply the test matrix | They do, but they also let each SDK ship the profile it needs first. The mandatory profile round-trip test (`spec/11-conformance.md` §6) is what keeps them one format rather than two. |
| A frozen format blocks future optimization | Feature bits, and a reserved tag space spaced for growth. New codecs and new index types are additive. The compaction and collection rules are normative since CFF 2.0, so changing one is a spec change, made in all three at once. |
| Migration produces mostly-`OPAQUE` documents | Report the opaque count per collection and refuse to call a migration successful above a threshold. The real fix is mapper coverage in each SDK, which is work worth doing regardless. |
| Three independent AEAD/KDF/nonce implementations drift | Shared vectors before code (`conformance/vectors/security/`), and a cross-SDK **encrypted** round trip in CI. A drifted tag is not a slow read — it is a file one SDK can no longer open, and a drifted nonce is a silent loss of confidentiality that no test except the mandatory nonce-uniqueness sweep detects. |
| Pure-Dart Argon2id is too slow on a phone | It is: 405 ms with `mobile`'s parameters on a laptop. Use a platform keystore key, or FFI for the primitives only; lowering the cost parameters is **not** a fallback, and `spec/14-security.md` §3.2 forbids it on open. |
| An application thinks a user password protects the data | `spec/14-security.md` §10 makes the distinction normative, and an implementation SHOULD warn when a user is created on a file with `cipher = 0`. This is the most likely way a Nitrite application ends up believing it is protected when it is not. |
| Scope | Levels 2–4 are independent and land separately. A Level-1 Cryptand that replaces MVStore, RocksDB and Hive for plain document workloads is already the majority of the value. |

## 6. Definition of done

The product claim, stated as a test:

> Create a database in `nitrite-java` with two collections, one repository, a
> unique index, a compound index, a full-text index and a spatial index.
> Close it. Open it in `nitrite-flutter`, query every index, insert and update
> documents, close it. Open it in `nitrite-rust`, add a vector index, query
> everything, mutate, close it. Reopen in `nitrite-java`: every query returns
> what it should, the vector index is intact and untouched, and `cryptand verify`
> is clean.

Until that runs in CI on every commit of all three repositories, the format is a
document and not a product.
