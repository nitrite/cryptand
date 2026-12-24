# CFF-04 — Segments, levels, the value log, and cursors

**Normative.** Assumes `00-conventions.md`, `01-container.md`,
`03-key-encoding.md`. Tuning constants named here come from the device profile
in `12-profiles.md`; the defaults quoted are the `desktop` profile's.

```
                              writes
              ┌─────────────────┼──────────────────┐   sharded, lock-free
              ▼                 ▼                  ▼
          memtable 0        memtable 1   …    memtable S-1
              │                                    │
              │ keys + 16-byte pointers            │ values > inline_max,
              ▼ flush: bulk-build a segment        ▼ compressed, appended once
   L0   [seg][seg][seg][seg]   overlapping     ┌──────────────────────────┐
   L1   [seg]…[seg]  TIERED, range-partitioned │ value log, WRITE stream  │
   L2   [seg]…[seg]  TIERED                    │ (commit order)           │
   …                                           └────────────┬─────────────┘
   Lmax [seg][seg][seg]  LEVELLED, DISJOINT                 │ collection: live
                                                            ▼ records, key order
                                               ┌──────────────────────────┐
                                               │ value log, SURVIVOR      │
                                               │ stream (key-sorted runs) │
                                               └──────────────────────────┘
   file ≤ space_budget × live logical bytes, held by collection (§6.7)
```

Four decisions carry the design, and each is stated where it is specified:

1. **Key–value separation** (§6). Only keys and 16-byte pointers are re-merged.
2. **No write-ahead log** (§7). The value-log record *is* the durability record,
   so a value is written once, not twice.
3. **Lazy levelling with range-partitioned tiers** (§3). Tiered upper levels
   for cheap writes; a disjoint levelled last level for cheap scans; partitioned
   tiers so the read tail stays bounded.
4. **One value log, two streams, one collector** (§6). New writes and GC
   survivors append to separate streams; a single deterministic collection job
   holds the whole file under `space_budget` × live bytes (CFF 2.0).

---

## 1. The internal key

Every entry in every segment is keyed by an **internal key**, compared as raw
bytes:

```
internal_key := u32be(tree_id) || CKE(key) || u64be(seq XOR 0xFFFF_FFFF_FFFF_FFFF) || u8(op)
```

| | |
|---|---|
| `tree_id` big-endian first | a tree's entries are one contiguous range of the global key space, so a scan of one tree never steps through another's |
| `CKE(key)` | prefix-free by construction (`03-key-encoding.md` §7), so the concatenation is unambiguous and order-preserving |
| `seq` inverted | the **newest** version of a key sorts **first**, so a read at snapshot *S* seeks the key and walks forward to the first entry with `seq ≤ S` |
| `op` | `0` PUT, `1` DELETE, `2` MERGE (reserved), `3` RANGE_DELETE |

Several versions of one key may coexist across segments and, after a
long-running snapshot, within one segment. Compaction collapses every version
older than the oldest live snapshot.

`seq` is a global `u64` from one atomic counter (`10-transactions.md` §2). It is
the only serialization point on the write path.

## 2. Segment

A **segment** is an immutable, sorted, page-indexed B+tree over a contiguous
range of internal keys, written once as one extent and never modified.

```
extent:
  page 0        SEGMENT_HEADER
  pages 1..a    B+tree leaves and internal pages (page types 1 and 2)
  pages a+1..b  filter pages
```

Immutability is what makes concurrency tractable: a reader holding a segment
never coordinates with a writer, a compaction never blocks a read, and there is
no page-level locking anywhere in the format.

### 2.1 Segment header page

After the 40-byte page header:

| off | size | field |
|---|---|---|
| 0 | 8 | `magic` = `43 52 59 5F 53 45 47 1A` (`"CRY_SEG"` + `0x1A`) |
| 8 | 8 | `segment_id` — globally unique, never reused |
| 16 | 1 | `level` |
| 17 | 1 | `flags` — bit0 `HAS_RANGE_DELETES`, bit1 `SINGLE_TREE`, bit2 `HAS_TTL` |
| 18 | 2 | `filter_bits_per_key` |
| 20 | 4 | `tree_count` |
| 24 | 8 | `root_page` — relative to the extent start |
| 32 | 8 | `entry_count` |
| 40 | 8 | `tombstone_count` — `DELETE` entries; a `RANGE_DELETE` is not counted (flags bit0 says whether any exist) |
| 48 | 8 | `min_seq` |
| 56 | 8 | `max_seq` |
| 64 | 8 | `filter_page` — relative to the extent start, 0 if none |
| 72 | 8 | `value_bytes` — inline value bytes |
| 80 | 8 | `vlog_bytes` — bytes this segment references in the value log |
| 88 | 8 | `min_expiry` — earliest TTL deadline in this segment, 0 if none |
| 96 | 1 | `group` — range-partition group within a tiered level, 0 at L0 and at the last level (§3.1) |
| 97 | 7 | reserved |
| 104 | 4 | `min_key_len` |
| 108 | 4 | `max_key_len` |
| 112 | … | `min_key`, then `max_key` |
| … | … | `tree_span[]` — `tree_count` × { `u32 tree_id`, `u64 entry_count` } |

**Every headed page of a segment extent MUST carry the head page's
`commit_id`**, and a reader in an encrypted file MUST report a page that does
not as tampering. The extent is written in one commit, so any page that
differs is a page from an earlier extent at the same position
(`14-security.md` §5.5).

`min_key`/`max_key` let the manifest prune a segment without opening it, which
is what makes a levelled point lookup one segment per level. `min_expiry` lets a
compaction know, without reading the segment, whether it can drop anything.

**`min_key` and `max_key` are bounds, not necessarily the exact extreme keys.**
A writer MUST satisfy `min_key ≤ every internal key in the segment ≤ max_key`,
and SHOULD make them exact. It MAY shorten them — truncate `min_key` downward
and extend `max_key` upward to a shorter byte string — which is what keeps the
header inside one page:

**The whole header MUST fit in the head page.** With `page_size = 4096` and the
key limit at `page_size / 4` (`00-conventions.md` §8), two exact 1 KiB keys plus
`tree_span[]` can overflow it. A writer MUST shorten the bounds, and if that is
still not enough, split the segment. Shortened bounds only ever widen the range a
pruner considers, so they cost a candidate, never a correct answer.

`group` is duplicated here from the manifest key (§3.2) so that
`13-operations.md` §3 can rebuild a lost manifest entirely from segment headers.
Every other manifest field is likewise present above.

### 2.2 B+tree pages inside a segment

Identical framing for leaf and internal pages, after the 40-byte page header.
Offsets are relative to the payload.

| off | size | field |
|---|---|---|
| 0 | 2 | `cell_count` |
| 2 | 2 | `free_start` |
| 4 | 2 | `prefix_len` |
| 6 | 2 | `flags` — bit0 `IS_LEAF` |
| 8 | 8 | `subtree_entries` |
| 16 | `prefix_len` | `prefix` — common internal-key prefix of the page |
| … | 2 × `cell_count` | `cell_ptr[]`, sorted by key |
| … | | free gap |
| … | | cells, growing downward from the payload end |

**Leaf cell:**

```
uvar  suffix_len
bytes suffix_len        -- internal key with `prefix` removed (includes seq and op)
u8    kind_flags        -- low nibble  value_kind: 0 INLINE, 1 OVERFLOW,
                        --                         2 BLOB, 3 EMPTY, 4 VLOG
                        -- high nibble flags:      bit4 HAS_EXPIRY
[u64  expiry_ms]        -- present iff HAS_EXPIRY; Unix ms, UTC (§9)
[uvar value_len]        -- present ONLY for INLINE and OVERFLOW
bytes value             -- INLINE:   `value_len` bytes of CVE value
                        -- VLOG:     exactly 16 bytes, the pointer of §6.4
                        -- BLOB:     exactly 16 bytes, the pointer of 01 §5
                        -- OVERFLOW: `value_len` inline bytes + u64 next_page
                        -- EMPTY, or op == DELETE: nothing
```

**Two bytes are deliberately absent, and both absences are the point.**

`value_kind` and the entry flags share one byte because five kinds need three
bits and the flags need one. And `value_len` is **omitted for `VLOG` and
`BLOB`**, because both pointers are exactly 16 bytes: a length field whose only
legal value is 16 is not information, it is a second place for two
implementations to disagree.

That brings a separated leaf cell to `1 + ~12 + 1 + 16 + 2` (the cell pointer)
= **32 bytes**, which is the merged footprint `K` that
`design/performance-model.md` §1 costs the entire write-amplification argument
against. The reference implementation measured 34 B before this change and 115
entries per leaf against a predicted 127; the model was right and the layout was
two bytes fatter than it.

`value_kind` by `op`: a `PUT` uses any kind; a `DELETE` writes
`value_kind = EMPTY` and no value; a `RANGE_DELETE` writes `value_kind = INLINE`
and the payload of §2.5. A reader MUST reject a `kind_flags` whose low nibble is
above 4, and MUST reject a set bit in the high nibble other than bit 4.

A tree whose values are raw byte layouts rather than CVE — `postings`
(`07-fulltext.md` §4.2) and `vector_graph` (`09-vector.md` §3) — stores them as
a CVE `BYTES` value (`0x13`), so that "INLINE means a CVE value" holds without
exception and generic tooling can dump any tree.

**Internal cell:**

```
uvar  suffix_len
bytes suffix_len        -- separator, prefix removed
u64   child_page        -- relative to the extent start
u64   child_subtree_entries
```

**In a copy-on-write tree** (§3.3: trees 0–15, and any tree rooted at a
catalog `root`) the internal cell carries one more field, and `child_page` is
an absolute page id:

```
u64   child_nonce       -- the child page's header `nonce`; 0 when `cipher = 0`
```

A segment's internal cells do not: a segment is written whole in one commit,
and §2.1's binding rule covers it (`14-security.md` §5.5).

Cell *i* holds the least internal key reachable in child *i*. A writer SHOULD
truncate separators to the shortest string that still separates the neighbouring
subtrees.

`subtree_entries` is what makes `skip(n)` cost O(height) instead of O(n). It
MUST be accurate; `01-container.md` §9 verifies it.

**No sibling pointers.** Iteration uses the cursor of §8.

### 2.3 Bulk construction

A segment is always built **bottom-up from a sorted stream**: leaves are filled
and emitted in order, internal pages are built from the separators as leaves
complete, and the extent is written with one sequential `pwrite`/`writev`.

There is no insertion path into a segment, and therefore no split algorithm, no
rebalancing, and no in-place page update anywhere in the format. Every write to
the device is sequential.

**Packing is normative in CFF 2.0** (greedy fill), because segment sizes in
pages drive the compaction pick (§5.4) and so the trace vectors:

- A leaf takes the next cell of the stream if the page, with `prefix`
  recomputed as the longest common prefix of the internal keys of all its cells
  including the new one, still fits its payload; otherwise the leaf is emitted
  and the cell starts the next leaf. Internal pages are filled the same way,
  level by level, from their children in order.
- A separator is the shortest prefix of the right child's least internal key
  that is greater than the left child's greatest internal key (the SHOULD of
  §2.2 is a MUST in a segment).
- The filter and segment header pages follow from the entries (§2.1, §2.4), so
  a segment's `pages` is a function of its entry stream alone.

A reader MUST still accept any fill factor from one cell upward (CFF 1.x files,
and copy-on-write trees, whose packing is not normative).

### 2.4 Filter

A membership filter over every **user key** in the segment — over
`u32be(tree_id) || CKE(key)`, *excluding* `seq` and `op`, so all versions of a
key share one entry.

**Blocked Bloom**, 512 bits (64 bytes) per block. Specified to the bit, because a
filter that disagrees between languages produces **wrong results**, not slow
ones — a false *negative* silently loses a key.

```
hash        = CFH64(user_key)                      -- §2.4.1, u64
h1          = hash & 0xFFFF_FFFF                   -- u32
h2          = (hash >> 32) | 1                     -- u32, forced ODD
block_count = max(1, ceil(entry_count * filter_bits_per_key / 512))
block        = (h1 * block_count) >> 32            -- u64 multiply, take the high half
k           = max(1, min(16, round(filter_bits_per_key * ln 2)))

for i in 0 … k-1:
    bit = (h1 + i * h2) mod 512                    -- u32 arithmetic, wrapping
    set / test bit `bit` of `block`
```

- `entry_count` here is the number of **distinct user keys** in the segment, not
  `entry_count` from the header (which counts versions). It is recomputed by the
  builder as it streams, and `block_count` is written into the filter page so a
  reader never recomputes it.
- Bit `b` of a block is bit `b mod 8` of byte `b div 8`, counting bits from the
  least-significant end of the byte. This is the one place bit order is
  observable, so it is stated.
- `h2` is forced odd so that the probe sequence `h1 + i*h2 (mod 512)` never
  degenerates to a single bit.
- `k` is derived, not stored: the profile table's bit rates give
  `k = 7` at 10 bits, `k = 8` at 12, `k = 10` at 14 and `k = 11` at 16.

Filter page layout, after the 40-byte page header:

```
u32  magic = 0x43465031            -- "CFP1"
u32  block_count
u16  bits_per_key
u16  probes                        -- k, as derived above; a reader MUST use
                                   --   this value, not recompute it
u64  distinct_keys
bytes(block_count * 64)            -- the blocks, spanning pages of the extent
```

Writing `probes` down rather than deriving it at read time means a future
minor version can change the derivation without invalidating existing files.

`filter_page = 0` means no filter, and a reader MUST then treat every probe as a
hit.

#### 2.4.1 CFH-64 — the filter hash

**The hash is specified here, in full, rather than named.** That is the whole
point of it.

```
CFH64(key):                       -- all arithmetic is u64 and wraps;
                                  -- >>> is a logical (zero-fill) shift
  P1 = 0x9E3779B185EBCA87
  P2 = 0xC2B2AE3D27D4EB4F
  P3 = 0x165667B19E3779F9
  M1 = 0xBF58476D1CE4E5B9
  M2 = 0x94D049BB133111EB

  h = P1 XOR (length(key) * P2)
  i = 0
  while length(key) - i >= 8:
      w = u64le(key[i .. i+8])                 -- little-endian, 00 §3
      h = h XOR (w * P2)
      h = rotl64(h, 31) * P1
      i = i + 8

  tail = 0                                     -- the final 0..7 bytes,
  while i < length(key):                       --   folded most-significant
      tail = (tail << 8) OR key[i]             --   byte first
      i = i + 1
  h = h XOR (tail * P3)
  h = rotl64(h, 27) * P1

  h = (h XOR (h >>> 30)) * M1                  -- finalizer
  h = (h XOR (h >>> 27)) * M2
  h = h XOR (h >>> 31)
  return h
```

Every operation is a wrapping 64-bit multiply, an XOR, a logical shift or a
rotate. Java has all four on `long` (`Long.rotateLeft`, `>>>`); Rust has
`wrapping_mul` and `rotate_left`; Dart's `int` is a wrapping 64-bit two's
complement value with `>>>`. There is no table, no secret, and nothing to look
up.

**Why not XXH3-64**, which an earlier draft named. XXH3-64 is roughly 500 lines
with seven length-dependent branches and a fixed 192-byte secret table. For a
structure whose failure mode is a silent false *negative*, that made the single
largest and least verifiable primitive in Level 0 the one guarding the most
dangerous failure — and it had to be reproduced bit-exactly, from the paper, in
three languages. A hash small enough to print here is one an implementer reads
rather than sources, and the conformance vectors pin it.

**Why not CRC-32C**, which is already mandatory for every page and would
therefore have been free. CRC is affine in its initial state, so
`CRC(i1, m) XOR CRC(i2, m)` depends only on `length(m)`, and appending or
prepending a salt is likewise an invertible linear map of the original value.
**Any pair of CRC-32C evaluations over the same key therefore carries 32 bits of
entropy, not 64** — a finalizer spreads those bits but cannot create more. Two
distinct keys colliding in 32 bits set identical filter bits, so one is a
*guaranteed* false positive whenever the other is present, and the number of
such pairs grows as `n^2 / 2^33`. The reference implementation measured
4 000 000 random keys: the CRC pair produced **1868** collisions against
**1863** predicted by that bound, and CFH-64 produced **none**.

Measured false-positive rate at 16 bits per key, 200 000 keys and 2 000 000
absent probes, across five key shapes — snowflake ids, dense sequential ids,
sparse ids, strings with a long shared prefix, and compound index keys:
**0.222 % – 0.235 %**, stable to within 6 % across all five. The raw CRC pair
ranged from 0.18 % to 0.45 % on the same shapes, which is the linearity showing.

CFH-64 is used **only** for filters. It is not a checksum (CRC-32C, §6 of
`00-conventions.md`), it is not a MAC (`14-security.md` §6), and it MUST NOT be
used where either is required.

**A filter need not be resident** — on an unencrypted file. Block selection
depends only on `h1`, so a probe reads exactly one 64-byte block.

On an *encrypted* file this does not hold: the filter page must be decrypted
whole before a block can be read, so demand-loading costs a page decrypt per
miss. An encrypted implementation SHOULD therefore cache decrypted filter pages
in preference to data pages (`14-security.md` §12). An implementation MAY serve probes from
the page cache on demand rather than holding whole filters in memory — which
matters because tiering puts a key's versions in several segments.

**Filter bits are set per level, not globally.** Upper levels hold little data,
so a high bit rate there is nearly free and it is what bounds the read tail
(§4.1):

| level | default `filter_bits_per_key` | false positive |
|---|---|---|
| L0 and tiered levels | **16** | **≈0.33 %** |
| last level | **10** | **≈1.7 %** |

**Those are blocked-Bloom rates, and they are the ones that matter.** An
earlier draft printed 0.04 % and 1 %, which are the *classic* Bloom figures
`(1 − e^(−kn/m))^k` for the same bits per key. Blocking costs roughly 7× that,
and the reason is structural rather than a matter of hash quality: at 16 bits
per key a 512-bit block holds ~32 keys *on average*, the Poisson spread in
keys-per-block is wide at that count, and the overfull blocks dominate the
rate. The reference implementation measured both structures over the same keys
with the same hash — classic landed at 0.051 % against a 0.046 % prediction,
blocked at 0.331 % — which isolates blocking as the cause.

The trade is still the right one and is now stated rather than hidden: blocking
buys a probe that touches **one 64-byte line and one I/O**, which is what makes
a demand-loaded filter viable at all, and it costs about 7× the false-positive
rate. Raising `filter_bits_per_key` recovers less than it looks like it should
— measured 0.22 % at 18 bits, 0.12 % at 24, 0.065 % at 32 — because `k` is
clamped at 16 and a fuller block hurts more than more probes help. An
implementation that genuinely needs classic-Bloom rates raises the bit rate and
accepts the size; it is a superblock field, so that needs no format change.

The last level contributes exactly one candidate, so its filter only avoids a
descent, never a fan-out. Spending bits there is the wrong trade; spending them
above is the right one.

### 2.5 Range deletes

`op = RANGE_DELETE` marks a half-open interval `[key, end_key)` deleted at `seq`.
The value payload holds `uvar end_key_len || end_key`. Set
`flags.HAS_RANGE_DELETES` on the segment. `end_key` is `CKE(end)`, encoded as
`key` is in §1, **without** `tree_id`: the interval lies inside the entry's own
tree.

This makes `clear()`, `drop()` and rollback of a bulk insert O(1) writes rather
than O(n) tombstones. A reader MUST apply range deletes: an entry at
`seq' < seq` whose key falls in the interval is invisible.

## 3. Levels and the manifest

### 3.1 Level policy — lazy levelling with range-partitioned tiers

| level | policy | segments |
|---|---|---|
| **L0** | overlapping | one per memtable-shard flush; `l0_trigger` before compaction |
| **L1 … Lmax−1** | **tiered, range-partitioned** | up to `tier_width` size-similar segments, arranged so that no more than `overlap_bound` (default **2**) of them cover any single key |
| **Lmax** | **levelled, disjoint** | segments partition the **user** key space with no overlap (§3.1.1) |

This is *lazy levelling* — tiering everywhere except the largest level — with
one addition. Plain tiering lets all `tier_width` segments at a level overlap a
key, so a point lookup's worst case grows with the tier width. **Range
partitioning** splits each tiered level's segments into `overlap_bound` groups
of mutually disjoint segments, so a lookup consults at most `overlap_bound`
segments per level regardless of how wide the tier is.

Cost: a compaction producing a tiered level must respect the group's key
boundaries, which occasionally forces a split. That is cheap — segments are
bulk-built anyway — and it converts an unbounded read tail into a bounded one.

**A writer caps each output segment at `segment_target_bytes`** and splits only
between user keys (§3.1.1), so a run is one or more disjoint segments in one
group. **A tiered level is due when every one of its `overlap_bound` groups
holds a run**, and L0 when it holds `l0_trigger` segments. Counting segments
instead of runs is wrong twice over. With one fixed output size, every tiered
level crossed `tier_width` after its *second* run and compacted, so range
partitioning never had anything to do. Sizing outputs to dodge that
(`segment_entries(L)` doubling per level, as the 1.0 draft did) made the largest
segment grow with the database, and a builder's memory with it (F-161).
A compaction into the last level also takes the last-level segment just
before and just after its span when that segment is under
`segment_target_bytes / 4`. Otherwise sequential keys, which never overlap
what is already there, leave a trail of tiny segments that nothing merges.
A compaction into a tiered level that joins an occupied group (§5.4) does the
same in that group, but takes a neighbour only if it is also no larger than the
job's inputs. Without this, tiny `sync` commits starve the tiered level of
credit while L0 keeps adding one small segment per job; without the size cap,
each such job would rewrite up to `segment_target_bytes / 4`.

This is a **writer** rule, not a format rule: the paragraph below still holds,
and a reader MUST NOT depend on the policy.

**Plain tiering is this policy with `overlap_bound = tier_width`**, and nothing
else changed: `tier_width` runs of one whole-range segment each. That equality
is worth stating because it makes the comparison in §4.1 a change of one
superblock field rather than a different engine.

#### 3.1.1 Disjointness is over **user** keys

**A levelled level's segments MUST NOT overlap in `u32be(tree_id) || CKE(key)`,
and testing this on whole internal keys is wrong.** An internal key is
`tree_id || CKE(key) || ~seq || op` (§1), so two segments holding *different
versions of the same key* occupy disjoint internal-key ranges — one holds
`~11 … ~5`, the other `~4 … ~1` — and an overlap test on internal keys reports
them as non-overlapping. A compaction that trusts that test leaves both in
place, and the level stops being disjoint while `min_key`, `max_key`,
`subtree_entries` and every checksum remain perfectly valid.

The consequence is a **wrong answer, not a slow one**: §4's early exit rests on
at most one segment per group covering a key, so a lookup stops at whichever of
the two it reaches first and returns a stale version. A verifier's levelled-
overlap check (`01-container.md` §9 step 3) is on user keys for the same reason.

This is stated because it is invisible until superseded versions are actually
retained. An engine that drops every superseded version at the last level has
one entry per user key there, so internal-key and user-key disjointness
coincide, and the defect stays hidden until §5's condition 2 — a live snapshot —
keeps versions the compaction would otherwise have collapsed. The reference
implementation found it exactly that way.

A conforming reader MUST NOT depend on the policy. It reads the manifest and
resolves by `seq`. An implementation MAY use a different policy — pure levelled,
pure tiered, adaptive — and the files it writes stay readable by everyone,
because the format records only the level, key range and seq range
(`11-conformance.md` §1.3).

### 3.2 Manifest tree

Reserved tree 6, a plain copy-on-write B+tree rooted from the superblock:

```
key   = CKE(Array[ U8 level, U8 group, BYTES min_internal_key ])
value = CVE {
    "segment_id": U64, "start_page": U64, "pages": U32, "root": U64,
    "nonce":      U64,              -- head page's header `nonce`; 0 when `cipher = 0`
    "filter":     U64, "min_seq":   U64, "max_seq": U64,
    "entries":    U64, "tombstones": U64, "min_expiry": U64,
    "min_key":    BYTES, "max_key": BYTES,
    "value_bytes": U64, "vlog_bytes": U64,
    "trees":      ARRAY[U32]
}
```

`group` is the range-partition group within a tiered level (always 0 at L0 and
at the last level). Keying by `(level, group, min_internal_key)` means "find the
segments at level *L* covering key *k*" is `overlap_bound` seeks, each returning
at most one segment.

### 3.3 Internal trees are not levelled

Trees 0–15 (`05-catalog.md` §2) are **plain copy-on-write B+trees**, each rooted
from the superblock or the catalog. They are small, hot and almost entirely
cached; levelling them would add indirection for nothing and would make the
manifest need a manifest.

Their pages use the formats of §2.2, written copy-on-write: a write copies the
path from leaf to root, appends the copied pages, and publishes the new root in
the next superblock. Freed pages go to the free tree at the committing
`commit_id`.

## 4. Read resolution

```
get(tree_id, key, snapshot_seq):
  ik_prefix = u32be(tree_id) || CKE(key)
  candidates = []          -- may hold the key
  rd_sources = []          -- may hold a RANGE_DELETE covering the key
  for seg in L0 ∪ (level 1 … Lmax, groups 0 … overlap_bound-1):
      if not seg.covers(ik_prefix): continue          -- manifest prune, no I/O
      if seg.flags.HAS_RANGE_DELETES: rd_sources += seg
      if seg.filter.may_contain(ik_prefix): candidates += seg

  best = none
  for seg in candidates:                              -- ALL of them, no early exit
      e = seg.seek(ik_prefix).first entry with seq ≤ snapshot_seq
      if e and (best is none or e.seq > best.seq): best = e

  rd = the greatest seq ≤ snapshot_seq among RANGE_DELETEs in rd_sources
       whose interval contains the user key            -- none ⇒ 0
  if best is none or rd > best.seq:                    return absent
  if best.op == DELETE or expired(best, now):          return absent
  return resolve_value(best)                           -- inline, or one vlog read
```

**Two things in that loop are load-bearing and were wrong in an earlier draft.**

1. **Candidates are resolved by the winning entry's own `seq`, not by segment
   order.** A segment's `max_seq` is an aggregate over *every* key it holds, so a
   segment at a lower level can carry a higher `max_seq` — from some unrelated
   key — than a segment above it. Taking the first hit in `max_seq` order
   therefore returns a stale version. An implementation MAY stop early only when
   it can prove no unexamined candidate can hold a newer version of *this* key —
   the standard proof is level discipline: L0 newest-flush-first, then strictly
   increasing level. Absent that proof, it MUST examine every candidate.
2. **A segment that may hold a covering range delete MUST NOT be pruned by its
   filter.** The filter contains the segment's *point* keys (§2.4); a
   `RANGE_DELETE` covers keys that are not in it, so filtering a segment out
   loses the delete and resurrects a deleted key. `flags.HAS_RANGE_DELETES` in
   the segment header exists exactly so this test costs no I/O: a segment without
   the flag is filter-pruned as usual, and range deletes are rare, so the number
   of segments in `rd_sources` is normally zero.

An implementation SHOULD keep a per-segment range-delete summary (the union of
its intervals) in memory alongside the manifest entry, so `rd_sources` is
normally empty after an in-memory test rather than after a page read.

### 4.1 The bounded read tail

Three mechanisms compose so that the *worst* case, not just the average, is
bounded:

| | effect |
|---|---|
| manifest key-range pruning | removes every segment that cannot hold the key, with no I/O |
| range-partitioned tiers (§3.1) | at most `overlap_bound` (2) candidates per tiered level |
| per-level filter bits (§2.4) | ≈0.33 % false positive above the last level (measured, blocked Bloom) |

Candidates are bounded by

```
l0_trigger  +  overlap_bound × (level_count − 2)  +  1
└─ L0 ─┘       └──── tiered levels L1 … Lmax−1 ────┘   └ the disjoint last level
```

Worst realistic case at `level_count = 4` (L0 … L3, L3 disjoint):
`4 + 2 × 2 + 1 = 9` candidates. The eight above the last level survive their
16-bit filter with probability **0.0033** (§2.4) → **expected extra descents
≈ 0.026**, and the p99.9 case is one extra descent rather than several.

The read tail is therefore unaffected by §2.4's correction: at 0.026 expected
extra descents, `segments_probed_per_lookup` p99 is still 1 and p99.9 is still
2.

**Two things about that arithmetic, both learned by measuring it.**

*First, it counts only false positives, so it holds only for a reader that takes
the early exit of §4.* A reader that examines every candidate — which is what §4
*requires* of a reader without the level-discipline proof — also probes every
segment that legitimately holds an older version of the key, and under an
update-heavy load that is routinely two or three. Measured on the reference
implementation over 20 000 uniform-random point reads after random-order inserts
plus updates: **p99 1 and p99.9 2 with the early exit at every size from 10⁴ to
2×10⁵ documents, against p99 3 and p99.9 4 at 25 000 documents without it.** The
bound belongs to the early exit, and `design/performance-model.md` §5.4 now says
so.

*Second, the attribution in the sentence this paragraph replaced was backwards
at the desktop shape.* It read: "the bounded-read-tail property comes from
range-partitioned tiers and manifest pruning; the filter is what stops the
residue." Measured at 2×10⁵ documents, mean segments probed per lookup:

| | filter on | filter off |
|---|---|---|
| range-partitioned (`overlap_bound` 2) | **1.01** | 3.91 |
| plain tiered (`overlap_bound` = `tier_width` = 4) | 1.01 | 5.55 |

With the filter on, range partitioning is worth nothing in the mean and one step
in the tail (p99 1 vs 2, max 2 vs 3); with the filter off it is worth 1.64
probes. At `tier_width = 4` it is **manifest pruning and the filter** that
produce the bound and range partitioning that stops the residue — the reverse of
what was written. Range partitioning earns its keep as `tier_width` grows, which
is exactly when a `server` profile (`tier_width = 6`) or a filterless build needs
it; it is not what delivers p99 = 1 on a phone or a desktop.

## 5. Compaction

Compaction reads *n* input segments, merges them by internal key, drops entries
made unreachable, and writes new output segments. It is the only thing that
rewrites keys.

Normative outcome, not mechanism: after a compaction, every `get` at every live
snapshot returns exactly what it returned before.

The conditions:

1. a newer version of the same user key exists in the same compaction;
2. that newer version's `seq` is ≤ the oldest live snapshot's seq;
3. the compaction includes every segment that could hold an older version of
   that key — i.e. its target is the last level.

**The drops below are exact in CFF 2.0**: a writer MUST drop an entry when its
rule holds and MUST keep it otherwise, because entry counts decide segment sizes
and so the trace vectors. "The oldest live snapshot's seq" is `min_retained_seq`.

An entry other than a `RANGE_DELETE` MUST be dropped when conditions 1 and 2
hold for **any** newer version (not only the newest), at any level: the newer version shadows it, and every older version below
it, at every live snapshot. A `RANGE_DELETE` is keyed at its start but is not a
version of that key; a newer version there drops it only when condition 3 also
holds (and then by the tombstone rule below).

An entry covered by a `RANGE_DELETE` in the same compaction (same tree, key in
the interval, lower `seq`) MUST be dropped when condition 3 holds and the
range delete's `seq` is ≤ the oldest live snapshot's seq.

An expired entry (§9) MUST be dropped when condition 3 holds, its own `seq` is ≤
the oldest live snapshot's seq, and its deadline is at or before the wall-clock
floor: the earliest clock at which a live snapshot was taken, or the job's clock
when none is live.

A `DELETE` or `RANGE_DELETE` tombstone MUST be dropped when, and only when,
condition 3 holds **and** its own `seq` is ≤ the oldest live snapshot's seq. The second half
is not optional: if a snapshot older than the tombstone is live, the versions the
tombstone hides cannot be dropped (condition 2 fails for them), so dropping the
tombstone alone would resurrect them for every reader at or after the delete.

### 5.1 Parallel compaction

Compaction jobs on **disjoint internal-key ranges** MUST be able to run
concurrently. Segments are immutable, outputs are new extents, and the only
shared mutable state is the manifest tree, whose edit is a short critical
section at publish time (`10-transactions.md` §5).

CFF 2.0: up to `compaction_jobs` (superblock) compaction jobs run at once, and
the result MUST NOT depend on which finishes first. The set is picked together
by a fixed rule (§5.4), each job's segment ids are reserved at pick time, and
the jobs publish in pick order (`10-transactions.md` §6.2). Jobs MAY run on
separate threads, and an implementation MAY also parallelize within a job; the
manifest after each publish is the same in every implementation. Compaction
MUST NOT be serialized behind the write path.

### 5.2 Compaction must be interruptible — the mobile requirement

**A compaction job MUST be decomposable into steps of at most
`compaction_step_bytes` (profile default: 256 KiB on `mobile`), between which it
can yield.**

This is not a nicety. Wherever the database shares its execution context with a
UI — which is the normal arrangement for an embedded database on a phone, and is
unavoidable on a runtime with no threads to move it to — a compaction that runs
to completion before yielding drops frames, and a dropped frame is visible in a
way a throughput difference is not. An implementation that cannot run compaction
concurrently with foreground work MUST interleave compaction steps with it and
MUST respect `max_foreground_stall_ms` (profile default: **8 ms** on `mobile`).
The bound is a profile constant rather than a framework's number, so the
requirement holds without naming one.

A step boundary is any point between two input records (`10-transactions.md`
§6.1); a job keeps its open output leaf across steps. Because segments are
built bottom-up from a sorted stream, the partially built output is just a
prefix — abandoning it costs the work done and nothing else, and no reader can
see it.

### 5.3 Compaction pacing

Compaction and collection are paced by byte credit, not by time
(`10-transactions.md` §6.1): unpaced background I/O is the main cause of
write-latency spikes in LSM engines, and pacing by bytes keeps the schedule
deterministic.

On `mobile` and `tablet`, an implementation SHOULD additionally accept a host
hint (`idle`, `charging`, `thermal_pressure`) and defer non-urgent compaction
accordingly. Compaction is the single largest discretionary consumer of battery
and thermal headroom in an embedded database; running it while the screen is on
and the device is warm is the wrong choice, and only the host knows.

### 5.4 The compaction pick — normative (CFF 2.0)

CFF 1.x left the picker to the implementation (`11-conformance.md` §1.3); the
three implementations then diverged (`reference/DIVERGENCE.md`). It is now
normative, so the same inputs give the same manifest in every implementation
(`11-conformance.md`, trace vectors). Sizes are `pages × page_size` from the
manifest; every comparison is on integers.

```
pick_compaction():
  last = level_count − 1
  best = none                                        -- (num, den, level)
  for level in 0 … last − 1:
    refs = segments at level, in manifest order
    if level == 0:
      if |refs| < l0_trigger: continue
      (num, den) = (|refs|, l0_trigger)
    else:
      if |groups used at level| < overlap_bound: continue    -- §3.1: due
      (num, den) = (1, 1)
    if best is none or num × best.den > best.num × den
       or (num × best.den == best.num × den and level > best.level):
      best = (num, den, level)
  if best is none: return none
  level = best.level ; refs = segments at level
  if level == 0: return job(refs → 1 if last ≥ 1 else 0)
  here  = bytes(refs) ; below = bytes(segments at level + 1)
  if |groups used at level| ≤ 1 or here × fanout ≥ below:
    return job(refs → level + 1)                    -- moves down
  return job(refs → level)                          -- one run, in place (F-189)

job(inputs → target):
  if target == last: add every last-level segment whose user-key range
    overlaps the inputs' span, widened by their range deletes' ends, until
    stable (§3.1.1); then the undersized neighbours (§3.1)
  outputs: before adding an entry whose user key differs from the previous
    entry's, close the current output if its finished leaf pages ×
    page_size ≥ segment_target_bytes (the open leaf, internal, filter and
    header pages are not counted)
  group (tiered target): the lowest-numbered group of the target level that
    holds no run; if every group holds one, group 0, and every group-0
    segment whose user-key range overlaps the inputs' span is added to the
    inputs (repeat until stable); then, on each side of that span, the next
    group-0 segment joins the inputs if its size is < segment_target_bytes / 4
    and ≤ bytes(inputs), measured once, before either neighbour is added.
    Groups are 0 … overlap_bound − 1. All outputs of one job go to that group

after a compaction into the last level:               -- levels by size (F-233)
  if bytes(last level) > l0_trigger × segment_target_bytes × fanout^last
     and level_count < 16:
    level_count += 1 ; the old last level becomes a one-group tiered level
```

**The parallel set.** Two jobs conflict when their level sets (input levels ∪
target level) intersect. The set is picked at one point of the loop, on one
manifest:

```
pick_compaction_set():
  set = [] ; claimed = {}                            -- levels in use
  while |set| < compaction_jobs:
    j = pick_compaction() over the manifest with every level in claimed
        treated as not due and not available as a target
    if j is none: break
    j.ids = reserve(ceil(bytes(j.inputs) / segment_target_bytes) + |j.inputs| + 1)
                                                     -- from next_segment_id, in order
    set.append(j) ; claimed ∪= levels(j)
  return set
```

A job uses its reserved ids in order for its outputs; unused ids are skipped,
never reused, so `next_segment_id` and every id are the same in every
implementation. Levels by size (above) is applied when the job that compacted
into the last level publishes; since that job claimed the last level, no other
job in the set can see the change. A job in the set picked against a level
another job targets is impossible by the conflict rule, so the publish order is
the only order that matters.

Removal of drop conditions, range-delete handling and tombstone rules are §5's,
unchanged. Each job runs in steps of at most `compaction_step_bytes` (§5.2) and is
scheduled only by the maintenance loop (`10-transactions.md` §6.2).

## 6. The value log

### 6.1 Why, and the shape

Compaction rewrites every byte it merges, several times over a record's life.
If values are merged with keys, a 1000-byte document pays that every time; if
only the key and a 16-byte pointer are merged, it does not. CFF 2.0 therefore
separates **every value longer than `inline_max`** (§6.5), and the value log is
the only place such a value is ever written, once on write and again only if
garbage collection (§6.8) moves it.

There is **one value log with two append streams**:

| stream | written by | order within a segment |
|---|---|---|
| `0` WRITE | the write path (`10-transactions.md` §2) | commit order |
| `1` SURVIVOR | garbage collection (§6.8) | `(tree_id, CKE(key))`, per collection job |

Records that survive a collection are, by construction, the long-lived ones;
writing them apart from fresh writes keeps short-lived and long-lived data out
of each other's segments (which is what lowers collection cost under skew) and
gives a scan key-ordered runs to read. There are no tiers, no promotion, no heat
classes and no locality bound: CFF 1.x's §6.3, §6.6 and §6.9 are removed. Scan
locality is a consequence of collection, not a separate MUST (F-235..F-251 are
the history of what that MUST cost).

The value log is collected to keep **the whole file** within `space_budget`
× live logical bytes (§6.7), continuously, by one deterministic job type (§6.8)
scheduled by the maintenance loop (`10-transactions.md` §6.2).

### 6.2 Value-log segments

A value-log segment is a page-aligned extent, head page type `VLOG_SEGMENT`
(7), `flags.EXTENT_HEAD` set. **The head page is written once, when the extent
is allocated, and is never rewritten.** It holds only the segment's immutable
identity:

| off | size | field |
|---|---|---|
| 0 | 8 | `magic` = `43 52 59 5F 56 4C 47 1A` (`"CRY_VLG"` + `0x1A`) |
| 8 | 8 | `segment_id` — a separate id space from tree segments (`00-conventions.md` §7) |
| 16 | 8 | `created_seq` |
| 24 | 8 | `capacity` — bytes of record space, `extent_pages × page_size − data_offset` |
| 32 | 4 | `data_offset` — bytes from the extent start to the first record |
| 36 | 1 | `stream` — 0 WRITE, 1 SURVIVOR |
| 37 | 1 | reserved, 0 (was `heat_class`) |
| 38 | 1 | `codec` — the codec a compressed record in this segment uses (`01-container.md` §7) |
| 39 | 1 | `encrypted` — 0 or 1 |
| 40 | 8 | `nonce_base` — 0 if not encrypted (`14-security.md` §4.2) |
| 48 | 8 | `crc_seed` — the `commit_id` the segment was created under: the last published one plus 1. Kept when the extent is relocated |
| 56 | 8 | reserved |

Everything that changes as the segment fills or dies lives in tree 7 (§6.7).
`data_offset` is 104 (40-byte page header plus this 64-byte header, rounded to 8).

Records follow back to back from `data_offset`, spanning page boundaries with no
interior page headers:

```
uvar  record_len          -- bytes that follow this field, INCLUDING the crc32c
[u64  nonce]              -- iff the segment is encrypted; in the clear
u32   tree_id
u64   seq                 -- the seq of the index entry that points here
u8    rflags              -- bit 0: COMPRESSED; bits 1-7 MUST be 0
uvar  key_len             -- ┐
bytes key_len             -- │ CKE(key); encrypted as one unit when the
uvar  value_len           -- │ segment is encrypted (14-security.md §5.3)
bytes value_len           -- ┘ value_len counts STORED bytes
[u8   tag[16]]            -- iff encrypted
u32   crc32c              -- over crc_seed (u64 LE), then tree_id … tag, as stored
```

`crc_seed` is not stored in the record. It ties a record to one life of its
extent: a record left there by a lost commit, even with the same key and `seq`,
fails its checksum (`01-container.md` §2.2).

When `rflags.COMPRESSED` is set, the value bytes are one block in the segment's
`codec`, preceded by `uvar raw_len` (the decompressed length) inside the
`value_len` bytes. A writer compresses every value with the normative encoder
(`01-container.md` §7) and stores it raw (bit clear) unless
`len(uvar raw_len) + len(block) < raw_len`. **An encrypted segment
MUST NOT hold a compressed record** (`14-security.md` §7: compressed lengths leak
content); its `codec` is 0.

The key and `seq` are stored with the value: liveness is decided from the record
alone by one index lookup (§6.8 invariant 1), with no reverse index.

**Durability watermark.** A writer reserves a byte range on an open segment and
writes into it; tree 7's `bytes` advances only over a contiguous prefix of
completed reservations, and only records entirely below `bytes` may be
referenced. A crash leaves debris above `bytes`, which nothing references.
**A writer MUST NOT append to a value-log segment it did not open in the current
session**; on open every unsealed segment is sealed at its `bytes` watermark
(`10-transactions.md` §4). Encrypted, re-appending would reuse a nonce.
**Sealing frees the unused tail** (CFF 2.0): whenever a segment is sealed
(full, at close, or on open), the whole pages of its extent past
`data_offset + bytes` are freed (`01-container.md` §6) in the same commit and
its tree-7 `pages` is lowered to match; `capacity` in the head page is not
rewritten (it is identity), and a reader bounds records by tree 7, never by
`capacity`. Trimmed pages are **reclaimable at once** (`01-container.md` §6):
they lie past every `bytes` watermark any snapshot can hold, so no reader can
reach them. In a commit that both seals and opens, the trim comes first, then
tail truncation, then the new segment's allocation, so a reopen reuses the old
tail instead of leaving a hole. On an encrypted segment the freed tail held only debris whose
nonces are never reused: the segment is sealed and its counter is not.

**Open segments.** At most one open segment per stream. When an append would not
fit the open segment's `capacity`, the segment is sealed and a new one opened
with `extent_pages = ceil(vlog_segment_bytes / page_size)`, or, when the record
does not fit that, `ceil((record_len + data_offset) / page_size)` (a record is
never split); `capacity` is then `extent_pages × page_size − data_offset` as in
the head-page table.

### 6.3 Removed

CFF 1.x promotion. The number is kept so references to §6.4–§6.8 stay stable.

### 6.4 Pointer

`value_kind = 4 (VLOG)`, 16 bytes:

```
u32  vlog_segment_id
u32  raw_len         -- the value's uncompressed length
u32  offset          -- from the START OF THE EXTENT, of the record's record_len
u32  len             -- the record's total stored size, varint included
```

`offset + len` MUST be ≤ `data_offset + bytes` (tree 7). A value-log segment MUST
NOT exceed 4 GiB.

`raw_len` MUST equal the value's length after decompression; a reader that
resolves the pointer MUST treat a difference as corruption. Segment ids are
`u64` everywhere else (tree 7, the head page, the AAD); a writer MUST refuse to
open a segment whose id would exceed 2^32 − 1. Ids are never reused, so this
bounds the value bytes ever written, not the size: 2^32 segments are 16 PiB at
`mobile`'s 4 MiB and 256 PiB at `desktop`'s 64 MiB (human decision 12-24).

### 6.5 Inline threshold

A value of at most `inline_max` bytes is stored inline in the index cell; a
longer one MUST go to the value log (or a blob, §5 of `01-container.md`, above
`blob_threshold`). `inline_max` is a superblock field, MUST be ≤ `page_size / 4`,
and every profile sets **64** (`12-profiles.md` §1). Index trees store `EMPTY`
and never reach the value log. A tree MAY opt out with
`params.inline_values = true` (`09-vector.md` §3); a reader honours whatever
`value_kind` it finds.

Why 64 and not CFF 1.x's quarter page: an inline value is rewritten by every
compaction that merges it (index WA ≈ 5–10 per byte at 40 GB, RESULTS §9–§10),
a separated one is written once plus collection (≈ 0.1–0.7 per byte, §6.10).
The cost is one more read per point lookup of a separated value; CFF 2.0 takes
write amplification and space over that read (PLAN G1, G4).

### 6.6 Removed

CFF 1.x heat classes.

### 6.7 Value-log statistics and the space bound

Reserved tree 7, a plain copy-on-write B+tree, the authority for everything
mutable about a value-log segment:

```
key   = CKE(U64 vlog_segment_id)
value = CVE { "bytes":       U64,   -- durable contiguous watermark (§6.2)
              "records":     U64,
              "sealed":      BOOL,
              "sealed_seq":  U64,   -- next_seq when sealed; 0 while open
              "stream":      U8,
              "start_page":  U64,
              "pages":       U32,
              "live_bytes":  U64,   -- stored bytes of live records
              "live_raw":    U64,   -- Σ len(CKE key) + raw value length
              "live_records":U64 }
```

**Counters move at write time, exactly once per record.** Every write that
supersedes or deletes a key (put, delete, a range delete's covered keys, a GC
move) MUST look up the key's current entry *before* applying, and if that entry
is a `VLOG` pointer, subtract the old record from its segment's `live_*`
counters in the same commit. A new record adds itself to its segment's counters
in the commit that publishes it. A record's `live_bytes` share is its pointer's
`len` (§6.4); its `live_raw` share is `len(CKE key)` plus its pointer's
`raw_len`. An overwrite therefore never reads the old record: at 40 GB that
read missed the cache nearly every time and took most of the run (F-307; human
decision 12-24, replacing 12-08's). `live_key_bytes`
counts, per live index entry, `len(CKE key)` plus its inline value length (0
for a `VLOG` pointer), the same unit. A tombstone or range delete is not a live
entry and counts 0 in total: a delete subtracts the key's previous entry and
adds nothing, so compaction dropping the tombstone leaves the counter exact. Compaction never
changes the counters, with one
exception: an expired entry (§9) that compaction drops while it is still the
newest version of its key is subtracted then, because no write superseded it.

This makes the counters exact, not estimates, and the same in every
implementation (G5): a verifier recomputes them by walking the value log and
MUST find them equal. (CFF 1.x let them overstate; decrementing at compaction
made the space bound hostage to compaction lag, F-236/F-240/F-249.) The cost is
one index lookup per write that is not already a lookup — usually a memtable or
cached-page hit for hot keys, one page read otherwise.

**Live logical bytes** `L = Σ live_raw over tree 7 + live_key_bytes` (inline
cells included in `live_key_bytes`, superblock offset 200, now exact by the same
rule). **The space bound**, a MUST: before a commit writes its batch,

```
used = page_count × page_size − free extent bytes (tree 1)
used ≤ space_bound = space_budget_pct / 100 × max(L, space_floor)
                     + 3 × vlog_segment_bytes
```

where `space_floor` = 4 × `vlog_segment_bytes` + 4 × `segment_target_bytes`
(a small database is not held to a ratio of nothing). The collector (§6.8) keeps
it; writers are slowed before it would be crossed (`10-transactions.md` §6).
**The three segments are room for the collector to work.** A value-log segment
reserves its whole extent when it opens. The write that crosses the trigger may
open one, the collection job opens a survivor segment, and writers may open
another before the job frees its victim. Near `space_floor` the 10 points
between trigger and bound are less than one segment, so without this room
writers would wait before collection had taken a step. The trigger does not
include it, so it costs no write amplification, and its share of the file falls
as the database grows.

**A commit may carry `used` past the bound by at most what it writes itself**,
because the check comes before the batch; the next commit collects first. Only a
batch of several segments shows this.

**Pinned free space is not `used`.** An extent freed in tree 1 counts as free
even while a live snapshot, checkpoint or reader keeps it from being reused
(`10-transactions.md` §8). The file can therefore outgrow the bound while a
snapshot is open; the space becomes reusable once it closes. Counting it would
make writers collect segments whose space cannot come back yet, or stall behind
a reader.

**When nothing is worth collecting the bound yields**: if no sealed segment is
an eligible victim (§6.8), commits proceed over it. Tiny values reach this,
since their index alone can pass the ratio; waiting would hang the writer.
The file is truncated whenever its tail extent is free and reclaimable
(`01-container.md` §6), so `used` and the file length converge.

### 6.8 Garbage collection

One job type. A **collection job** moves the live records of one sealed victim
segment into the SURVIVOR stream, in key order, and frees the victim.

**Victim choice** (deterministic): among sealed segments that are not the target
of a running job, with `bytes > 0`,

```
u      = live_bytes / bytes
age    = next_seq − sealed_seq
score  = (1 − u) × age / (1 + u)        -- computed in u64/u128 integer form:
         score_num = (bytes − live_bytes) × age × 2^16 / (bytes + live_bytes)
pick the greatest score_num; ties → the lowest segment_id
```

The maintenance loop considers only **eligible** victims, those at least one
eighth dead: `8 × (bytes − live_bytes) ≥ bytes`. Moving a nearly live segment
costs its whole size and frees almost nothing. `collect()` has no such limit
(`10-transactions.md` §6.2).

A segment with `live_bytes = 0` is freed directly, with no job: it holds nothing.
The commit that frees it MUST force the step-D flush first, as a job's publish
does: the write that killed its last record may still be only in the memtable,
and a crash would leave the on-disk index pointing into a free extent.

**The job, in bounded steps:**

```
job.start(victim):
  job.entries = []                                  -- (tree_id, key, seq, offset, len)
  job.cursor = data_offset

job.scan_step(budget):                             -- reads at most `budget` bytes
  while job.cursor < data_offset + victim.bytes and budget > 0:
    r = read record at job.cursor (sequential)
    if index_entry(r.tree_id, r.key) is VLOG(victim.id, job.cursor) with seq r.seq:
      job.entries.append((r.tree_id, r.key, r.seq, job.cursor, r.len))
    job.cursor += r.len ; budget −= r.len
  if job.cursor reached the end: sort job.entries by (tree_id, CKE(key)); job.phase = MOVE

job.move_step(budget):                             -- writes at most `budget` bytes
  for e in job.entries[job.next …] while budget > 0:
    rec = read stored bytes [e.offset, e.offset + e.len) of the victim
    s'  = batch.next_seq()                          -- allocated as for any write
    new = append to the SURVIVOR stream: rec with seq = s' (stored value and
          rflags unchanged; re-encrypted under a fresh nonce if encrypted)
    batch.vlog_move(e.tree_id, e.key, expect = (e.seq, victim.id, e.offset), to = new, seq = s')
    budget −= e.len
  commit(batch)                                     -- ordinary commit path; adds no
                                                    --  credit, no nested maintain()
  if all entries moved: job.done = true             -- the loop's publish frees victim
```

**`vlog_move` is a conditional write.** At apply time, under the same
serialization as every write, it replaces the key's entry with a `VLOG` pointer
to `to` **only if** the key's current entry is still `expect`; otherwise it does
nothing and the copied record is born dead (its segment's counters never count
it). Applied, the entry is written at `s'`, the seq already stored in the new
record, and the counters move (§6.7). A GC move therefore never
shadows a newer write, whatever ran between scan and move.

**Freeing.** The victim's extent is freed (`01-container.md` §6) in the commit
after its last move step — the job's publish in `10-transactions.md` §6.2.
That commit MUST force the step-D flush (`10-transactions.md` §2) before it
frees the victim, so the moved pointers and the free are published in one
superblock: freeing while the new pointers live only in the memtable would
leave a crash pointing into a free, reusable extent. The forced flush is an
ordinary flush (segment ids from `next_segment_id`) and adds no credit. The
superblock that carries the free, of a job's victim or of an empty segment
freed directly, MUST be synced in every mode: barriers only, as for the sync
window (`10-transactions.md` §7), with no step D beyond the one above. Until a
synced superblock the extent cannot be reused (`01-container.md` §6), and the
file would grow by a segment while a free one waits. The
victim becomes allocatable only once no live snapshot
predates that commit (`min_retained_commit`). A snapshot reading an old version
through an old pointer keeps working until then.

Three invariants, all MUST:

1. A record is live **only** if the key's current index entry is a `VLOG` pointer
   to this exact `(segment_id, offset)` with this record's `seq`.
2. A segment's extent is not freed until the commit after its moves is published
   and no live snapshot predates it.
3. The counters equal what a walk of the value log against the index computes.

Memory: `job.entries` holds keys and offsets for one segment, never values: at
most `vlog_segment_bytes / min record` entries, bounded by the profile, and the
buffer is reused across jobs (G3).

One job runs at a time. A crash mid-job leaves copied records nothing points at
(garbage, counted dead from birth) and the victim still live: correct, and
collected again later.

### 6.9 Removed

CFF 1.x locality debt.

### 6.10 What the bound costs — the model (non-normative)

Uniform overwrites of fixed-size values, value-log WA = (user + moved bytes) /
user bytes, at `space_budget` = 175 % of live, from `tools/gcsim.py` (the victim
rule above, 2×10^5 keys, 10× overwrites):

| stored / raw | uniform | 80/20 skew |
|---:|---:|---:|
| 1.0 (incompressible, or encrypted) | 1.38 | 1.35 |
| 0.6 (JSON-like docs, LZ4) | 1.06 | — |
| 0.4 | 1.01 | — |

Device WA against logical bytes is `ratio × vlog WA + index WA`. The index holds
key + 16-byte pointer per value (~40 B per 1009 B record at P2's shape), so with
~5 rewrites through the levels index WA ≈ 0.2. P2 at 1000 B:

- incompressible: 1.38 + 0.2 ≈ **1.6** ≤ G1's 2.3;
- 0.6 compressible: 0.6 × 1.06 + 0.2 ≈ **0.84** ≤ 1.5;
- load (no overwrites, no collection): ratio × 1.0 + 0.2 ≤ **1.2**.

Space is held at 1.75 × L by construction (§6.7); the same runs at 130 % budget
cost 2.35, at 150 % 1.70 and at 200 % 1.24. The default was 150 % until
12-24: P2 at 40 GB measured a total WA of 2.69 there, and at 4 GB 2.27 against
1.70 at 175 %.

## 7. There is no write-ahead log

The durability record for a value is its value-log record; for a key, its L0
segment entry. Both are written once, in their final location, and are queryable
as soon as the superblock names them.

RocksDB and Fjall write each record to a journal *and then again* on flush —
Fjall's own accounting is three writes per item. Recovery here is not log replay:
it is reading the superblock (`10-transactions.md` §4).

## 8. Cursors

A cursor is the only iteration mechanism, and every implementation MUST provide
one.

```
Cursor := {
    heap:      a merge heap over one iterator per candidate segment
    per-seg:   a path stack (page_id, cell_index) from that segment's root
    snapshot:  seq watermark
    dedup:     collapse versions of a user key, honouring range deletes and TTL
}
```

Required, all O(1) amortized except where noted:

| | |
|---|---|
| `seek_first` / `seek_last` | O(levels × height) |
| `seek`, `seek_ceiling`, `seek_floor` | O(levels × height) |
| `next` / `prev` | O(log levels) heap step + O(1) amortized inside a segment |
| `skip(n)` | O(levels × height) via `subtree_entries` |
| `key()` / `value()` | O(1); `value()` MUST be lazy, so a key-only scan never touches the value log |

Because the last level is disjoint and tiers are range-partitioned, a scan
merges at most `l0_trigger + overlap_bound × (level_count − 2) + 1` sources —
the same bound as §4.1, a small bounded heap rather than an unbounded N-way
merge.

**Reverse iteration is a first-class direction**, not `next` collected and
reversed.

### 8.1 Value readahead — a MUST

**A cursor that dereferences values MUST issue its value-log reads in
non-decreasing `(vlog_segment_id, offset)` order within a sliding window of at
least `readahead_window` entries (profile default: 256), and MUST coalesce reads
of records that fall in the same page.**

Sorting a window of pointers turns scattered reads into mostly-sequential ones,
and over a SURVIVOR-stream segment it turns them into strictly sequential
ones. Combined with collection's key-ordered survivor runs (§6.8), this is what
keeps a scan returning whole documents competitive with an engine that inlines
them.

It is a MUST because a conforming-but-slow implementation here is
indistinguishable from a broken one to the user.

A key-only scan — an index scan, a count, a covering query — dereferences
nothing and is unaffected.

### 8.2 Snapshot binding

Cursors are bound to a snapshot; the segments and value-log segments they hold
are protected from reclamation by `min_retained_commit`
(`01-container.md` §6). A cursor MUST be closed.

## 9. Time to live

Optional per entry, via `entry_flags.HAS_EXPIRY` and a `u64 expiry_ms`
(Unix milliseconds, UTC). A tree turns it on with `params.ttl_ms` in its catalog
descriptor, or a writer sets it per entry.

- **Read**: an entry whose `expiry_ms` is at or before the reader's wall clock is
  invisible — treated exactly as a `DELETE`. Expiry is evaluated at read time, so
  it is exact regardless of when compaction runs.
- **Reclaim**: compaction drops expired entries under the rule in §5, and
  `min_expiry` in the segment header lets a compaction picker prefer segments
  with expired data.
- **Indexes**: an expired document's index entries carry the same `expiry_ms`, so
  index scans agree with collection scans without a lookup.
- **Clocks**: expiry uses wall-clock time and is therefore subject to clock
  changes. An implementation MUST NOT use expiry to enforce anything security
  relevant, and MUST treat a backwards clock jump as resurrecting entries rather
  than as corruption.

TTL exists because caching is one of Nitrite's most common embedded uses, and
the alternative — an application-level sweeper — costs a full scan and a write
per expiry.

## 10. Batch writes

`put_all(entries)` MUST be a first-class operation. A batch is sorted once and
inserted in order, and it acquires one seq range rather than one seq per entry.
A sorted batch of at least `segment_target_bytes / 4` SHOULD be bulk-built into a segment at the
lowest level that accepts it, skipping L0 entirely. The threshold is derived
from `segment_target_bytes` — a superblock field — rather than being a constant
of its own, because what the rule is really asking is "is this batch a
worthwhile segment on its own?", which is exactly what that field already
answers. (An earlier draft named a `bulk_threshold` that no chapter defined.)

## 11. Invariants a verifier checks

1. Internal keys strictly increase within a page and across pages of a segment.
2. Every internal separator is ≥ every key in the subtree left of it and ≤ every
   key in the subtree it points at.
3. `subtree_entries` sums correctly; all leaves of a segment are at one depth.
4. `prefix` is a prefix of every key on its page.
5. A segment's `min_seq`/`max_seq`/`min_expiry` match its contents; `min_key`
   and `max_key` *bound* its contents (§2.1 permits shortening, so equality is
   not required); and its manifest entry — including `level` and `group` —
   matches its header.
6. Segments at the last level do not overlap; segments within one tiered
   level-group do not overlap.
7. Every key in a segment passes that segment's filter.
8. Every `VLOG` pointer resolves to a record whose stored key equals the entry's
   user key, whose CRC validates, and which lies entirely below its segment's
   durable `bytes` watermark in tree 7 (§6.2).
8b. Every value-log segment's head page holds only immutable identity, and every
   mutable field for it exists in tree 7. A head page and a tree-7 entry that
   disagree on `segment_id` or `stream` is corruption.
9. Every `VLOG` pointer's record carries the entry's `seq` (§6.8 invariant 1);
   no encrypted segment holds a record with `rflags.COMPRESSED`.
10. Every segment's `live_bytes`, `live_raw` and `live_records` in tree 7 equal
    the values a walk of the value log against the index computes (§6.7).
11. `used ≤ space_bound` (§6.7), unless no eligible victim exists or the last
    commit alone carried it over. The file does not say which, so a verifier
    reports an excess as a warning, never as corruption.
12. Reachable pages, value-log extents and free extents partition `page_count`
    with no overlaps and no leaks.
