# CFF-01 — Container

**Normative.** Assumes `00-conventions.md`.

---

## 1. File layout

```
page 0    superblock slot A          (page_size bytes, first 4096 significant)
page 1    superblock slot B
page 2+   pages and extents, in allocation order:
            · tree segments        (04 §2)   — immutable, bulk-written
            · value-log segments   (04 §6)   — append-only, then sealed
            · blob extents         (§5)
            · copy-on-write B+tree pages of the internal trees (04 §3.3)
            · overflow pages
            · vector flat regions
```

**A commit writes the slot that does not hold the last synced superblock**
(CFF 2.0). Call that superblock `S`: the newest one whose write was followed by a
durable flush, `durability_achieved` ≥ `sync`. Synced commits therefore alternate
slots; unsynced ones (`none`, `os`) overwrite the same slot until a synced commit
succeeds in it and becomes the new `S`. A crash during a superblock write, or a
power cut after any number of unsynced commits, leaves `S` intact. A new file's
first superblock MUST be synced. A failed flush does not make a new `S`.

Every write to the file is either an append into fresh space or an append into
the open tail of a value-log segment. **No page that a live superblock
references is ever overwritten.** That single rule is what makes recovery O(1)
and makes torn pages impossible.

## 2. Superblock

Exactly 4096 bytes, regardless of `page_size`, at offset `0` (slot A) and offset
`page_size` (slot B).

| off | size | field | notes |
|---|---|---|---|
| 0 | 8 | `magic` | `43 52 59 50 54 41 4E 44` — `"CRYPTAND"`, exactly 8 ASCII bytes, no padding |
| 8 | 2 | `version_major` | `2` (CFF 2.0; a 1.x reader refuses a 2.x file, and a 2.x writer does not open a 1.x file for writing) |
| 10 | 2 | `version_minor` | |
| 12 | 2 | `write_version_minor` | minimum minor version required to modify |
| 14 | 2 | `page_size_log2` | 12…16 |
| 16 | 8 | `commit_id` | monotonic, `≥ 1` |
| 24 | 8 | `features_required` | bitmap; unknown bit ⇒ refuse to open |
| 32 | 8 | `features_optional` | bitmap; unknown bit ⇒ ignore, preserve |
| 40 | 8 | `page_count` | pages in use; the file MAY be longer |
| 48 | 8 | `visible_seq` | every record with `seq ≤ visible_seq` is committed |
| 56 | 8 | `next_seq` | next sequence number to allocate |
| 64 | 8 | `catalog_root` | tree 0 |
| 72 | 8 | `freelist_root` | tree 1 |
| 80 | 8 | `attributes_root` | tree 2 |
| 88 | 8 | `manifest_root` | tree 6 — the segment manifest (`04` §3.2) |
| 96 | 8 | `vlog_stats_root` | tree 7 — value-log liveness (`04` §6.7) |
| 104 | 8 | `min_retained_commit` | pages freed at or below this are allocatable |
| 112 | 8 | `min_retained_seq` | versions older than this may be collapsed |
| 120 | 8 | `next_tree_id` | |
| 128 | 8 | `next_segment_id` | tree segments |
| 136 | 8 | `next_vlog_segment_id` | value-log segments |
| 144 | 8 | `created_utc_ms` | |
| 152 | 8 | `modified_utc_ms` | |
| 160 | 16 | `database_uuid` | RFC 4122 v4, stable for the life of the file |
| 176 | 1 | `durability_achieved` | 0 none, 1 os, 2 sync, 3 full |
| 177 | 1 | `page_codec` | 0 none, 1 LZ4, 2 Zstd |
| 178 | 1 | `cipher` | 0 none, 1 XChaCha20-Poly1305 |
| 179 | 1 | `level_count` | levels currently in use, 1…16 |
| 180 | 1 | `fanout` | tiering / levelling fanout |
| 181 | 1 | `l0_trigger` | L0 segments before compaction |
| 182 | 1 | `tier_width` | segments per tiered level |
| 183 | 1 | `memtable_shards` | 1…64 — advisory, a reader ignores it |
| 184 | 4 | `inline_max` | longest value stored inline, in bytes; longer values go to the value log (`04-segments.md` §6.5). Was `vlog_min` in 1.x |
| 188 | 4 | `blob_threshold` | value-log/blob cut-off in bytes |
| 192 | 4 | `vlog_segment_bytes` | target sealed size |
| 196 | 4 | `space_budget_pct` | whole-file bound: `used ≤ space_budget_pct/100 × max(L, space_floor) + 3 × vlog_segment_bytes`, a MUST (`04-segments.md` §6.7) |
| 200 | 8 | `live_key_bytes` | exact: live keys plus inline values (`04-segments.md` §6.7) |
| 208 | 8 | `live_value_bytes` | exact: Σ `live_raw` of tree 7, uncompressed |
| 216 | 1 | `profile` | 0 custom, 1 mobile, 2 tablet, 3 desktop, 4 server — **advisory** (`12-profiles.md` §3) |
| 217 | 1 | `overlap_bound` | max segments per tiered level covering one key (`04` §3.1) |
| 218 | 1 | `maint_pace` | maintenance credit per logical byte written (`10-transactions.md` §6.1). Was `locality_debt_pct` in 1.x |
| 219 | 1 | `filter_bits_upper` | filter bits/key at L0 and tiered levels |
| 220 | 1 | `filter_bits_last` | filter bits/key at the last level |
| 221 | 1 | `value_codec` | codec for value-log records: 0 none, 1 LZ4, 2 Zstd; MUST be 0 when `cipher ≠ 0` (`04-segments.md` §6.2) |
| 222 | 1 | `compaction_jobs` | most compaction jobs picked and run together, 1…16 (`04-segments.md` §5.1, §5.4) |
| 223 | 1 | reserved | |
| 224 | 4 | `readahead_window` | minimum cursor value-readahead window (`04` §8.1) |
| 228 | 4 | `segment_target_bytes` | target size of a compaction output segment |
| 232 | 8 | `checkpoint_root` | tree 8 — named checkpoints (`13-operations.md` §1) |
| 240 | 8 | `changefeed_root` | tree 9 — change feed, 0 if unused (`13-operations.md` §7) |
| 248 | 8 | reserved | |
| 256 | 32 | `writer_id` | UTF-8, zero-padded, e.g. `"nitrite-rust/0.5.0"` |
| 288 | 8 | `next_nonce` | monotonic AEAD nonce counter; never reused (`14-security.md` §4.1) |
| 296 | 32 | `sb_mac` | keyed MAC over this superblock; zero when `cipher = 0` (`14-security.md` §6.2) |
| 328 | 56 | `root_nonces` | 7 × u64: the page-header `nonce` of `catalog_root`, `freelist_root`, `attributes_root`, `manifest_root`, `vlog_stats_root`, `checkpoint_root`, `changefeed_root`, in that order; 0 for an absent root and when `cipher = 0` (`14-security.md` §5.5) |
| 384 | 3128 | reserved | |
| 3512 | 576 | `keyslots` | 4 × 144 bytes; the wrapped master key (`14-security.md` §3.3) |
| 4088 | 4 | reserved | |
| 4092 | 4 | `checksum` | CRC-32C over bytes `0…4091` |

`next_nonce`, `sb_mac` and `keyslots` are meaningful only when `cipher ≠ 0` and
are written as zero otherwise. They replace the single `kdf_params` field an
earlier draft placed at offset 4024: one KDF slot cannot express a password
change without re-encrypting the file, and it left the superblock — including
`cipher` itself — unauthenticated. `14-security.md` §3.1 and §6.1 are the
arguments.

There is **no run list in the superblock**. Segments live in the manifest tree
(`04` §3.2), which is rooted at `manifest_root`, so the number of segments is
unbounded by the superblock's size and a compaction publishes by writing one
small copy-on-write path plus one superblock.

**Every tuning constant is stored as its own field, never derived from
`profile`.** A reader uses the values; the profile name is metadata for tooling
and for a writer picking defaults (`12-profiles.md` §3). This is what makes a
phone-written and a server-written database the same format.

### 2.1 Open procedure

1. Read 4096 bytes at offset 0 and at offset `page_size`. If slot A is
   invalid, `page_size` is unknown: look for slot B at each legal page size
   (4096·2^k, k = 0…4) and accept a candidate only where its own
   `page_size_log2` names the offset it was found at.
2. For each: verify `magic`, `checksum`, `version_major == 2`.
3. Choose the valid slot with the greater `commit_id`. If neither is valid, the
   file is not a Cryptand database, or is corrupt beyond container-level repair.
   If its `durability_achieved` is below `sync`, it MUST pass the check of
   §2.2 after step 5, else the other slot is used.
4. If `cipher ≠ 0`: unwrap the master key from a keyslot and **verify `sb_mac`
   before reading any other field** (`14-security.md` §6.2). A mismatch is
   tampering, reported distinctly from corruption; nothing further is read.
5. If `features_required` holds any unknown bit, refuse to open and name it.
6. If `write_version_minor` exceeds the implementation's minor version, open
   read-only.
7. Ignore everything at or beyond `page_count` — debris from an interrupted
   commit.
8. A writer durably publishes a superblock with `next_nonce` advanced by 2²⁰
   **before allocating any nonce** (`14-security.md` §4.1), and seals every
   unsealed value-log segment (`14-security.md` §4.3).

No log replay. Open is O(1) in database size.

### 2.2 Checking an unsynced superblock

After a power cut or an OS crash the newest superblock `U` can be valid while
pages it names never reached the device. When `U` is unsynced, `S` is the other
slot, and a writer or reader MUST check what was written between them before
using `U`. A location is **new** when it is free in `S`'s tree 1, lies at or
past `S.page_count`, or lies past the `bytes` watermark of a value-log segment
that is unsealed in `S`. Nothing else can have been written since `S` (§6).

1. Walk every tree and the manifest from `U`'s roots. A referenced page or
   extent that is not new is unchanged since `S` and is not descended into.
2. Every new page that has a page header (§3), a value-log segment's head
   included, MUST lie inside the file, pass its `checksum` (and tag), and
   carry `S.commit_id < commit_id ≤ U.commit_id`; a value-log head's
   `crc_seed` MUST lie in the same range. The id is what exposes an old
   page still in a reused place, whose checksum is good. This covers every
   page of a new tree segment, and overflow chains.
3. Every new blob MUST match its pointer's `crc32c`. Vector regions need no
   check beyond their head page: a commit that writes one is synced
   (`09-vector.md` §6).
4. Every value-log segment's new bytes, up to its watermark in `U`, MUST parse
   as records with valid `crc32c`, and every `VLOG` pointer in a new page that
   points into new bytes MUST resolve to a record with its key and `seq`. The
   segment's `crc_seed` (`04-segments.md` §6.2) makes a leftover record fail.

If all hold, `U` is used and nothing is lost: this is the process-crash case. If
any fails, `S` is used, and everything past it is debris; it needs no check. If
`S` is not a valid synced superblock, a failing `U` is reported as corruption.
**The session publish.** Before a writer session writes anything else to the
file, in every durability mode, it MUST publish a synced superblock whose
`commit_id` is the greatest id of either valid slot plus 2³². A crash can leave
pages and value-log segments of commits no superblock records; without the jump
a later commit could reuse their ids, and rules 2 and 4 would accept them. The
same publish raises `next_nonce` on an encrypted file (`14-security.md` §4.1) and
MAY carry the sealing of step 8 above. It carries no batch, forces no step D,
adds no credit and does not run `maintain()`. A session that writes nothing does
not need it.

A reader that joins a live writer (`13-operations.md` §8) skips the check: no
crash lies between that writer and its superblock. A writer is live while it
holds the writer lock. Such a reader may read a slot while it is being
overwritten: a slot that fails its checksum is read again, and if it still fails
the other slot is used, without reporting corruption. The work is bounded by `sync_window` (`10-transactions.md` §7), not by the
database. A clean close is synced, so it is never needed after one.

## 3. Page header

Every page except the two superblocks begins with a 40-byte header — with one
exception, stated here because three chapters depend on it:

**A multi-page extent carries a page header only on its head page.** The interior
pages of a value-log segment (`04-segments.md` §6.2), a blob (§5) and a vector
region (`09-vector.md` §2) hold raw payload with no header and no per-page
checksum, because their payload is a byte stream that crosses page boundaries.
Integrity for those bytes comes from the extent's own mechanism: a per-record
`crc32c` for value-log records, the `crc32c` in the 16-byte blob pointer for a
blob, and — for a vector region — nothing, deliberately, because a region is
rebuildable from the documents (`09-vector.md` §7) and a per-vector checksum
would cost more than it protects. A verifier MUST use the extent's mechanism for
these pages and MUST NOT report a missing page header on them as corruption.

The header is **40 bytes**:

| off | size | field | notes |
|---|---|---|---|
| 0 | 4 | `checksum` | CRC-32C over bytes `4…page_size-1`, **as stored** |
| 4 | 1 | `page_type` | §4 |
| 5 | 1 | `flags` | bit0 `COMPRESSED`, bit1 `ENCRYPTED`, bit2 `HAS_OVERFLOW`, bit3 `EXTENT_HEAD` |
| 6 | 2 | `codec_or_reserved` | codec id when `COMPRESSED` |
| 8 | 4 | `tree_id` | owning tree; `0xFFFFFFFF` for segment, value-log, blob and vector-region pages. `0xFFFFFFFF` is therefore never a valid `tree_id` (`00-conventions.md` §7) |
| 12 | 4 | `extent_pages` | 1 for an ordinary page; > 1 for a multi-page extent head |
| 16 | 8 | `commit_id` | commit that wrote this page — drives reclamation |
| 24 | 4 | `payload_len` | uncompressed, unencrypted payload length |
| 28 | 4 | `stored_len` | payload bytes **as stored**, after compression and after encryption; 0 means "same as `payload_len`" (`14-security.md` §5.2) |
| 32 | 8 | `nonce` | the allocated `next_nonce` value when `flags.ENCRYPTED`; 0 otherwise (`14-security.md` §4.2) |

`checksum` verifies before decompression and before decryption, so a corrupt
page is never fed to a codec or a cipher.

**Why both lengths.** An earlier draft left offset 28 reserved and defined
`payload_len` alone, while `14-security.md` §5.2 said the AEAD tag "is inside
`payload_len`". The two cannot both hold, and neither is implementable alone: a
decryptor needs the *exact* stored length, because Poly1305 covers exactly the
ciphertext and one byte either way fails the tag; a decompressor needs the
*plaintext* length, because that is the output size it decodes into. Compressed
*and* encrypted needs both at once. Both reference implementations hit it the
moment either wrote an encrypted page. The field was reserved and is 4 bytes, so
nothing moves: every page that is neither compressed nor encrypted writes 0 here
and is byte-identical to what the draft described.

**Why 40 and not 32.** An earlier draft declared a 32-byte header over a field
table whose widths sum to 36, with `commit_id` (8 bytes at offset 12) running
into `extent_pages` at 16 — an overlap no reader could have implemented, and one
that survived three review passes because nobody added the column up. Adding the
`nonce` needed 8 more. Every field above is naturally aligned within the header,
which is a property worth having even though `00-conventions.md` §5 forbids
*assuming* alignment, and 40 bytes costs 0.2 % of a 4 KiB page.

## 4. Page types

| id | type | defined in |
|---|---|---|
| 0 | `FREE` | §6 |
| 1 | `BTREE_INTERNAL` | `04-segments.md` §2.2 |
| 2 | `BTREE_LEAF` | `04-segments.md` §2.2 |
| 3 | `OVERFLOW` | §5 |
| 4 | `BLOB` | §5 |
| 5 | `SEGMENT_HEADER` | `04-segments.md` §2.1 |
| 6 | `SEGMENT_FILTER` | `04-segments.md` §2.4 |
| 7 | `VLOG_SEGMENT` | `04-segments.md` §6.2 |
| 8 | `RTREE_INTERNAL` | `08-spatial.md` |
| 9 | `RTREE_LEAF` | `08-spatial.md` |
| 10 | `VECTOR_REGION` | `09-vector.md` |
| 11 | `POSTINGS_BLOCK` | `07-fulltext.md` |
| 12–191 | reserved for future minor versions | |
| 192–255 | **implementation-private**; a reader MUST ignore these pages and MUST NOT reuse their space unless it also owns the feature bit that allocated them | |

## 5. Overflow and blobs

`04-segments.md` §6 covers the ordinary case: values longer than `inline_max`
go to the value log. Two other mechanisms exist.

**Overflow** — for an inline value that exceeds the inline limit
(`page_size / 4`) but that the writer chose not to separate. Because
`inline_max` MUST be ≤ `page_size / 4` (`00-conventions.md` §8), the ordinary
write path never produces an overflow chain: anything too large to inline is
longer than `inline_max` and goes to the value log or a blob. Overflow exists for the
one case that bypasses the value log — a tree with `params.inline_values = true`
(`04-segments.md` §6.5) holding a value larger than a quarter page.

The leaf cell stores the first fragment plus a `u64` overflow page id; each
overflow page is a full page with its own 40-byte header, and its payload is:

```
page header (32)
u64  next_page_id     (0 = last)
u32  fragment_len
bytes(fragment_len)
```

A chain is written in the same commit as the leaf that points at it, so every
overflow page MUST carry that leaf's `commit_id`, and a reader in an encrypted
file MUST report one that does not as tampering (`14-security.md` §5.5).

**Blob** — for a value at or above `blob_threshold` (256 KiB on `desktop`;
`12-profiles.md` §1 gives the value for each profile). `byte_len` below is the
**plaintext** length; an encrypted blob is chunked per page and is slightly
larger on disk (`14-security.md` §5.4). The leaf cell stores a 16-byte blob
pointer:

```
u64 start_page
u32 byte_len
u32 crc32c
```

The blob occupies a contiguous, page-aligned extent whose head page has
`page_type = BLOB`, `flags.EXTENT_HEAD` set, and `extent_pages` covering the
extent. Payload begins after the head page's 40-byte header.

A blob is its own extent, so a very large value is reclaimed on its own rather
than pinning a shared value-log segment, and it can be memory-mapped directly.
A blob is never rewritten by compaction (`04-segments.md` §6.8).

## 6. Space management

**Allocation unit is the extent** — one or more contiguous pages.

Tree 1 (the free tree) maps

```
key   = CKE(Array[ commit_id : u64, start_page : u64 ])
value = CVE( { "pages": u32 } )
```

Keying by `commit_id` first means a scan from the beginning yields the oldest,
most-reclaimable extents first.

**Reclamation rule.** An extent freed at `commit_id = N` may be reallocated once
`N ≤ min_retained_commit`, the greatest commit id such that no live reader holds
a snapshot at or below it.
**Nothing `S` references is reused** (CFF 2.0): an extent freed after `S` (§1) was published MUST NOT be reallocated until a
later synced superblock is written, whatever `min_retained_commit` says. That
includes an extent also allocated after `S`, unless nothing was written to it:
§2.2 relies on every place being written at most once between two synced
superblocks. When every commit is synced this adds nothing: `S` is the last
superblock. "Reclaimable" below includes this rule.

**An extent written across a synced superblock.** A superblock that is the first
to name an extent whose writing began before `S` was published, such as the
output of a job that spanned it, MUST itself be synced: the part written before
`S` carries ids §2.2 takes for leftovers. Value-log appends are exempt, since
the watermark in `S` separates old bytes from new.
One exception: pages freed by a value-log seal trim (`04-segments.md` §6.2)
are reclaimable in the commit that frees them, before that commit's
allocations, since no snapshot can read past a segment's `bytes`.
`N` is the `commit_id` of the last *published* superblock when the extent is
freed, not the id of the commit in progress (F-225). Either tag is safe; an
extent tagged one higher is only reclaimed one commit later.

Allocation order:

1. Best-fit from the free tree among extents with `commit_id ≤ min_retained_commit`:
   the smallest extent with `pages ≥` the request; ties → the first in tree-1
   key order (lowest `commit_id`, then lowest `start_page`). The remainder of a
   split extent stays free under its original `commit_id`, starting after the
   allocated pages. This order is normative in CFF 2.0: `used`, and so the
   collection trigger, depends on it (`10-transactions.md` §6.2).
2. Failing that, extend the file at `page_count`.

An implementation MAY grow the file in chunks larger than the request
(the pages past `page_count` are not allocated and not counted in `used`)
(`fallocate`, `SetFileValidData`); `page_count`, not the file length, defines
what is in use. Preallocating in large chunks is strongly recommended: it keeps
segment extents physically contiguous, which is what lets a segment be written
with one sequential I/O.

**Unpublished job outputs (CFF 2.0).** A maintenance job that has written an
output segment to an allocated extent before its publish (`10-transactions.md`
§6.2) MUST NOT leave that extent neither reachable nor free in a persisted
superblock. The first commit after the extent is placed inserts it into tree 1
as free, tagged as any freed extent is (above); the writer keeps it out of its
own allocator for as long as the job holds it. The job's publish removes the
entry from tree 1 in the same commit that names the segment in the manifest; a
job abandoned at close removes nothing. After a crash the extent is ordinary
free space. The tree-1 edits follow from the loop's schedule, so they are the
same in every implementation.

**Shrinking.** `shrink()` relocates live extents downward and truncates. It is
a sequence of commits and is interruptible (CFF 2.0):

1. finish the running maintenance jobs, then seal every open value-log segment;
2. one ordinary `sync` commit, even when nothing will move: it forces step D and
   runs `maintain()` after it, as any user commit does. If that leaves jobs
   running, they are finished before step 3;
3. move extents, then cut the tail. Every commit here is synced but is a
   maintenance publish: no step D, no credit, no `maintain()`. How many there
   are depends on where extents lie, which is not normative, so nothing in the
   LSM or the value log may depend on it.

**Tail truncation (CFF 2.0).** After a commit, while the extent ending at
`page_count` is free and reclaimable, a writer MUST lower `page_count` past it
and SHOULD truncate the file to match, so the space bound of
`04-segments.md` §6.7 is seen by the filesystem and not only by the free tree.
The file MUST NOT be made shorter than the `page_count` of either slot's
superblock, and only after a synced superblock: the older slot's free tree still
names the extents past the cut, and it is what a torn newest slot falls back to.

There is deliberately no chunk garbage collector. Freeing space never requires
rewriting live pages.

## 7. Compression

Per page and per value-log record, never per file.

- `page_codec` is the **default** for newly written pages; a page's actual state
  is in its own `flags.COMPRESSED` and `codec_or_reserved`, so a file may hold a
  mixture and a codec may change without a rewrite.
- Codec ids: `0` none, `1` **LZ4 block format** (raw block, no frame header;
  `payload_len` gives the decompressed size), `2` **Zstd** (raw block).
- LZ4 is the only codec a Level-0 implementation MUST support **as a reader**.
  Zstd is feature bit `ZSTD`; a writer setting `page_codec = 2` MUST set it in
  `features_required`.
- **`page_codec` SHOULD be 0, and every profile now defaults it to 0.** An
  earlier version of this section made LZ4 the default and
  `12-profiles.md` §1 named it in every profile row. That was wrong, and it was
  wrong for a reason that is a property of this container rather than of the
  codec: **a page is a fixed-size slot addressed by page id**, so a compressed
  page occupies the same slot and is written with the same `page_size`-byte
  write. Compressing it cannot save space or I/O.

  Measured, 20 000 documents of `design/performance-model.md` §1's shape, on
  `desktop`, with `page_codec` at `0` and at `1`:

  | | bytes to device | pages allocated | file bytes |
  |---|---|---|---|
  | `page_codec = 0` | 5 345 280 | 650 | 5 767 168 |
  | `page_codec = 1` | 5 345 280 | 650 | 5 767 168 |

  Identical in all three columns. Page compression in this container costs CPU
  on every page write and every page read, leaks compressibility through the
  cleartext `payload_len` (the CRIME/BREACH shape §7's security note already
  describes), and buys nothing.

  The obvious repair — let the page builder pack cells until the *compressed*
  payload reaches the cap — does not work either: a B+tree node must
  materialize into a `page_size` buffer to be navigated, so a payload that
  decompresses past `page_size − 40` cannot be read back at all.

  **A reader MUST still decode a compressed page**, because another SDK, a
  future minor version, or a container with variable-size pages may write one,
  and because refusing it turns a readable file into an unreadable one. That
  read path is not optional and is where the real defect was: one reference
  implementation ignored `flags.COMPRESSED` entirely and mis-decoded a
  conforming file.

  **Where the codec does pay is the value log**, and that is the next bullet.
- A page is stored compressed only if compression saves ≥ 12.5 % **of the
  payload it compresses** — `compressed + raw / 8 ≤ raw`. Measured against the
  payload rather than the page, because the 40-byte header is never compressed
  and including it would make the threshold depend on `page_size`.
- **The LZ4 encoder is normative for value-log records (CFF 2.0).** Record
  lengths decide value-log offsets and byte counts, which the collection
  schedule and the trace vectors read (`10-transactions.md` §6), so a CFF 2.0
  writer MUST compress a value-log record with exactly this encoder, and a
  reader MUST still decode any conforming block. For pages (default
  `page_codec = 0`) only the decoder is normative, as before:

  ```
  lz4_encode(src):                                -- n = len(src)
    out = [] ; anchor = 0 ; i = 0
    table = u32[4096] all 0xFFFF_FFFF             -- one position per slot
    limit = n − 12                                -- last match starts before it
    while i < limit:
      h = (u32le(src[i..i+4]) × 2654435761 mod 2^32) >> 20
      c = table[h] ; table[h] = i
      if c ≠ none and i − c ≤ 65535 and src[c..c+4] == src[i..i+4]:
        m = 4                                     -- extend forward only,
        while i + m < n − 5 and src[c+m] == src[i+m]: m += 1   -- last 5 literal
        emit sequence(literals = src[anchor..i], offset = i − c, match = m)
        i += m ; anchor = i                       -- positions inside the match
      else:                                       --  are not inserted
        i += 1
    emit last literals src[anchor..n]
  ```

  Greedy, one candidate per slot, step 1, no backward extension, no lazy match;
  `emit` uses the standard LZ4 token / length-extension byte encoding with the
  shortest form. A record is stored compressed iff
  `len(uvar raw_len) + len(block) < raw_len` (`04-segments.md` §6.2). The
  vectors in `conformance/vectors/codec/lz4.json` gain the expected encoder
  output for each input. This is the same
  freedom `08-spatial.md` §2.3 gives the R-tree split algorithm, and for the
  same reason — the format constrains the bytes a reader must understand, not
  the search a writer performs (`00-conventions.md` §1.1).
- A writer SHOULD honour LZ4's **end-of-block restrictions** — the last five
  bytes of a block are literals, and the last match starts at least twelve
  bytes before the end. A block that violates them is legal and every
  bounds-checking decoder reads it, but the widely deployed *fast* decoders
  take a shortcut that does not, and the whole point of writing an LZ4 block is
  that somebody else's decoder reads it. The cost is a handful of literal bytes
  on the tail of a page.
- A decoder MUST refuse a block that decodes to anything other than exactly
  `payload_len` bytes, and MUST bounds-check every literal length, match length
  and match offset **before** using it. A short decode is not a truncated page,
  it is a page whose tail the caller reads as zeros; and a decompressor is the
  classic place to write past the end of a buffer on a length an attacker
  chose (`14-security.md` §9). One reference implementation's LZ4 library took
  the declared size as a capacity *hint* and returned a short buffer with no
  error, which is exactly this failure.
- **A page belonging to a multi-page extent is never independently
  compressed.** An extent is a contiguous byte range — §3 gives its interior
  pages no header at all — and a reader may hold the whole extent and parse
  pages at fixed offsets rather than fetching them one at a time. Compressing a
  page inside one moves every byte after its header without telling that
  reader. The same applies to a value-log segment's head page, whose records
  are appended into its own tail (`04-segments.md` §6.2), so its bytes are not
  a payload that can be rewritten. Both are checkable from the header, and an
  implementation SHOULD check them there rather than relying on which function
  the caller reached: one reference implementation routed its extent writer
  through its page writer and compressed a segment head, which the other two
  then could not read.
- Order is **compress, then encrypt** on write, and **verify checksum, decrypt,
  then decompress** on read (`14-security.md` §5.2). A reader that cannot
  decrypt a page MUST NOT attempt to decompress it: §5.1 keeps headers in the
  clear precisely so a keyless reader can verify structure and checksums, and
  such a reader sees `flags.COMPRESSED` set over bytes it cannot decrypt.

**Compression before encryption leaks length.** `payload_len` is in the clear,
so how well a page compressed is observable. Where an attacker can influence
some of a page's content and watch the file, that is the CRIME/BREACH shape.
An implementation MUST offer `page_codec = 0` on an encrypted file and SHOULD
default to it for a tree the application marks sensitive
(`14-security.md` §7).
- **Value-log records are compressed individually** (CFF 2.0: on by default).
  A record's `rflags.COMPRESSED` bit says whether it is; the segment header's
  `codec` (`04-segments.md` §6.2, offset 38) says with what, taken from the
  superblock's `value_codec` when the segment opens. Compressing individually
  keeps a single-record read to one decompression, and since records are packed
  back to back with no interior page headers, a record that compresses to half
  its size makes the value log half as large. That is the lever behind the 1.75×
  file bound (`04-segments.md` §6.10).

  **An encrypted database never compresses** (human decision 12-08): its
  segments have `codec = 0` and no record sets `COMPRESSED`. It holds the same
  space bound uncompressed, at a higher collection cost.

An implementation SHOULD apply a heavier codec to segments at the last level
(cold, read-mostly, rarely rewritten) than to L0. The codec is per page, and
`12-profiles.md` makes this a profile default from `tablet` upward.

**Zstd dictionaries** (feature bit `ZDICT`) address the case this format sees
most: many small, structurally similar documents, where a per-page codec has too
little context to work with. A dictionary trained on a sample of a tree's values
is stored as a blob and named in the tree's catalog descriptor
(`params.zdict`); pages and value-log records compressed against it carry the
dictionary id in `codec_or_reserved`. A dictionary is immutable once written —
retraining produces a new one, and old data keeps referencing the old one until
it is rewritten. Typical gain on small JSON-shaped records is 2–3× beyond plain
Zstd, which on a phone is the difference between a 200 MB and an 80 MB
database.

## 8. Encryption

Optional, feature bit `CIPHER`, `cipher = 1` for **XChaCha20-Poly1305**.
**`14-security.md` is the specification**; this section states only the
container-level facts the rest of this chapter depends on.

- **Scope: page payloads, value-log records, and the payload of a blob or vector
  extent.** The 40-byte page header, a value-log segment's head page, and both
  superblocks are written in the clear, so structure, checksums, free-space
  accounting, verification and repair all work **without the key**. Sizes,
  page types and per-tree page counts are visible to an attacker; content is
  not. `14-security.md` §7 enumerates exactly what that leaks.
- Encryption is **per page**, flagged in `flags.ENCRYPTED` and not inferred from
  `cipher`, so a file may hold a mixture while a conversion is in progress
  (`14-security.md` §8.3) — the same per-cell discipline that lets `value_kind`
  and `page_codec` vary within one file.
- Order is **compress, then encrypt** on write; **verify checksum, decrypt, then
  decompress** on read (§7, §6 of `00-conventions.md`).
- The 16-byte Poly1305 tag is appended and is inside `payload_len`.
- The superblock is authenticated by `sb_mac`, because an attacker who can edit
  it can otherwise set `cipher = 0` or weaken the KDF cost
  (`14-security.md` §6).

An implementation that cannot perform XChaCha20-Poly1305, Argon2id, HKDF-SHA256
and HMAC-SHA256 MUST refuse to open an encrypted file rather than partially read
it.

## 9. Integrity checking

A conforming implementation MUST expose a verification pass that:

1. validates both superblocks;
2. walks the manifest and every segment, verifying page checksums, key order,
   separator invariants, `subtree_entries`, and each segment's declared key and
   seq ranges;
3. verifies that segments at a levelled level do not overlap **in user keys**
   — `u32be(tree_id) || CKE(key)`, not whole internal keys, which carry `seq`
   and would report two versions of one key as disjoint (`04-segments.md`
   §3.1.1);
4. verifies every value-log record's CRC and that every `VLOG` pointer resolves
   to a record whose stored key matches, and that no pointer resolves past the
   segment's durable `bytes` watermark in tree 7 (`04-segments.md` §6.2);
5. verifies value-log liveness statistics are conservative;
6. validates blob checksums;
7. reconciles reachable pages against the free tree and reports leaks (neither
   reachable nor free) and double-allocations;
8. when the file is encrypted **and a key is supplied**, verifies `sb_mac`, every
   page's AEAD tag, and that no `(key, nonce)` pair occurs twice anywhere in the
   file (`14-security.md` §4). Without a key, steps 1–7 still run: that is the
   point of leaving headers in the clear.

A leak is repairable. A double-allocation is corruption. **A failed AEAD tag or
`sb_mac` is neither** — it is tampering, and MUST be reported as its own class
(`14-security.md` §6.2), because "your disk has a bad sector" and "someone
edited your database" call for different responses.

Verification **reports**; `13-operations.md` §3 specifies repair, and §4
specifies **corruption containment** — a damaged page MUST NOT make the whole
database unreadable, and an implementation MUST keep serving every key outside
the affected range while naming that range precisely.

## 10. Concurrency and locking

**Cryptand is a multi-writer engine.** Concurrency inside one process is a
first-class requirement, and the format is built for it:

- **Segments are immutable.** A reader that has opened a segment never
  coordinates with anyone. There is no page latch, no reader-writer lock on
  data, and no lock protocol in the format.
- **Writers do not share an append stream.** Each memtable shard flushes its own
  L0 segment, and a writer may hold its own open value-log segment. Independent
  writers therefore write to independent extents and never contend on a file
  offset or a cache line. `10-transactions.md` §2 specifies the protocol.
- **The only serialization point is a `fetch_add` on `next_seq`**, plus a short
  critical section when the manifest edit is published.
- **Compaction runs concurrently with writes and with other compactions** on
  disjoint key ranges (`04-segments.md` §5.1).

Between processes:

- One writing **process** per database, enforced by an exclusive advisory lock on
  the database file held for its writing lifetime. The lock MUST cover exactly
  the one byte at offset 2⁶² (`fcntl` `F_WRLCK` on Unix, `LockFileEx` on
  Windows), whatever the file's length, so writers in any two implementations
  exclude each other and the lock never overlaps data a reader reads.
  Multi-threaded writing within that process is unrestricted.
- **Multi-process *reading* is supported** under feature bit `MULTIPROC_READ`:
  one writing process, any number of reading processes, coordinated only for
  extent retention through the lock sidecar (`13-operations.md` §8).
  Immutability makes this nearly free — every extent a reader holds is one
  nothing will modify.
- **Multi-process *writing* is feature bit `MULTIPROC` and is not part of
  version 1.0.** Without it, a second process opening for writing MUST fail with
  a clear "locked by another process" error and MUST NOT fall back to opening
  anyway.
- An implementation MUST NOT assume the lock survives a network filesystem.
  Opening a `.cryptand` file on NFS/SMB SHOULD warn.
