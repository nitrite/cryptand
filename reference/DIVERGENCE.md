# DIVERGENCE — what R, J, D do today (PLAN N0.2; rewritten at N4, 2026-12-23)

Each row is one engine mechanism. "same" means the three run the same rule
from the spec section named; the code named is where to check it. The N0 table
(promotion, tiers, debt passes, three schedulers) is in git history.

| subsystem | rule | R / J / D | where (R; J; D) |
|---|---|---|---|
| scheduler | 10 §6.2: one loop inside a commit, paid by credit; no other maintenance runs | same | `maint.rs maintain_inner`; `Engine.maintain2`; `maint.dart _maintain` |
| flush (step D) | 10 §2, §6.1: whole memtable to one L0 segment once its cell bytes pass the profile's budget | same | `flush_untagged`; `flushShards`; `_flush2` |
| compaction pick | 04 §5.4: best score, deepest on a tie, up to `compaction_jobs` jobs on disjoint levels | same (D fixed at N4, F-282) | `pick_compaction_set`; `pickCompactionSet`; `_pickCompactionSet` |
| compaction step bound | 04 §5.2: `compaction_step_bytes` of entries read and written | same | `compaction_step`; `CompactionJob.step`; `_CJob.step` |
| value-log streams | 04 §6.1: WRITE and SURVIVOR, one open segment each; no promotion, no heat | same | `Stream`; `VlogSegment.STREAM_*`; `VlogStream` |
| extent sizing | 04 §6.2: `vlog_segment_bytes` in whole pages, or one larger record; tail trimmed at seal | same | `open_vlog_segment`; `Vlog.append`; `_segmentFor` |
| space trigger | 10 §6.1: `V + K > (pct - 10)% x max(L, floor)` | same | `space_trigger`; `spaceTrigger`; `_collectDue` |
| GC pick | 04 §6.8: greatest score, at least 1/8 dead, lowest id on a tie | same | `pick_victim`; `pickVictim`; `_pickVictim` |
| GC move order | 04 §6.8: scan the victim, sort survivors by key, recheck each at its move | same | `CollectionJob`; `CollectionJob`; `_GJob` |
| jobs at a time | 10 §6.2: one compaction set or one collection, never both | same | `running` in each |
| liveness counters | 04 §6.7: exact, changed when a write replaces an entry; no recount walk | same | `account_overwrite`; `accountOverwrite`; `_accountOverwrite` |
| value-log free | 04 §6.8: step D first, then free; retired while a snapshot reads it; carried by a synced superblock | same | `free_vlog`; `freeVlog`; `_freeVlog` |
| restore, repair | 13 §1, §3: running jobs dropped; a restore drops the memtable too | same (fixed at N4, F-280) | `abandon_running`; `abandonRunning`; `abandonRunning` |
| filter layout | 04 §2.4: decoded once per segment | same | `Segment` `filter_layout`; `layout`; `filterLayout` |
| page cache budget | 12 §1 `page_cache_bytes` | same | `evict_over_budget`; `Pager.pageCacheBytes`; `_evict` |
| default durability | 10 §7: `sync` | same | `Store`; `Options.durability`; `commit` |
| recovery | 01 §2.2, 10 §4: newest valid slot, else S; no log replay | same | `Engine::open`; `Engine.open`; `DatabaseFile.open` |

## Different on purpose, outside the format and the rules above

- Who calls commit: R the caller, or `Store`'s committer thread; J the
  `cryptand-committer` thread; D the caller's isolate. The loop runs inside
  that commit in all three.
- What a cache evicts: R and D whole segments, J pages.
- D keeps a decoded filter layout when it evicts the segment; R and J decode
  it again (F-245).

## Open

- R leaves quarantined segments out of a compaction pick; J and D have no such
  check (F-283, N5).
