part of 'engine.dart';

// CFF 2.0 maintenance: 10 §6 (credit, byte measures, maintain()), 04 §5.4
// (compaction pick and set), 04 §6.8 (collection job), 04 §6.7 (counters).
//
// Provisional where the spec is still open (shared notes, n3-*-spec-gaps.md):
// output split = (emitted pages + head) x page_size >= target (Rust A); target
// group = lowest unused (Rust B); vlog extent = ceil(vlog_segment_bytes /
// page_size) pages (Rust F); compaction step ends after the input record that
// leaves n >= budget with the builder's open leaf just started (Rust G).

/// One job of the running set (10 §6.2).
abstract class _Job {
  bool get done;

  /// Bytes read + written (10 §6.1 "Step bytes").
  int step(int budget);

  /// Levels this job claims (04 §5.4 parallel set); collection claims none.
  Set<int> get levels;
}

/// 10 §6.1 cell bytes of one leaf entry, as `_leafCellPayload` encodes it.
int _cellBytes(int kind, int valueLen, int? expiryMs, int op) {
  var n = 1 + (expiryMs != null ? 8 : 0);
  if (kind == ValueKind.empty || op == Op.delete) return n;
  if (ValueKind.isPointer(kind)) return n + kPointerBytes;
  return n + _uvarBytes(valueLen) + valueLen;
}

int _uvarBytes(int v) {
  var n = 1;
  for (var x = v >>> 7; x != 0; x >>>= 7) {
    n++;
  }
  return n;
}

int _entryBytes(Uint8List ik, int kind, int valueLen, int? expiryMs) =>
    ik.length + _cellBytes(kind, valueLen, expiryMs, ik[ik.length - 1]);

final class _CJob implements _Job {
  _CJob(this.e, this.inputs, this.target, this.group, this.ids)
      : levelled = target == e.lastLevel,
        sources = RunCursor.of(e, inputs),
        retained = e.minRetainedSeq,
        floor = e._ttlFloor();

  final Engine e;
  final List<SegmentRef> inputs;
  final int target;
  final int group;
  final List<int> ids;
  final bool levelled;
  final List<RunCursor> sources;
  final int retained;
  final int floor;
  int _nextId = 0;
  SegmentBuilder? out;
  final List<SegmentRef> outputs = [];
  final List<Uint8List> deadBlobs = [];
  Uint8List? lastUser;
  int newestSeq = 0;
  // F-259: seq of the next-newer version of this key in the job; a
  // RANGE_DELETE is not a version of a key (04 §5).
  int? prevSeq;
  int pinned = 0;

  /// Range deletes in the inputs that condition 3 may apply (seq <=
  /// min_retained_seq), 04 §5.
  late final _rds = RangeSweep([
    if (levelled)
      for (final r in inputs)
        if (r.hasRangeDeletes)
          for (final rd in e.segment(r).rangeDeletes)
            if (rd.seq <= retained) rd
  ]);

  @override
  bool done = false;

  @override
  Set<int> get levels => {for (final r in inputs) r.level, target};

  /// F-315: the extent [out] is written into as it fills. Its size is not
  /// known yet, so this is a reservation; [_rotate] gives back what is left.
  int _start = 0, _reserved = 0;

  SegmentBuilder _open() {
    if (out case final b?) return b;
    final b = e._builderId(level: target, group: group, id: _id());
    // Filter and inner pages come on top of the leaves. Full outputs of a level
    // come out the same size: one page more than that, and the gap a retired one
    // left does not fit (F-323).
    final cap = e._segTarget ~/ e.pageSize;
    final most = (e._segTarget + e._segTarget ~/ 8 + e.pageSize - 1) ~/ e.pageSize + 8;
    var full = 0;
    for (final r in e.refsAt(target).followedBy(outputs)) {
      if (r.pages > cap && r.pages < most) full = math.max(full, r.pages);
    }
    final done = outputs.fold(0, (a, r) => a + r.pages);
    final left = math.max(0, inputs.fold(0, (a, r) => a + r.pages) - done) + 8;
    _reserve(math.min(full == 0 ? most : full, left));
    b.streamTo(null, (i, page) {
      if (i >= _reserved) _grow(i);
      e.store.writeInExtent(_start + i, page);
    });
    return out = b;
  }

  void _reserve(int pages) {
    _start = e.store.allocExtent(pages);
    _reserved = pages;
    e.store.held[_start] = (-1, pages); // 01 §6
  }

  /// Many versions of one key can pass the split size by any amount: moves the
  /// output's first [pages] pages to twice the room.
  void _grow(int pages) {
    final from = _start, had = _reserved;
    _reserve(pages * 2);
    for (var i = 1; i < pages; i++) {
      e.store.writeInExtent(_start + i, e.store.read(from + i));
    }
    e.store
      ..held.remove(from)
      ..freeExtent(from, had);
  }

  int _id() {
    if (_nextId >= ids.length) {
      throw StateError('compaction job used its ${ids.length} reserved ids');
    }
    return ids[_nextId++];
  }

  void _rotate() {
    final b = out;
    if (b == null || b.entryCount == 0) return;
    final head = b.finish().single;
    final pages = PageHeader.read(head).extentPages;
    e.store.writeInExtent(_start, head); // last: it says what the others hold
    outputs.add(
        e._placed(head, _start, pages, e.store.writtenNonce, target, group));
    e.store
      ..held[_start] = (e.store.held[_start]!.$1, pages)
      ..freeTrimmed(_start + pages, _reserved - pages, _start);
    out = null;
  }

  @override
  int step(int budget) {
    final k = writeKind;
    writeKind = 'lsm-job';
    try {
      return _step(budget);
    } finally {
      writeKind = k;
    }
  }

  int _step(int budget) {
    var n = 0;
    while (true) {
      RunCursor? pick;
      for (final c in sources) {
        if (!c.isValid) continue;
        if (pick == null || compareKeys(c.key(), pick.key()) < 0) pick = c;
      }
      if (pick == null) {
        _rotate();
        done = true;
        return n;
      }
      final rec = pick.record();
      final ik = rec.internalKey;
      final user = Uint8List.sublistView(ik, 0, ik.length - 9);
      final newest = lastUser == null || compareKeys(lastUser!, user) != 0;
      final bytes =
          _entryBytes(ik, rec.valueKind, rec.value.length, rec.expiryMs);
      n += bytes; // read
      var write = true;
      if (newest) {
        prevSeq = null;
        lastUser = Uint8List.fromList(user);
        newestSeq = rec.seq;
        final b = out;
        if (b != null &&
            (b.leavesEmitted * e.pageSize >= e._segTarget ||
                b.treeSpanFull(ik))) {
          _rotate();
        }
      }
      // 04 §5 (6d30513), exact. Condition 3 = the job targets the last level.
      final isRd = rec.op == Op.rangeDelete;
      final expired = !isRd && Engine._isExpired(rec, floor);
      if (!isRd && prevSeq != null && prevSeq! <= retained) {
        write = false; // conditions 1 + 2, for any newer version
      } else if (levelled &&
          rec.seq <= retained &&
          (rec.op == Op.delete || isRd || expired)) {
        write = false; // tombstone / expiry rule
        if (expired && e._winnerAt(user, null, expiry: false)?.seq == rec.seq) {
          // 04 §6.7: an expired current entry is subtracted when dropped. A
          // version a newer write or a range delete already retired moved
          // the counters then (F-255: counted twice, a live segment freed).
          final share = _Maintain._keyShare(
              rec.op, rec.valueKind, rec.value.length, ik.length - 13);
          e.liveKeyBytes -= share;
          e.flushedKeyBytes -= share;
          if (rec.valueKind == ValueKind.vlog) {
            e.vlog.markDead(VlogPointer.decode(rec.value), ik.length - 13,
                flushed: true);
          }
        }
      } else if (levelled && !isRd && _rds.seqAt(user) > rec.seq) {
        // range delete with seq <= min_retained_seq; its write moved the
        // counters (_removeRangeS).
        write = false;
      }
      if (!write && rec.valueKind == ValueKind.blob) deadBlobs.add(rec.value);
      if (!isRd) prevSeq = rec.seq;
      if (write &&
          !newest &&
          rec.op != Op.rangeDelete &&
          newestSeq <= e.visibleSeq) {
        pinned += bytes; // 13 §6 pinned_by_snapshots: kept only for a snapshot
      }
      if (write) {
        _open().add(
            SegEntry(ik, rec.valueKind, rec.value, expiryMs: rec.expiryMs));
        n += bytes; // written
      }
      pick.next();
      if (n >= budget) return n; // 10 §6.1: the open leaf carries over
    }
  }

  void publish() {
    _rotate();
    for (final r in inputs) {
      e._retire(r);
    }
    for (final r in outputs) {
      e.manifest.add(r);
      e.store.held.remove(r.startPage); // 01 §6: out of tree 1 at publish
    }
    e._levelCache.remove(target);
    e._invalidateCandidateOrder();
    if (levelled) e.pinnedBySnapshots = pinned;
    for (final b in deadBlobs) {
      final r = ByteReader(b);
      final start = r.u64(), len = r.u32();
      e.store.freeExtent(start, e.blobPages(start, len));
    }
    // 04 §5.4 levels by size, at the publish of a job into the last level.
    final last = e.lastLevel;
    if (target == last && e.levels.levelCount < 16) {
      var cap = e.levels.l0Trigger * e._segTarget;
      for (var i = 0; i < last; i++) {
        cap *= e.levels.fanout;
      }
      if (e._bytesOf(e.refsAt(last)) > cap) {
        e.levels = LevelPolicy(
            l0Trigger: e.levels.l0Trigger,
            tierWidth: e.levels.tierWidth,
            overlapBound: e.levels.overlapBound,
            levelCount: e.levels.levelCount + 1,
            fanout: e.levels.fanout);
        e._levelCache.clear();
        e._invalidateCandidateOrder();
      }
    }
  }
}

/// 04 §6.8 collection job.
final class _GJob implements _Job {
  _GJob(this.e, this.victim) : cursor = VlogSegment.dataOffset;

  final Engine e;
  final VlogSegment victim;
  int cursor;
  bool moving = false;
  final List<(int, Uint8List, int, int, int)> entries =
      []; // tree, cke, seq, off, len
  int next = 0;
  @override
  bool done = false;

  @override
  Set<int> get levels => const {};

  @override
  int step(int budget) => moving ? _move(budget) : _scan(budget);

  int _scan(int budget) {
    var n = 0;
    final end = VlogSegment.dataOffset + victim.bytes;
    while (cursor < end && budget > 0) {
      final (ptr, r) = victim.recordAt(cursor, crypto: e.vlog.crypto);
      final cur =
          e._winnerAt(userKeyPrefix(r.treeId, r.key), null, expiry: false);
      if (cur != null && cur.valueKind == ValueKind.vlog && cur.seq == r.seq) {
        final p = VlogPointer.decode(cur.value);
        if (p.segmentId == victim.id && p.offset == cursor) {
          entries.add((r.treeId, r.key, r.seq, cursor, ptr.len));
        }
      }
      cursor += ptr.len;
      budget -= ptr.len;
      n += ptr.len;
    }
    if (cursor >= end) {
      entries.sort((a, b) {
        final t = a.$1.compareTo(b.$1);
        return t != 0 ? t : compareKeys(a.$2, b.$2);
      });
      moving = true;
      if (entries.isEmpty) done = true;
    }
    return n;
  }

  int _move(int budget) {
    var n = 0;
    while (next < entries.length && budget > 0) {
      final (treeId, cke, seq, off, len) = entries[next++];
      final s = victim.readStored(VlogPointer(victim.id, off, len, 0),
          crypto: e.vlog.crypto);
      final s2 = e._nextSeq++;
      final to = e.vlog.appendStored(
          treeId: treeId,
          ckeKey: cke,
          stored: s.stored,
          rflags: s.rflags,
          rawLen: s.rawLen,
          seq: s2);
      // vlog_move: conditional on the entry still being `expect`.
      final uk = userKeyPrefix(treeId, cke);
      final cur = e._winnerAt(uk, null, expiry: false);
      final p = cur != null && cur.valueKind == ValueKind.vlog
          ? VlogPointer.decode(cur.value)
          : null;
      if (p != null &&
          cur!.seq == seq &&
          p.segmentId == victim.id &&
          p.offset == off) {
        final ik = internalKey(treeId, cke, s2, Op.put);
        e._memPut(ik, ValueKind.vlog, to.encode(), cur.expiryMs);
        e.vlog.markDead(p, cke.length);
      } else {
        e.vlog.markDead(to, cke.length); // born dead
      }
      budget -= len;
      n += len;
    }
    e._maintCommit(); // ordinary commit: no credit, never forces step D
    if (next >= entries.length) done = true;
    return n;
  }
}

extension _Maintain on Engine {
  int get _segTarget => segmentTargetBytes ?? profile.segmentTargetBytes;

  int get _memBudget => profile.memtableBudgetBytes;

  int get _stepBytes => compactionStepBytes ?? profile.compactionStepBytes;

  /// 10 §6.1: V + K > (pct − 10)% × max(L, space_floor). V and K in pages
  /// (an open value-log segment at its whole extent); K counts published
  /// manifest segments only.
  bool get _collectDue {
    var v = 0, raw = 0;
    for (final x in vlog.segments.values) {
      v += x.pageCount * pageSize; // 99dec05: extents, open at capacity
      raw += x.liveRaw;
    }
    var k = 0;
    for (var lv = 0; lv <= lastLevel; lv++) {
      for (final r in refsAt(lv)) {
        k += r.pages * pageSize;
      }
    }
    final l = raw + liveKeyBytes;
    final floor = 4 * vlog.segmentBytes + 4 * _segTarget; // 04 §6.7
    return (v + k) * 100 > (spaceBudgetPct - 10) * (l > floor ? l : floor);
  }

  bool _overshoot() {
    if (refsAt(0).length > levels.l0Trigger) return true;
    for (var l = 1; l < lastLevel; l++) {
      if (groupsAt(l).length > levels.tierWidth) return true;
    }
    if (_memBytes > _memBudget) return true;
    return _collectDue;
  }

  int _ttlFloor() => _liveSnapshots.isEmpty      ? nowMs
      : _liveSnapshots
          .map((s) => s.takenAtMs == 0 ? nowMs : s.takenAtMs)
          .reduce((a, b) => a < b ? a : b);

  // --- 04 §5.4 -------------------------------------------------------------

  _CJob? _pickCompaction(Set<int> claimed) {
    final last = lastLevel;
    int? bestLevel;
    var bn = 0, bd = 1;
    for (var level = 0; level < last; level++) {
      if (claimed.contains(level)) continue;
      final refs = refsAt(level);
      int num, den;
      if (level == 0) {
        if (refs.length < levels.l0Trigger) continue;
        (num, den) = (refs.length, levels.l0Trigger);
      } else {
        if (groupsAt(level).length < levels.overlapBound) continue;
        (num, den) = (1, 1);
      }
      if (bestLevel == null ||
          num * bd > bn * den ||
          (num * bd == bn * den && level > bestLevel)) {
        (bestLevel, bn, bd) = (level, num, den);
      }
    }
    if (bestLevel == null) return null;
    final target = _targetOf(bestLevel);
    if (claimed.contains(target)) return null; // F-282: as R and J
    return _job(refsAt(bestLevel), target);
  }

  int _targetOf(int level) {
    if (level == 0) return lastLevel >= 1 ? 1 : 0;
    final here = _bytesOf(refsAt(level));
    final below = _bytesOf(refsAt(level + 1));
    if (groupsAt(level).length <= 1 || here * levels.fanout >= below) {
      return level + 1;
    }
    return level; // one run, in place (F-189)
  }

  _CJob _job(List<SegmentRef> refs, int target) {
    final inputs = [...refs];
    if (target == lastLevel) {
      final seen = {for (final r in inputs) r.segmentId};
      var lo = Engine._userLow(_minOf(inputs));
      var hi = _spanHigh(inputs);
      var grew = true;
      while (grew) {
        grew = false;
        for (final r in refsAt(lastLevel)) {
          if (seen.contains(r.segmentId)) continue;
          if (compareKeys(Engine._userLow(r.minKey), hi) <= 0 &&
              compareKeys(r.maxKey, lo) >= 0) {
            inputs.add(r);
            seen.add(r.segmentId);
            grew = true;
          }
        }
        if (grew) {
          lo = Engine._userLow(_minOf(inputs));
          hi = _spanHigh(inputs);
        }
      }
      SegmentRef? before, after;
      for (final r in refsAt(lastLevel)) {
        if (seen.contains(r.segmentId)) continue;
        if (compareKeys(r.maxKey, lo) < 0 &&
            (before == null || compareKeys(r.maxKey, before.maxKey) > 0)) {
          before = r;
        }
        if (compareKeys(Engine._userLow(r.minKey), hi) > 0 &&
            (after == null || compareKeys(r.minKey, after.minKey) < 0)) {
          after = r;
        }
      }
      for (final r in [before, after]) {
        if (r != null && r.pages * pageSize < _segTarget ~/ 4) inputs.add(r);
      }
    }
    // 04 §5.4 group: lowest group of the target with no run; if none, group 0
    // and every overlapping group-0 segment joins the inputs, until stable.
    var group = 0;
    if (target != lastLevel) {
      final used = groupsAt(target);
      group = -1;
      for (var g = 0; g < levels.overlapBound && group < 0; g++) {
        if (!used.contains(g)) group = g;
      }
      if (group < 0) {
        group = 0;
        final seen = {for (final r in inputs) r.segmentId};
        var grew = true;
        while (grew) {
          grew = false;
          final lo = Engine._userLow(_minOf(inputs)), hi = _spanHigh(inputs);
          for (final r in refsAt(target)) {
            if (r.group != 0 || seen.contains(r.segmentId)) continue;
            if (compareKeys(Engine._userLow(r.minKey), hi) <= 0 &&
                compareKeys(r.maxKey, lo) >= 0) {
              inputs.add(r);
              seen.add(r.segmentId);
              grew = true;
            }
          }
        }
        // Then the next group-0 segment on each side joins if it is <
        // target/4 and <= bytes(inputs), measured once, before either.
        final cap = _bytesOf(inputs);
        final lo = Engine._userLow(_minOf(inputs)), hi = _spanHigh(inputs);
        SegmentRef? before, after;
        for (final r in refsAt(target)) {
          if (r.group != 0 || seen.contains(r.segmentId)) continue;
          if (compareKeys(r.maxKey, lo) < 0 &&
              (before == null || compareKeys(r.maxKey, before.maxKey) > 0)) {
            before = r;
          }
          if (compareKeys(Engine._userLow(r.minKey), hi) > 0 &&
              (after == null || compareKeys(r.minKey, after.minKey) < 0)) {
            after = r;
          }
        }
        for (final r in [before, after]) {
          final b = r == null ? 0 : r.pages * pageSize;
          if (r != null && b < _segTarget ~/ 4 && b <= cap) inputs.add(r);
        }
      }
    }
    final count =
        (_bytesOf(inputs) + _segTarget - 1) ~/ _segTarget + inputs.length + 1;
    final ids = [for (var i = 0; i < count; i++) _nextSegmentId++];
    return _CJob(this, inputs, target, group, ids);
  }

  /// The inputs' greatest user key, widened by their range deletes' ends.
  Uint8List _spanHigh(List<SegmentRef> inputs) {
    var hi = _maxOf(inputs);
    for (final r in inputs) {
      if (!r.hasRangeDeletes) continue;
      for (final rd in segment(r).rangeDeletes) {
        final end = rd.end;
        if (compareKeys(end, hi) > 0) hi = end;
      }
    }
    return hi;
  }

  List<_Job> _pickCompactionSet() {
    final set = <_Job>[];
    final claimed = <int>{};
    while (set.length < compactionJobs) {
      final j = _pickCompaction(claimed);
      if (j == null) break;
      set.add(j);
      claimed.addAll(j.levels);
    }
    return set;
  }

  // --- 04 §6.8 victim -----------------------------------------------------

  /// [eligibleOnly]: the maintenance loop's victims are at least 1/8 dead
  /// (04 §6.8); `collect()` takes any with dead bytes ([deadOnly]).
  VlogSegment? _pickVictim(
      {bool deadOnly = false,
      bool eligibleOnly = false,
      Set<int> exclude = const {}}) {
    VlogSegment? best;
    BigInt? bestScore;
    final next = BigInt.from(_nextSeq);
    final ids = vlog.segments.keys.toList()..sort();
    for (final id in ids) {
      final s = vlog.segments[id]!;
      if (!s.sealed || s.bytes <= 0) continue;
      if (deadOnly && s.liveBytes >= s.bytes) continue;
      if (eligibleOnly && 8 * (s.bytes - s.liveBytes) < s.bytes) continue;
      if (exclude.contains(id)) continue;
      final age = next - BigInt.from(s.sealedSeq);
      final score = BigInt.from(s.bytes - s.liveBytes) *
          age *
          BigInt.from(1 << 16) ~/
          BigInt.from(s.bytes + s.liveBytes);
      if (bestScore == null || score > bestScore) {
        best = s;
        bestScore = score;
      }
    }
    return best;
  }

  void _freeVlog(VlogSegment s) {
    vlog.segments.remove(s.id);
    if (_liveSnapshots.isNotEmpty) vlog.retired[s.id] = (s, commitId + 1);
    store
      ..freeExtent(s.startPage, s.pageCount)
      ..syncNext = true; // 04 §6.8: the superblock carrying the free is synced
  }

  // --- 10 §6.2 ------------------------------------------------------------

  /// A commit made by maintenance itself: no credit, no nested maintain().
  void _maintCommit() {
    final was = _inMaint;
    _inMaint = true;
    try {
      _commitS(durability: _maintDurability);
    } finally {
      _inMaint = was;
    }
  }

  int _maintain() {
    sessionPublish(); // 01 §2.2: before the session's first write
    var spent = 0;
    while (_credit > 0 || (_overshoot() && spent < _stepBytes)) {
      // 10 §5 (83b9c5c): a publish in the loop writes no superblock of its
      // own; the next commit, checkpoint or close carries it. A free is
      // tagged with the last written commit id, so its extent stays out of
      // the allocator until that superblock is written.
      if (_memBytes > _memBudget) {
        _flush2();
        continue;
      }
      if (maintenanceStopped != null || quarantined.isNotEmpty) break;
      if (_running.isEmpty) {
        final List<_Job> set;
        try {
          set = _pickCompactionSet();
        } on CorruptionException catch (x) {
          _stopMaintenance(x);
          break;
        }
        if (set.isNotEmpty) {
          _running.addAll(set);
        } else if (_collectDue) {
          final v = _pickVictim(eligibleOnly: true);
          if (v == null) break; // nothing worth collecting: the bound yields
          if (v.liveBytes == 0) {
            _flushS(); // 04 §6.8: freeing an empty segment forces step D
            _freeVlog(v);
            vlogCollections++;
            continue;
          }
          _running.add(_GJob(this, v));
        } else {
          break;
        }
      }
      try {
        for (final j in _running) {
          final n = j.step(_stepBytes);
          if (j is _CJob && n > maxCompactionSpendBytes) {
            maxCompactionSpendBytes = n;
          }
          _credit -= n;
          spent += n;
        }
      } on CorruptionException catch (x) {
        _stopMaintenance(x);
        break;
      }
      while (_running.isNotEmpty && _running.first.done) {
        final j = _running.removeAt(0);
        if (j is _CJob) j.publish();
        if (j is _GJob) {
          _flushS(); // 04 §6.8: forced step D before the free
          _freeVlog(j.victim);
          vlogCollections++;
        }
      }
    }
    return spent;
  }

  void _stopMaintenance(CorruptionException x) {
    _abandonRunning();
    maintenanceStopped = x.message;
  }

  void _abandonRunning() {
    for (final j in _running) {
      if (j is! _CJob) continue;
      if (j.out != null) {
        store
          ..held.remove(j._start)
          ..freeExtent(j._start, j._reserved);
      }
      for (final r in j.outputs) {
        store
          ..held.remove(r.startPage)
          ..freeExtent(r.startPage, r.pages);
      }
    }
    _running.clear();
  }

  /// 01 §6 shrink steps 1-2 (1769917): run every running job to its end and
  /// publish it as the loop would.
  void _finishRunning() {
    while (_running.isNotEmpty) {
      final j = _running.removeAt(0);
      while (!j.done) {
        j.step(1 << 62);
      }
      if (j is _CJob) j.publish();
      if (j is _GJob) {
        _flushS(); // 04 §6.8: forced step D before the free
        _freeVlog(j.victim);
        vlogCollections++;
      }
    }
  }

  /// 01 §6 shrink step 3: a synced maintenance publish — no step D, no
  /// credit, no maintain().
  void _shrinkCommit() {
    final was = _inMaint;
    _inMaint = true;
    try {
      _commitS(durability: Durability.sync);
    } finally {
      _inMaint = was;
    }
  }

  /// 10 §6 / 04 §6.7: a writer at the hard space bound runs collection jobs
  /// first, each committed so the freed space can be allocated (10 §5 MUST
  /// 3), until it is under the bound or no eligible victim is left.
  void _waitForSpace() {
    if (maintenanceStopped != null) return;
    try {
      _waitForSpace2();
    } on CorruptionException catch (x) {
      _stopMaintenance(x); // F-283
    }
  }

  void _waitForSpace2() {
    final busy = {
      for (final j in _running)
        if (j is _GJob) j.victim.id
    };
    while (true) {
      final (used, bound, _, base) = spaceState;
      final over = used - base;
      if (over / vlog.segmentBytes > spacePeak) spacePeak = over / vlog.segmentBytes;
      if (used <= bound) return;
      var v = _pickVictim(eligibleOnly: true, exclude: busy);
      _GJob? j;
      if (v == null) {
        // The only eligible victims are being collected: finish that job.
        j = _running.whereType<_GJob>().firstOrNull;
        if (j == null) return; // no eligible victim: the bound yields
        _running.remove(j);
        v = j.victim;
        spaceWaitsOnRunningJob++;
      }
      spaceWaits++;
      if (j != null || v.liveBytes > 0) {
        j ??= _GJob(this, v);
        while (!j.done) {
          j.step(1 << 62);
        }
      }
      _flushS(); // 04 §6.8: forced step D in the commit that frees
      _freeVlog(v);
      vlogCollections++;
      _maintCommit();
    }
  }

  /// 10 §6.2 `collect()`: seal, then collection jobs one at a time, trigger
  /// ignored, unlimited credit, until no sealed segment has dead bytes.
  void _collectS() {
    sessionPublish();
    vlog.sealOpen();
    while (true) {
      final v = _pickVictim(deadOnly: true);
      if (v == null) return;
      if (v.liveBytes == 0) {
        _flushS(); // 04 §6.8: freeing an empty segment forces step D
        _freeVlog(v);
        vlogCollections++;
        _maintCommit();
        continue;
      }
      final j = _GJob(this, v);
      while (!j.done) {
        j.step(1 << 62);
      }
      _flushS(); // 04 §6.8: forced step D before the free
      _freeVlog(v);
      vlogCollections++;
      _maintCommit();
    }
  }

  /// 10 §6.2 `compact()`: seal, one job of every segment into the last
  /// level, then [_collectS].
  void _compactS() {
    sessionPublish();
    vlog.sealOpen();
    _flushS(); // 10 §6.2: forced step D before the merge (F-099)
    final all = [for (final r in manifest.all) r];
    if (all.isNotEmpty) {
      final j = _job(all, lastLevel);
      while (!j.done) {
        j.step(1 << 62);
      }
      j.publish();
      _maintCommit();
    }
    _collectS();
  }

  /// 10 §2 step D: the whole memtable into one L0 segment.
  void _flush2() {
    if (_memtable.isEmpty) return;
    final k = writeKind;
    writeKind = 'lsm-flush';
    try {
      _flush2b();
    } finally {
      writeKind = k;
    }
  }

  void _flush2b() {
    // Two passes over the same entries (F-307): see [SegmentBuilder.streamTo].
    final measured = _memtable.entries().iterator;
    final written = _memtable.entries().iterator;
    SegEntry entry(MemEntry p) =>
        SegEntry(p.internalKey, p.valueKind, p.value, expiryMs: p.expiryMs);
    var more = measured.moveNext();
    final built = <SegmentRef>[];
    final taken = <(int, int)>[];
    try {
      while (more) {
        final m = _builderId(level: 0, group: 0, id: 0)..measuring();
        do {
          m.add(entry(measured.current));
          more = measured.moveNext();
        } while (more && !m.treeSpanFull(measured.current.internalKey));
        final pages = m.measure();
        final b = _builder(level: 0);
        final start = store.allocExtent(pages);
        taken.add((start, pages));
        b.streamTo(m, (i, page) {
          if (i >= pages) {
            throw StateError('a streamed segment outgrew its $pages pages');
          }
          store.writeInExtent(start + i, page);
        });
        for (var n = m.entryCount; n > 0; n--) {
          written.moveNext();
          b.add(entry(written.current));
        }
        final head = b.finish().single;
        if (PageHeader.read(head).extentPages != pages) {
          throw StateError('a streamed segment is not its $pages pages');
        }
        store.writeInExtent(start, head);
        built.add(_placed(head, start, pages, store.writtenNonce, 0, 0));
      }
    } catch (_) {
      // F-321: a full disk, say. Nothing is named yet and the rows are still
      // in the memtable; only the extents have to go back.
      for (final (start, pages) in taken) {
        store.freeExtent(start, pages);
      }
      rethrow;
    }
    built.forEach(manifest.add);
    _levelCache.remove(0);
    _invalidateCandidateOrder();
    _memtable.clear();
    settleCounts();
    _memtableRangeDeletes.clear();
    _memBytes = 0;
  }

  /// Adds one memtable entry and its 10 §6.1 bytes.
  void _memPut(Uint8List ik, int kind, Uint8List value, int? expiryMs) {
    _memtable.put(MemEntry(ik, kind, value, expiryMs: expiryMs));
    _memBytes += _entryBytes(ik, kind, value.length, expiryMs);
  }

  /// The current entry of every key of [treeId] in `[start, end)` (CKE).
  Iterable<(Uint8List, SegRecord)> _liveIn(
      int treeId, Uint8List start, Uint8List end) sync* {
    final keys = [
      for (final r
          in scanTree(treeId, range: KeyRange(start, end), keysOnly: true))
        Uint8List.fromList(r.cke)
    ];
    for (final k in keys) {
      // The scan already left out the keys a range delete hides.
      final rec = _winnerAt(userKeyPrefix(treeId, k), null,
          expiry: false, ranges: false);
      if (rec != null) yield (k, rec);
    }
  }

  /// 04 §6.7 at write time: the key's current entry, if a VLOG pointer, dies.
  void _accountOverwrite(Uint8List userPrefix) {
    final ckeLen = userPrefix.length - 4; // 4-byte tree id, then the CKE key
    final cur = _winnerAt(userPrefix, null, expiry: false);
    if (cur == null) return;
    liveKeyBytes -= _keyShare(cur.op, cur.valueKind, cur.value.length, ckeLen);
    if (cur.valueKind == ValueKind.vlog) {
      vlog.markDead(VlogPointer.decode(cur.value), ckeLen);
    }
  }

  /// 04 §6.7 `live_key_bytes` share of one entry: CKE key + inline value;
  /// a VLOG (or blob) pointer adds no value bytes, a tombstone counts 0.
  static int _keyShare(int op, int kind, int valueLen, int ckeLen) {
    if (op == Op.delete || op == Op.rangeDelete) return 0;
    final inline =
        kind == ValueKind.vlog || kind == ValueKind.blob ? 0 : valueLen;
    return ckeLen + inline;
  }
}

/// 14 §8.3: the CFF 2.0 conversion phases `encrypt()` / `decrypt()` drive.
extension EngineConvert on Engine {
  /// (a) seal, (b) forced flush, (c) conditional moves of every current
  /// record in a segment [oldMode] picks, (d) one forced flush at the
  /// phase's publish, which frees the victims.
  void convertValueLog(bool Function(VlogSegment) oldMode) {
    vlog.sealOpen(); // (a)
    _flushS(); // (b): an empty memtable writes no segment
    _maintCommit();
    final ids = vlog.segments.keys.toList()..sort();
    final victims = [
      for (final id in ids)
        if (vlog.segments[id]!.bytes > 0 && oldMode(vlog.segments[id]!))
          vlog.segments[id]!
    ];
    if (victims.isEmpty) return;
    for (final v in victims) {
      final j = _GJob(this, v); // (c): move commits never force step D
      while (!j.done) {
        j.step(1 << 62);
      }
    }
    _flushS(); // (d)
    for (final v in victims) {
      _freeVlog(v); // a snapshot's pinned versions keep reading it (retired)
    }
    _maintCommit();
  }

  /// Tests: one compaction job of [refs] into [target], run to its end.
  void mergeSync(List<SegmentRef> refs, int target) {
    final j = _Maintain(this)._job(refs, target);
    while (!j.done) {
      j.step(1 << 62);
    }
    j.publish();
    _maintCommit();
  }

  /// (e) one compaction job of every segment to the last level, pages in the
  /// new mode; its publish commit rewrites every tree page in [trees]. No
  /// forced flush.
  void convertSegments(Iterable<CowTree> trees) {
    final all = [...manifest.all];
    if (all.isNotEmpty) {
      final j = _Maintain(this)._job(all, lastLevel);
      while (!j.done) {
        j.step(1 << 62);
      }
      j.publish();
    }
    for (final t in trees) {
      t.relocate();
    }
    _maintCommit();
  }

  /// Retired segments (pinned by a live snapshot) that [oldMode] picks.
  bool retiredIn(bool Function(VlogSegment) oldMode) =>
      vlog.retired.values.any((r) => oldMode(r.$1));
}
