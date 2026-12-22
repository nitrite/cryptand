/// F-150: dead value-log space must come back (04 §6.8).
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

void main() {
  test('F-150: overwriting the same values does not grow the file', () async {
    // 150 x (open, overwrite 256 x 4 KiB, commit, close), as Rust's
    // space_test. Before the fix: 460 MB at 100 and superlinear (1 GB at
    // 300). Then flat near 80 MB with tiered levels keeping every version;
    // since §5 drops a superseded version at any level (F-150), ~26 MB.
    // 6d30513: collection starts at V + K > 140% of space_floor. With 4 MiB
    // value-log segments (explicit: desktop's default is 64 MiB) that is
    // 4x4 + 4x32 MiB = 144 MiB, about cycle 211, so the plateau is sampled at
    // 300 of 400. The 32 MiB segment target dominates the floor, so a smaller
    // value-log segment cannot shorten the run much.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f150-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(engine: Engine(valueCodec: 0, vlogSegmentBytes: 4 << 20)),
        path);
    var at100 = 0;
    for (var cycle = 0; cycle < 400; cycle++) {
      final e = (await DatabaseFile.open(path)).engine;
      for (var i = 0; i < 256; i++) {
        await e.put(16, CNitriteId(i),
            Uint8List(4096)..fillRange(0, 4096, cycle % 256));
      }
      await e.commit();
      await e.close();
      if (cycle == 300) {
        // 04 §6.7 measures used pages; free holes too small for a new
        // segment's capacity extent are not growth.
        final x = (await DatabaseFile.open(path)).engine;
        at100 = (x.store.pageCount - x.store.freedPages) * x.store.pageSize;
        await x.close();
      }
    }
    final e = (await DatabaseFile.open(path)).engine;
    final len = (e.store.pageCount - e.store.freedPages) * e.store.pageSize;
    for (var i = 0; i < 256; i++) {
      expect(e.get(16, CNitriteId(i)),
          Uint8List(4096)..fillRange(0, 4096, 399 % 256));
    }
    // 04 §6.7 space bound (a small database is held to the floor).
    final floor = 4 * e.vlog.segmentBytes + 4 * e.profile.segmentTargetBytes;
    expect((e.store.pageCount - e.store.freedPages) * e.store.pageSize,
        lessThanOrEqualTo(150 * floor ~/ 100));
    await e.close();
    expect(len, lessThanOrEqualTo(at100 + at100 ~/ 20),
        reason: 'still growing: $at100 at cycle 300');
  });

  test('F-151: a cold point read reads pages, not the segment', () async {
    // Before the fix a cache miss read, decrypted and decoded the whole
    // segment extent: hundreds of pages for one get.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f151-').path}/db.cryptand';
    await DatabaseFile.save(Database(engine: Engine(valueCodec: 0)), path);
    var e = (await DatabaseFile.open(path)).engine;
    Uint8List v(int i) => Uint8List(100)..fillRange(0, 100, i % 251);
    for (var i = 0; i < 20000; i++) {
      await e.put(16, CNitriteId(i), v(i));
    }
    await e.commit();
    await e.close();
    e = (await DatabaseFile.open(path)).engine;
    for (final i in [7, 12345, 19999]) {
      final p0 = e.store.pageReads;
      expect(e.get(16, CNitriteId(i)), v(i));
      final n = e.store.pageReads - p0;
      expect(n, lessThanOrEqualTo(32),
          reason: 'a cold get of $i read $n pages');
    }
    await e.close();
  });

  test('F-158: compaction keeps the page cache within its budget', () async {
    // Before the fix each compaction output was admitted whole: a 10^7 build
    // held a 100 MB output extent in a 64 MB cache.
    final e = Engine(valueCodec: 0, memtableEntries: 500, inlineMax: 1024)
      ..pageCacheBytes = 64 << 10;
    Uint8List v(int i) => Uint8List(100)..fillRange(0, 100, i % 251);
    for (var i = 0; i < 20000; i++) {
      await e.put(16, CNitriteId(i), v(i));
    }
    await e.compact();
    final resident = e.extents.values.fold(0, (n, s) => n + s.residentBytes);
    expect(resident, lessThanOrEqualTo(64 << 10));
  });

  test('F-152: a bulk load keeps L0 under its hard bound', () async {
    // 10 §6: flushes that outgrow one compaction step must not run L0 past
    // l0_trigger x 4; the step is raised while a bound is in overshoot.
    // Before the fix the 10^6 rung left 46 L0 segments.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f152-').path}/db.cryptand';
    await DatabaseFile.save(Database(engine: Engine(valueCodec: 0)), path);
    final e = (await DatabaseFile.open(path)).engine;
    final hard = e.levels.l0Trigger * 4;
    var worst = 0;
    for (var c = 0; c < 30; c++) {
      for (var i = 0; i < 20000; i++) {
        await e.put(16, CNitriteId(c * 20000 + i), Uint8List(100));
      }
      await e.commit();
      worst = worst > e.refsAt(0).length ? worst : e.refsAt(0).length;
      expect(e.backpressure.delayMs, lessThan(100),
          reason: '${e.backpressure.cause} at its hard bound, commit $c');
    }
    await e.close();
    expect(worst, lessThanOrEqualTo(hard));
  });

  for (final encrypted in [false, true]) {
    test(
        'F-154: shrink relocates live extents down and truncates the file'
        '${encrypted ? ' (encrypted)' : ''}', () async {
      // Before the fix Dart's shrink() truncated nothing: a settled 10^6 file
      // stayed 1487 MB with 800 MB of it free, its tail included.
      final path =
          '${Directory.systemTemp.createTempSync('cryptand-f154-').path}/db.cryptand';
      // Encrypted: a moved segment's manifest entry records its new head nonce.
      final key = List.filled(32, 7);
      Future<Engine> reopen() async => (await DatabaseFile.open(path,
              key: encrypted ? Uint8List.fromList(key) : null))
          .engine;
      if (encrypted) {
        await (await DatabaseFile.create(path,
                credential: Uint8List.fromList(key), kdf: Keyslot.kdfRaw))
            .engine
            .close();
      } else {
        await DatabaseFile.save(Database(engine: Engine(valueCodec: 0)), path);
      }
      var e = await reopen();
      // Small values in segments, 4 KiB ones in the value log.
      Uint8List v(int i, int round) =>
          Uint8List(i.isEven ? 100 : 4096)..fillRange(0, 8, (i + round) % 251);
      for (var round = 0; round < 4; round++) {
        for (var i = 0; i < 4000; i++) {
          await e.put(16, CNitriteId(i), v(i, round));
        }
        await e.commit();
      }
      await e.compact();
      await e.commit();
      final before = File(path).lengthSync();
      final cut = (await e.shrink()).bytesProcessed;
      final after = File(path).lengthSync();
      await e.close();
      expect(cut, greaterThan(0));
      e = await reopen();
      for (var i = 0; i < 4000; i++) {
        expect(e.get(16, CNitriteId(i)), v(i, 3));
      }
      expect(e.verifyStructure().isSound, isTrue);
      await e.close();
      // Encrypted (8 KiB pages here) keeps holes freed too late to reuse in
      // this shrink: 69 -> 51 MB, plaintext 48 -> 21 MB.
      expect(after, lessThan(encrypted ? before * 3 ~/ 4 : before ~/ 2),
          reason: '$before -> $after');
    });
  }

  test('F-258: a writer at the hard space bound collects before it commits',
      () async {
    // 10 §6 / 04 §6.7: maintenance is starved (no credit, 1-byte steps), so
    // only the writer's own wait can hold `used` to the bound.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f258-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(
            engine:
                Engine(valueCodec: 0, pageSize: 4096, vlogSegmentBytes: 4 << 20)
                  ..setProfile(Profile.mobile)),
        path);
    final e = (await DatabaseFile.open(path)).engine
      ..maintPace = 0
      ..compactionStepBytes = 1;
    final floor = 4 * e.vlog.segmentBytes + 4 * e.profile.segmentTargetBytes;
    var worst = 0.0;
    for (var round = 0; round < 40; round++) {
      for (var i = 0; i < 400; i++) {
        await e.put(
            16, CNitriteId(i), Uint8List(5000)..fillRange(0, 5000, round));
      }
      await e.commit();
      final used = (e.store.pageCount - e.store.freedPages) * e.store.pageSize;
      final r = used / floor;
      if (r > worst) worst = r;
    }
    expect(e.spaceWaits, greaterThan(0), reason: 'the bound was never reached');
    // One batch (2 MB) may sit over space_bound until the next commit's wait.
    // 04 §6.7 (ab1db49): space_bound = pct × floor + 3 segments.
    expect(worst,
        lessThanOrEqualTo(1.5 + (3 * e.vlog.segmentBytes + 2.1e6) / floor));
    for (var i = 0; i < 400; i += 37) {
      expect(e.get(16, CNitriteId(i)), Uint8List(5000)..fillRange(0, 5000, 39));
    }
    expect(e.verifyStructure().findings, isEmpty);
    await e.close();
  });

  test(
      '16841d6: pinned free space is not used; it is reusable once snapshots close',
      () async {
    // 10 §6 / 04 §6.7: maintenance is starved (no credit, 1-byte steps), so
    // only the writer's own wait can hold `used` to the bound.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f258-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(
            engine:
                Engine(valueCodec: 0, pageSize: 4096, vlogSegmentBytes: 4 << 20)
                  ..setProfile(Profile.mobile)),
        path);
    final e = (await DatabaseFile.open(path)).engine
      ..maintPace = 0
      ..compactionStepBytes = 1;
    final floor = 4 * e.vlog.segmentBytes + 4 * e.profile.segmentTargetBytes;
    var worst = 0.0;
    final snaps = <Snapshot>[];
    for (var round = 0; round < 40; round++) {
      for (var i = 0; i < 400; i++) {
        await e.put(
            16, CNitriteId(i), Uint8List(5000)..fillRange(0, 5000, round));
      }
      await e.commit();
      snaps.add(e.snapshot());
      final used = (e.store.pageCount - e.store.freedPages) * e.store.pageSize;
      final r = used / floor;
      if (r > worst) worst = r;
    }
    // 04 §6.7 (16841d6): extents a snapshot pins are free, so the file may
    // outgrow space_bound while the snapshots live.
    final usedBytes =
        (e.store.pageCount - e.store.freedPages) * e.store.pageSize;
    final pinned = e.store.pageCount * e.store.pageSize - usedBytes;
    printOnFailure(
        'pinned $pinned of file ${e.store.pageCount * e.store.pageSize}');
    expect(worst,
        lessThanOrEqualTo(1.5 + (3 * e.vlog.segmentBytes + 2.1e6) / floor));
    expect(e.store.pageCount * e.store.pageSize, greaterThan(2 * floor));
    for (var r = 0; r < 40; r += 13) {
      expect(e.get(16, CNitriteId(7), at: snaps[r]),
          Uint8List(5000)..fillRange(0, 5000, r));
    }
    snaps.forEach(e.release);
    await e.commit();
    final pages = e.store.pageCount;
    for (var round = 40; round < 60; round++) {
      for (var i = 0; i < 400; i++) {
        await e.put(
            16, CNitriteId(i), Uint8List(5000)..fillRange(0, 5000, round));
      }
      await e.commit();
    }
    expect(e.store.pageCount, lessThanOrEqualTo(pages),
        reason: 'freed space was not reused');
    for (var i = 0; i < 400; i += 37) {
      expect(e.get(16, CNitriteId(i)), Uint8List(5000)..fillRange(0, 5000, 59));
    }
    expect(e.verifyStructure().findings, isEmpty);
    await e.close();
  });

  test(
      'F-258: a writer finishes a running collection job holding the only victim',
      () async {
    // 04 §6.7: the only eligible victim is already being collected and LSM
    // garbage (maintenance starved) keeps used over space_bound.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f258b-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(
            engine: Engine(valueCodec: 0, pageSize: 4096)
              ..setProfile(Profile.mobile)),
        path);
    final e = (await DatabaseFile.open(path)).engine
      ..maintPace = 0
      ..compactionStepBytes = 1
      ..segmentTargetBytes = 64 << 10;
    e.vlog.segmentBytes = 128 << 10; // space_floor 768 KiB: a short test
    for (var i = 0; i < 100; i++) {
      await e.put(16, CNitriteId(i), Uint8List(5000)..fillRange(0, 5000, 1));
    }
    await e.commit();
    for (var i = 0; i < 20; i += 2) {
      await e.put(16, CNitriteId(i), Uint8List(5000)..fillRange(0, 5000, 2));
    }
    await e.commit();
    e.vlog.sealOpen();
    expect(e.startCollection(), isTrue);
    for (var r = 0; r < 400 && e.spaceWaits == 0; r++) {
      for (var i = 0; i < 500; i++) {
        await e.put(
            16, CNitriteId(100000 + i), Uint8List(40)..fillRange(0, 40, r));
      }
      await e.commit();
    }
    expect(e.spaceWaitsOnRunningJob, greaterThan(0));
    for (var i = 0; i < 100; i++) {
      expect(e.get(16, CNitriteId(i)),
          Uint8List(5000)..fillRange(0, 5000, i < 20 && i.isEven ? 2 : 1));
    }
    expect(e.verifyStructure().isSound, isTrue); // 11.11 may warn
    await e.close();
  });

  test('10 §5: a pending loop publish lost to a kill reopens pre-job',
      () async {
    // 83b9c5c: a publish inside maintain() writes no superblock; a kill
    // before the next commit loses the job and nothing else, and the extents
    // it freed are not reused before a superblock carries the free.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-pend-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(engine: Engine(valueCodec: 0, pageSize: 4096)), path);
    final s1 = (await DatabaseFile.open(path)).engine
      ..setProfile(Profile.mobile);
    for (var i = 0; i < 140000; i++) {
      await s1.put(16, CNitriteId(i), Uint8List(60)..fillRange(0, 60, 7));
      if (i % 35000 == 34999) await s1.flush(); // four L0 segments, no credit
    }
    await s1.close();
    final e = (await DatabaseFile.open(path)).engine
      ..setProfile(Profile.mobile);
    Set<int> ids(Engine x) => {
          for (var l = 0; l <= x.lastLevel; l++)
            for (final r in x.refsAt(l)) r.segmentId
        };
    final before = ids(e);
    e.maybeCompact();
    expect(e.maintIdle, isTrue);
    final after = ids(e);
    expect(after, isNot(before), reason: 'no job published');
    // Allocate after the publish, still without a commit: value-log extents.
    for (var i = 0; i < 300; i++) {
      await e.put(17, CNitriteId(i), Uint8List(8000)..fillRange(0, 8000, 9));
    }
    final copy = '$path.crash';
    File(path).copySync(copy); // a kill now
    final c = (await DatabaseFile.open(copy)).engine;
    expect(ids(c), before, reason: 'the crash kept the job');
    expect(c.verifyStructure().findings, isEmpty);
    for (var i = 0; i < 140000; i += 997) {
      expect(c.get(16, CNitriteId(i)), Uint8List(60)..fillRange(0, 60, 7));
    }
    await c.close();
    await e.commit(durability: Durability.full);
    await e.close();
    final back = (await DatabaseFile.open(path)).engine;
    // The job's outputs, the inputs gone, plus the close's flush of the puts.
    expect(ids(back).containsAll(after), isTrue);
    expect(ids(back).intersection(before), isEmpty);
    expect(back.verifyStructure().findings, isEmpty);
    expect(
        back.get(17, CNitriteId(299)), Uint8List(8000)..fillRange(0, 8000, 9));
    await back.close();
  });

  test('F-182: a commit inside a compaction job leaks no pages', () async {
    // 01 §6 (CFF 2.0): a placed but unpublished output is listed free in
    // tree 1 from the next commit, so no persisted superblock leaks it.
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f182-').path}/db.cryptand';
    // F-257: the file carries its schedule constants, so it is made mobile.
    await DatabaseFile.save(
        Database(
            engine: Engine(valueCodec: 0, pageSize: 4096)
              ..setProfile(Profile.mobile)),
        path);
    final s1 = (await DatabaseFile.open(path)).engine
      ..setProfile(Profile.mobile);
    for (var i = 0; i < 140000; i++) {
      await s1.put(16, CNitriteId(i), Uint8List(60)..fillRange(0, 60, 7));
      if (i % 35000 == 34999) await s1.flush(); // four L0 segments, no credit
    }
    await s1.close(); // flushes outside maintain(), no credit
    final e = (await DatabaseFile.open(path)).engine
      ..setProfile(Profile.mobile);
    var leaks = 0, held = 0;
    for (var n = 0; n < 1000 && !e.hasUnpublishedOutputs; n++) {
      e.maybeCompact(budgetBytes: 1); // one step at a time
    }
    expect(e.hasUnpublishedOutputs, isTrue, reason: 'no output placed mid-job');
    await e.commit(durability: Durability.full);
    held = e.store.held.length;
    // What a crash now would leave: open a copy of the file as it is.
    final copy = '$path.crash';
    File(path).copySync(copy);
    final c = (await DatabaseFile.open(copy)).engine;
    leaks += c.verifyStructure().of(FindingClass.leak).length;
    await c.close();
    await e.close();
    final back = (await DatabaseFile.open(path)).engine;
    leaks += back.verifyStructure().of(FindingClass.leak).length;
    await back.close();
    expect(leaks, 0, reason: 'pages neither reachable nor free');
    expect(held, greaterThan(0), reason: 'outputs listed free in tree 1');
  });

  test('F-225: a free is tagged with the published commit id (01 §6, as R/J)',
      () async {
    final e = Engine(valueCodec: 0);
    await e.put(16, CNitriteId(1), Uint8List(8));
    await e.commit();
    await e.commit();
    final published = e.commitId;
    final p = e.store.allocExtent(1);
    e.store.published(); // named by a durable superblock: not commit 0
    e.store.free(p);
    final tags = [
      for (final x in e.store.freeExtents)
        if (x.startPage == p) x.commitId
    ];
    expect(tags, [published]);
  });

  test(
      skip: 'CFF 1.x mechanism removed in 2.0 (04 §6.3, §6.9); deleted in N4',
      'F-236: one debt pass merges a bounded set of cold runs', () async {
    // Before the fix a debt pass reclustered the whole last level, rewriting
    // every cold value: here 32 generations of 1 MiB in one pass.
    final e = Engine(valueCodec: 0)..autoCollect = false;
    const gens = 32;
    for (var g = 0; g < gens; g++) {
      for (var i = 0; i < 256; i++) {
        await e.put(16, CNitriteId(i * gens + g),
            Uint8List(4096)..fillRange(0, 4096, g));
      }
      await e.compact();
    }
    final seg = e.vlog.segmentBytes;
    final before = e.vlog.segments.keys.toSet();
    final debt0 = e.vlog.localityDebt;
    e.collectWhileOverDebt(maxPasses: 1);
    final moved = e.vlog.segments.values
        .where((s) => !before.contains(s.id))
        .fold<int>(0, (a, s) => a + s.bytes);
    expect(debt0 * 100, greaterThan(e.localityDebtPct), reason: 'no debt');
    expect(moved, greaterThan(0), reason: 'nothing collected');
    expect(moved, lessThanOrEqualTo(2 * seg), reason: 'one pass moved $moved');
    for (var p = 0;
        p < 64 && e.vlog.localityDebt * 100 > e.localityDebtPct;
        p++) {
      e.collectWhileOverDebt(maxPasses: 1);
    }
    expect(e.vlog.localityDebt * 100, lessThanOrEqualTo(e.localityDebtPct));
    for (var k = 0; k < gens * 256; k++) {
      expect(e.get(16, CNitriteId(k)),
          Uint8List(4096)..fillRange(0, 4096, k % gens),
          reason: 'key $k');
    }
  });

  test('F-237: promotion reads the hot log sequentially', () async {
    // Before the fix the last-level merge promoted each hot value with its
    // own read, in key order (F-235: a ~17 min commit at P2). Keys go in
    // scrambled so the hot log is not already key-ordered.
    final e = Engine(valueCodec: 0)..autoCollect = false;
    const n = 4000;
    Uint8List v(int k) => Uint8List(4096)..fillRange(0, 4096, k % 251);
    for (var i = 0; i < n; i++) {
      final k = (i * 7919) % n;
      await e.put(16, CNitriteId(k), v(k));
    }
    final before = e.store.readCalls;
    await e.compact();
    final reads = e.store.readCalls - before;
    expect(reads, lessThan(n ~/ 4), reason: '$reads reads to promote $n');
    expect(
        e.vlog.segments.values
            .where((s) => s.tier == VlogTier.hot)
            .fold<int>(0, (a, s) => a + s.liveBytes),
        0,
        reason: 'hot values left after compact()');
    for (var k = 0; k < n; k++) {
      expect(e.get(16, CNitriteId(k)), v(k), reason: 'key $k');
    }
  },
      skip:
          '1.x promotion/locality debt: removed in CFF 2.0 (04 §6.3, §6.9), deleted in N4');

  test(
      skip: 'CFF 1.x mechanism removed in 2.0 (04 §6.3, §6.9); deleted in N4',
      'F-239: one promotion step moves at most a step budget', () async {
    // Before the fix one step moved a whole hot segment (64 MiB on desktop,
    // 1 MiB here): 16 step budgets in a single foreground flush.
    // Two levels: every L0 compaction is a last-level one.
    final e = Engine(
        valueCodec: 0,
        memtableEntries: 500,
        vlogSegmentBytes: 1 << 20,
        levels: const LevelPolicy(levelCount: 2))
      ..autoCollect = false
      ..compactionStepBytes = 64 << 10;
    int cold() => e.vlog.segments.values
        .where((s) => s.tier == VlogTier.cold)
        .fold<int>(0, (a, s) => a + s.bytes);
    const n = 1000;
    var worst = 0, total = 0;
    Future<void> measure(Future<Object?> Function() f) async {
      final c = cold();
      await f();
      final d = cold() - c;
      if (d > worst) worst = d;
      if (d > 0) total += d;
    }

    for (var round = 0; round < 8; round++) {
      for (var i = 0; i < n; i++) {
        final k = (i * 7919) % n;
        await measure(() => e.put(
            16, CNitriteId(k), Uint8List(4096)..fillRange(0, 4096, round)));
      }
      await measure(e.commit);
    }
    final step = e.stepBytes;
    expect(total, greaterThan(2 * step), reason: 'nothing promoted');
    expect(worst, lessThanOrEqualTo(step + 8192),
        reason: 'one step promoted $worst B, budget $step');
    for (var k = 0; k < n; k++) {
      expect(e.get(16, CNitriteId(k)), Uint8List(4096)..fillRange(0, 4096, 7),
          reason: 'key $k');
    }
    expect(e.verifyStructure().isSound, isTrue);
  });

  test('F-241: one space-target step reads at most a step budget', () async {
    // Before the fix a paced compaction ran the whole space pass on the
    // writer's thread: every near-dead victim read in full (580 s at P2).
    // Promotion on: it and the space pass take turns (one move job at a time).
    final e = Engine(
        valueCodec: 0,
        memtableEntries: 500,
        vlogSegmentBytes: 1 << 20,
        levels: const LevelPolicy(levelCount: 2))
      ..compactionStepBytes = 64 << 10;
    const n = 1000;
    var worst = 0, total = 0;
    Future<void> measure(Future<Object?> Function() f) async {
      final r = e.store.readCalls;
      await f();
      final d = e.store.readCalls - r;
      if (d > worst) worst = d;
      total += d;
    }

    // Each round rewrites two keys in three, so old segments end part live:
    // victims that must be read, not just retired.
    final last = List.filled(n, 0);
    for (var round = 0; round < 8; round++) {
      for (var i = 0; i < n; i++) {
        final k = (i * 7919) % n;
        if (k % 3 == round % 3 && round > 0) continue;
        last[k] = round;
        await measure(() => e.put(
            16, CNitriteId(k), Uint8List(4096)..fillRange(0, 4096, round)));
      }
      await measure(e.commit);
    }
    // A 64 KiB step reads at most one 256 KiB scan chunk, plus a record cut
    // by the chunk end; a promotion ending in a call lets the space pass
    // start in the same call.
    expect(total, greaterThan(8), reason: 'nothing collected');
    expect(worst, lessThanOrEqualTo(4),
        reason: 'one step issued $worst value-log reads');
    expect(e.vlog.localityDebt * 100, lessThanOrEqualTo(e.localityDebtPct * 2),
        reason: 'interleaved moves fragmented the cold tier');
    await e.compact();
    expect(e.vlog.allocatedBytes * 100,
        lessThanOrEqualTo(e.vlog.liveBytes * e.spaceBudgetPct * 2),
        reason: 'space not reclaimed');
    for (var k = 0; k < n; k++) {
      expect(e.get(16, CNitriteId(k)),
          Uint8List(4096)..fillRange(0, 4096, last[k]),
          reason: 'key $k');
    }
    expect(e.verifyStructure().isSound, isTrue);
  },
      skip:
          '1.x promotion/locality debt: removed in CFF 2.0 (04 §6.3, §6.9), deleted in N4');

  test('F-243: one debt step reads at most a step budget', () async {
    // Before the fix a paced compaction ran up to four whole debt passes
    // (each up to one vlog_segment_bytes of cold runs) on the writer's
    // thread: a 17 s commit at P2. Space target off, so only debt moves; a
    // 5 % bound, since this workload holds it near 9 %.
    final e = Engine(
        valueCodec: 0,
        memtableEntries: 500,
        vlogSegmentBytes: 1 << 20,
        spaceBudgetPct: 1 << 20,
        localityDebtPct: 5,
        levels: const LevelPolicy(levelCount: 2))
      ..compactionStepBytes = 64 << 10;
    const n = 1000;
    var worst = 0;
    Future<void> measure(Future<Object?> Function() f) async {
      final r = e.store.readCalls;
      await f();
      final d = e.store.readCalls - r;
      if (d > worst) worst = d;
    }

    final last = List.filled(n, 0);
    for (var round = 0; round < 8; round++) {
      for (var i = 0; i < n; i++) {
        final k = (i * 7919) % n;
        if (k % 3 == round % 3 && round > 0) continue;
        last[k] = round;
        await measure(() => e.put(
            16, CNitriteId(k), Uint8List(4096)..fillRange(0, 4096, round)));
      }
      await measure(e.commit);
    }
    expect(e.coldCollections, greaterThan(0), reason: 'no debt pass ran');
    expect(worst, lessThanOrEqualTo(4),
        reason: 'one step issued $worst value-log reads');
    await e.compact();
    expect(e.vlog.localityDebt * 100, lessThanOrEqualTo(e.localityDebtPct),
        reason: 'debt bound not restored by compact');
    for (var k = 0; k < n; k++) {
      expect(e.get(16, CNitriteId(k)),
          Uint8List(4096)..fillRange(0, 4096, last[k]),
          reason: 'key $k');
    }
    expect(e.verifyStructure().isSound, isTrue);
  },
      skip:
          '1.x promotion/locality debt: removed in CFF 2.0 (04 §6.3, §6.9), deleted in N4');

  test(
      skip: 'CFF 1.x mechanism removed in 2.0 (04 §6.3, §6.9); deleted in N4',
      'F-242: reclaim walks each key segment once', () async {
    // Before the fix every reclaim with an empty value-log segment walked the
    // whole key index, and promotion (F-237) empties one per hot segment: a
    // bulk load got slower as it grew.
    final e = Engine(
        valueCodec: 0,
        memtableEntries: 500,
        vlogSegmentBytes: 1 << 20,
        levels: const LevelPolicy(levelCount: 2))
      ..compactionStepBytes = 64 << 10;
    const n = 4000;
    for (var round = 0; round < 3; round++) {
      for (var i = 0; i < n; i++) {
        final k = (i * 7919) % n;
        await e.put(
            16, CNitriteId(k), Uint8List(4096)..fillRange(0, 4096, round));
      }
      await e.commit();
    }
    // Every key segment ever made, at most once each.
    expect(e.vlogRefWalks, greaterThan(0), reason: 'no reclaim ran');
    expect(e.vlogRefWalks, lessThanOrEqualTo(e.nextSegmentId),
        reason: '${e.vlogRefWalks} walks for ${e.nextSegmentId - 1} segments');
    for (var k = 0; k < n; k++) {
      expect(e.get(16, CNitriteId(k)), Uint8List(4096)..fillRange(0, 4096, 2),
          reason: 'key $k');
    }
    expect(e.verifyStructure().isSound, isTrue);
  });

  test(
      '04 §11 invariant 11: used over space_bound is a warning, not corruption',
      () async {
    final e = Engine(valueCodec: 0, pageSize: 4096)
      ..setProfile(Profile.mobile)
      ..maintPace = 0
      ..segmentTargetBytes = 64 << 10;
    e.vlog.segmentBytes = 128 << 10; // space_floor 768 KiB
    // Inline overwrites with maintenance starved: LSM garbage no collection
    // victim can reclaim.
    for (var r = 0; r < 20; r++) {
      for (var i = 0; i < 20000; i++) {
        await e.put(16, CNitriteId(i), Uint8List(40)..fillRange(0, 40, r));
      }
      await e.commit();
    }
    final m = e.metrics().toMap();
    expect(m['space_used'] as int, greaterThan(m['space_bound'] as int));
    final r = e.verifyStructure();
    expect(r.isSound, isTrue);
    expect(r.of(FindingClass.warning).map((f) => f.invariant), ['11.11']);
  });

  test('F-261: a free reclaimable tail is cut after a commit (01 §6)',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f261-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(
            engine: Engine(valueCodec: 0, pageSize: 4096)
              ..setProfile(Profile.mobile)),
        path);
    final e = (await DatabaseFile.open(path)).engine;
    for (var i = 0; i < 2000; i++) {
      await e.put(16, CNitriteId(i), Uint8List(5000));
    }
    await e.commit();
    final big = File(path).lengthSync();
    for (var i = 0; i < 2000; i++) {
      await e.remove(16, CNitriteId(i));
    }
    await e.commit();
    await e.collect();
    for (var i = 0; i < 6; i++) {
      await e.put(16, CNitriteId(1), Uint8List(10));
      await e.commit();
    }
    expect(File(path).lengthSync(), lessThan(big ~/ 4));
    expect(File(path).lengthSync(), e.store.pageCount * e.store.pageSize);
    expect(e.verifyStructure().isSound, isTrue);
    await e.close();
    final r = (await DatabaseFile.open(path)).engine;
    expect(r.get(16, CNitriteId(1)), Uint8List(10));
    await r.close();
  });
}
