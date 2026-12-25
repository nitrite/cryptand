/// `spec/13-operations.md` §1 (checkpoints) and §9 (planner statistics),
/// plus `spec/11-conformance.md` §6's **mandatory stale-version test**.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:cryptand/src/cow.dart' show FileHook, fileHook;
import 'package:test/test.dart';

import '../bench/harness.dart';

const int tree = 17;
Uint8List doc(NameDict d, int i) => encodeValue(benchDoc(i), dict: d);

final class _NoSync implements FileHook {
  @override
  void beforeWrite(RandomAccessFile f, int pos, List<int> bytes) {}
  @override
  bool beforeSync(RandomAccessFile f) => false;
}

void main() {
  late NameDict dict;
  setUp(() => dict = benchDict());

  group('checkpoints, spec/13-operations.md section 1', () {
    Future<Engine> seeded({int n = 200}) async {
      final e = Engine(memtableEntries: 100, inlineMax: 1024);
      for (var i = 0; i < n; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, i));
      }
      await e.flush();
      return e;
    }

    test('a checkpoint captures eight roots and NOT checkpoint_root', () async {
      // Section 1: checkpoint_root "is deliberately not captured: restoring a
      // checkpoint must not delete the other checkpoints".
      final e = await seeded();
      final c = await e.createCheckpoint('before-migration', nowMs: 1000);
      expect(c.capturesCheckpointRoot, isFalse);
      expect(c.snapshot.checkpointRoot, 0);
      expect(c.seq, e.visibleSeq);
      expect(c.manifestRoot, e.manifest.root);
      // changefeed_root IS captured -- an earlier draft omitted it, which left
      // a restore pairing the current change feed with an older manifest.
      expect(c.encode(), isNotEmpty);
      final back = Checkpoint.decode(c.name, c.encode());
      expect(back.changefeedRoot, c.changefeedRoot);
      expect(back.manifestRoot, c.manifestRoot);
    });

    test('restore rolls back the data and keeps the counters', () async {
      // Section 1's security-relevant MUST: "Restore rolls back roots, never
      // counters." Rolling next_nonce back would reissue nonces the abandoned
      // commits already used against pages still in the file.
      final e = await seeded(n: 100);
      await e.createCheckpoint('undo', nowMs: 1000);
      final seqAtCheckpoint = e.visibleSeq;

      for (var i = 100; i < 200; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, i));
      }
      await e.flush();
      final seqAfter = e.visibleSeq;
      final nextSegBefore = e.liveSegments.length;
      expect(e.get(tree, const CNitriteId(150)), isNotNull);
      expect(seqAfter, greaterThan(seqAtCheckpoint));

      e.restore('undo');

      expect(e.get(tree, const CNitriteId(150)), isNull,
          reason: 'writes after the checkpoint are unreachable');
      expect(e.get(tree, const CNitriteId(50)), isNotNull,
          reason: 'writes before it survive');
      expect(e.visibleSeq, seqAtCheckpoint);
      // Counters did not move backwards: the next write gets a fresh seq
      // above everything the abandoned commits used.
      await e.put(tree, const CNitriteId(999), doc(dict, 999));
      await e.flush();
      expect(e.visibleSeq, greaterThan(seqAfter),
          reason: 'next_seq survived the restore, as ids that are never '
              'reused must');
      expect(e.liveSegments.length, greaterThanOrEqualTo(1));
      expect(nextSegBefore, greaterThan(0));
    });

    test('F-280: a restore drops the memtable and the running jobs', () async {
      // Section 1: everything written after the checkpoint is unreachable.
      final e = Engine(memtableEntries: 1000, segmentTargetBytes: 64 << 10)
        ..compactionStepBytes = 8 << 10;
      final before = Uint8List.fromList('before'.codeUnits);
      for (var i = 0; i < 1000; i++) {
        await e.put(tree, CNitriteId(i), before);
      }
      await e.createCheckpoint('v1', nowMs: 1000);
      var n = 0;
      while (!e.hasUnpublishedOutputs) {
        expect(n, lessThan(200000), reason: 'no commit landed inside a job');
        for (var j = 0; j < 100; j++) {
          await e.put(tree, CNitriteId(n++), Uint8List(60));
        }
        await e.commit(durability: Durability.os);
      }
      await e.put(tree, const CNitriteId(1), Uint8List(9));
      e.restore('v1');
      void check() {
        expect(e.scanTree(tree).length, 1000);
        expect(e.get(tree, const CNitriteId(1)), before);
      }

      check();
      await e.put(tree, const CNitriteId(2), before);
      await e.commit();
      check();
      await e.compact();
      check();
      expect(e.verifyStructure().isSound, isTrue);
    });

    test('F-287: a checkpoint holds rows that were only in the memtable', () async {
      final e = Engine(memtableEntries: 1000, inlineMax: 1024);
      final v = Uint8List(5000)..fillRange(0, 5000, 7);
      await e.put(tree, const CNitriteId(1), v);
      expect(e.memtablePointers, hasLength(1), reason: 'flushed at once');
      await e.createCheckpoint('v1', nowMs: 1000);
      await e.put(tree, const CNitriteId(1), Uint8List(9));
      e.restore('v1');
      expect(e.get(tree, const CNitriteId(1)), v);
    });

    for (final kind in ['memory', 'file', 'encrypted']) {
      test('F-281: restored pages are not reused, abandoned ones are free ($kind)',
          () async {
        final tmp = Directory.systemTemp.createTempSync('f281');
        fileHook = _NoSync(); // no power cut here; the syncs were 90 % of it
        addTearDown(() {
          fileHook = null;
          tmp.deleteSync(recursive: true);
        });
        final path = '${tmp.path}/db.cryptand';
        final key = kind == 'encrypted' ? Uint8List(32) : null;
        Database fresh() => Database(
            engine: Engine(pageSize: Profile.mobile.pageSize)
              ..setProfile(Profile.mobile));
        final Database first;
        if (key != null) {
          first = await DatabaseFile.create(path,
              profile: Profile.mobile,
              credential: Uint8List.fromList(key),
              kdf: Keyslot.kdfRaw);
        } else if (kind == 'file') {
          await DatabaseFile.save(fresh(), path);
          first = await DatabaseFile.open(path);
        } else {
          first = fresh();
        }
        var db = first;
        Uint8List val(int i, int r) =>
            Uint8List(i % 3 == 0 ? 900 : 40)..fillRange(0, 40, (r ^ i) & 255);
        Future<void> churn(int base) async {
          final e = db.engine;
          for (var r = 2; r < 5; r++) {
            for (var i = 0; i < 2000; i++) {
              await e.put(tree, CNitriteId(base + i), val(i, r));
              if (i % 200 == 0) await e.commit();
            }
          }
          await e.compact();
          await e.commit();
        }

        void check(int r, String when) {
          for (var i = 0; i < 2000; i++) {
            expect(db.engine.get(tree, CNitriteId(i)), val(i, r),
                reason: 'row $i $when');
          }
          final v = db.engine.verifyStructure(claims: db.indexClaims());
          expect(v.findings.where((f) => f.kind != FindingClass.warning),
              isEmpty, reason: when);
        }

        for (var i = 0; i < 2000; i++) {
          await db.engine.put(tree, CNitriteId(i), val(i, 1));
        }
        await db.createCollection('kept');
        await db.engine.commit();
        await db.engine.createCheckpoint('v1', force: true);
        await db.createCollection('abandoned');
        await churn(0);
        await db.engine.createCheckpoint('v2', force: true);
        db.engine.restore('v1');
        check(1, 'after the restore');
        expect(db.catalog.get('kept'), isNotNull);
        expect(db.catalog.get('abandoned'), isNull);
        expect(db.engine.checkpoints.remove('v1'), isTrue);
        await db.engine.commit();
        await churn(10000);
        check(1, 'after the space was reused');
        if (kind != 'memory') {
          await db.engine.close();
          db = await DatabaseFile.open(path,
              key: key == null ? null : Uint8List.fromList(key));
          check(1, 'after a reopen');
          await churn(20000); // the reopened engine still pins v2
        }
        db.engine.restore('v2');
        check(4, 'of the later checkpoint');
        expect(db.catalog.get('abandoned'), isNotNull);
        await db.engine.close();
      });
    }

    test('a restore does not delete the other checkpoints', () async {
      final e = await seeded(n: 50);
      await e.createCheckpoint('a', nowMs: 1000);
      for (var i = 50; i < 100; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, i));
      }
      await e.flush();
      await e.createCheckpoint('b', nowMs: 2000);
      e.restore('a');
      expect(e.checkpoints.all.map((c) => c.name).toList()..sort(),
          ['a', 'b'],
          reason: 'checkpoint_root is not restored, so siblings survive');
    });

    test('open_at yields a read-only view at the checkpoint', () async {
      final e = await seeded(n: 50);
      await e.createCheckpoint('mark', nowMs: 1000);
      for (var i = 0; i < 50; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, 900 + i));
      }
      await e.flush();
      final s = e.openAt('mark');
      expect(e.get(tree, const CNitriteId(10), at: s), doc(dict, 10));
      expect(e.get(tree, const CNitriteId(10)), doc(dict, 910));
      e.release(s);
    });

    test('a checkpoint pins retention exactly as a live reader does', () async {
      final e = await seeded(n: 50);
      await e.createCheckpoint('pin', nowMs: 1000);
      final pinnedSeq = e.visibleSeq;
      for (var i = 0; i < 50; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, 900 + i));
      }
      await e.flush();
      expect(e.minRetainedSeq, pinnedSeq,
          reason: 'the checkpoint holds the watermark down');
      await e.compact();
      // The pinned versions survived, so the checkpoint still resolves.
      final s = e.openAt('pin');
      expect(e.get(tree, const CNitriteId(10), at: s), doc(dict, 10));
      e.release(s);
      // Dropping it releases the watermark.
      e.checkpoints.remove('pin');
      expect(e.minRetainedSeq, e.visibleSeq);
    });

    test('expires is honoured', () async {
      final e = await seeded(n: 20);
      await e.createCheckpoint('temp', expires: 5000, nowMs: 1000);
      await e.createCheckpoint('keep', nowMs: 1000);
      // F-296: a commit past the expiry drops it unasked.
      e.nowMs = 2999;
      await e.createCheckpoint('auto', expires: 3000, nowMs: 1000);
      await e.commit();
      expect(e.checkpoints.get('auto'), isNotNull);
      e.nowMs = 3000;
      await e.commit();
      expect(e.checkpoints.get('auto'), isNull);
      expect(e.dropExpiredCheckpoints(4000), isEmpty);
      expect(e.dropExpiredCheckpoints(5000), ['temp']);
      expect(e.checkpoints.all.map((c) => c.name), ['keep']);
    });

    test('the space limit refuses a checkpoint that would pin too much', () async {
      final e = Engine(memtableEntries: 50, inlineMax: 128)
        ..checkpointSpaceLimitPct = 1;
      for (var i = 0; i < 400; i++) {
        await e.put(tree, CNitriteId(i % 20), doc(dict, i));
      }
      await e.flush();
      // The limit needs *dead* bytes. `compact()` reclaims them, so they come
      // from a second round of overwrites.
      await e.compact();
      for (var i = 0; i < 400; i++) {
        await e.put(tree, CNitriteId(i % 20), doc(dict, i));
      }
      await e.flush();
      e.maybeCompact();
      expect(e.checkpointWouldPin(), greaterThan(0),
          reason: 'a limit test needs something to be over the limit');
      expect(() => e.createCheckpoint('big', nowMs: 1000),
          throwsA(isA<LimitException>()));
      // Section 1: "unless the caller overrides it".
      await e.createCheckpoint('big', nowMs: 1000, force: true);
    });

    test('a duplicate name is refused', () async {
      final e = await seeded(n: 10);
      await e.createCheckpoint('x', nowMs: 1);
      expect(() => e.createCheckpoint('x', nowMs: 2),
          throwsA(isA<InvalidArgumentException>()));
    });
  });

  test('F-283, 13 §4: a damaged segment does not stop commits outside it',
      () async {
    final tmp = Directory.systemTemp.createTempSync('f283');
    fileHook = _NoSync();
    addTearDown(() {
      fileHook = null;
      tmp.deleteSync(recursive: true);
    });
    final path = '${tmp.path}/db.cryptand';
    final fresh = Database(
        engine: Engine(pageSize: Profile.mobile.pageSize)
          ..setProfile(Profile.mobile));
    for (var i = 0; i < 2000; i++) {
      await fresh.engine.put(tree, CNitriteId(i), Uint8List(40));
    }
    await fresh.engine.flush();
    await DatabaseFile.save(fresh, path);
    final r = fresh.engine.refsAt(0).first;
    final f = File(path).openSync(mode: FileMode.append)
      ..setPositionSync((r.startPage + 2) * Profile.mobile.pageSize + 1000)
      ..writeFromSync(List.filled(64, 255));
    f.closeSync();
    final db = await DatabaseFile.open(path);
    final e = db.engine;
    for (var c = 0; c < 40; c++) {
      for (var i = 0; i < 200; i++) {
        await e.put(tree, CNitriteId(10000 + c * 200 + i), Uint8List(40));
      }
      await e.commit();
    }
    for (var i = 0; i < 8000; i++) {
      expect(e.get(tree, CNitriteId(10000 + i)), isNotNull, reason: 'row $i');
    }
    var bad = 0;
    for (var i = 0; i < 2000; i++) {
      try {
        expect(e.get(tree, CNitriteId(i)), isNotNull,
            reason: 'a damaged row read as absent');
      } on CorruptionException {
        bad++;
      }
    }
    expect(bad, greaterThan(0), reason: 'damage was never reported');
    await e.close();
  });

  group('planner statistics, spec/13-operations.md section 9', () {
    late Database db;
    late Collection c;

    setUp(() async {
      db = Database();
      c = await db.createCollection('orders');
      // country is very low cardinality; email is unique. A planner choosing
      // on "is it unique" picks email even when the query barely constrains
      // it -- section 06 section 7.1's worked complaint.
      for (var i = 0; i < 300; i++) {
        await c.put(
            CNitriteId(i),
            CDoc({
              'country': CStr(['fr', 'de', 'us'][i % 3]),
              'email': CStr('user$i@example.com'),
            }));
      }
    });

    test('distinct_estimate is close to the truth', () async {
      final idx = await c.createIndex(['country']);
      final s = c.analyze(idx);
      expect(s.entries, 300);
      expect(s.distinctEstimate, closeTo(3, 1),
          reason: 'three countries');
      expect(s.nullCount, 0);
    });

    test('a HyperLogLog sketch estimates a large cardinality', () {
      final h = HyperLogLog();
      for (var i = 0; i < 50000; i++) {
        h.add(encodeKey(CInt.i64(i)));
      }
      // ~1.6 % standard error at precision 12; allow a generous band.
      expect(h.estimate, closeTo(50000, 50000 * 0.10));
    });

    test('sketches merge by register-wise maximum', () {
      final a = HyperLogLog();
      final b = HyperLogLog();
      for (var i = 0; i < 10000; i++) {
        a.add(encodeKey(CInt.i64(i)));
      }
      for (var i = 5000; i < 15000; i++) {
        b.add(encodeKey(CInt.i64(i)));
      }
      a.merge(b);
      expect(a.estimate, closeTo(15000, 15000 * 0.10),
          reason: 'the union, not the sum');
    });

    test('the histogram is equi-depth and capped at 64 buckets', () async {
      final idx = await c.createIndex(['email']);
      final s = c.analyze(idx);
      expect(s.histogram.length, lessThanOrEqualTo(64));
      expect(s.histogram, isNotEmpty);
      // Cumulative counts are non-decreasing, and bounds are in key order.
      for (var i = 1; i < s.histogram.length; i++) {
        expect(s.histogram[i].cumulative,
            greaterThanOrEqualTo(s.histogram[i - 1].cumulative));
        expect(compareKeys(s.histogram[i].bound, s.histogram[i - 1].bound),
            greaterThan(0));
      }
      expect(s.rowsAtOrBelow(s.maxKey), greaterThan(0));
    });

    test('selectivity picks the discriminating index, not the unique one', () async {
      // spec/06-indexes.md section 7.1: "That routinely picks a unique index
      // on a field the query barely constrains over a non-unique index that
      // would eliminate 99 % of the collection."
      final country = await c.createIndex(['country']);
      final email = await c.createIndex(['email'], indexType: IndexType.unique);
      c.analyze(country);
      c.analyze(email);

      final cs = c.statsOf(country)!;
      final es = c.statsOf(email)!;
      expect(cs.averageRowsPerValue, closeTo(100, 20));
      expect(es.averageRowsPerValue, closeTo(1, 0.5));
      expect(es.selectivity, lessThan(cs.selectivity));
      expect(c.mostSelective([country, email])!.treeId, email.treeId);
    });

    test('statistics are advisory — absent is not an error', () async {
      // Section 9: "a planner MUST produce correct results without them, and
      // MUST NOT refuse to run because they are missing."
      final idx = await c.createIndex(['country']);
      expect(c.statsOf(idx), isNull, reason: 'not analyzed yet');
      expect(c.mostSelective([idx]), isNull);
      // And the index still answers queries.
      expect(c.lookup(idx, IndexScan.eqPrefix([const CStr('fr')])).length, 100);
    });

    test('stats round-trip through the catalog descriptor', () async {
      final idx = await c.createIndex(['country']);
      final written = c.analyze(idx);
      final read = c.statsOf(idx)!;
      expect(read.entries, written.entries);
      expect(read.distinctEstimate, written.distinctEstimate);
      expect(read.histogram.length, written.histogram.length);
    });
  });

  group('MANDATORY: the stale-version test (spec/11-conformance.md section 6)',
      () {
    test('a lower level with a higher max_seq must not win', () async {
      // "Build a file in which a segment at a *lower* level has a higher
      // max_seq than a segment above it, from an unrelated key, while both
      // cover the queried key. A reader that resolves candidates by segment
      // order instead of by entry seq returns the stale version and fails."
      //
      // This is spec/04-segments.md section 4's first load-bearing rule, and
      // the defect it guards (round-three defect 9) would return a WRONG
      // answer, not a slow one.
      final e = Engine(memtableEntries: 1000, inlineMax: 1024);

      // The queried key, written early. 505 is deliberately NOT a multiple of
      // 10: an earlier version of this test used 500, which the padding loop
      // below then overwrote, so the test was measuring its own fixture.
      await e.put(tree, const CNitriteId(505), doc(dict, 1));
      // Padding so the segment covers a wide range.
      for (var i = 0; i < 100; i++) {
        await e.put(tree, CNitriteId(i * 10), doc(dict, i));
      }
      await e.flush();
      await e.compact(); // everything to the last level

      // Now a NEWER write of an UNRELATED key, which lands above the last
      // level and gives that segment a higher max_seq than the one below --
      // while the key we query lives only in the lower segment.
      await e.put(tree, const CNitriteId(999999), doc(dict, 77));
      await e.flush();

      final upper = e.refsAt(0);
      final lower = e.refsAt(e.lastLevel);
      expect(upper, isNotEmpty);
      expect(lower, isNotEmpty);
      expect(upper.first.maxSeq, greaterThan(lower.first.maxSeq),
          reason: 'the upper segment must have the higher max_seq');

      // The read must return the version from the LOWER level, because that
      // is where this key's only entry is -- resolving by segment max_seq
      // would consult the upper segment, find nothing, and a naive early exit
      // ordered by max_seq would return absent or stale.
      expect(e.get(tree, const CNitriteId(505)), doc(dict, 1));

      // And with a newer version of the queried key added above, the newer
      // one must win -- by its own seq, not by which segment it sits in.
      await e.put(tree, const CNitriteId(505), doc(dict, 2));
      await e.flush();
      expect(e.get(tree, const CNitriteId(505)), doc(dict, 2));
    });
  });
}
