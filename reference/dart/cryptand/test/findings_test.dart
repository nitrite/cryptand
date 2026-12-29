/// Dart halves of FINDINGS rows first found in Rust or Java: each test is the
/// Rust/Java repro, ported. A pass here is the row's `D = ok`.
library;

import 'dart:io';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:cryptand/src/cow.dart' show FileHook, fileHook;
import 'package:cryptand/src/engine.dart' show EngineConvert;
import 'package:test/test.dart';

const int t = 17;
Uint8List b(List<int> v) => Uint8List.fromList(v);
Uint8List big(int fill, [int n = 6000]) => Uint8List(n)..fillRange(0, n, fill);

void main() {
  test('F-007: the point index is charged to the page cache', () async {
    final e = Engine();
    for (var i = 0; i < 1000; i++) {
      await e.put(t, CNitriteId(i), b([1]));
    }
    await e.flush();
    final s = e.liveSegments.single..extent; // every page loaded: only the index can grow it
    final before = s.residentBytes;
    for (var pass = 0; pass < 2; pass++) {
      for (var i = 0; i < 1000; i++) {
        e.get(t, CNitriteId(i));
      }
    }
    expect(s.pointIndexed, isTrue);
    expect(s.residentBytes - before, greaterThanOrEqualTo(1000 * 16));
  });

  test('F-216: a postings block is the bytes of 07 §4.2 (same literal in R and J)', () {
    final block = PostingsBlock([
      Posting(5, 1, const [3]),
      Posting(9, 2, const [1, 4]),
    ], hasPositions: true);
    final want = b([1, 1, 2, 0, 5, 0, 0, 0, 0, 0, 0, 0, 8, 1, 2, 3, 3, 1, 3]);
    expect(block.encodeRaw(), want);
    expect(PostingsBlock.decodeRaw(want).postings.map((p) => p.docId), [5, 9]);
  });

  test('F-221: a copy-on-write page carries the commit that wrote it (01 §3)', () async {
    final dir = Directory.systemTemp.createTempSync('f221');
    addTearDown(() => dir.deleteSync(recursive: true));
    final path = '${dir.path}/a.cryptand';
    await DatabaseFile.save(Database(engine: Engine()), path);
    final db = await DatabaseFile.open(path);
    for (var c = 0; c < 3; c++) {
      await (await db.createCollection('c$c')).put(CNitriteId(c + 1), CDoc({}));
      await db.engine.commit();
    }
    final size = db.engine.pageSize;
    await db.engine.close();
    final r = DatabaseFile.openReadOnly(path).engine;
    final last = r.commitId;
    await r.close(flushMemtable: false);
    final raw = File(path).readAsBytesSync();
    final seen = <int>{};
    for (var id = 2; (id + 1) * size <= raw.length; id++) {
      final PageHeader h;
      try {
        h = PageHeader.read(Uint8List.sublistView(raw, id * size, (id + 1) * size), pageId: id);
      } on CorruptionException {
        continue; // a headerless continuation page or a zeroed one
      }
      final node = h.pageType == PageType.btreeInternal || h.pageType == PageType.btreeLeaf;
      if (!node || h.treeId >= TreeId.firstUserTree) continue;
      expect(h.commitId, inInclusiveRange(1, last), reason: 'page $id, tree ${h.treeId}');
      seen.add(h.commitId);
    }
    expect(seen.length, greaterThan(1), reason: 'pages of more than one commit');
  });

  group('F-215: a blob is read per its own head page, not the key in hand', () {
    // A one-page blob extent holding [value], written raw as Java lays it out.
    Uint8List blobAt(Engine e, List<int> value, {int flags = PageFlags.extentHead}) {
      final start = e.store.allocExtent(1);
      final page = Uint8List(e.pageSize)..setRange(PageHeader.size, PageHeader.size + value.length, value);
      PageHeader(pageType: PageType.blob, flags: flags, extentPages: 1, payloadLen: value.length).writeInto(page);
      e.store.writeClear(start, page);
      return (ByteWriter()..u64(start)..u32(value.length)..u32(crc32c(b(value)))).takeBytes();
    }

    test('a head flagged ENCRYPTED with no key is CannotUnlock', () {
      final e = Engine();
      final ptr = blobAt(e, [1, 2, 3], flags: PageFlags.extentHead | PageFlags.encrypted);
      expect(() => e.readBlob(ptr), throwsA(isA<CannotUnlockException>()));
    });

    test('a plaintext blob in a converting file reads and is sized as plaintext', () async {
      final dir = Directory.systemTemp.createTempSync('f215');
      addTearDown(() => dir.deleteSync(recursive: true));
      final path = '${dir.path}/a.cryptand';
      await DatabaseFile.save(Database(engine: Engine()), path);
      final db = await DatabaseFile.open(path);
      final ptr = blobAt(db.engine, [7, 8, 9]);
      await db.engine.commit();
      await db.encrypt(List<int>.filled(32, 3), kdf: Keyslot.kdfRaw);
      expect(db.engine.readBlob(ptr), [7, 8, 9]);
      final room = db.engine.pageSize - PageHeader.size;
      expect(db.engine.blobPages(ByteReader(ptr).u64(), room), 1);
      await db.engine.close();
    });
  });

  test('F-171: an unbounded scan opens only its own tree\'s segments', () async {
    final e = Engine(segmentTargetBytes: 4096);
    for (var i = 0; i < 5; i++) {
      await e.put(16, CNitriteId(i), b([1]));
    }
    await e.flush();
    for (var s = 0; s < 10; s++) {
      for (var i = 0; i < 200; i++) {
        await e.put(17, CNitriteId(s * 1000 + i), big(s, 100));
      }
      await e.flush();
    }
    final before = e.cacheHits + e.cacheMisses;
    expect(e.scanTree(16).length, 5);
    expect(e.cacheHits + e.cacheMisses - before, lessThan(3));
  });

  test('F-169: a bounded scan opens only segments that overlap its range', () async {
    final e = Engine(segmentTargetBytes: 4096);
    for (var s = 0; s < 20; s++) {
      for (var i = 0; i < 200; i++) {
        await e.put(t, CNitriteId(s * 1000 + i), big(s, 100));
      }
      await e.flush();
    }
    final live = e.liveSegments.length;
    final before = e.cacheHits + e.cacheMisses;
    final rows = e
        .scanTree(t,
            range: KeyRange(encodeKey(const CNitriteId(5000)),
                encodeKey(const CNitriteId(5010))))
        .length;
    expect(rows, 10);
    expect(live, greaterThan(3));
    expect(e.cacheHits + e.cacheMisses - before, lessThan(3));
  });

  test('F-018: compaction does not resurrect rows hidden by a range delete', () async {
    final e = Engine();
    for (var i = 0; i < 100; i++) {
      await e.put(t, CNitriteId(i), b([1]));
    }
    await e.flush();
    await e.removeRange(t, const CNitriteId(20), const CNitriteId(40));
    await e.flush();
    await e.compact();
    expect(e.get(t, const CNitriteId(25)), isNull);
    expect(e.scanTree(t).length, 80);
    await e.put(t, const CNitriteId(1000), b([2]));
    await e.flush();
    await e.compact();
    expect(e.scanTree(t).length, 81);
  });

  test('F-310: verify counts the live records in one merge, not a lookup per row', () async {
    final rnd = Random(310);
    final e = Engine();
    for (var i = 0; i < 3000; i++) {
      final tr = t + rnd.nextInt(2), k = rnd.nextInt(400);
      final n = rnd.nextInt(10);
      if (n == 0) {
        await e.remove(tr, CNitriteId(k));
      } else if (n == 1) {
        await e.removeRange(tr, CNitriteId(k), CNitriteId(k + 1 + rnd.nextInt(20)));
      } else {
        await e.put(tr, CNitriteId(k), big(i & 255, n < 6 ? 2000 : 8));
      }
      if (i % 100 == 60) await e.flush();
      if (i % 500 == 499) {
        final hits = e.cacheHits;
        expect(e.verifyStructure().findings, isEmpty, reason: 'write $i');
        expect(e.cacheHits - hits, lessThan(100), reason: 'verify looks rows up one by one');
      }
    }
  });

  test('F-310: verify reads scattered values in file order and names a damaged one', () async {
    final rnd = Random(311);
    final e = Engine();
    for (var i = 0; i < 8 * 500; i++) {
      final v = Uint8List.fromList([for (var j = 0; j < 600; j++) rnd.nextInt(256)]);
      await e.put(t, CNitriteId(i ~/ 500 + i % 500 * 8), v);
    }
    await e.flush();
    final calls = e.store.readCalls;
    expect(e.verifyStructure().findings, isEmpty);
    expect(e.store.readCalls - calls, lessThan(1000));

    final at = (e.vlog.segments.values.first.startPage + 50) * e.pageSize;
    e.store.writeAt(at, b([e.store.readAt(at, 1).single ^ 1]));
    // The pointer and the record itself.
    expect(e.verifyStructure().findings.map((f) => f.invariant),
        ['11.8', '01§9.4']);
  });

  test('F-313: a scan reads values in sorted windows, each page about once', () async {
    final rnd = Random(313);
    final e = Engine();
    final want = <int, Uint8List>{};
    for (var i = 0; i < 8 * 500; i++) {
      final k = i ~/ 500 + i % 500 * 8;
      // Every tenth value stays in the index; the last run in the memtable.
      want[k] = Uint8List.fromList(
          [for (var j = 0; j < (i % 10 == 0 ? 9 : 600); j++) rnd.nextInt(256)]);
      await e.put(t, CNitriteId(k), want[k]!);
      if (i == 3499) await e.flush();
    }
    final pages = e.vlog.segments.values
        .fold(0, (a, s) => a + s.bytes ~/ e.pageSize + 1);
    e.vlog.resetCounters();
    var n = 0;
    for (final r in e.scanTree(t)) {
      expect(r.value, want[n++]);
    }
    expect(n, 4000);
    expect(e.vlog.valuePageReads, lessThanOrEqualTo(pages * 23 ~/ 20));
  });

  test('F-314: verify names a value-log record that stores another key', () async {
    final e = Engine();
    // Backwards, so verify holds the pointers for file order.
    for (var i = 0; i < 1000; i++) {
      await e.put(t, CNitriteId(999 - i), big(i & 255));
    }
    await e.flush();
    expect(e.verifyStructure().findings, isEmpty);
    // A whole valid record over its neighbour of the same length.
    final seg = e.vlog.segments.values.first;
    final (p, _) = seg.recordAt(VlogSegment.dataOffset);
    final (q, _) = seg.recordAt(p.offset + p.len);
    expect(q.len, p.len);
    final base = seg.startPage * e.pageSize;
    e.store.writeAt(base + q.offset, e.store.readAt(base + p.offset, p.len));
    expect(e.verifyStructure().findings.map((f) => f.message),
        contains(contains('stores a different key')));
  });

  test('F-316: value-log stats are written at once, not a path copy each', () async {
    final e = Engine(valueCodec: 0, vlogSegmentBytes: 64 << 10);
    final v = Uint8List(2000);
    for (var i = 0; i < 5000; i++) {
      await e.put(t, CNitriteId(i), v);
    }
    await e.flush();
    e.writeVlogStats();
    expect(e.vlog.segments.length, greaterThan(100));
    for (var i = 0; i < 5000; i += 10) {
      await e.put(t, CNitriteId(i), v);
    }
    await e.flush();
    final before = e.store.pageWrites;
    e.writeVlogStats();
    final pages = e.outerTrees['tree 7']!.reachablePages().length;
    expect(e.store.pageWrites - before, lessThanOrEqualTo(2 * pages));
  });

  test('F-317: verify reports a damaged record of a superseded version', () async {
    final e = Engine();
    await e.put(t, CNitriteId(1), big(1));
    await e.flush();
    await e.put(t, CNitriteId(1), big(2));
    await e.flush();
    expect(e.verifyStructure().findings, isEmpty);
    final seg = e.vlog.segments.values.first;
    final (p, _) = seg.recordAt(VlogSegment.dataOffset); // the old version
    final at = seg.startPage * e.pageSize + p.offset + p.len ~/ 2;
    e.store.writeAt(at, b([e.store.readAt(at, 1)[0] ^ 1]));
    expect(e.get(t, CNitriteId(1)), isNotNull);
    expect(e.verifyStructure().findings.map((f) => f.invariant),
        contains('11.8'));
  });

  test('F-318: verify reports a damaged record no entry names', () async {
    final e = Engine();
    await e.put(t, CNitriteId(1), big(1));
    await e.put(t, CNitriteId(2), big(2));
    // Not compact(), which collects the old records as well.
    for (var i = 0; i < 40; i++) {
      await e.flush();
      await e.commit();
      await e.put(t, CNitriteId(1), big(i));
    }
    var entries = 0;
    for (final r in e.manifest.all) {
      entries += r.entries;
    }
    expect(entries, lessThan(20), reason: 'compaction dropped old versions');
    expect(e.verifyStructure().findings, isEmpty);
    final seg = e.vlog.segments.values.first;
    final (p, _) = seg.recordAt(VlogSegment.dataOffset); // the old version
    final at = seg.startPage * e.pageSize + p.offset + p.len ~/ 2;
    e.store.writeAt(at, b([e.store.readAt(at, 1)[0] ^ 1]));
    expect(e.verifyStructure().findings.map((f) => f.invariant), ['01§9.4']);
  });

  test('F-315: an output that outgrows its reservation moves', () async {
    // One key's versions are never split over two outputs.
    final e = Engine(segmentTargetBytes: 64 << 10);
    await e.put(t, CNitriteId(1), b([9]));
    await e.flush();
    final s = e.snapshot();
    for (var i = 0; i < 40000; i++) {
      await e.put(t, CNitriteId(1), Uint8List(60)..fillRange(0, 60, i & 255));
      if (i % 10000 == 0) await e.flush();
    }
    await e.compact();
    await e.commit();
    final r = e.manifest.all.single;
    expect(r.pages * e.pageSize, greaterThan(2 << 20));
    expect(e.get(t, CNitriteId(1))!.first, 39999 & 255);
    expect(e.get(t, CNitriteId(1), at: s), [9]);
    expect(e.verifyStructure().findings, isEmpty);
  });

  test('F-323: full outputs reserve the size they fill', () async {
    // Reserving more left gaps none of them fitted.
    final e = Engine(segmentTargetBytes: 64 << 10);
    for (var i = 0; i < 20000; i++) {
      await e.put(t, CNitriteId(i * 7919 % 20000 + 1), Uint8List(60));
      if (i == 10000) await e.flush();
    }
    await e.flush();
    final taken = e.store.allocTrace = [];
    await e.compact();
    e.store.allocTrace = null;
    final refs = e.manifest.all.toList();
    final exact = refs.where((r) => taken.contains((r.startPage, r.pages))).length;
    expect(refs.length, greaterThan(10));
    expect(exact * 2, greaterThan(refs.length)); // a filter rounds to a page either way
  });

  test('F-309: overlapping range deletes match the model, scans and compaction', () async {
    // Nested, overlapping and touching ranges in two trees; the range deletes
    // go in the same pass, so a row kept in error shows.
    final rnd = Random(309);
    for (var round = 0; round < 12; round++) {
      final e = Engine();
      final model = [<int, int>{}, <int, int>{}];
      List<Map<int, int>>? then;
      Snapshot? snap;
      for (var i = 0; i < 1500; i++) {
        final tr = rnd.nextInt(2), k = rnd.nextInt(300);
        if (rnd.nextInt(6) == 0) {
          final hi = k + 1 + rnd.nextInt(rnd.nextInt(4) == 0 ? 200 : 12);
          await e.removeRange(t + tr, CNitriteId(k), CNitriteId(hi));
          model[tr].removeWhere((m, _) => m >= k && m < hi);
        } else {
          await e.put(t + tr, CNitriteId(k), b([i >> 8, i & 255]));
          model[tr][k] = i;
        }
        if (i % 400 == 399) await e.flush();
        if (i == 900 && round.isOdd) {
          await e.flush(); // a snapshot sees committed writes
          snap = e.snapshot();
          then = [Map.of(model[0]), Map.of(model[1])];
        }
      }
      List<int>? val(int? i) => i == null ? null : [i >> 8, i & 255];
      // Scans first: the compaction below drops the range deletes.
      for (var tr = 0; tr < 2; tr++) {
        for (final (lo, hi) in [(0, 300), (40, 41), (90, 210)]) {
          final range = KeyRange(encodeKey(CNitriteId(lo)), encodeKey(CNitriteId(hi)));
          for (final (at, m) in [(null, model), if (snap != null) (snap, then!)]) {
            expect([for (final r in e.scanTree(t + tr, range: range, at: at)) (r.cke.toString(), r.value.toString())],
                [for (var k = lo; k < hi; k++)
                    if (m[tr][k] case final i?) (encodeKey(CNitriteId(k)).toString(), val(i).toString())],
                reason: 'round $round, tree $tr, scan $lo..$hi, snapshot ${at != null}');
          }
        }
      }
      for (final compacted in [false, true]) {
        if (compacted) {
          await e.flush();
          await e.compact();
        }
        for (var tr = 0; tr < 2; tr++) {
          for (var k = 0; k < 300; k++) {
            final at = 'round $round, tree $tr, key $k';
            expect(e.get(t + tr, CNitriteId(k)), val(model[tr][k]), reason: at);
            if (snap != null) {
              expect(e.get(t + tr, CNitriteId(k), at: snap), val(then![tr][k]), reason: '$at, snapshot');
            }
          }
        }
      }
    }
  });

  test('F-018: a range delete reaching past its inputs still hides its rows', () async {
    final e = Engine();
    for (var i = 500; i < 600; i++) {
      await e.put(t, CNitriteId(i), b([1]));
    }
    await e.flush();
    await e.compact();
    await e.put(t, const CNitriteId(1), b([2]));
    await e.removeRange(t, const CNitriteId(2), const CNitriteId(10000));
    await e.flush();
    final l0 = e.refsAt(0);
    expect(l0.length, 1);
    e.mergeSync(l0, e.lastLevel);
    expect(e.get(t, const CNitriteId(550)), isNull);
    expect(e.scanTree(t).length, 1);
  });

  test('F-019: value-log collection does not resurrect a range-deleted row', () async {
    final e = Engine();
    await e.put(t + 1, const CNitriteId(1), big(7));
    await e.compact();
    await e.put(t, const CNitriteId(5), big(7));
    final s = e.snapshot();
    await e.removeRange(t, const CNitriteId(0), const CNitriteId(10));
    await e.compact();
    await e.collect();
    expect(e.get(t, const CNitriteId(5)), isNull);
    expect(e.get(t, const CNitriteId(5), at: s), isNull);
    expect(e.scanTree(t), isEmpty);
  });

  test('F-020: value-log collection keeps a value\'s expiry', () async {
    final e = Engine();
    await e.put(t + 1, const CNitriteId(1), big(7));
    await e.compact();
    await e.put(t, const CNitriteId(5), big(7), expiryMs: 1000);
    e.snapshot();
    await e.put(t + 1, const CNitriteId(2), big(7));
    await e.compact();
    await e.collect();
    e.nowMs = 2000;
    expect(e.get(t, const CNitriteId(5)), isNull);
  });

  test('F-021: compaction does not resurrect a deleted version under a snapshot',
      () async {
    final e = Engine();
    await e.put(t, const CNitriteId(1), b([1]));
    await e.remove(t, const CNitriteId(1));
    await e.flush();
    final s = e.snapshot();
    await e.put(t, const CNitriteId(1), b([2]));
    await e.flush();
    await e.compact();
    expect(e.get(t, const CNitriteId(1), at: s), isNull);
    expect(e.scanTree(t, at: s), isEmpty);
    expect(e.get(t, const CNitriteId(1)), [2]);
  });

  test('F-176: an encrypted page read verifies its checksum once', () async {
    final dir = Directory.systemTemp.createTempSync('f176');
    addTearDown(() => dir.deleteSync(recursive: true));
    final path = '${dir.path}/e.cryptand';
    final key = List.filled(32, 7);
    final created = await DatabaseFile.create(path, credential: key, kdf: Keyslot.kdfRaw);
    await created.createCollection('c');
    await created.engine.close();
    var db = await DatabaseFile.open(path, key: key);
    for (var i = 0; i < 2000; i++) {
      await db.collection('c')!.put(CInt.of(NumType.i64, i), CDoc({'a': CStr('v' * 40)}));
    }
    await db.engine.commit();
    await db.engine.flush();
    await db.engine.close();
    db = await DatabaseFile.open(path, key: key);
    final c = db.collection('c')!;
    final pages0 = db.engine.store.encryptedPages;
    final v0 = PageHeader.verifications;
    for (var i = 0; i < 2000; i += 7) {
      expect(c.get(CInt.of(NumType.i64, i)), isNotNull);
    }
    final pages = db.engine.store.encryptedPages - pages0;
    final perPage = (PageHeader.verifications - v0) / pages;
    print('F-176: $pages pages, ${perPage.toStringAsFixed(2)} verifications each');
    expect(pages, greaterThan(0));
    expect(perPage, lessThan(1.5));
    await db.engine.close();
  });

  test('F-175: an encrypted put does not re-read the catalog, and a new index is seen', () async {
    final dir = Directory.systemTemp.createTempSync('f175');
    addTearDown(() => dir.deleteSync(recursive: true));
    final path = '${dir.path}/e.cryptand';
    final key = List.filled(32, 7);
    final created = await DatabaseFile.create(path, credential: key, kdf: Keyslot.kdfRaw);
    await created.createCollection('c');
    await created.engine.close();
    final db = await DatabaseFile.open(path, key: key);
    final c = db.collection('c')!;
    await c.put(CInt.of(NumType.i64, 0), CDoc({'a': CInt.of(NumType.i64, 0)}));
    final before = db.engine.store.encryptedPages;
    for (var i = 1; i <= 200; i++) {
      await c.put(CInt.of(NumType.i64, i), CDoc({'a': CInt.of(NumType.i64, i)}));
    }
    // Was two catalog walks per put: >= 400 page opens.
    expect(db.engine.store.encryptedPages - before, lessThan(20));
    expect(c.indexes, isEmpty);
    await c.createIndex(['a']);
    expect(c.indexes, hasLength(1));
    await db.engine.close();
  });

  test('F-084: collected values survive commits without flush and a reopen', () async {
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f084-').path}/db.cryptand';
    await DatabaseFile.save(Database(engine: Engine()), path);
    var e = (await DatabaseFile.open(path)).engine;
    Uint8List v(int k) => big((k ~/ 40 + k) & 0xff, 5000);
    for (var g = 0; g < 3; g++) {
      for (var i = 0; i < 40; i++) {
        await e.put(t, CNitriteId(g * 40 + i), v(g * 40 + i));
      }
      await e.flush();
      await e.compact();
    }
    // Overwrite half so collection has dead records to drop.
    final before = e.vlogCollections;
    for (var k = 0; k < 120; k += 2) {
      await e.put(t, CNitriteId(k), v(k));
    }
    await e.flush();
    await e.compact();
    expect(e.vlogCollections, greaterThan(before), reason: 'nothing collected');
    for (var i = 0; i < 4; i++) {
      await e.commit();
    }
    await e.close(flushMemtable: false);
    e = (await DatabaseFile.open(path)).engine;
    for (var k = 0; k < 120; k++) {
      expect(e.get(t, CNitriteId(k)), v(k), reason: 'key $k');
    }
    expect(e.verifyStructure().findings, isEmpty);
    await e.close();
  });

  group('conversion', () {
    final key = List<int>.filled(32, 9);
    Uint8List val(int i) => big(i & 0xff, 3000);
    Future<Database> fresh(String name) async {
      final path =
          '${Directory.systemTemp.createTempSync('cryptand-$name-').path}/db.cryptand';
      await DatabaseFile.save(Database(engine: Engine()), path);
      return await DatabaseFile.open(path);
    }

    Future<void> convert(Database db) async {
      for (var i = 0; await db.convertStep(); i++) {
        if (i == 10) fail('convertStep never finishes');
      }
    }

    void check(Database db, int n, String phase) {
      for (var i = 0; i < n; i++) {
        expect(db.engine.get(t, CNitriteId(i)), val(i), reason: '$phase: key $i');
      }
      expect(db.engine.verifyStructure().findings, isEmpty, reason: phase);
    }

    test('F-081: memtable-held values survive encrypt, rotate, decrypt', () async {
      var db = await fresh('f081');
      for (var i = 0; i < 100; i++) {
        await db.engine.put(t, CNitriteId(i), val(i));
      }
      await db.engine.commit();
      await db.encrypt(key, kdf: Keyslot.kdfRaw);
      await convert(db);
      for (var i = 100; i < 200; i++) {
        await db.engine.put(t, CNitriteId(i), val(i));
      }
      await db.engine.flush();
      check(db, 200, 'encrypted');
      db = await DatabaseFile.rotateMasterKey(db, List<int>.filled(32, 5),
          kdf: Keyslot.kdfRaw);
      check(db, 200, 'rotated');
      await db.decrypt(confirmRemoveEncryption: true);
      await convert(db);
      check(db, 200, 'decrypted');
      await db.engine.close();
    });

    test('F-087: converts under a live snapshot', () async {
      final db = await fresh('f087');
      final e = db.engine;
      for (var i = 0; i < 300; i++) {
        await e.put(t, CNitriteId(i), val(i));
      }
      await e.flush();
      final snap = e.snapshot();
      for (var i = 0; i < 300; i += 2) {
        await e.put(t, CNitriteId(i), val(i + 300));
      }
      await e.commit();
      void snapOk(String phase) {
        for (var i = 0; i < 300; i++) {
          expect(e.get(t, CNitriteId(i), at: snap), val(i), reason: '$phase: $i');
        }
      }

      snapOk('plain');
      for (var round = 0; round < 3; round++) {
        await db.encrypt(key, kdf: Keyslot.kdfRaw);
        await convert(db);
        // 14 §8.3 (36a2642): the snapshot's pinned plaintext segments stay
        // until it is released, so the file is not yet fully encrypted.
        expect(db.fullyEncrypted, isFalse);
        snapOk('encrypted $round');
        await db.decrypt(confirmRemoveEncryption: true);
        await convert(db);
        snapOk('decrypted $round');
      }
      for (var i = 0; i < 300; i++) {
        expect(e.get(t, CNitriteId(i)), val(i.isEven ? i + 300 : i));
      }
      await db.encrypt(key, kdf: Keyslot.kdfRaw);
      await convert(db);
      expect(db.fullyEncrypted, isFalse);
      e.release(snap);
      await e.commit(); // the first commit after release finishes it
      expect(db.fullyEncrypted, isTrue);
      await e.close();
    });
  });

  test('F-025: a scan range is half-open', () async {
    final e = Engine();
    for (var i = 0; i < 10; i++) {
      await e.put(t, CNitriteId(i), b([i]));
    }
    final r = KeyRange(encodeKey(const CNitriteId(2)), encodeKey(const CNitriteId(5)));
    expect(e.scanTree(t, range: r).length, 3);
    await e.flush();
    expect(e.scanTree(t, range: r).length, 3);
  });

  test('F-026: a scan reads the newest value-log values of the open segment', () async {
    final e = Engine();
    for (var i = 0; i < 50; i++) {
      await e.put(t, CNitriteId(i), big(i, 5000 + i));
    }
    expect([for (final r in e.scanTree(t)) r.value.length],
        [for (var i = 0; i < 50; i++) 5000 + i]);
    await e.flush();
    expect(e.scanTree(t).length, 50);
  });

  test('F-027/F-037: a snapshot reads its versions after collection retires their segment',
      () async {
    final e = Engine();
    for (var i = 0; i < 60; i++) {
      await e.put(t, CNitriteId(i), big(1));
    }
    await e.commit(); // 2.0: compact() is not a commit (10 §6.2)
    await e.compact();
    final s = e.snapshot();
    final before = e.vlogCollections;
    for (var round = 2; round < 6; round++) {
      for (var i = 0; i < 60; i++) {
        await e.put(t, CNitriteId(i), big(round));
      }
      await e.commit();
      await e.compact();
    }
    expect(e.vlogCollections, greaterThan(before), reason: 'nothing collected');
    for (var i = 0; i < 60; i++) {
      expect(e.get(t, CNitriteId(i), at: s), big(1), reason: 'snapshot $i');
      expect(e.get(t, CNitriteId(i)), big(5), reason: 'current $i');
    }
    e.release(s);
    await e.compact();
    for (var i = 0; i < 60; i++) {
      expect(e.get(t, CNitriteId(i)), big(5));
    }
  });

  test('F-089/F-091/F-092: a write failing anywhere in compact+commit+close '
      'loses no acked data and leaves the file reopenable', () async {
    final dir = Directory.systemTemp.createTempSync('cryptand-f091-');
    var faults = 0;
    for (var k = 1; k < 80; k++) {
      final path = '${dir.path}/db$k.cryptand';
      await DatabaseFile.save(Database(engine: Engine()), path);
      var e = (await DatabaseFile.open(path)).engine;
      for (var g = 0; g < 3; g++) {
        for (var i = 0; i < 50; i++) {
          await e.put(t, CNitriteId(g * 50 + i), big(g, 300 + 200 * (i % 3)));
        }
        await e.commit();
      }
      final hook = _FailNth(k);
      fileHook = hook;
      try {
        for (var i = 0; i < 150; i += 3) {
          await e.remove(t, CNitriteId(i));
        }
        await e.compact();
        await e.commit();
        await e.close();
      } on Object {
        faults++;
        fileHook = null;
        try {
          await e.close(flushMemtable: false);
        } on Object {/* the handle goes in `finally` regardless */}
      } finally {
        fileHook = null;
      }
      e = (await DatabaseFile.open(path)).engine; // F-089: the lock was released
      for (var g = 0; g < 3; g++) {
        for (var i = 0; i < 50; i++) {
          final id = g * 50 + i;
          final got = e.get(t, CNitriteId(id));
          // Every put was acked; the removes only if close finished.
          if (got != null) expect(got, big(g, 300 + 200 * (i % 3)), reason: 'k=$k id=$id');
          if (!hook.fired && id % 3 == 0) expect(got, isNull, reason: 'k=$k id=$id back');
          if (id % 3 != 0) expect(got, isNotNull, reason: 'k=$k id=$id lost');
        }
      }
      expect(e.verifyStructure().findings, isEmpty, reason: 'k=$k');
      await e.close();
    }
    expect(faults, greaterThan(30), reason: 'the hook never fired');
  });

  test('F-207: a flush over more trees than a head page lists splits', () async {
    // 2000 trees x 12 B of tree_span[] is 24 KB of header: 04 §2.1 says split.
    final e = Engine();
    for (var t = 16; t < 2016; t++) {
      await e.put(t, CNitriteId(1), Uint8List.fromList([t & 0xFF]));
    }
    await e.flush();
    await e.compact();
    for (var t = 16; t < 2016; t++) {
      expect(e.get(t, CNitriteId(1)), [t & 0xFF], reason: 'tree $t');
    }
    expect(e.verifyStructure().findings, isEmpty);
  });

  test('F-208: an expired entry is invisible on the wall clock', () async {
    // `nowMs` was a test clock left at 0, so nothing ever expired.
    final e = Engine();
    await e.put(16, CNitriteId(1), Uint8List.fromList([1]), expiryMs: 1);
    await e.put(16, CNitriteId(2), Uint8List.fromList([2]));
    expect(e.get(16, CNitriteId(1)), isNull);
    await e.flush();
    expect(e.get(16, CNitriteId(1)), isNull);
    expect(e.get(16, CNitriteId(2)), [2]);
  });

  // F-223: `flush` dropped the catalog's held edits before writing them, so a
  // commit retried after a failed write published a catalog without the new
  // collections while this handle still served them from memory.
  test('F-223: a failed commit keeps the catalog edits for the retry', () async {
    final dir = Directory.systemTemp.createTempSync('f223');
    addTearDown(() => dir.deleteSync(recursive: true));
    final path = '${dir.path}/a.cryptand';
    await DatabaseFile.save(Database(engine: Engine()), path);
    var db = await DatabaseFile.open(path);
    var made = 0;
    Future<void> make(int n) async {
      for (var i = 0; i < n; i++) {
        made++;
        await (await db.createCollection('c$made')).put(CNitriteId(made), CDoc({}));
      }
    }

    await make(300);
    await db.engine.commit();
    for (var at = 1; at <= 8; at++) {
      await make(2);
      fileHook = _FailNth(at);
      try {
        expect(db.engine.commit, throwsA(anything), reason: 'write $at');
      } finally {
        fileHook = null;
      }
      await db.engine.commit();
      await db.engine.close();
      db = await DatabaseFile.open(path);
      expect(db.catalog.collections.length, made, reason: 'ENOSPC at write $at');
    }
    await db.engine.close();
  });

  test('F-211: collection creates do not re-read the pages they wrote', () async {
    final dir = Directory.systemTemp.createTempSync('f211');
    addTearDown(() => dir.deleteSync(recursive: true));
    final path = '${dir.path}/a.cryptand';
    await DatabaseFile.save(Database(engine: Engine()), path);
    final db = await DatabaseFile.open(path);
    int reads() => db.catalog.tree.nodeReads + db.catalog.byId.nodeReads + db.attributes.tree.nodeReads;
    final before = reads();
    for (var i = 0; i < 2000; i++) {
      await (await db.createCollection('c$i')).put(CNitriteId(i + 1), CDoc({}));
    }
    // 23 465 before the node cache.
    expect(reads() - before, lessThan(2000));
    await db.engine.close();
  });

  test('F-210: creating collections does not re-decode the catalog per put', () async {
    final db = Database(engine: Engine());
    for (var i = 0; i < 200; i++) {
      await (await db.createCollection('c$i')).put(CNitriteId(i + 1), CDoc({}));
    }
    expect(db.catalog.allBuilds, lessThan(10));
  });

}

class _FailNth implements FileHook {
  _FailNth(this.n);
  final int n;
  int seen = 0;
  bool fired = false;
  @override
  void beforeWrite(RandomAccessFile f, int pos, List<int> bytes) {
    if (++seen == n) {
      fired = true;
      throw const FileSystemException('injected ENOSPC', '', OSError('No space left on device', 28));
    }
  }

  @override
  bool beforeSync(RandomAccessFile f) => true;
}
