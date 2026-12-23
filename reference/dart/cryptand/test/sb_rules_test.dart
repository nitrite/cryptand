// f0c4f7d / ceff981d: direct checks for the rules a random power cut rarely
// exercises (the fault_test group covers the rest).
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:cryptand/src/cow.dart' show bytesWrittenTo;
import 'package:cryptand/src/security.dart' show kNonceGap, nonceGap;
import 'package:test/test.dart';

(int, int) _slots(String path, int ps) {
  final b = File(path).readAsBytesSync();
  final bd = ByteData.sublistView(b);
  return (bd.getUint64(16, Endian.little), bd.getUint64(ps + 16, Endian.little));
}

Future<(String, Engine)> _fresh(int vlogBytes) async {
  final path =
      '${Directory.systemTemp.createTempSync('sbrules-').path}/db.cryptand';
  await DatabaseFile.save(
      Database(engine: Engine(valueCodec: 0, pageSize: 4096)), path);
  final e = (await DatabaseFile.open(path)).engine..vlog.segmentBytes = vlogBytes;
  return (path, e);
}

void main() {
  vectorRules();
  spatialCheck();
  mergedSession();
  vectorGraphCheck();
  syncedPageCountRules();
  reopenSlotCheck();
  cleanCloseTail();
  superblockConstants();
  syncWindowTiming();
  collectionFreeSynced();
  convertFinishesJobs();
  tailCutWaitsForBothSlots();
  test('01 §2.2: the session publish precedes the first write, synced', () async {
    final (path, e) = await _fresh(64 << 20);
    final (a0, b0) = _slots(path, 4096);
    final before = a0 > b0 ? a0 : b0;
    expect(e.needJump, isTrue);
    await e.put(16, CNitriteId(1), Uint8List(9000)); // a value-log append
    final (a, b) = _slots(path, 4096);
    expect(a > b ? a : b, before + (1 << 32), reason: 'jumped before the write');
    expect(e.store.syncedCommit, before + (1 << 32));
    // The segment the append opened carries a seed past the jump.
    expect(e.vlog.segments.values.every((s) => s.crcSeed > before + (1 << 32)),
        isTrue);
    await e.close();
  });

  test('10 §7: os commits past sync_window publish synced', () async {
    final (_, e) = await _fresh(64 << 10);
    var synced = 0;
    for (var i = 0; i < 40; i++) {
      await e.put(16, CNitriteId(i), Uint8List(5000));
      await e.commit(durability: Durability.os);
      if (e.durabilityAchieved == Durability.sync) synced++;
    }
    // ~200 KB of values (plus pages) against a 64 KiB window.
    expect(synced, inInclusiveRange(2, 12));
    expect(synced, lessThan(40), reason: 'every os commit synced');
    await e.close();
  });

  test('01 §6: an extent written and freed after S waits for a synced one',
      () async {
    final (_, e) = await _fresh(64 << 20);
    await e.put(16, CNitriteId(0), Uint8List(10));
    await e.commit(durability: Durability.os);
    final s = e.store.syncedCommit;
    final p = e.store.allocExtent(1);
    e.store.write(p, Uint8List(4096));
    e.store.freeExtent(p, 1);
    final q = e.store.allocExtent(1);
    expect(q, isNot(p), reason: 'reused before a synced superblock');
    expect(e.store.syncedCommit, s);
    await e.close();
  });

  test('01 §6: the first superblock naming an extent begun before S is synced',
      () async {
    final (_, e) = await _fresh(64 << 20);
    await e.put(16, CNitriteId(0), Uint8List(10));
    await e.commit(durability: Durability.os);
    e.store.held[e.store.allocExtent(1)] = (0, 1); // a job output, unnamed
    await e.commit(durability: Durability.sync); // a new S
    e.store.held.clear(); // the job finishes: the next superblock names it
    await e.put(16, CNitriteId(1), Uint8List(10));
    await e.commit(durability: Durability.os);
    expect(e.durabilityAchieved, Durability.sync);
    await e.close();
  });

  test('04 §6.2: a record verifies only under its segment life\'s crc_seed',
      () {
    final store = PageStore(pageSize: 4096)..commitId = 7;
    final seg = VlogSegment(
        id: 1,
        tier: VlogTier.hot,
        heatClass: 0,
        pageSize: 4096,
        capacity: 4 * 4096 - VlogSegment.dataOffset,
        store: store);
    expect(seg.crcSeed, 7);
    final ptr = seg.append(16, Uint8List(3), Uint8List(100), seq: 5)!;
    expect(seg.recordAt(ptr.offset).$2.seq, 5);
    seg.crcSeed = 7 + (1 << 32); // the same bytes, read in a later life
    expect(() => seg.recordAt(ptr.offset), throwsA(isA<CorruptionException>()));
  });

  // 04 §6.2 seal at open, after a crash rather than a clean close.
  Map<int, CDoc> tree7(String path) {
    final raf = File(path).openSync();
    try {
      final b = raf.readSync(2 * 4096);
      final x = Superblock.tryDecode(Uint8List.sublistView(b, 0, 4096));
      final y = Superblock.tryDecode(Uint8List.sublistView(b, 4096));
      final sb = (y == null || (x != null && x.commitId > y.commitId)) ? x! : y;
      final store =
          PageStore.onFile(raf, pageSize: 4096, pageCount: sb.pageCount);
      final t = CowTree(store,
          treeId: TreeId.vlogStats,
          root: sb.vlogStatsRoot,
          rootNonce: sb.rootNonces[4]);
      return {
        for (final (k, v) in t.scan())
          ((decodeKey(k) as CInt).magnitude).lo: decodeValue(v) as CDoc
      };
    } finally {
      raf.closeSync();
    }
  }

  int u(CDoc d, String f) => ((d[f]! as CInt).magnitude).lo;
  bool sealed(CDoc d) => (d['sealed'] as CBool?)?.value ?? false;

  test('04 §6.2: a crash leaves a segment open; the next writer seals, trims '
      'and publishes it; a read-only open writes nothing', () async {
    final (path, e) = await _fresh(1 << 20);
    await e.put(16, CNitriteId(1), Uint8List(9000));
    await e.commit(durability: Durability.sync);
    final crash = '$path.crash';
    File(path).copySync(crash); // a kill: the segment is open in the file
    await e.close();
    final open0 = tree7(crash).entries.where((d) => !sealed(d.value)).toList();
    expect(open0, hasLength(1));
    final id = open0.single.key;
    final full = u(open0.single.value, 'pages');

    // 3. A read-only open changes no byte.
    final bytes = File(crash).readAsBytesSync();
    final r = DatabaseFile.openReadOnly(crash);
    expect(r.engine.get(16, CNitriteId(1)), hasLength(9000));
    await r.engine.close();
    expect(File(crash).readAsBytesSync(), bytes);

    // 1-2. A writer seals at open; a commit with nothing else to say about
    // the segment still publishes the seal, its pages lowered and freed.
    final w = (await DatabaseFile.open(crash)).engine;
    await w.commit(durability: Durability.sync);
    await w.close();
    final after = tree7(crash)[id]!;
    expect(sealed(after), isTrue, reason: 'the seal was not published');
    expect(u(after, 'pages'), lessThan(full), reason: 'the tail was not trimmed');
    final back = (await DatabaseFile.open(crash)).engine;
    final v = back.verifyStructure();
    expect(v.isSound, isTrue, reason: '$v');
    expect(back.get(16, CNitriteId(1)), hasLength(9000));
    await back.close();
  });
}

void vectorRules() {
  test('09 §6 (F-265): a changed vector takes a new slot; the commit is synced',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('sbvec-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(engine: Engine(valueCodec: 0, pageSize: 4096)), path);
    final db = await DatabaseFile.open(path);
    final e = db.engine;
    final c = await db.createCollection('c');
    final idx = await c.createVectorIndex('emb', dim: 2, initialSlots: 8);
    await c.put(CNitriteId(1), CDoc({'emb': CVector.f32([1, 0])}));
    await e.commit(durability: Durability.sync);
    final old = idx.region.readVector(1);
    // A commit with no region bytes stays os.
    await c.put(CNitriteId(2), CDoc({'x': CInt.of(NumType.u64, 1)}));
    await e.commit(durability: Durability.os);
    expect(e.durabilityAchieved, isNot(Durability.sync));
    await c.put(CNitriteId(1), CDoc({'emb': CVector.f32([5, 5])}));
    expect(idx.region.readVector(1), old, reason: 'slot 1 was overwritten');
    await e.commit(durability: Durability.os);
    expect(e.durabilityAchieved, Durability.sync);
    expect(idx.search([5, 5], 1).single.$1, 1);
    expect(idx.verifyMaps(), isEmpty);
    expect(idx.size, 1);
    await e.close();
  });
}

void spatialCheck() {
  test('01 §2.2: the open check walks a spatial index\'s tree', () async {
    final path =
        '${Directory.systemTemp.createTempSync('sbsp-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(engine: Engine(valueCodec: 0, pageSize: 4096)), path);
    var db = await DatabaseFile.open(path);
    final c = await db.createCollection('c');
    final sp = await c.createSpatialIndex('loc');
    CDoc at(double x) => CDoc({
          'loc': CGeometry(encodeWkb(Geometry(
              type: GeometryType.point,
              hasZ: false,
              hasM: false,
              coords: [Coord(x, x)])))
        });
    for (var i = 1; i <= 5; i++) {
      await c.put(CNitriteId(i), at(i.toDouble()));
    }
    await db.engine.commit(durability: Durability.sync);
    for (var i = 6; i <= 300; i++) {
      await c.put(CNitriteId(i), at(i.toDouble()));
    }
    await db.engine.commit(durability: Durability.os);
    expect(db.engine.durabilityAchieved, isNot(Durability.sync));
    // A power cut lost the new R-tree root; everything else of U landed.
    final root = sp.tree.root;
    db.engine.multiproc?.sidecar?.close();
    db.engine.onClose!();
    final f = File(path).openSync(mode: FileMode.append);
    f
      ..setPositionSync(root * 4096)
      ..writeFromSync(Uint8List(4096))
      ..closeSync();
    db = await DatabaseFile.open(path);
    final c2 = db.collection('c')!;
    expect(c2.all.length, 5, reason: 'U was kept with a lost R-tree page');
    expect(c2.spatialIndexes.single.tree.size, 5);
    expect(db.engine.verifyStructure(claims: db.indexClaims()).findings
        .where((f) => f.kind != FindingClass.warning), isEmpty);
    await db.engine.close();
  });
}

void mergedSession() {
  test('14 §4.1: the session publish and the nonce raise are one write',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('sbnonce-').path}/db.cryptand';
    final cred = Uint8List.fromList(List.filled(32, 7));
    var db = await DatabaseFile.create(path,
        credential: cred, kdf: Keyslot.kdfRaw);
    await db.engine.put(16, CNitriteId(1), Uint8List(10));
    await db.engine.commit(durability: Durability.sync);
    final ps = db.engine.store.pageSize;
    await db.engine.close();
    final before = File(path).readAsBytesSync();
    final bd0 = ByteData.sublistView(before);
    final (a0, b0) = _slots(path, ps);
    db = await DatabaseFile.open(path, key: cred);
    final after = File(path).readAsBytesSync();
    final bd = ByteData.sublistView(after);
    bool same(int slot) {
      for (var i = slot * ps; i < slot * ps + 4096; i++) {
        if (before[i] != after[i]) return false;
      }
      return true;
    }
    final changed = [0, 1].where((x) => !same(x)).toList();
    expect(changed.length, 1, reason: 'one superblock write at open');
    final o = changed.single * ps;
    expect(after.sublist(2 * ps), before.sublist(2 * ps),
        reason: 'a page was written at open');
    expect(bd.getUint64(o + 16, Endian.little),
        (a0 > b0 ? a0 : b0) + (1 << 32));
    final n0 = [0, ps].map((x) => bd0.getUint64(x + 288, Endian.little));
    expect(bd.getUint64(o + 288, Endian.little),
        n0.reduce((x, y) => x > y ? x : y) + (1 << 20));
    expect(db.engine.needJump, isFalse);
    await db.engine.put(16, CNitriteId(2), Uint8List(10));
    await db.engine.commit(durability: Durability.os);
    await db.engine.close();
    db = await DatabaseFile.open(path, key: cred);
    expect(db.engine.get(16, CNitriteId(2)), isNotNull);
    await db.engine.close();
  });
}

void vectorGraphCheck() {
  test('01 §2.2: the open check walks a vector_graph tree', () async {
    final path =
        '${Directory.systemTemp.createTempSync('sbvg-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(engine: Engine(valueCodec: 0, pageSize: 4096)), path);
    var db = await DatabaseFile.open(path);
    final c = await db.createCollection('c');
    final idx = await c.createVectorIndex('emb', dim: 2, initialSlots: 1024);
    for (var i = 1; i <= 5; i++) {
      await c.put(CNitriteId(i), CDoc({'emb': CVector.f32([i.toDouble(), 0])}));
    }
    await db.engine.commit(durability: Durability.sync);
    for (var i = 6; i <= 400; i++) {
      await c.put(CNitriteId(i), CDoc({'emb': CVector.f32([i.toDouble(), 1])}));
    }
    // 09 §6 makes this commit synced; skipping that rule here is the only
    // way to get an unsynced U with new graph pages to check.
    db.engine.store.syncNext = false;
    await db.engine.commit(durability: Durability.os);
    expect(db.engine.durabilityAchieved, isNot(Durability.sync));
    final root = idx.descriptor.root!;
    db.engine.multiproc?.sidecar?.close();
    db.engine.onClose!();
    final f = File(path).openSync(mode: FileMode.append);
    f
      ..setPositionSync(root * 4096)
      ..writeFromSync(Uint8List(4096))
      ..closeSync();
    db = await DatabaseFile.open(path);
    final c2 = db.collection('c')!;
    expect(c2.all.length, 5, reason: 'U was kept with a lost graph page');
    expect(c2.vectorIndexes.single.size, 5);
    await db.engine.close();
  });
}

/// F-261 two-slot rule: every valid slot names only pages the file holds.
void _slotsFit(String path, int ps) {
  final b = File(path).readAsBytesSync();
  for (final off in [0, ps]) {
    final sb = Superblock.tryDecode(Uint8List.sublistView(b, off, off + 4096));
    if (sb == null) continue;
    expect(sb.pageCount * ps, lessThanOrEqualTo(b.length),
        reason: 'slot at $off names pages past the end');
  }
}

void syncedPageCountRules() {
  final cred = Uint8List.fromList(List.filled(32, 9));
  Future<(String, Database)> grown() async {
    final path =
        '${Directory.systemTemp.createTempSync('sbpc-').path}/db.cryptand';
    final db = await DatabaseFile.create(path,
        credential: cred, kdf: Keyslot.kdfRaw);
    await db.engine.put(16, CNitriteId(0), Uint8List(10));
    await db.engine.commit(durability: Durability.sync);
    return (path, db);
  }

  Future<void> growOs(Database db) async {
    for (var i = 1; i <= 300; i++) {
      await db.engine.put(16, CNitriteId(i), Uint8List(3000));
    }
    await db.engine.commit(durability: Durability.os);
    await db.engine.flush(); // no WAL: a kill keeps only flushed data
    await db.engine.commit(durability: Durability.os);
  }

  Future<void> shrinkSync(Database db) async {
    for (var i = 1; i <= 300; i++) {
      await db.engine.remove(16, CNitriteId(i));
    }
    for (var r = 0; r < 4; r++) {
      await db.engine.commit(durability: Durability.sync);
      await db.engine.compact();
    }
  }

  test('F-266: a nonce raise sets syncedPageCount from its image', () async {
    nonceGap = 64; // raises between os commits
    try {
      final (path, db) = await grown();
      final e = db.engine;
      var raises = 0;
      var lastOs = false;
      for (var i = 1; i <= 300; i++) {
        final c = e.slotCeiling;
        await e.put(16, CNitriteId(i), Uint8List(3000)); // value-log nonces
        final raised = e.slotCeiling != c;
        if (i % 2 == 0) {
          await e.commit(durability: Durability.os);
          lastOs = e.durabilityAchieved != Durability.sync;
        }
        if (raised && lastOs) {
          raises++;
          expect(e.syncedPageCount, e.superblock!.pageCount,
              reason: 'raise $raises kept the old page count');
        }
      }
      expect(raises, greaterThan(0), reason: 'no raise over an os U');
      await e.commit(durability: Durability.os);
      final ps = db.engine.store.pageSize;
      await shrinkSync(db);
      _slotsFit(path, ps);
      await db.engine.close();
    } finally {
      nonceGap = kNonceGap;
    }
  });

  test('F-266: the session publish of an accepted U sets syncedPageCount',
      () async {
    var (path, db) = await grown();
    await growOs(db);
    db.engine.multiproc?.sidecar?.close();
    db.engine.onClose!(); // a kill: U stays, unsynced
    db = await DatabaseFile.open(path, key: cred);
    expect(db.engine.get(16, CNitriteId(300)), isNotNull, reason: 'U taken');
    expect(db.engine.syncedPageCount, db.engine.superblock!.pageCount);
    final ps = db.engine.store.pageSize;
    await shrinkSync(db);
    _slotsFit(path, ps);
    await db.engine.close();
  });
}

void reopenSlotCheck() {
  test('F-269: after a reopen a slot still in the graph is not reused',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('sbslot-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(engine: Engine(valueCodec: 0, pageSize: 4096)), path);
    var db = await DatabaseFile.open(path);
    var c = await db.createCollection('c');
    await c.createVectorIndex('emb', dim: 2, initialSlots: 64);
    for (var i = 1; i <= 3; i++) {
      await c.put(CNitriteId(i), CDoc({'emb': CVector.f32([i.toDouble(), 0])}));
    }
    await db.engine.commit(durability: Durability.sync); // S maps slot 3
    await c.remove(CNitriteId(3)); // the highest slot, unmapped
    await db.engine.flush();
    await db.engine.commit(durability: Durability.os);
    db.engine.multiproc?.sidecar?.close();
    db.engine.onClose!();
    db = await DatabaseFile.open(path);
    c = db.collection('c')!;
    expect(c.get(CNitriteId(3)), isNull, reason: 'U taken');
    await c.put(CNitriteId(4), CDoc({'emb': CVector.f32([9, 9])}));
    // Power cut before the commit: the newest slot is torn.
    db.engine.multiproc?.sidecar?.close();
    db.engine.onClose!();
    final (a, b) = _slots(path, 4096);
    final f = File(path).openSync(mode: FileMode.append);
    f
      ..setPositionSync((a > b ? 0 : 1) * 4096)
      ..writeFromSync(Uint8List(4096))
      ..closeSync();
    db = await DatabaseFile.open(path);
    c = db.collection('c')!;
    expect(c.get(CNitriteId(3)), isNotNull, reason: 'fell back to S');
    expect(c.vectorIndexes.single.region.readVector(3), [3.0, 0.0],
        reason: 'slot 3 was overwritten');
    await db.engine.close();
  });
}

void cleanCloseTail() {
  test('10 §10 step 4: a clean close releases the tail the other slot names',
      () async {
    final (path, e) = await _fresh(64 << 20);
    for (var i = 0; i < 300; i++) {
      await e.put(16, CNitriteId(i), Uint8List(3000));
    }
    await e.commit(durability: Durability.sync);
    for (var i = 0; i < 300; i++) {
      await e.remove(16, CNitriteId(i));
    }
    await e.compact();
    await e.commit(durability: Durability.sync); // frees, not yet cuttable
    await e.close(); // the final commit cuts; the other slot names more
    final b = File(path).readAsBytesSync();
    final pages = [0, 4096].map((o) =>
        Superblock.tryDecode(Uint8List.sublistView(b, o, o + 4096))!.pageCount);
    final big = pages.reduce((x, y) => x > y ? x : y);
    expect(b.length, big * 4096, reason: 'not cut to page_count');
    expect(pages.toSet().length, 1, reason: 'the other slot still names $pages');
    expect(b.length, lessThan(300 * 3000), reason: 'nothing was released');
  });
}

void superblockConstants() {
  test('F-271: filter bits and readahead come from the superblock', () async {
    final path =
        '${Directory.systemTemp.createTempSync('sbconst-').path}/db.cryptand';
    final cred = Uint8List.fromList(List.filled(32, 7));
    var db = await DatabaseFile.create(path,
        credential: cred, kdf: Keyslot.kdfRaw, profile: Profile.mobile);
    var e = db.engine;
    await e.put(16, CNitriteId(1), Uint8List(10));
    await e.flush();
    await e.commit(durability: Durability.sync);
    final first = e.manifest.all.single;
    expect(first.level < e.lastLevel, isTrue);
    expect(e.segment(first).header.filterBitsPerKey, 12,
        reason: 'mobile upper');
    e
      ..filterBitsUpper = 13
      ..readaheadWindow = 77;
    await e.commit(durability: Durability.sync);
    await e.close();
    db = await DatabaseFile.open(path, key: cred);
    e = db.engine;
    expect(
        (e.filterBitsUpper, e.readaheadWindow, e.memtableShards), (13, 77, 1));
    await e.put(16, CNitriteId(2), Uint8List(10));
    await e.flush();
    await e.commit(durability: Durability.sync);
    final fresh =
        e.manifest.all.map((r) => r.segmentId).reduce((a, b) => a > b ? a : b);
    expect(
        e
            .segment(e.manifest.all.firstWhere((r) => r.segmentId == fresh))
            .header
            .filterBitsPerKey,
        13);
    await e.close();
  });
}

void syncWindowTiming() {
  test('10 §7: w is read after the tree pages; maintenance keeps the asked mode',
      () async {
    final (_, e) = await _fresh(64 << 20);
    await e.put(16, CNitriteId(1), Uint8List(9000)); // a value-log append
    e.vlog.flushTails(); // its bytes written before step E
    final f = e.store.file!;
    // One byte short of the window: only the commit's tree pages cross it.
    e.writtenAtSync = bytesWrittenTo(f) - e.vlog.segmentBytes + 1;
    expect(e.syncWindowDue, isFalse);
    await e.commit(durability: Durability.os);
    expect(e.durabilityAchieved, Durability.sync);
    expect(e.store.syncedCommit, e.commitId);
    expect(e.maintDurability, Durability.os,
        reason: 'the asked mode, not the window-upgraded one');
    await e.close();
  });
}

void collectionFreeSynced() {
  test('04 §6.8: the superblock carrying a collection free is synced, under os',
      () async {
    final (_, e) = await _fresh(64 << 10);
    final pub = e.publisher!;
    final log = <(Durability, int, Set<int>)>[];
    e.publisher = (d) {
      pub(d);
      log.add((
        e.durabilityAchieved,
        e.vlog.segments.length,
        {for (final v in e.vlog.segments.values) v.startPage}
      ));
    };
    for (var round = 0; round < 6; round++) {
      for (var i = 0; i < 30; i++) {
        await e.put(16, CNitriteId(i), Uint8List(5000)..[0] = round);
        await e.commit(durability: Durability.os);
      }
    }
    await e.collect(); // maintenance commits in the asked mode, os
    for (var i = 0; i < 30; i++) {
      await e.put(16, CNitriteId(100 + i), Uint8List(5000));
      await e.commit(durability: Durability.os);
    }
    var frees = 0, osAfter = 0, reused = false;
    final freed = <int>{};
    for (var i = 1; i < log.length; i++) {
      final gone = log[i - 1].$3.difference(log[i].$3);
      if (gone.isNotEmpty && log[i].$2 < log[i - 1].$2) {
        frees++;
        expect(log[i].$1, Durability.sync, reason: 'commit $i carries a free');
        freed.addAll(gone);
        if (i + 1 < log.length && log[i + 1].$1 == Durability.os) osAfter++;
      }
      if (log[i].$3.difference(log[i - 1].$3).any(freed.contains)) {
        reused = true;
      }
    }
    expect(frees, greaterThan(0), reason: 'no collection ran');
    expect(osAfter, greaterThan(0), reason: 'commits after a free stay os');
    expect(reused, isTrue, reason: 'a freed extent was reused');
    await e.close();
  });
}

void convertFinishesJobs() {
  test('14 §8.3: encrypt() finishes a running job before the switch', () async {
    final path =
        '${Directory.systemTemp.createTempSync('sbconv-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(engine: Engine(valueCodec: 0, pageSize: 4096)), path);
    final db = await DatabaseFile.open(path);
    final e = db.engine
      ..vlog.segmentBytes = 64 << 10
      ..maintPace = 0; // no credit: maintain() leaves dead bytes alone
    for (var n = 0; n < 150; n++) {
      await e.put(16, CNitriteId(n % 30), Uint8List(5000)..[0] = n);
      await e.commit(durability: Durability.os);
    }
    expect(e.startCollection(), isTrue); // one step of a collection job
    expect(e.jobsRunning, isTrue);
    await db.encrypt(List<int>.filled(32, 3), kdf: Keyslot.kdfRaw);
    expect(e.jobsRunning, isFalse);
    expect(e.verifyStructure(claims: db.indexClaims()).findings
        .where((f) => f.kind != FindingClass.warning), isEmpty);
    await e.close();
  });
}

void tailCutWaitsForBothSlots() {
  test('01 §6: a tail cut the other slot blocks lands at the next synced commit',
      () async {
    final (_, e) = await _fresh(64 << 10);
    final ps = e.store.pageSize;
    await e.put(16, CNitriteId(1), Uint8List(10));
    await e.commit(durability: Durability.sync);
    // As if S named 100 more pages, since freed: the file still holds them.
    final raf = e.store.file!;
    raf.truncateSync((e.store.pageCount + 100) * ps);
    e.syncedPageCount = e.store.pageCount + 100;
    await e.put(16, CNitriteId(2), Uint8List(10));
    await e.commit(durability: Durability.sync);
    expect(raf.lengthSync(), greaterThan(e.store.pageCount * ps),
        reason: 'S still names the longer file, so the cut waits');
    await e.put(16, CNitriteId(3), Uint8List(10));
    await e.commit(durability: Durability.sync);
    expect(raf.lengthSync(), e.store.pageCount * ps,
        reason: 'both slots are within page_count now: the cut lands');
    await e.close();
  });
}
