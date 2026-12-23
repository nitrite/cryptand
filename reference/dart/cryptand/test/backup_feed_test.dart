/// `spec/13-operations.md` §2 (backup), §5 (the space-management API) and
/// §7 (the change feed).
///
/// Two of §2's rules are security rules, and both are tested here rather than
/// described: a backup must not copy the source's `database_uuid`, because on
/// an encrypted file that shares a content key; and the ciphertext copy is the
/// one exception, for exactly that reason.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

import '../bench/harness.dart';

const int tree = 17;
Uint8List doc(NameDict d, int i) => encodeValue(benchDoc(i), dict: d);
Uint8List uuid(int seed) =>
    Uint8List.fromList([for (var i = 0; i < 16; i++) (seed * 31 + i) & 0xFF]);

void main() {
  late NameDict dict;
  setUp(() => dict = benchDict());

  group('backup, section 2', () {
    final key = Uint8List(32)..fillRange(0, 32, 5);
    Uint8List row(int i) =>
        Uint8List(i.isEven ? 5000 : 10)..fillRange(0, i.isEven ? 5000 : 10, i);

    late Directory dir;
    setUp(() => dir = Directory.systemTemp.createTempSync('cryptand-backup'));
    tearDown(() => dir.deleteSync(recursive: true));

    Future<void> put(Database db, int from, int to) async {
      for (var i = from; i < to; i++) {
        await db.engine.put(tree, CNitriteId(i), row(i));
      }
    }

    Future<Database> source(String path, {required bool encrypted}) async {
      if (encrypted) {
        final db = await DatabaseFile.create(path,
            credential: key, kdf: Keyslot.kdfRaw);
        await db.createCollection('c');
        return db;
      }
      final db = Database(engine: Engine());
      await db.createCollection('c');
      db.engine.databaseUuid = uuid(1);
      await DatabaseFile.save(db, path);
      return DatabaseFile.open(path);
    }

    Future<void> check(String path, List<int>? cred, int rows, Uint8List src,
        {required bool sameUuid, required String what}) async {
      final db = await DatabaseFile.open(path, key: cred);
      expect(db.catalog.all.map((d) => d.$1), contains('c'), reason: what);
      expect(compareKeys(db.engine.databaseUuid, src) == 0, sameUuid,
          reason: '$what: uuid');
      for (var i = 0; i < rows + 10; i++) {
        expect(db.engine.get(tree, CNitriteId(i)), i < rows ? row(i) : null,
            reason: '$what: row $i');
      }
      final r = db.engine.verifyStructure(claims: db.indexClaims());
      expect(r.isSound, isTrue, reason: '$what: $r');
      await db.engine.close();
    }

    for (final encrypted in [false, true]) {
      test('every mode restores the last commit, encrypted=$encrypted (F-300)',
          () async {
        final path = '${dir.path}/src', dst = '${dir.path}/dst';
        final mode =
            encrypted ? BackupMode.ciphertextCopy : BackupMode.plaintext;
        final cred = encrypted ? key : null;
        final db = await source(path, encrypted: encrypted);
        final id = Uint8List.fromList(db.engine.databaseUuid);
        await put(db, 0, 40);
        await db.engine.commit();
        await put(db, 40, 44); // uncommitted: in a segment, then in memory
        await db.engine.flush();
        await put(db, 44, 48);

        final full = await Backup.full(db, dst, mode: mode);
        expect(full.warnings, encrypted ? isNotEmpty : isEmpty);
        await check(dst, cred, 40, id, sameUuid: encrypted, what: 'full');
        await expectLater(Backup.full(db, path, mode: mode),
            throwsA(isA<InvalidArgumentException>()));
        if (encrypted) {
          await expectLater(Backup.full(db, '${dir.path}/no'),
              throwsA(isA<InvalidArgumentException>()));
          final plain = await Backup.full(db, '${dir.path}/plain',
              mode: BackupMode.decryptedDowngrade);
          expect(plain.warnings.single, contains('UNENCRYPTED'));
          await check('${dir.path}/plain', null, 40, id,
              sameUuid: false, what: 'downgrade');
          await Backup.full(db, '${dir.path}/re',
              mode: BackupMode.reEncrypted,
              password: Uint8List.fromList('other'.codeUnits));
          await check(
              '${dir.path}/re', Uint8List.fromList('other'.codeUnits), 40, id,
              sameUuid: false, what: 're-encrypted');
        }
        await db.engine.commit();
        await put(db, 48, 60);
        await db.engine.commit();
        final inc = await Backup.incremental(db, dst);
        expect(inc.segmentsCopied, greaterThan(0));
        expect(inc.vlogSegmentsCopied, greaterThan(0));
        // Nothing changed since: only the superblock slots are written.
        final none = await Backup.incremental(db, dst);
        expect((none.segmentsCopied, none.vlogSegmentsCopied), (0, 0));
        await check(dst, cred, 60, id, sameUuid: encrypted, what: 'incremental');
        await db.engine.close();
        await check(path, cred, 60, id, sameUuid: true, what: 'source');
        expect(dir.listSync().where((f) => f.path.contains('.backup')), isEmpty);
      });
    }
  });

  group('the change feed, section 7', () {
    test('it is off by default, because it costs a write per mutation', () async {
      final e = Engine(memtableEntries: 100);
      for (var i = 0; i < 50; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, i));
      }
      expect(e.changeFeed.all, isEmpty);
    });

    test('entries land in the same batch as the mutation', () async {
      final e = Engine(memtableEntries: 100)..changeFeedTrees.add(tree);
      await e.put(tree, const CNitriteId(1), doc(dict, 1));
      await e.remove(tree, const CNitriteId(2));
      await e.removeRange(tree, const CNitriteId(10), const CNitriteId(20));

      final changes = e.changeFeed.read(tree).toList();
      expect(changes.map((c) => c.op), ['put', 'delete', 'range_delete']);
      // Seqs are the mutation's own, so the feed and the data cannot drift.
      expect(changes.map((c) => c.seq).toList(), [1, 2, 3]);
      expect(changes.first.id, const CNitriteId(1));
    });

    test('read_changes(tree, from_seq) is a sequential range scan', () async {
      final e = Engine(memtableEntries: 1000)..changeFeedTrees.add(tree);
      for (var i = 0; i < 100; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, i));
      }
      final from50 = e.changeFeed.read(tree, fromSeq: 50).toList();
      expect(from50.first.seq, 50);
      expect(from50.length, 51);
      // Already in seq order: "the feed just makes it addressable in seq
      // order", so a replication layer never sorts.
      final seqs = from50.map((c) => c.seq).toList();
      expect(seqs, equals([...seqs]..sort()));
    });

    test('the feed is per tree', () async {
      final e = Engine(memtableEntries: 1000)..changeFeedTrees.add(tree);
      await e.put(tree, const CNitriteId(1), doc(dict, 1));
      await e.put(18, const CNitriteId(1), doc(dict, 1)); // not enrolled
      expect(e.changeFeed.read(tree).length, 1);
      expect(e.changeFeed.read(18), isEmpty);
    });

    test('retention drops entries past changefeed_retain_seq', () async {
      final e = Engine(memtableEntries: 1000)..changeFeedTrees.add(tree);
      e.changeFeed.retainSeq = 20;
      for (var i = 0; i < 100; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, i));
      }
      final dropped = e.changeFeed.prune(newestSeq: 100);
      expect(dropped, greaterThan(0));
      expect(e.changeFeed.all.every((c) => c.seq >= 80), isTrue);
    });
  });

  group('the space-management API, section 5', () {
    test('compactStep is incremental and reports when more remains', () async {
      // Section 5: "all MUST be incremental and resumable... None may block
      // longer than max_foreground_stall_ms per step."
      final e = Engine(memtableEntries: 100, inlineMax: 1024)
        ..compactionStepBytes = 4096;
      for (var i = 0; i < 2000; i++) {
        await e.put(tree, CNitriteId(i), doc(dict, i));
        // F-264: the cap flushes at a commit, never inside a batch.
        if (i % 100 == 99) await e.commit();
      }
      var steps = 0;
      while (!(await e.compactStep()).done && steps < 1000) {
        steps++;
      }
      expect(steps, greaterThan(0), reason: 'it really took several steps');
      expect(e.scanTree(tree).length, 2000);
      expect(e.verifyStructure().isSound, isTrue);
    });

    test('collect reports what it did', () async {
      final e = Engine(memtableEntries: 100, inlineMax: 128);
      for (var i = 0; i < 400; i++) {
        await e.put(tree, CNitriteId(i % 40), doc(dict, i));
      }
      await e.compact();
      expect((await e.collect()).done, isTrue);
    });

    test('remove_key refuses to remove the last slot of an encrypted file', () async {
      // Section 5 and spec/14-security.md section 3.3: "An implementation MUST
      // refuse to remove the LAST occupied slot while cipher != 0 -- that is
      // crypto-erase, and it MUST be asked for by name."
      final e = Engine();
      final area = Uint8List(Keyslot.size * 4);
      final slot = Keyslot(
          state: Keyslot.occupied,
          kdf: Keyslot.kdfRaw,
          tCost: 0,
          mCostKib: 0,
          parallelism: 0,
          salt: Uint8List(32),
          wrapNonce: Uint8List(24),
          wrappedKey: Uint8List(32),
          wrapTag: Uint8List(16),
          label: 'k');
      area.setRange(0, Keyslot.size, slot.encode());

      expect(() => e.removeKey(area, 0, encrypted: true),
          throwsA(isA<InvalidArgumentException>()));
      // On an unencrypted file there is nothing to lose.
      expect(() => e.removeKey(area, 0, encrypted: false), returnsNormally);
    });

    test('crypto_erase zeroes every slot, irreversibly', () async {
      final e = Engine();
      final area = Uint8List(Keyslot.size * 4)..fillRange(0, 64, 0xAB);
      final erased = e.cryptoErase(area);
      expect(erased.every((b) => b == 0), isTrue);
    });
  });
}
