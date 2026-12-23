import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

/// F-261: a tail cut, then the newest superblock slot torn, so the previous
/// superblock (larger page_count, tree 1 listing extents past the end) wins.
void main() {
  test('F-261: torn newest superblock after a tail cut reopens clean',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f261c-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(
            engine: Engine(valueCodec: 0, pageSize: 4096)
              ..setProfile(Profile.mobile)),
        path);
    var e = (await DatabaseFile.open(path)).engine;
    for (var i = 0; i < 2000; i++) {
      // keepers inline (no value-log segment), the rest freed by collect()
      await e.put(16, CNitriteId(i),
          i < 100 ? (Uint8List(20)..fillRange(0, 20, 1)) : Uint8List(5000));
    }
    await e.commit();
    for (var i = 100; i < 2000; i++) {
      await e.remove(16, CNitriteId(i));
    }
    await e.commit();
    await e.collect();
    var len = File(path).lengthSync();
    var prev = len;
    for (var n = 0; n < 12 && len >= prev; n++) {
      prev = len;
      await e.put(16, CNitriteId(5000 + n), Uint8List(10));
      await e.commit();
      len = File(path).lengthSync();
    }
    expect(len, lessThan(prev), reason: 'no commit cut the tail');
    final torn = e.commitId; // the cutting commit: tear its slot
    final tornSlot1 = e.syncedSlot;
    final crash = '$path.crash'; // the file as a power loss leaves it
    File(path).copySync(crash);
    await e.close();
    final raf = File(crash).openSync(mode: FileMode.append);
    raf.setPositionSync(tornSlot1 * 4096);
    raf.writeFromSync(Uint8List(64)..fillRange(0, 64, 0xEE));
    raf.closeSync();
    e = (await DatabaseFile.open(crash)).engine;
    expect(e.commitId, torn - 1, reason: 'the previous superblock');
    final v0 = e.verifyStructure();
    expect(v0.isSound, isTrue, reason: '$v0');
    for (var i = 0; i < 100; i++) {
      expect(e.get(16, CNitriteId(i)), Uint8List(20)..fillRange(0, 20, 1));
    }
    for (var i = 0; i < 3000; i++) {
      await e.put(
          16, CNitriteId(10000 + i), Uint8List(5000)..fillRange(0, 5000, 2));
    }
    await e.commit();
    await e.collect();
    final v = e.verifyStructure();
    expect(v.isSound, isTrue, reason: '$v');
    for (var i = 0; i < 100; i++) {
      expect(e.get(16, CNitriteId(i)), Uint8List(20)..fillRange(0, 20, 1));
    }
    for (var i = 0; i < 3000; i += 97) {
      expect(e.get(16, CNitriteId(10000 + i)),
          Uint8List(5000)..fillRange(0, 5000, 2));
    }
    await e.close();
  });
  test('F-261: os commits, then a synced cut; the slot before it reopens clean',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f261c-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(
            engine: Engine(valueCodec: 0, pageSize: 4096)
              ..setProfile(Profile.mobile)),
        path);
    var e = (await DatabaseFile.open(path)).engine;
    for (var i = 0; i < 2000; i++) {
      // keepers inline (no value-log segment), the rest freed by collect()
      await e.put(16, CNitriteId(i),
          i < 100 ? (Uint8List(20)..fillRange(0, 20, 1)) : Uint8List(5000));
    }
    await e.commit();
    for (var i = 100; i < 2000; i++) {
      await e.remove(16, CNitriteId(i));
    }
    await e.commit();
    await e.collect();
    var len = File(path).lengthSync();
    var prev = len;
    var prevS = 0;
    for (var n = 0; n < 60 && len >= prev; n++) {
      prev = len;
      prevS = e.store.syncedCommit;
      await e.put(16, CNitriteId(5000 + n), Uint8List(10));
      // `os` never truncates; only a synced commit may cut (10 §7).
      await e.commit(durability: n % 3 == 2 ? Durability.sync : Durability.os);
      len = File(path).lengthSync();
    }
    expect(len, lessThan(prev), reason: 'no commit cut the tail');
    final tornSlot = e.syncedSlot; // the cutting commit's slot: tear it
    final crash = '$path.crash'; // the file as a power loss leaves it
    File(path).copySync(crash);
    await e.close();
    final raf = File(crash).openSync(mode: FileMode.append);
    raf.setPositionSync(tornSlot * 4096);
    raf.writeFromSync(Uint8List(64)..fillRange(0, 64, 0xEE));
    raf.closeSync();
    e = (await DatabaseFile.open(crash)).engine;
    // CFF 2.0: the other slot holds S, the previous synced superblock.
    expect(e.commitId, prevS, reason: 'the previous synced superblock');
    final v0 = e.verifyStructure();
    expect(v0.isSound, isTrue, reason: '$v0');
    for (var i = 0; i < 100; i++) {
      expect(e.get(16, CNitriteId(i)), Uint8List(20)..fillRange(0, 20, 1));
    }
    for (var i = 0; i < 3000; i++) {
      await e.put(
          16, CNitriteId(10000 + i), Uint8List(5000)..fillRange(0, 5000, 2));
    }
    await e.commit();
    await e.collect();
    final v = e.verifyStructure();
    expect(v.isSound, isTrue, reason: '$v');
    for (var i = 0; i < 100; i++) {
      expect(e.get(16, CNitriteId(i)), Uint8List(20)..fillRange(0, 20, 1));
    }
    for (var i = 0; i < 3000; i += 97) {
      expect(e.get(16, CNitriteId(10000 + i)),
          Uint8List(5000)..fillRange(0, 5000, 2));
    }
    await e.close();
  });
}
