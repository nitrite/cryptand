/// M9.3: value-log moves scanned in another isolate.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

void main() {
  test(skip: 'CFF 1.x mechanism removed in 2.0 (04 §6.3, §6.9); deleted in N4', 'M9.3: moves scanned off-isolate keep every write, delete and range',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-m93-').path}/db.cryptand';
    await DatabaseFile.save(
        Database(
            engine: Engine(
                valueCodec: 0,
                memtableEntries: 500,
                vlogSegmentBytes: 1 << 20,
                levels: const LevelPolicy(levelCount: 2))),
        path);
    var e = (await DatabaseFile.open(path)).engine
      ..compactionStepBytes = 64 << 10;
    const n = 1000;
    final model = <int, int>{}; // key -> round; absent = deleted
    Uint8List v(int round) => Uint8List(4096)..fillRange(0, 4096, round);
    for (var round = 1; round <= 12; round++) {
      for (var i = 0; i < n; i++) {
        final k = (i * 7919) % n;
        if (k % 3 == round % 3) continue;
        await e.put(16, CNitriteId(k), v(round));
        model[k] = round;
        // Writes that race a scan in flight: deletes and a range delete.
        if (i % 97 == 0) {
          final d = (k + 1) % n;
          await e.remove(16, CNitriteId(d));
          model.remove(d);
        }
      }
      if (round.isEven) {
        final lo = round * 37 % (n - 20);
        await e.removeRange(16, CNitriteId(lo), CNitriteId(lo + 20));
        for (var k = lo; k < lo + 20; k++) {
          model.remove(k);
        }
      }
      await e.commit();
    }
    expect(e.workerJobs, greaterThan(0), reason: 'no scan left the isolate');
    // Keys written before a scan starts are in its view: most survivors are
    // rewritten without a lookup (none were while a job was always pending).
    expect(e.workerFastMoves, greaterThan(0), reason: 'fast path never taken');
    void check(Engine e) {
      for (var k = 0; k < n; k++) {
        final m = model[k];
        expect(e.get(16, CNitriteId(k)), m == null ? isNull : v(m),
            reason: 'key $k');
      }
      expect(e.verifyStructure().isSound, isTrue);
    }

    check(e);
    await e.compact();
    check(e);
    await e.close();
    e = (await DatabaseFile.open(path)).engine;
    check(e);
    await e.close();
  });
}
