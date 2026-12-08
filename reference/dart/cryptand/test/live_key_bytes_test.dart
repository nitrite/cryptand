/// 04 §6.7: `live_key_bytes` is exact — CKE key plus inline value per live
/// entry, a VLOG pointer adds no value bytes, a tombstone counts 0 (ba9f6d8).
library;

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

void main() {
  test('live_key_bytes stays exact through deletes, compaction and reopen',
      () async {
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-lkb-').path}/db.cryptand';
    await DatabaseFile.save(Database(engine: Engine(inlineMax: 64)), path);
    var e = (await DatabaseFile.open(path)).engine;
    final model = <int, int>{}; // key -> share
    int ckeLen(int k) => encodeKey(CNitriteId(k)).length;
    final rnd = Random(7);
    for (var round = 0; round < 6; round++) {
      for (var n = 0; n < 400; n++) {
        final k = rnd.nextInt(300);
        if (rnd.nextInt(5) == 0) {
          await e.remove(16, CNitriteId(k));
          model.remove(k);
        } else {
          final len = rnd.nextBool() ? 20 : 200; // inline or value log
          await e.put(16, CNitriteId(k), Uint8List(len)..[0] = n);
          model[k] = ckeLen(k) + (len > 64 ? 0 : len);
        }
      }
      final lo = rnd.nextInt(250);
      await e.removeRange(16, CNitriteId(lo), CNitriteId(lo + 20));
      model.removeWhere((k, _) => k >= lo && k < lo + 20);
      await e.commit(durability: Durability.full);
      if (round.isOdd) await e.compact();
      expect(e.liveKeyBytes, model.values.fold<int>(0, (a, b) => a + b),
          reason: 'round $round');
    }
    await e.close();
    e = (await DatabaseFile.open(path)).engine;
    expect(e.liveKeyBytes, model.values.fold<int>(0, (a, b) => a + b));
    await e.close();
  });
}
