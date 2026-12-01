import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

void main() {
  test('F-233: levels grow with the last level and data stays readable', () {
    // Cap at L3: 4 x 16 KiB x 4^3 = 4 MiB.
    final e = Engine(segmentTargetBytes: 16384);
    final v = Uint8List(100)..fillRange(0, 100, 7);
    for (var i = 0; i < 60000; i++) {
      e.put(16, CNitriteId(i), v);
    }
    e.compact();
    expect(e.levels.levelCount, greaterThan(4));
    for (var l = 0; l < e.lastLevel; l++) {
      expect(e.refsAt(l), isEmpty, reason: 'level $l above the last');
    }
    expect(e.verify(), isEmpty);
    for (var i = 0; i < 60000; i += 97) {
      expect(e.get(16, CNitriteId(i)), v);
    }
  });
}
