import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

void main() {
  test('F-233: levels grow with the last level and data stays readable', () async {
    // Cap at L3: 4 x 16 KiB x 4^3 = 4 MiB.
    final e = Engine(segmentTargetBytes: 16384, inlineMax: 1024); // inline: tests levels, not the vlog
    final v = Uint8List(100)..fillRange(0, 100, 7);
    for (var i = 0; i < 60000; i++) {
      await e.put(16, CNitriteId(i), v);
    }
    await e.commit(); // 2.0: compact() merges segments, not the memtable
    await e.compact();
    expect(e.levels.levelCount, greaterThan(4));
    // 04 §5.4: the publish that grows the tree leaves its data one level up.
    for (var l = 0; l < e.lastLevel - 1; l++) {
      expect(e.refsAt(l), isEmpty, reason: 'level $l above the last');
    }
    expect(e.verify(), isEmpty);
    for (var i = 0; i < 60000; i += 97) {
      expect(e.get(16, CNitriteId(i)), v);
    }
  });
}
