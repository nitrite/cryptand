import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

/// F-259, 04 §5: a RANGE_DELETE is not a version of a key, so above the last
/// level it never lets a job drop the PUT at its start key.
Future<int> upperEntries(List<String> ops) async {
  final e = Engine(levels: LevelPolicy(l0Trigger: ops.length));
  final k = CNitriteId(5), end = CNitriteId(9);
  for (final op in ops) {
    if (op == 'put') {
      await e.put(16, k, Uint8List(100));
    } else {
      await e.removeRange(16, k, end);
    }
    await e.commit();
    await e.flush();
  }
  for (var i = 0; i < 20; i++) {
    await e.commit();
  }
  expect(e.manifest.all.every((m) => m.level != 0), isTrue,
      reason: 'L0 was never compacted');
  return e.manifest.all
      .where((m) => m.level < e.lastLevel)
      .fold<int>(0, (a, m) => a + m.entries);
}

void main() {
  test('F-259: range delete, then PUT at its start key: both kept', () async {
    expect(await upperEntries(['put', 'rd']), 2);
  });
  test('F-259: PUT, range delete, PUT: the older PUT drops for the newer one',
      () async {
    // Newest first: PUT(3) RD(2) PUT(1). PUT(1) is dropped by PUT(3) alone.
    expect(await upperEntries(['put', 'rd', 'put']), 2);
  });
}
