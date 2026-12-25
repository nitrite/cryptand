import 'dart:collection';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptand/src/cke.dart' show compareKeys;
import 'package:cryptand/src/memtable.dart';
import 'package:cryptand/src/segment.dart';
import 'package:test/test.dart';

void main() {
  // F-307: the packed memtable behaves as the map it replaced.
  test('behaves as a map', () {
    final r = Random(7);
    final m = Memtable();
    final want = SplayTreeMap<Uint8List, MemEntry>(compareKeys);
    Uint8List bytes(int n) =>
        Uint8List.fromList([for (var i = 0; i < n; i++) r.nextInt(256)]);
    void same(Iterable<MemEntry> a, Iterable<MemEntry> b) {
      final x = a.iterator, y = b.iterator;
      while (x.moveNext()) {
        expect(y.moveNext(), isTrue);
        final p = x.current, q = y.current;
        if (compareKeys(p.internalKey, q.internalKey) != 0 ||
            compareKeys(p.value, q.value) != 0 ||
            p.valueKind != q.valueKind ||
            p.expiryMs != q.expiryMs) {
          fail('entries differ');
        }
      }
      expect(y.moveNext(), isFalse);
    }

    expect(m.isEmpty, isTrue);
    for (var i = 0; i < 40000; i++) {
      // Short keys, so some repeat; one value larger than a chunk.
      final e = MemEntry(bytes(1 + r.nextInt(4)), i % 5,
          bytes(i == 100 ? 600000 : r.nextInt(150)),
          expiryMs: i % 3 == 0 ? r.nextInt(1 << 32) - (1 << 31) : null);
      m.put(e);
      want[e.internalKey] = e;
    }
    expect(m.length, want.length);
    same(want.values, m.entries());
    for (var i = 0; i < 50; i++) {
      final from = bytes(2);
      same(want.values.where((e) => compareKeys(e.internalKey, from) >= 0),
          m.entries(from));
      expect(m.contains(from), want.containsKey(from));
    }
    m.clear();
    expect(m.isEmpty, isTrue);
    expect(m.entries(), isEmpty);
  });

  test('a streamed segment is the built one, byte for byte', () {
    for (final n in [1, 50, 20000]) {
      SegEntry entry(int i) => SegEntry(
          internalKey(17, Uint8List.fromList([i >> 16, i >> 8 & 255, i & 255]),
              i + 1, Op.put),
          ValueKind.inline,
          Uint8List(i % 60));
      SegmentBuilder builder() => SegmentBuilder(
          pageSize: 4096, segmentId: 1, filterBitsPerKey: 16, commitId: 9);
      final built = builder(), measured = builder()..measuring();
      for (var i = 0; i < n; i++) {
        built.add(entry(i));
        measured.add(entry(i));
      }
      final pages = measured.measure();
      final got = Uint8List(pages * 4096);
      final b = builder()
        ..streamTo(measured, (i, p) => got.setRange(i * 4096, (i + 1) * 4096, p));
      for (var i = 0; i < n; i++) {
        b.add(entry(i));
      }
      got.setRange(0, 4096, b.finish().single);
      expect(compareKeys(got, built.build()), 0, reason: '$n entries');
    }
  });
}
