import 'dart:typed_data';

import 'package:cryptand/src/crc32c.dart';
import 'package:cryptand/src/errors.dart';
import 'package:cryptand/src/security.dart';
import 'package:cryptand/src/segment.dart';
import 'package:cryptand/src/vlog.dart';
import 'package:test/test.dart';

/// F-138: a value-log record length is file data; it is checked before any
/// offset is computed from it.
void main() {
  for (final hostile in [
    [0x00], // 0: shorter than the CRC
    [0x80, 0x80, 0x80, 0x80, 0x08], // 2^31
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01], // 2^64 - 1
  ]) {
    test('F-138: record_len ${hostile.length}-byte uvar', () {
      final seg = VlogSegment(
          id: 1, tier: 0, heatClass: 0, pageSize: 4096, capacity: 4096);
      seg.append(16, Uint8List.fromList([1, 2]), Uint8List(300), seq: 1);
      seg.store.writeAt(seg.startPage * 4096 + VlogSegment.dataOffset,
          Uint8List.fromList(hostile));
      expect(() => seg.scan().toList(), throwsA(isA<CorruptionException>()));
    });
    test('F-138: record_len ${hostile.length}-byte uvar behind a valid pointer',
        () {
      final seg = VlogSegment(
          id: 1, tier: 0, heatClass: 0, pageSize: 4096, capacity: 4096);
      final ptr = seg.append(16, Uint8List.fromList([1, 2]), Uint8List(300), seq: 1)!;
      seg.store.writeAt(seg.startPage * 4096 + VlogSegment.dataOffset,
          Uint8List.fromList(hostile));
      expect(() => seg.read(ptr, (_) {}), throwsA(isA<CorruptionException>()));
    });
  }

  test('F-278: an encrypted record too short for its tag is corrupt', () {
    final key = Uint8List(32);
    var counter = 0;
    for (final strict in [false, true]) {
      final crypto = VlogCrypto(KeyRing(key, Uint8List(16)), () => ++counter,
          strict: strict);
      for (var len = 5; len < 41; len++) {
        for (final goodCrc in [false, true]) {
          final seg = VlogSegment(
              id: 1, tier: 0, heatClass: 0, pageSize: 4096, capacity: 4096);
          final ptr = seg.append(16, Uint8List.fromList([1, 2]), Uint8List(300),
              seq: 1, crypto: crypto)!;
          // What a power cut leaves: a length, then anything.
          final rec = Uint8List(1 + len)..fillRange(0, 1 + len, 0xA5);
          rec[0] = len;
          if (goodCrc && len >= 12) {
            if (len >= 25) rec[21] = 0; // rflags
            ByteData.sublistView(rec).setUint32(len - 3,
                crc32cSeeded(seg.crcSeed, rec, 9, len - 3), Endian.little);
          }
          final at = seg.startPage * 4096 + VlogSegment.dataOffset;
          seg.store.writeAt(at, rec);
          for (final read in <void Function()>[
            () => seg.recordAt(VlogSegment.dataOffset, crypto: crypto),
            () => seg.read(ptr, (_) {}, crypto: crypto),
            () => seg.readStored(ptr, crypto: crypto),
            () => seg.scan(crypto: crypto).toList(),
          ]) {
            expect(read, throwsA(isA<CorruptionException>()),
                reason: 'len $len crc $goodCrc strict $strict');
          }
        }
      }
    }
  });

  // Dart's uvar returns 2^63..2^64-1 as a negative int; an upper-bound check
  // alone lets it through.
  for (final len in [
    [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01], // 2^63
    [0x80, 0x80, 0x80, 0x80, 0x80, 0x20], // 2^40
  ]) {
    test('F-138: a cell suffix length of ${len.length} bytes is corrupt', () {
      final page = Uint8List(4096);
      const base = 40; // PageHeader.size
      final bd = ByteData.view(page.buffer);
      bd.setUint16(base, 1, Endian.little); // cell_count
      bd.setUint16(base + 6, 1, Endian.little); // leaf
      bd.setUint16(base + 16, 100, Endian.little); // cell 0 at base + 100
      page.setRange(base + 100, base + 100 + len.length, len);
      final n = Node(page, 0);
      for (final read in <void Function()>[
        () => n.keyAt(0),
        () => n.compareSuffix(0, Uint8List(4)),
        () => n.recordAt(0),
        () => n.seqAt(0),
      ]) {
        expect(read, throwsA(isA<CorruptionException>()));
      }
    });
  }

  test('CFF 2.0 record: seq stored, value compressed iff shorter', () {
    final seg = VlogSegment(
        id: 1, tier: 0, heatClass: 0, pageSize: 4096, capacity: 8192, codec: 1);
    final key = Uint8List.fromList([1, 2]);
    final squashy = Uint8List(1000); // zeros: LZ4 shrinks it
    final p1 = seg.append(16, key, squashy, seq: 42)!;
    expect(p1.len, lessThan(100));
    final r = seg.read(p1, (_) {});
    expect(r.seq, 42);
    expect(r.value, squashy);
    expect(seg.liveRaw, key.length + 1000);
    final noise = Uint8List.fromList([for (var i = 0; i < 70; i++) i * 37 % 251]);
    final p2 = seg.append(16, key, noise, seq: 43)!;
    expect(seg.read(p2, (_) {}).value, noise);
    expect(p2.len, greaterThan(70)); // stored raw
  });
}
