// 01 §6 allocation order across engines: Rust harness/alloc_trace.rs, same
// workload and output. usage: dart run tool/alloc_trace.dart <path>
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:cryptand/src/cow.dart' show writeTally;

var _s = 1;
int _next() {
  _s = (_s + 0x9e3779b97f4a7c15).toUnsigned(64);
  var z = _s;
  z = ((z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9).toUnsigned(64);
  z = ((z ^ (z >>> 27)) * 0x94d049bb133111eb).toUnsigned(64);
  return (z ^ (z >>> 31)).toUnsigned(64);
}

Future<void> main(List<String> args) async {
  final path = args.single;
  if (File(path).existsSync()) File(path).deleteSync();
  final p = Profile.mobile;
  await DatabaseFile.save(
      Database(
          engine: Engine(
              pageSize: p.pageSize,
              inlineMax: p.inlineMax,
              vlogSegmentBytes: p.vlogSegmentBytes)
            ..setProfile(p)),
      path);
  final e = (await DatabaseFile.open(path)).engine;
  e.store.allocTrace = [];
  for (var c = 0; c < 60; c++) {
    final commit = e.commitId + 1, s = e.store.syncedCommit;
    for (var i = 0; i < 600; i++) {
      final k = BigInt.from(_next()).toUnsigned(64).remainder(BigInt.from(3000)).toInt();
      final v = Uint8List(2000);
      for (var j = 0; j < 2000; j++) {
        v[j] = _next() & 0xff;
      }
      await e.put(16, CNitriteId(k), v);
    }
    await e.commit(durability: Durability.os);
    for (final (start, pages) in e.store.allocTrace!) {
      stdout.writeln('alloc commit=$commit s=$s pages=$pages start=$start');
    }
    e.store.allocTrace = [];
    stdout.writeln('commit id=${e.commitId} s=${e.store.syncedCommit} '
        'synced=${e.durabilityAchieved == Durability.sync} '
        'gc_bytes=${writeTally['vlog-gc'] ?? 0}');
  }
  await e.close();
}
