/// PLAN 6.8 / F-236: the Rust `cryptand-compare` `p2` workload in Dart, for
/// memory, not device bytes (no disk counter here; read WA from Rust's run).
///
/// ```
/// dart compile exe tool/p2.dart -o p2
/// P2_VLOG_MIN=512 ./p2 PATH N VALUE_BYTES MULT
/// ```
///
/// Loads N keys in order, then N x MULT uniform-random overwrites, a commit
/// every 10^5 ops. Prints `phase=... ops=... rss_mb=... max_rss_mb=...`.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';

import '../bench/harness.dart';

const barrier = 100000;

int next(int s) {
  s ^= s << 13;
  s ^= s >>> 7;
  s ^= s << 17;
  return s;
}

/// Incompressible bytes, different per (key, revision), as Rust's `value`.
void value(int i, int rev, Uint8List buf) {
  var s = (i * 0x9E3779B97F4A7C15) ^ (rev * 0xD1B54A32D192ED03) | 1;
  final bd = ByteData.sublistView(buf);
  for (var o = 0; o < buf.length; o += 8) {
    s = next(s);
    if (o + 8 <= buf.length) {
      bd.setUint64(o, s, Endian.little);
    } else {
      for (var b = 0; o + b < buf.length; b++) {
        buf[o + b] = (s >>> (8 * b)) & 0xFF;
      }
    }
  }
}

void main(List<String> args) async {
  final path = args[0];
  final n = int.parse(args[1]);
  final vlen = int.parse(args[2]);
  final mult = int.parse(args[3]);
  final vlogMin = int.tryParse(Platform.environment['P2_VLOG_MIN'] ?? '');
  const profile = Profile.desktop;
  final seedDb = Database(
          engine: Engine(
              pageSize: profile.pageSize,
              vlogMin: vlogMin ?? profile.vlogMin,
              vlogSegmentBytes: profile.vlogSegmentBytes)
            ..setProfile(profile));
  await seedDb.createCollection('c');
  await DatabaseFile.save(seedDb, path);
  final db = await DatabaseFile.open(path);
  final e = db.engine;
  final tree = db.collection('c')!.treeId;
  final buf = Uint8List(vlen);
  final sw = Stopwatch()..start();
  var maxRss = 0;
  void report(String phase, int ops) {
    final rss = ProcessInfo.currentRss >> 20;
    if (rss > maxRss) maxRss = rss;
    stdout.writeln('phase=$phase ops=$ops rss_mb=$rss '
        'max_rss_mb=${ProcessInfo.maxRss >> 20} '
        'file=${File(path).lengthSync()} secs=${sw.elapsed.inSeconds} '
        'valloc=${e.vlog.allocatedBytes} vlive=${e.vlog.liveBytes} '
        'vsegs=${e.vlog.segments.length} freed=${e.store.freedPages}');
  }

  stdout.writeln('# p2 engine=cryptand-dart n=$n value_bytes=$vlen '
      'overwrites=${n * mult} vlog_min=${e.vlogMin}');
  for (var i = 0; i < n; i++) {
    value(i, 0, buf);
    await e.put(tree, CNitriteId(snowflakeId(i)), buf);
    if ((i + 1) % barrier == 0) await e.commit();
    if ((i + 1) % (n ~/ 20).clamp(1, n) == 0) report('load', i + 1);
  }
  await e.commit();
  final total = n * mult;
  var seed = 0x51EDC0DE;
  for (var op = 0; op < total; op++) {
    seed = next(seed);
    final i = (seed >>> 32) % n;
    value(i, op + 1, buf);
    await e.put(tree, CNitriteId(snowflakeId(i)), buf);
    if ((op + 1) % barrier == 0) await e.commit();
    if ((op + 1) % (total ~/ 60).clamp(1, total) == 0) report('overwrite', op + 1);
  }
  await e.commit();
  report('final', n + total);
  await e.close();
  stdout.writeln('# done');
}
