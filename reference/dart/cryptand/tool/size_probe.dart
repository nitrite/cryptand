// Size breakdown after a P2-style load: where the file's pages go.
import 'dart:io';
import 'dart:typed_data';
import 'package:cryptand/cryptand.dart';
import '../bench/harness.dart';

void main(List<String> a) async {
  final path = a[0], n = int.parse(a[1]);
  if (File(path).existsSync()) File(path).deleteSync();
  const profile = Profile.desktop;
  final seed = Database(
      engine: Engine(
          pageSize: profile.pageSize,
          inlineMax: 512,
          vlogSegmentBytes: profile.vlogSegmentBytes)
        ..setProfile(profile));
  await seed.createCollection('c');
  await DatabaseFile.save(seed, path);
  final db = await DatabaseFile.open(path);
  final e = db.engine, t = db.collection('c')!.treeId, buf = Uint8List(1000);
  for (var i = 0; i < n; i++) {
    buf[0] = i; buf[1] = i >> 8;
    await e.put(t, CNitriteId(snowflakeId(i)), buf);
    if ((i + 1) % 100000 == 0) await e.commit();
  }
  await e.commit();
  final ps = e.store.pageSize;
  var kidx = 0;
  for (final r in e.manifest.all) { kidx += r.pages; }
  var vres = 0, vbytes = 0;
  for (final s in e.vlog.segments.values) { vres += s.pageCount; vbytes += s.bytes; }
  stdout.writeln('file=${File(path).lengthSync()} pages=${e.store.pageCount} page=$ps\n'
      'keyidx=${kidx * ps} (${e.manifest.all.length} segs)\n'
      'vlog_reserved=${vres * ps} vlog_written=$vbytes vsegs=${e.vlog.segments.length} '
      'seg_capacity=${e.vlog.segmentBytes}\n'
      'freed=${e.store.freedPages * ps}\n'
      'other=${(e.store.pageCount - kidx - vres - e.store.freedPages) * ps}');
  final by = <String, List<int>>{};
  for (final s in e.vlog.segments.values) {
    final k = 'stream${s.stream} sealed=${s.sealed}';
    final v = by.putIfAbsent(k, () => [0, 0, 0]);
    v[0]++; v[1] += s.pageCount * ps; v[2] += s.bytes;
  }
  by.forEach((k, v) => stdout.writeln('$k n=${v[0]} reserved=${v[1]} written=${v[2]}'));
  await e.close();
}
