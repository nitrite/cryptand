/// PLAN 6.8 / N0.1: the Rust `cryptand-compare` `p2` workload in Dart, same
/// output lines. Device bytes = whole-disk `ioreg` counter (macOS; box idle),
/// as Rust's F-232 reader. Peak RSS: run under `/usr/bin/time -l`.
///
/// ```
/// dart compile exe tool/p2.dart -o p2
/// P2_VLOG_MIN=512 ./p2 PATH N VALUE_BYTES MULT
/// ```
///
/// Loads N keys in order, then N x MULT uniform-random overwrites, a commit
/// every 10^5 ops. Prints `phase= ops= logical= device= wa= secs= file= ...`.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
// ignore: implementation_imports
import 'package:cryptand/src/cow.dart' show fileSyncs, writeTally;

import '../bench/harness.dart';

final barrier =
    int.tryParse(Platform.environment['P2_BARRIER'] ?? '') ?? 100000;

/// P2_DURABILITY: none | os | sync (default) | full, for every commit.
final Durability _durability = Durability.values.firstWhere(
    (d) => d.name == (Platform.environment['P2_DURABILITY'] ?? 'sync'));

/// Whole-disk bytes written; `settle` syncs first (as Rust `device_written`).
int deviceWritten(bool settle) {
  if (settle) Process.runSync('sync', []);
  final out = Process.runSync(
          'ioreg', ['-c', 'IOBlockStorageDriver', '-r', '-k', 'Statistics'])
      .stdout as String;
  return RegExp(r'"Bytes \(Write\)"=(\d+)')
      .allMatches(out)
      .fold(0, (a, m) => a + int.parse(m[1]!));
}

int next(int s) {
  s ^= s << 13;
  s ^= s >>> 7;
  s ^= s << 17;
  return s;
}

/// Incompressible bytes, different per (key, revision), as Rust's `value`.
final compressible = Platform.environment.containsKey('P2_COMPRESSIBLE');
final json = Platform.environment.containsKey('P2_JSON');

const _w = [
  'alpha',
  'bravo',
  'charlie',
  'delta',
  'echo',
  'foxtrot',
  'golf',
  'hotel',
  'india',
  'juliet',
  'kilo',
  'lima',
  'mike',
  'november',
  'oscar',
  'papa',
  'quebec',
  'romeo',
  'sierra',
  'tango',
  'uniform',
  'victor',
  'whiskey',
  'xray',
  'yankee',
  'zulu',
  'red',
  'green',
  'blue',
  'amber',
  'silver',
  'violet'
];

/// [x] as an unsigned 64-bit value, mod [m].
int _umod(int x, int m) => x >= 0 ? x % m : (((x >>> 1) % m) * 2 + (x & 1)) % m;

/// P2_JSON=1: Rust p2.rs `json_doc` byte for byte (LZ4 ~0.59 at 1000 B). Same
/// seed and xorshift as [value]; items of five draws a, b, c, e, f, cut to
/// the value length.
void jsonDoc(int i, int rev, Uint8List buf) {
  var s = (i * 0x9E3779B97F4A7C15) ^ (rev * 0xD1B54A32D192ED03) | 1;
  int d() => s = next(s);
  final b = BytesBuilder(copy: false)
    ..add('{"_id":$i,"rev":$rev,"items":['.codeUnits);
  while (b.length < buf.length) {
    final a = d(), q = d(), c = d(), e = d(), f = d();
    final cents = ((c >>> 32) % 100).toString().padLeft(2, '0');
    b.add(('{"sku":"${(a & 0xFFFFFFFF).toRadixString(16).padLeft(8, '0')}",'
            '"qty":${_umod(q, 100)},"price":${_umod(c, 1000)}.$cents,'
            '"tag":"${_w[_umod(e, 32)]}",'
            '"note":"${_w[_umod(f, 32)]} ${_w[(f >>> 32) % 32]}"},')
        .codeUnits);
  }
  buf.setRange(0, buf.length, b.takeBytes());
}

void value(int i, int rev, Uint8List buf) {
  if (json) {
    jsonDoc(i, rev, buf);
    return;
  }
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
  // P2_COMPRESSIBLE=1: a random quarter, repeated, as Rust's p2 (G1's
  // compressible corpus).
  if (compressible) {
    final q = buf.length ~/ 4 < 1 ? 1 : buf.length ~/ 4;
    for (var j = q; j < buf.length; j++) {
      buf[j] = buf[j % q];
    }
  }
}

void main(List<String> args) async {
  if (Platform.environment.containsKey('P2_JSON_SAMPLE')) {
    final b = Uint8List(1000);
    var h = 0xcbf29ce484222325; // FNV-1a 64 over docs 0..999, rev 0
    for (var i = 0; i < 1000; i++) {
      jsonDoc(i, 0, b);
      for (final x in b) {
        h = (h ^ x) * 0x100000001b3;
      }
    }
    stdout.writeln('fnv=${BigInt.from(h).toUnsigned(64).toRadixString(16)}');
    return;
  }
  final path = args[0];
  final n = int.parse(args[1]);
  final vlen = int.parse(args[2]);
  final mult = int.parse(args[3]);
  final inlineMax = int.tryParse(Platform.environment['P2_VLOG_MIN'] ?? '');
  final profile = Platform.environment['P2_PROFILE'] == 'mobile'
      ? Profile.mobile
      : Profile.desktop;
  final seedDb = Database(
      engine: Engine(
          pageSize: profile.pageSize,
          inlineMax: inlineMax ?? profile.inlineMax,
          vlogSegmentBytes: profile.vlogSegmentBytes)
        ..setProfile(profile));
  await seedDb.createCollection('c');
  await DatabaseFile.save(seedDb, path);
  final db = await DatabaseFile.open(path);
  final e = db.engine;
  final tree = db.collection('c')!.treeId;
  final buf = Uint8List(vlen);
  final rec = encodeKey(CNitriteId(snowflakeId(0))).length + vlen;
  var logical = 0;
  final dev0 = deviceWritten(true);
  final sw = Stopwatch()..start();
  void report(String phase, int ops) {
    final dev = deviceWritten(false) - dev0;
    stdout.writeln('phase=$phase ops=$ops logical=$logical device=$dev '
        'wa=${(dev / (logical < 1 ? 1 : logical)).toStringAsFixed(3)} '
        'secs=${sw.elapsed.inSeconds} file=${File(path).lengthSync()} '
        'rss_mb=${ProcessInfo.currentRss >> 20} '
        'valloc=${e.vlog.allocatedBytes} vlive=${e.vlog.liveBytes} '
        'vsegs=${e.vlog.segments.length} freed=${e.store.freedPages}');
  }

  stdout.writeln('# p2 engine=cryptand-dart n=$n value_bytes=$vlen '
      'overwrites=${n * mult} vlog_min=${e.inlineMax}');
  for (var i = 0; i < n; i++) {
    value(i, 0, buf);
    await e.put(tree, CNitriteId(snowflakeId(i)), buf);
    logical += rec;
    if ((i + 1) % barrier == 0) await e.commit(durability: _durability);
    if ((i + 1) % (n ~/ 20).clamp(1, n) == 0) report('load', i + 1);
  }
  await e.commit(durability: _durability);
  report('load', n);
  final loadLogical = logical;
  final loadDev = deviceWritten(true) - dev0;
  final total = n * mult;
  var seed = 0x51EDC0DE;
  for (var op = 0; op < total; op++) {
    seed = next(seed);
    final i = (seed >>> 32) % n;
    value(i, op + 1, buf);
    await e.put(tree, CNitriteId(snowflakeId(i)), buf);
    logical += rec;
    if ((op + 1) % barrier == 0) await e.commit(durability: _durability);
    if ((op + 1) % (total ~/ 60).clamp(1, total) == 0) {
      report('overwrite', op + 1);
    }
  }
  await e.commit(durability: _durability);
  report('final', n + total);
  // Space is reported before close, as Rust's p2 does: close seals the
  // open segments (trimming their tails) and cuts the file.
  // 04 §6.7: L = Σ live_raw + live_key_bytes; used = pages − free extents.
  var raw = 0;
  for (final x in e.vlog.segments.values) {
    raw += x.liveRaw;
  }
  final (used, bound, _, _) = e.spaceState;
  stdout.writeln('L=${raw + e.liveKeyBytes} live_raw=$raw '
      'live_key_bytes=${e.liveKeyBytes} used=$used space_bound=$bound '
      'free=${e.store.freedPages * e.store.pageSize} '
      'pages=${e.store.pageCount} page_size=${e.store.pageSize}');
  // Free-extent histogram (N3 G2): buckets by size in pages (powers of 2).
  final st = e.store, pc = st.pageCount;
  final hist = <int, (int, int)>{};
  var reclaimable = 0, inLast10 = 0;
  for (final x in st.freeExtents) {
    final b = x.pages.bitLength - 1; // bucket [2^b, 2^(b+1))
    final h = hist[b] ?? (0, 0);
    hist[b] = (h.$1 + 1, h.$2 + x.pages);
    if (x.commitId <= st.minRetainedCommit && x.commitId < st.commitId - 1) {
      reclaimable += x.pages;
    }
    final lo = x.startPage > pc * 9 ~/ 10 ? x.startPage : pc * 9 ~/ 10;
    if (x.startPage + x.pages > lo) inLast10 += x.startPage + x.pages - lo;
  }
  for (final b in hist.keys.toList()..sort()) {
    stdout.writeln('free_hist pages=[${1 << b},${1 << (b + 1)}) '
        'count=${hist[b]!.$1} pages_total=${hist[b]!.$2}');
  }
  String tail = 'other';
  for (final x in st.freeExtents) {
    if (x.startPage + x.pages == pc) {
      tail = 'free extent ${x.pages} pages, '
          '${x.commitId <= st.minRetainedCommit && x.commitId < st.commitId - 1 ? 'reclaimable' : 'pinned'}';
    }
  }
  for (final x in e.vlog.segments.values) {
    if (x.startPage + x.pageCount == pc) {
      tail = 'vlog segment ${x.id} (${x.pageCount} pages, '
          '${x.sealed ? 'sealed' : 'open'})';
    }
  }
  stdout.writeln('free_total=${st.freedPages} reclaimable=$reclaimable '
      'in_last_10pct=$inLast10 page_count=$pc tail="$tail"');
  stdout.writeln('fsyncs=$fileSyncs synced_superblocks=${e.syncedSuperblocks}');
  stdout.writeln('space_peak=${e.spacePeak.toStringAsFixed(3)} '
      'space_waits=${e.spaceWaits}');
  await e.close();
  final dev = deviceWritten(true) - dev0;
  stdout.writeln('cryptand-dart_wa_steady='
      '${((dev - loadDev) / (logical - loadLogical)).toStringAsFixed(3)} unit=ratio');
  final kinds = writeTally.keys.toList()..sort();
  for (final k in kinds) {
    stdout.writeln('written kind=$k bytes=${writeTally[k]}');
  }
  stdout.writeln('# done');
}
