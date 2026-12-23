/// Model checker (PLAN M1.2), the Dart port of Rust's `oplog_check`:
/// replays an op-log (`reference/conformance/oplog/`) against [Engine] and a
/// sorted map, comparing every read and the full-scan digest at the end and
/// after every `reopen`.
///
/// Replays `regress/*.jsonl`, and every `*.jsonl` in `$OPLOG_DIR` when set
/// (ponytail: no Dart generator, Rust's `oplog_gen` is the one source of logs).
library;

import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

final _key = List<int>.filled(32, 7);

int _memcmp(List<int> a, List<int> b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/// SplitMix64 bytes, little-endian, as `oplog/README.md` defines `{n, s}`.
Uint8List valueBytes(int n, int seed) {
  final out = Uint8List(n + 8);
  final bd = ByteData.sublistView(out);
  var state = BigInt.from(seed);
  final mask = (BigInt.one << 64) - BigInt.one;
  for (var o = 0; o < n; o += 8) {
    state = (state + BigInt.parse('9E3779B97F4A7C15', radix: 16)) & mask;
    var z = state;
    z = ((z ^ (z >> 30)) * BigInt.parse('BF58476D1CE4E5B9', radix: 16)) & mask;
    z = ((z ^ (z >> 27)) * BigInt.parse('94D049BB133111EB', radix: 16)) & mask;
    z = z ^ (z >> 31);
    bd.setUint64(o, z.toSigned(64).toInt(), Endian.little);
  }
  return Uint8List.sublistView(out, 0, n);
}

Uint8List _unhex(String s) => Uint8List.fromList(
    [for (var i = 0; i < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)]);
String _hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
String _short(List<int>? v) => v == null
    ? 'absent'
    : '${v.length} bytes ${_hex(v.take(8).toList())}…';

class Diverged implements Exception {
  Diverged(this.message);
  final String message;
  @override
  String toString() => message;
}

typedef Cell = ({Uint8List v, int x});
typedef Tree = SplayTreeMap<Uint8List, Cell>;
typedef Model = Map<int, Tree>;

Model _copy(Model m) => {for (final e in m.entries) e.key: Tree.of(e.value, _memcmp)};

class _Run {
  _Run(this.path, this.encrypted, this.profile, this.trees);
  final String path;
  bool encrypted;
  bool erased = false;
  final Profile profile;
  final int trees;
  late Database db;
  Engine get e => db.engine;
  Model model = {};
  /// Model after each write, keyed by the engine's last seq: what a snapshot
  /// at that seq sees (a snapshot reads at `visibleSeq`).
  final history = SplayTreeMap<int, Model>();
  final snaps = <int, Snapshot>{};
  final snapModels = <int, Model>{};
  int clock = 0;

  Tree tree(int t) => model.putIfAbsent(t, () => Tree(_memcmp));

  Future<void> create() async {
    if (encrypted) {
      db = await DatabaseFile.create(path, credential: _key, kdf: Keyslot.kdfRaw, profile: profile);
    } else {
      // M5: on its file from the start, as Rust's `Engine::create`.
      await DatabaseFile.save(
          Database(
              engine: Engine(
                  pageSize: profile.pageSize,
                  inlineMax: profile.inlineMax,
                  vlogSegmentBytes: profile.vlogSegmentBytes)
                ..setProfile(profile)),
          path);
      db = await DatabaseFile.open(path);
    }
    e.nowMs = clock;
  }

  /// One step per kind of object, so a handful finish any file (F-144: a
  /// conversion that never finished grew the file to 180 GB).
  Future<void> convert() async {
    for (var i = 0; await db.convertStep(); i++) {
      if (i == 10) throw Diverged('convertStep never finishes: ${db.conversion().remaining} left');
    }
  }

  /// [seq] is the write's own: `nextSeq` before it. After it, `nextSeq` also
  /// counts value-log moves the call made, and a flush between the write and
  /// those moves publishes only up to the write.
  void record(int seq) => history[seq] = _copy(model);

  List<(Uint8List, Uint8List)> modelScan(Model m, int t, Uint8List? lo, Uint8List? hi) => [
        for (final en in (m[t] ?? Tree(_memcmp)).entries)
          if ((lo == null || _memcmp(en.key, lo) >= 0) &&
              (hi == null || _memcmp(en.key, hi) < 0) &&
              (en.value.x == 0 || en.value.x > clock))
            (en.key, en.value.v)
      ];

  List<(Uint8List, Uint8List)> engineScan(int t, Uint8List? lo, Uint8List? hi, Snapshot? s) {
    final range = lo == null && hi == null
        ? null
        : KeyRange(lo == null ? Uint8List(0) : encodeKey(CBytes(lo)),
            hi == null ? null : encodeKey(CBytes(hi)));
    return [
      for (final r in e.scanTree(t, range: range, at: s))
        ((decodeKey(Uint8List.fromList(r.cke)) as CBytes).value, r.value)
    ];
  }

  void compareScan(int t, List<(Uint8List, Uint8List)> want, List<(Uint8List, Uint8List)> got) {
    final n = want.length < got.length ? want.length : got.length;
    var i = 0;
    while (i < n && _memcmp(want[i].$1, got[i].$1) == 0 && _memcmp(want[i].$2, got[i].$2) == 0) {
      i++;
    }
    if (i == n && want.length == got.length) return;
    String row(List<(Uint8List, Uint8List)> rows) =>
        i < rows.length ? 'k=${_hex(rows[i].$1)} ${_short(rows[i].$2)}' : 'end';
    throw Diverged('scan t=$t: model ${want.length} rows, engine ${got.length} rows; '
        'first difference at row $i: model ${row(want)} engine ${row(got)}');
  }

  String digestCheck() {
    final b = BytesBuilder();
    for (var t = 1; t <= trees; t++) {
      final got = engineScan(t, null, null, null);
      compareScan(t, modelScan(model, t, null, null), got);
      for (final (k, v) in got) {
        b
          ..add((ByteData(8)..setUint32(0, t)..setUint32(4, k.length)).buffer.asUint8List())
          ..add(k)
          ..add((ByteData(4)..setUint32(0, v.length)).buffer.asUint8List())
          ..add(v);
      }
    }
    return _hex(sha256(b.takeBytes()));
  }

  Future<void> write(Map<String, dynamic> w) async {
    final t = w['t'] as int;
    final k = _unhex(w['k'] as String);
    switch (w['op']) {
      case 'put':
        final v = _val(w['v']['n'] as int, w['v']['s'] as int);
        final x = (w['x'] as int?) ?? 0;
        tree(t)[k] = (v: v, x: x);
        await e.put(t, CBytes(k), v, expiryMs: x == 0 ? null : x);
      case 'del':
        tree(t).remove(k);
        await e.remove(t, CBytes(k));
      default:
        throw Diverged('${w['op']} not allowed here');
    }
  }

  Snapshot? at(Map<String, dynamic> j) {
    if (!j.containsKey('at')) return null;
    return snaps[j['at']] ?? (throw ArgumentError('invalid log'));
  }

  /// Peak of (used − pct × max(L, floor)) / vlog_segment_bytes (04 §6.7).
  static double spacePeak = double.negativeInfinity;

  /// 10 §6.1: a conformance vector MUST NOT reach the hard space bound.
  Future<void> step(Map<String, dynamic> j) async {
    final e0 = e, w0 = e0.spaceWaits;
    await _step(j);
    for (final x in [e0, e]) {
      if (x.spacePeak > spacePeak) spacePeak = x.spacePeak;
    }
    if (e0.spaceWaits > w0 || (!identical(e, e0) && e.spaceWaits > 0)) {
      throw Diverged('the writer waited at the hard space bound (10 §6.1)');
    }
  }

  Future<void> _step(Map<String, dynamic> j) async {
    switch (j['op']) {
      case 'put' || 'del':
        final seq = e.nextSeq;
        await write(j);
        record(seq);
      case 'range_del':
        final t = j['t'] as int;
        final lo = _unhex(j['lo'] as String), hi = _unhex(j['hi'] as String);
        tree(t).removeWhere((k, _) => _memcmp(k, lo) >= 0 && _memcmp(k, hi) < 0);
        final seq = e.nextSeq;
        await e.removeRange(t, CBytes(lo), CBytes(hi));
        record(seq);
      case 'batch':
        // ponytail: sequential writes, not one transaction as in Rust and
        // Java. A flush inside the batch (a value-log job finishing) moves
        // `visibleSeq` into it, so each write is recorded at its own seq.
        for (final w in j['ops'] as List) {
          final seq = e.nextSeq;
          await write(w as Map<String, dynamic>);
          record(seq);
        }
      case 'get':
        final t = j['t'] as int;
        final k = _unhex(j['k'] as String);
        final s = at(j);
        final m = s == null ? model : snapModels[j['at']]!;
        final c = m[t]?[k];
        final want = c == null || (c.x != 0 && c.x <= clock) ? null : c.v;
        final got = e.get(t, CBytes(k), at: s);
        if ((want == null) != (got == null) || (want != null && _memcmp(want, got!) != 0)) {
          throw Diverged('get t=$t k=${_hex(k)}: model ${_short(want)} engine ${_short(got)}');
        }
      case 'scan':
        final t = j['t'] as int;
        final lo = j['lo'] == null ? null : _unhex(j['lo'] as String);
        final hi = j['hi'] == null ? null : _unhex(j['hi'] as String);
        final s = at(j);
        final m = s == null ? model : snapModels[j['at']]!;
        compareScan(t, modelScan(m, t, lo, hi), engineScan(t, lo, hi, s));
      case 'snapshot':
        final id = j['id'] as int;
        if (snaps.containsKey(id)) throw ArgumentError('invalid log');
        final s = e.snapshot(nowMs: clock);
        final floor = history.lastKeyBefore(s.seq + 1);
        snaps[id] = s;
        snapModels[id] = floor == null ? {} : history[floor]!;
      case 'release':
        final s = snaps.remove(j['id']) ?? (throw ArgumentError('invalid log'));
        snapModels.remove(j['id']);
        e.release(s);
      case 'commit':
        await e.commit(
            durability: switch (j['d']) {
          'none' => Durability.none,
          'os' => Durability.os,
          'sync' => Durability.sync,
          _ => Durability.full,
        });
      case 'checkpoint':
        await e.flush();
        await e.commit(durability: Durability.full);
      case 'gc':
        if (snaps.isEmpty) await e.collect(); // as Rust and Java: not under a snapshot
      case 'compact':
        await e.compact(); // 10 §6.2: compact then collect
      case 'shrink':
        await e.shrink();
      // F-072f: as Rust's harness. Conversion runs under a live snapshot.
      case 'encrypt' when !encrypted:
        await db.encrypt(_key, kdf: Keyslot.kdfRaw);
        await convert();
        encrypted = true;
      case 'decrypt' when encrypted:
        await db.decrypt(confirmRemoveEncryption: true);
        await convert();
        encrypted = false;
      case 'rotate' when encrypted && snaps.isEmpty:
        db = await DatabaseFile.rotateMasterKey(db, _key, kdf: Keyslot.kdfRaw);
        e.nowMs = clock;
      case 'erase' when encrypted:
        await db.cryptoErase();
        erased = true;
      case 'backup':
        // A backup is the last commit's: publish the log's writes first.
        if (_trace == null) await e.commit(durability: Durability.sync);
        await Backup.full(db, '$path.bak',
            mode: e.keys != null
                ? BackupMode.ciphertextCopy
                : BackupMode.plaintext);
        if (!erased && _trace == null) {
          // F-300: a backup nobody opens proves nothing.
          final live = db;
          db = await DatabaseFile.open('$path.bak', key: e.keys != null ? _key : null);
          e.nowMs = clock;
          try {
            digestCheck();
          } finally {
            await e.close();
            db = live;
          }
        }
      case 'encrypt' || 'decrypt' || 'rotate' || 'erase':
        break;
      case 'ttl_advance':
        clock += j['ms'] as int;
        e.nowMs = clock;
      case 'reopen':
        if (snaps.isNotEmpty) throw ArgumentError('invalid log');
        // trace/README: sync commit, close (10 §10), open.
        await e.commit(durability: Durability.sync);
        await e.close();
        db = await DatabaseFile.open(path, key: encrypted ? _key : null);
        e.nowMs = clock;
        history
          ..clear()
          ..[e.visibleSeq] = _copy(model);
        digestCheck();
      default:
        throw Diverged('unknown op ${j['op']}');
    }
    // Nothing below the visible seq can be snapshotted again.
    final floor = history.lastKeyBefore(e.visibleSeq + 1);
    if (floor != null) history.removeWhere((k, _) => k < floor);
  }
}

/// The model effect of one op without an engine: lines another language
/// played (M1.3). Returns the clock.
int _modelApply(_Run r, Map<String, dynamic> j) {
  switch (j['op']) {
    case 'put':
      final x = (j['x'] as int?) ?? 0;
      r.tree(j['t'] as int)[_unhex(j['k'] as String)] =
          (v: _val(j['v']['n'] as int, j['v']['s'] as int), x: x);
    case 'del':
      r.tree(j['t'] as int).remove(_unhex(j['k'] as String));
    case 'range_del':
      final lo = _unhex(j['lo'] as String), hi = _unhex(j['hi'] as String);
      r.tree(j['t'] as int).removeWhere((k, _) => _memcmp(k, lo) >= 0 && _memcmp(k, hi) < 0);
    case 'batch':
      for (final w in j['ops'] as List) {
        _modelApply(r, w as Map<String, dynamic>);
      }
    case 'ttl_advance':
      r.clock += j['ms'] as int;
  }
  return r.clock;
}

/// M1.3, one leg of a cross-language hop, as Rust's `oplog_check --hop`:
/// lines before [from] (1-based, header = 1) update only the model; [db] is
/// created ([from] = 2) or opened as another language left it and its digest
/// checked; lines `[from, to)` are replayed; then commit, save, close.
Future<String> hop(List<String> lines, String db, int from, int to) async {
  final h = jsonDecode(lines[0]) as Map<String, dynamic>;
  final profile = switch (h['profile']) {
    'mobile' => Profile.mobile,
    'tablet' => Profile.tablet,
    'server' => Profile.server,
    _ => Profile.desktop,
  };
  final r = _Run(db, h['encrypted'] == true, profile, (h['trees'] as int?) ?? 1);
  for (final l in lines.sublist(1, from - 1)) {
    _modelApply(r, jsonDecode(l) as Map<String, dynamic>);
  }
  if (from == 2) {
    await r.create();
  } else {
    r.db = await DatabaseFile.open(db, key: r.encrypted ? _key : null);
    r.e.nowMs = r.clock;
  }
  r.history[r.e.visibleSeq] = _copy(r.model);
  try {
    r.digestCheck();
  } on Diverged catch (x) {
    throw Diverged('at open: $x');
  }
  for (var n = from - 1; n < to - 1; n++) {
    final j = jsonDecode(lines[n]) as Map<String, dynamic>;
    try {
      await r.step(j);
    } on Diverged catch (x) {
      throw Diverged('line ${n + 1}: ${j['op']} — $x');
    }
  }
  await r.e.commit();
  final d = r.digestCheck();
  await DatabaseFile.save(r.db, db);
  await r.e.close();
  return d;
}

bool _durable(Map<String, dynamic> j) => switch (j['op']) {
      'commit' => j['d'] == 'sync' || j['d'] == 'full',
      'checkpoint' || 'reopen' => true,
      _ => false,
    };

_Run _header(List<String> lines, String db) {
  final h = jsonDecode(lines[0]) as Map<String, dynamic>;
  final profile = switch (h['profile']) {
    'mobile' => Profile.mobile,
    'tablet' => Profile.tablet,
    'server' => Profile.server,
    _ => Profile.desktop,
  };
  return _Run(db, h['encrypted'] == true, profile, (h['trees'] as int?) ?? 1);
}

/// M2.2 child, as Rust's `oplog_check --child`: replays the log on [db],
/// printing `ack N` (N the 1-based line) after every durable op. The parent
/// (`tools/torture.py dart`) kills it with SIGKILL.
Future<void> _tortureChild(List<String> lines, String db) async {
  final r = _header(lines, db);
  await r.create();
  print('created'); // before this, a kill may leave a file that is not yet a database
  r.history[0] = {};
  // The harness's own control: acknowledge a commit that never ran.
  final fault = Platform.environment['TORTURE_FAULT'] != null;
  for (var n = 1; n < lines.length; n++) {
    if (lines[n].trim().isEmpty) continue;
    final j = jsonDecode(lines[n]) as Map<String, dynamic>;
    if (!(fault && j['op'] == 'commit')) {
      try {
        await r.step(j);
      } catch (x) {
        throw Diverged('line ${n + 1}: ${j['op']} — $x');
      }
    }
    if (_durable(j) || r.erased) print('ack ${n + 1}');
    if (r.erased) return; // nothing can open the file again
  }
  await r.e.close();
}

/// M2.2 check after the kill, as Rust's `torture_check`: [db] opens, verify
/// finds nothing but warnings, and its data equals the model after some line
/// at or past [ack]. Returns that line.
Future<int> _tortureCheck(List<String> lines, String db, int ack) async {
  final r = _header(lines, db);
  // A conversion may be cut anywhere, so the file may be either; and from an
  // acknowledged-or-later `erase` on, nothing may unlock it.
  try {
    r
      ..db = await DatabaseFile.open(db)
      ..encrypted = false;
  } catch (_) {
    try {
      r
        ..db = await DatabaseFile.open(db, key: _key)
        ..encrypted = true;
    } catch (x) {
      // The child stops at the erase it runs, so it is the one at or past ack.
      for (var n = ack; n <= lines.length; n++) {
        if (lines[n - 1].contains('"op":"erase"')) return n;
      }
      throw Diverged('open: $x');
    }
  }
  try {
    final bad = r.e
        .verifyStructure()
        .findings
        .where((f) => f.kind != FindingClass.warning)
        .toList();
    if (bad.isNotEmpty) throw Diverged('verify: $bad');
    final m = _header(lines, db);
    var last = '';
    for (var p = 1; p <= lines.length; p++) {
      if (p > 1 && lines[p - 1].trim().isNotEmpty) {
        _modelApply(m, jsonDecode(lines[p - 1]) as Map<String, dynamic>);
      }
      if (p < ack) continue;
      // F-181: the child may have run past line p, advancing its clock and
      // compacting expired entries away, before the kill; time never goes
      // back, so any clock it reached at or after p is a valid now.
      r.model = _copy(m.model);
      var now = m.clock;
      for (var q = p; q <= lines.length; q++) {
        if (q > p) {
          if (lines[q - 1].trim().isEmpty) continue;
          final j = jsonDecode(lines[q - 1]) as Map<String, dynamic>;
          if (j['op'] != 'ttl_advance') continue;
          now += (j['ms'] as num).toInt();
        }
        r.clock = now;
        r.e.nowMs = now;
        try {
          r.digestCheck();
          return p;
        } on Diverged catch (x) {
          last = x.message;
        }
      }
    }
    throw Diverged('matches no state at or after line $ack; last: $last');
  } finally {
    await r.e.close(flushMemtable: false);
  }
}

/// Replays one log; returns the digest or throws Diverged('line N: …').
Future<String> replay(List<String> lines, Directory dir) async {
  final h = jsonDecode(lines[0]) as Map<String, dynamic>;
  if (h['oplog'] != 1) throw Diverged('line 1: not an oplog v1');
  _half = h['half'] == 1;
  _layoutOn = h['layout'] == 1;
  final profile = switch (h['profile']) {
    'mobile' => Profile.mobile,
    'tablet' => Profile.tablet,
    'server' => Profile.server,
    _ => Profile.desktop,
  };
  final path = '${dir.path}/oplog-${h['seed']}.cff';
  final f = File(path);
  if (f.existsSync()) f.deleteSync();
  final r = _Run(path, h['encrypted'] == true, profile, (h['trees'] as int?) ?? 1);
  await r.create();
  r.history[0] = {};
  try {
    return await _replayOn(r, lines);
  } finally {
    try {
      await r.e.close(flushMemtable: false);
    } catch (_) {
      // a diverged engine may fail its close; the handle is released anyway
    }
    if (f.existsSync()) f.deleteSync();
  }
}

/// Header options (trace README, "Header options"): `half` makes every
/// second 32-byte block repeat the one before; `layout` adds extents.
bool _half = false, _layoutOn = false;

Uint8List _val(int n, int s) {
  final v = valueBytes(n, s);
  if (!_half) return v;
  final out = Uint8List.fromList(v);
  for (var i = 0; i < out.length; i++) {
    if ((i ~/ 32).isOdd) out[i] = v[i - 32];
  }
  return out;
}

/// Set by `--trace`: one layout line per traced op
/// (`reference/conformance/trace/README.md`).
List<String>? _trace;
const _traced = {'commit', 'checkpoint', 'compact', 'gc', 'shrink', 'reopen'};

/// The manifest in tree-6 order, then the value-log segments still held, by id.
String _layout(Engine e, int line) {
  final s = StringBuffer('@$line lsm');
  for (final m in e.manifest.all) {
    s.write(' ${m.segmentId}:${m.level}.${m.group}:${_hex(m.minKey)}-${_hex(m.maxKey)}:${m.entries}');
    if (_layoutOn) s.write(':${m.pages}');
  }
  s.write(' vlog');
  final ids = e.vlog.segments.keys.toList()..sort();
  for (final id in ids) {
    final v = e.vlog.segments[id]!;
    s.write(' $id:${v.bytes}:${v.liveBytes}');
    if (_layoutOn) s.write(':${v.pageCount}');
  }
  return s.toString();
}

Future<String> _replayOn(_Run r, List<String> lines) async {
  for (var n = 1; n < lines.length; n++) {
    if (lines[n].trim().isEmpty) continue;
    final j = jsonDecode(lines[n]) as Map<String, dynamic>;
    try {
      await r.step(j);
    } on Diverged catch (x) {
      throw Diverged('line ${n + 1}: ${j['op']} — $x');
    } catch (x) {
      if (x is ArgumentError && x.message == 'invalid log') rethrow;
      throw Diverged('line ${n + 1}: ${j['op']} — $x');
    }
    if (_trace != null && _traced.contains(j['op'])) _trace!.add(_layout(r.e, n + 1));
    if (r.erased) break; // as the child: nothing can open the file again
  }
  try {
    return r.digestCheck();
  } on Diverged catch (x) {
    throw Diverged('end: $x');
  }
}

List<File> _logs(String dir) => Directory(dir)
    .listSync()
    .whereType<File>()
    .where((f) => f.path.endsWith('.jsonl'))
    .toList()
  ..sort((a, b) => a.path.compareTo(b.path));

Future<void> _replayAll(List<File> files) async {
  final tmp = Directory.systemTemp.createTempSync('oplog_check');
  final fails = <String>[];
  for (final f in files) {
    try {
      await replay(f.readAsLinesSync(), tmp);
    } on Diverged catch (x) {
      fails.add('${f.uri.pathSegments.last}: $x');
    }
  }
  tmp.deleteSync(recursive: true);
  expect(fails, isEmpty, reason: '${fails.length}/${files.length} logs diverge:\n${fails.join('\n')}');
}

/// `dart compile exe test/oplog_check_test.dart` gives the M2.2 child and
/// checker (`--child LOG DB`, `--after-kill LOG DB ACK`) and the trace runner
/// (`--trace LOG`); with no arguments
/// it is the test suite.
Future<void> main([List<String> args = const []]) async {
  if (args.isNotEmpty) {
    final lines = File(args[1]).readAsLinesSync();
    try {
      if (args[0] == '--child') {
        await _tortureChild(lines, args[2]);
        print('done');
      } else if (args[0] == '--trace') {
        _trace = [];
        final tmp = Directory.systemTemp.createTempSync('oplog_trace');
        try {
          await replay(lines, tmp);
        } finally {
          tmp.deleteSync(recursive: true);
        }
        _trace!.forEach(print);
        stderr.writeln('space_peak ${_Run.spacePeak.toStringAsFixed(3)}');
      } else if (args[0] == '--after-kill') {
        print('ok state after line '
            '${await _tortureCheck(lines, args[2], int.parse(args[3]))}');
      } else {
        throw ArgumentError('unknown mode ${args[0]}');
      }
    } catch (x) {
      print('FAIL $x');
      exit(1);
    }
    exit(0);
  }
  test('value bytes match the Rust vector', () {
    final b = ByteData(8)..setUint64(0, 0xE220A8397B1DCDAF, Endian.little);
    expect(valueBytes(8, 0), b.buffer.asUint8List());
    expect(valueBytes(3, 0), [0xAF, 0xCD, 0x1D]);
    expect(valueBytes(0, 5), isEmpty);
  });

  test('regress logs replay', () async {
    final files = _logs('../../conformance/oplog/regress');
    expect(files, isNotEmpty);
    await _replayAll(files);
  });

  // `OPLOG_SHRINK=FILE` writes a minimal still-failing log to FILE.min
  // (greedy chunk removal, as Rust's and Java's).
  final shrink = Platform.environment['OPLOG_SHRINK'];
  test('shrink', () async {
    final tmp = Directory.systemTemp.createTempSync('oplog_shrink');
    Future<bool> fails(List<String> l) async {
      try {
        await replay(l, tmp);
        return false;
      } on Diverged {
        return true;
      } on ArgumentError {
        return false; // the cut made the log invalid
      }
    }

    var lines = File(shrink!).readAsLinesSync().where((l) => l.trim().isNotEmpty).toList();
    expect(await fails(lines), isTrue, reason: 'the log does not fail');
    for (var chunk = (lines.length - 1) ~/ 2; chunk >= 1;) {
      var dropped = false;
      for (var i = 1; i < lines.length;) {
        final end = i + chunk < lines.length ? i + chunk : lines.length;
        final trial = [...lines.sublist(0, i), ...lines.sublist(end)];
        if (await fails(trial)) {
          lines = trial;
          dropped = true;
        } else {
          i = end;
        }
      }
      if (!dropped) chunk ~/= 2;
    }
    File('$shrink.min').writeAsStringSync('${lines.join('\n')}\n');
    tmp.deleteSync(recursive: true);
  }, skip: shrink == null ? 'set OPLOG_SHRINK to minimize a failing log' : false,
      timeout: Timeout.none);

  // `OPLOG_HOP="LOG DB FROM TO"` runs one hop leg and prints its digest.
  final hopArgs = Platform.environment['OPLOG_HOP']?.split(' ');
  test('hop', () async {
    try {
      print('ok digest ${await hop(File(hopArgs![0]).readAsLinesSync(), hopArgs[1], int.parse(hopArgs[2]), int.parse(hopArgs[3]))}');
    } catch (x) {
      print('FAIL $x'); // a refused open is a failed leg too
      rethrow;
    }
  }, skip: hopArgs == null ? 'set OPLOG_HOP to run one hop leg' : false);

  final dir = Platform.environment['OPLOG_DIR'];
  test('generated logs replay', () => _replayAll(_logs(dir!)),
      skip: dir == null ? 'set OPLOG_DIR to replay generated logs' : false);
}
