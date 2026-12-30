/// PLAN M2.1 — crash consistency under injected faults; the port of Rust's
/// `tests/fault_test.rs` and Java's `FaultTest`. Each seed runs random batches
/// (puts, removes, sometimes a compaction), each committed at `sync`; loses
/// power at a random write; keeps a random subset of the un-fsynced writes,
/// some torn at a 512-byte boundary; and reopens. On reopen the file opens,
/// `verifyStructure` finds nothing worse than a warning, the state is the last
/// acknowledged batch or that plus the one in flight, and an encrypted file's
/// nonce cursor starts above every nonce that could have been used.
///
/// `CRYPTAND_FAULT_SEEDS=a..b` widens the run (default 0..40).
// ponytail: no per-seed hang guard (sync code cannot be timed out in-isolate);
// the test runner's timeout is the guard.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:cryptand/src/security.dart' show kNonceGap, nonceGap;
import 'package:cryptand/src/cow.dart';
import 'package:test/test.dart';

const _tree = TreeId.firstUserTree;
final _key = Uint8List(32)..fillRange(0, 32, 7);

int _mix(List<int> s) {
  s[0] += 0x9e3779b97f4a7c15;
  var z = s[0];
  z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9;
  z = (z ^ (z >>> 27)) * 0x94d049bb133111eb;
  return z ^ (z >>> 31);
}

/// Unsigned `r % n` for a 64-bit [r].
int _mod(int r, int n) => (r >>> 1) % n;

final class Plan {
  /// Power is lost at this write (0-based): it and all later I/O fail.
  int crashAtWrite = -1;

  /// This fsync fails with EIO; what it covered stays un-fsynced.
  int eioAtSync = -1;

  /// This write fails with ENOSPC, writing nothing.
  int enospcAtWrite = -1;

  /// Every fsync reports success and persists nothing: the control.
  bool syncLies = false;

  @override
  String toString() => 'Plan{crash=$crashAtWrite eio=$eioAtSync '
      'enospc=$enospcAtWrite${syncLies ? ' syncLies' : ''}}';
}

final class _State {
  _State(this.plan);
  final Plan plan;
  int writes = 0, syncs = 0;
  bool dead = false;
  final pending = <(int, Uint8List, Uint8List)>[]; // offset, old, fresh
}

/// The fault layer under [fileHook]. A write is remembered with the bytes it
/// replaced until the next successful fsync, so [crash] can model a power cut.
final class Faults implements FileHook {
  static final _armed = <String, _State>{};
  static final _instance = Faults();

  static String _k(String path) => File(path).absolute.path;

  /// Whether a planned fault has been raised since [arm]. Anything else a
  /// workload throws is a real failure, not a simulated one.
  static bool fired = false;

  static void arm(String path, Plan plan) {
    fired = false;
    _armed[_k(path)] = _State(plan);
    fileHook = _instance;
  }

  static void disarm(String path) => _armed.remove(_k(path));

  static (int, int) counts(String path) {
    final s = _armed[_k(path)];
    return s == null ? (0, 0) : (s.writes, s.syncs);
  }

  static Never _raise(String what) {
    fired = true;
    throw FileSystemException('fault: $what');
  }

  static Never _dead() => _raise('power lost');

  @override
  void beforeWrite(RandomAccessFile f, int pos, List<int> bytes) {
    final s = _armed[_k(f.path)];
    if (s == null) return;
    if (s.dead) _dead();
    final n = s.writes++;
    if (s.plan.crashAtWrite == n) {
      s.dead = true;
      _dead();
    }
    if (s.plan.enospcAtWrite == n) {
      _raise('ENOSPC (No space left on device)');
    }
    final old = Uint8List(bytes.length);
    final size = f.lengthSync();
    if (pos < size) {
      final r = File(f.path).openSync();
      try {
        r
          ..setPositionSync(pos)
          ..readIntoSync(old, 0, size - pos < old.length ? size - pos : old.length);
      } finally {
        r.closeSync();
      }
    }
    s.pending.add((pos, old, Uint8List.fromList(bytes)));
  }

  @override
  bool beforeSync(RandomAccessFile f) {
    final s = _armed[_k(f.path)];
    if (s == null) return true;
    if (s.dead) _dead();
    if (s.plan.eioAtSync == s.syncs++) {
      _raise('EIO (Input/output error)');
    }
    if (!s.plan.syncLies) s.pending.clear();
    // The cut is modelled from [pending], so no real fsync: thousands of them
    // took the suite past CI's limit on Windows.
    return false;
  }

  /// Disarms [path] and rewrites the file as a power cut now could have left
  /// it: undo every un-fsynced write, then replay a random subset in order,
  /// some torn. Call after every handle is closed. Returns the number dropped.
  static int crash(String path, int seed) {
    final s = _armed.remove(_k(path));
    if (s == null) return 0;
    final rng = [seed ^ 0x9e3779b97f4a7c15];
    var dropped = 0;
    final f = File(path).openSync(mode: FileMode.append);
    try {
      for (final (off, old, _) in s.pending.reversed) {
        f
          ..setPositionSync(off)
          ..writeFromSync(old);
      }
      for (final (off, _, fresh) in s.pending) {
        final r = _mix(rng);
        if (r & 1 == 0) {
          dropped++;
          continue;
        }
        final blocks = fresh.length ~/ 512;
        final keep = (r & 6) == 0 && blocks > 1
            ? (1 + _mod(r >>> 8, blocks - 1)) * 512
            : fresh.length;
        f
          ..setPositionSync(off)
          ..writeFromSync(fresh, 0, keep);
      }
      f.flushSync();
    } finally {
      f.closeSync();
    }
    return dropped;
  }
}

Future<Database> _create(String path, bool encrypted) async {
  if (encrypted) {
    return await DatabaseFile.create(path,
        credential: Uint8List.fromList(_key), kdf: Keyslot.kdfRaw, memtableEntries: 64,
        vlogSegmentBytes: _vlogBytes);
  }
  await DatabaseFile.save(
      Database(
          engine: Engine(
              pageSize: Profile.desktop.pageSize,
              memtableEntries: _memEntries,
              inlineMax: Profile.desktop.inlineMax,
              vlogSegmentBytes: Profile.desktop.vlogSegmentBytes)
            ..setProfile(Profile.desktop)
            ..vlog.segmentBytes = _vlogBytes ?? Profile.desktop.vlogSegmentBytes),
      path);
  return await DatabaseFile.open(path);
}

/// The process dies: no close, no flush. Only the handle (and lock) goes.
void _abandon(Database db) {
  // The sidecar handle goes with the process too (Windows cannot delete a
  // directory holding an open file); `writer_pid` stays, as after a kill.
  db.engine.multiproc?.sidecar?.close();
  db.engine.onClose!();
}

/// The smallest value any page or record of this session may have used.
int _nonceBound(Engine e) {
  final n = e.nonces;
  if (n == null) return 0;
  return n.next < n.publishedWatermark ? n.next : n.publishedWatermark;
}

CValue _k(int n) => CBytes(Uint8List(8)..buffer.asByteData().setUint64(0, n));

/// The commit modes a workload draws from, and its value-log segment size
/// (10 §7 sync_window = vlog_segment_bytes); set per test.
var _modes = const [Durability.sync];
int? _vlogBytes;
int? _memEntries = 64;

final class _Run {
  var acked = <int, Uint8List>{};
  var inflight = <int, Uint8List>{};

  /// os/none runs: every write by seq, over [base]. With no write-ahead log a
  /// reopen lands on the superblock's visible_seq, the last flush (10 §1), so
  /// the state must be the replay up to it, and that seq must be at least the
  /// last synced superblock's (power cut) or the last superblock's (kill).
  var base = <int, Uint8List>{};
  final ops = <(int, int, Uint8List?)>[];
  int syncedVis = 0, lastVis = 0;

  /// Each batch's (first, last) seq: 10 §2.3 makes a batch atomic, so a
  /// reopen never lands inside one (F-264). Maintenance uses seqs too, so
  /// landing between batches is fine.
  final batches = <(int, int)>[];

  Map<int, Uint8List> upTo(int seq) {
    final m = Map.of(base);
    for (final (q, k, v) in ops) {
      if (q > seq) break;
      v == null ? m.remove(k) : m[k] = v;
    }
    return m;
  }
  int nonceBound = 0;
}

Future<_Run> _workload(Engine e, int seed,
    {Map<int, Uint8List> from = const {}}) async {
  final rng = [seed];
  final model = Map.of(from);
  final run = _Run()
    ..acked = Map.of(from)
    ..base = Map.of(from)
    ..syncedVis = e.superblockVisibleSeq
    ..lastVis = e.superblockVisibleSeq;
  for (var batch = 0; batch < 12; batch++) {
    final jump = e.needJump;
    final first = e.nextSeq;
    try {
      final n = 1 + _mod(_mix(rng), 40);
      for (var i = 0; i < n; i++) {
        final r = _mix(rng);
        final key = _mod(r, 200);
        if (_mod(r, 5) == 0) {
          model.remove(key);
          await e.remove(_tree, _k(key));
          run.ops.add((e.nextSeq - 1, key, null));
        } else {
          final len = _mod(r, 7) == 0 ? 3000 : 1 + _mod(r >>> 20, 60);
          final v = Uint8List(len)..fillRange(0, len, (r >>> 8) & 0xff);
          model[key] = v;
          await e.put(_tree, _k(key), v);
          run.ops.add((e.nextSeq - 1, key, v));
        }
      }
      run.inflight = Map.of(model);
      run.batches.add((first, e.nextSeq - 1));
      if (jump && !e.needJump) run.syncedVis = e.superblockVisibleSeq;
      final r = _mix(rng);
      final mode = _modes[_mod(r >>> 3, _modes.length)];
      await e.commit(durability: mode);
      run.lastVis = e.superblockVisibleSeq;
      if (e.durabilityAchieved == Durability.sync) run.syncedVis = run.lastVis;
      if (_mod(r, 4) == 0) await e.compact();
    } on Object {
      if (!Faults.fired) rethrow; // never a silent, empty run
      return run;
    } finally {
      final b = _nonceBound(e);
      if (b > run.nonceBound) run.nonceBound = b;
    }
    run.acked = Map.of(model);
  }
  return run;
}

bool _same(Map<int, Uint8List> a, Map<int, Uint8List> b) =>
    a.length == b.length &&
    a.entries.every((x) {
      final y = b[x.key];
      if (y == null || y.length != x.value.length) return false;
      for (var i = 0; i < y.length; i++) {
        if (y[i] != x.value[i]) return false;
      }
      return true;
    });

/// One run in a directory of its own, deleted at once: the files are sparse
/// only where the file system makes them so, and a sweep's worth of them
/// (218 GB) filled the disk on NTFS.
Future<String?> _one(Directory parent, String name, int seed,
    Plan Function((int, int) counts, List<int> rng) planOf,
    {bool kill = false, bool twice = false}) async {
  final dir = parent.createTempSync('run-');
  try {
    return await _oneIn(dir, name, seed, planOf, kill: kill, twice: twice);
  } finally {
    dir.deleteSync(recursive: true);
  }
}

Future<String?> _oneIn(Directory dir, String name, int seed,
    Plan Function((int, int) counts, List<int> rng) planOf,
    {bool kill = false, bool twice = false}) async {
  final encrypted = seed.isOdd;
  final rng = [seed * 31 + 1];

  final dry = '${dir.path}/dry-$name-$seed.cryptand';
  final d = await _create(dry, encrypted);
  Faults.arm(dry, Plan());
  await _workload(d.engine, seed);
  final counts = Faults.counts(dry);
  Faults.disarm(dry);
  _abandon(d);

  final p = '${dir.path}/$name-$seed.cryptand';
  final live = await _create(p, encrypted);
  final plan = planOf(counts, rng);
  Faults.arm(p, plan);
  final run = await _workload(live.engine, seed);
  _abandon(live);
  return _cutAndCheck(p, seed, encrypted, plan, counts, run, rng,
      kill: kill, twice: twice);
}

Future<String?> _cutAndCheck(String p, int seed, bool encrypted, Plan plan,
    (int, int) counts, _Run run, List<int> rng,
    {required bool kill, required bool twice}) async {
  // A process kill keeps every write (the OS has them); a power cut keeps a
  // random subset of the unsynced ones.
  final dropped = kill ? 0 : Faults.crash(p, _mix(rng));
  if (kill) Faults.disarm(p);
  final ctx = 'seed $seed enc=$encrypted $plan writes=${counts.$1} '
      'dropped=$dropped${kill ? ' kill' : ''}${twice ? ' twice' : ''}';

  final Database back;
  try {
    back = await DatabaseFile.open(p, key: encrypted ? Uint8List.fromList(_key) : null);
  } on Object catch (x) {
    return '$ctx: open refused: $x';
  }
  try {
    final e = back.engine;
    final bad = e
        .verifyStructure()
        .findings
        .where((f) => f.kind != FindingClass.warning)
        .toList();
    if (bad.isNotEmpty) return '$ctx: verify: $bad';
    final got = <int, Uint8List>{};
    for (var i = 0; i < 200; i++) {
      final v = e.get(_tree, _k(i));
      if (v != null) got[i] = v;
    }
    // 10 §7: a kill loses nothing any mode promises; a power cut returns
    // os/none commits to S (01 §2.2).
    if (_modes.length == 1) {
      if (!_same(got, run.acked) && !_same(got, run.inflight)) {
        return '$ctx: state is neither the acked batch (${run.acked.length} '
            'keys) nor the in-flight one (${run.inflight.length}): ${got.length}';
      }
    } else {
      final v = e.visibleSeq;
      final floor = kill ? run.lastVis : run.syncedVis;
      if (v < floor) return '$ctx: reopened at seq $v, below $floor';
      for (final (a, b) in run.batches) {
        if (a <= v && v < b) return '$ctx: seq $v splits batch $a..$b';
      }
      if (!_same(got, run.upTo(v))) {
        return '$ctx: state is not the replay up to visible_seq $v';
      }
    }
    if (encrypted && _nonceBound(e) < run.nonceBound) {
      return '$ctx: nonce cursor ${_nonceBound(e)} below ${run.nonceBound}';
    }
    if (twice) {
      // The same workload again after a fall-back, and a second cut: lost
      // records of the first life must not pass in the second (crc_seed).
      Faults.arm(p, Plan());
      final run2 = await _workload(back.engine, seed, from: got);
      _abandon(back);
      return await _cutAndCheck(p, seed, encrypted, Plan(), counts, run2, rng,
          kill: false, twice: false);
    }
  } on Object catch (x) {
    return '$ctx: threw $x';
  } finally {
    if (!twice) await back.engine.close(flushMemtable: false);
  }
  return null;
}

Future<List<String>> _sweep(String name, int from, int to,
    Plan Function((int, int), List<int>) planOf,
    {bool kill = false, bool twice = false}) async {
  final dir = Directory.systemTemp.createTempSync('fault-');
  try {
    final out = <String>[];
    for (var s = from; s < to; s++) {
      if (await _one(dir, name, s, planOf, kill: kill, twice: twice)
          case final f?) {
        out.add(f);
      }
    }
    return out;
  } finally {
    dir.deleteSync(recursive: true);
  }
}

Future<void> _check(String name, Plan Function((int, int), List<int>) planOf,
    {bool kill = false, bool twice = false}) async {
  final r = (Platform.environment['CRYPTAND_FAULT_SEEDS'] ?? '0..40').split('..');
  final failures = await _sweep(name, int.parse(r[0]), int.parse(r[1]), planOf,
      kill: kill, twice: twice);
  expect(failures, isEmpty, reason: '$name: ${failures.length} failures:\n${failures.join('\n')}');
}

int _below(List<int> rng, int n) => _mod(_mix(rng), n < 1 ? 1 : n);

void main() {
  _f095();

  /// F-304: a full disk refuses the new value of a key. The old one is still
  /// the key's value, so it must still be counted live: at 0 its segment is
  /// freed unread.
  test('an overwrite that fails leaves the old value counted', () async {
    final dir = Directory.systemTemp.createTempSync('f304-');
    try {
      for (final (encrypted, at, size) in [
        for (final x in [false, true])
          for (var n = 0; n < 6; n++)
            for (final s in [3000, 300000]) (x, n, s)
      ]) {
        // Write [at] fails: the session's publish, a segment's head, a value
        // (small ones only reach the file at the commit).
        final path = '${dir.path}/$encrypted-$at';
        final key = encrypted ? Uint8List.fromList(_key) : null;
        var db = await _create(path, encrypted);
        await db.engine.put(_tree, _k(1), Uint8List(size)..fillRange(0, size, 1));
        await db.engine.flush();
        await db.engine.commit();
        await db.engine.close();
        db = await DatabaseFile.open(path, key: key); // the value's segment is sealed now
        final e = db.engine;
        Faults.arm(path, Plan()..enospcAtWrite = at);
        var last = 1;
        for (var v = 2; !Faults.fired && v < 9; v++) {
          try {
            await e.put(_tree, _k(1), Uint8List(size)..fillRange(0, size, v));
            last = v;
          } on FileSystemException {
            // the injected one
          }
        }
        if (!Faults.fired) {
          await expectLater(e.commit(), throwsA(isA<FileSystemException>()));
        }
        expect(Faults.fired, isTrue);
        Faults.disarm(path);
        for (var i = 10; i < 20; i++) {
          await e.put(_tree, _k(i), Uint8List(3000));
          await e.flush();
          await e.compact();
          await e.commit();
        }
        expect(e.get(_tree, _k(1)), Uint8List(size)..fillRange(0, size, last),
            reason: 'enc=$encrypted at=$at size=$size');
        // A failed publish may leave a page or two to repair, never an extent.
        final bad = e.verifyStructure().findings.where((f) => f.kind != FindingClass.warning);
        expect(bad.where((f) => f.kind != FindingClass.leak), isEmpty, reason: 'enc=$encrypted at=$at');
        // One per tree a refused commit had rewritten.
        expect(bad.length, lessThan(last == 8 ? 6 : 3), reason: 'enc=$encrypted at=$at');
        await e.close();
        File(path).deleteSync();
      }
    } finally {
      dir.deleteSync(recursive: true);
    }
  });

  /// F-324: page_count was raised before the growth that failed; nothing owned those pages.
  test('a growth that fails leaks no page', () {
    final dir = Directory.systemTemp.createTempSync('f324-');
    final f = (File('${dir.path}/db')..writeAsBytesSync(Uint8List(8192))).openSync();
    try {
      final s = PageStore.onFile(f, pageSize: 4096, pageCount: 2); // read-only: it cannot grow
      expect(() => s.allocExtent(8), throwsA(isA<FileSystemException>()));
      expect(s.allocFresh, throwsA(isA<FileSystemException>()));
      expect(s.pageCount, 2);
    } finally {
      f.closeSync();
      dir.deleteSync(recursive: true);
    }
  });

  /// F-321: a flush the disk refuses keeps its rows and gives back its pages.
  test('a flush that fails keeps its rows', () async {
    final dir = Directory.systemTemp.createTempSync('f321-');
    try {
      for (var at = 0; at < 3; at++) {
        final path = '${dir.path}/$at';
        var db = await _create(path, false);
        Uint8List v(int i) => Uint8List(40)..fillRange(0, 40, i);
        for (var i = 0; i < 2000; i++) {
          await db.engine.put(_tree, _k(i), v(i)); // inline: only the memtable has it
        }
        Faults.arm(path, Plan()..enospcAtWrite = at);
        try {
          await db.engine.flush();
        } on FileSystemException {
          // the injected one
        }
        expect(Faults.fired || at > 0, isTrue, reason: 'write $at never failed');
        Faults.disarm(path);
        await db.engine.commit();
        final bad = db.engine.verifyStructure().findings.where((f) => f.kind != FindingClass.warning);
        expect(bad, isEmpty, reason: 'at=$at');
        await db.engine.close();
        db = await DatabaseFile.open(path);
        for (var i = 0; i < 2000; i++) {
          expect(db.engine.get(_tree, _k(i)), v(i), reason: 'at=$at');
        }
        await db.engine.close();
        File(path).deleteSync();
      }
    } finally {
      dir.deleteSync(recursive: true);
    }
  });

  /// F-301: checking an unsynced superblock at open left a descriptor behind;
  /// some thousand reopens in, the process could open nothing more. Closing it
  /// must not cost the writer its lock (F-204).
  test('reopening after an unsynced commit leaks no handle', () async {
    final dir = Directory.systemTemp.createTempSync('f301-');
    final path = '${dir.path}/db.cryptand';
    final name = dir.path.split('/').last;
    int handles() => (Process.runSync('lsof', ['-p', '$pid']).stdout as String)
        .split('\n')
        .where((l) => l.endsWith('/$name/db.cryptand')) // other suites share this process
        .length;
    try {
      for (final encrypted in [false, true]) {
        var db = await _create(path, encrypted);
        for (var i = 0; i < 3; i++) {
          await db.engine.put(_tree, _k(i), Uint8List(3000));
          await db.engine.flush();
          await db.engine.commit(durability: Durability.os);
          _abandon(db);
          db = await DatabaseFile.open(path,
              key: encrypted ? Uint8List.fromList(_key) : null);
          expect(db.engine.get(_tree, _k(i)), hasLength(3000));
        }
        final other = Process.runSync('python3', [
          '-c',
          'import fcntl,sys\n'
              'f=open(sys.argv[1],"r+b")\n'
              'try: fcntl.lockf(f,fcntl.LOCK_EX|fcntl.LOCK_NB,1,1<<62); print("free")\n'
              'except OSError: print("locked")',
          path
        ]);
        expect(other.stdout, 'locked\n', reason: '${other.stderr}');
        await db.engine.close();
        expect(handles(), 0);
        File(path).deleteSync();
      }
    } finally {
      dir.deleteSync(recursive: true);
    }
  }, testOn: 'mac-os || linux');

  test('power cut at a random write', () async {
    await _check('crash', (c, rng) => Plan()..crashAtWrite = _below(rng, c.$1));
  }, timeout: const Timeout(Duration(minutes: 10)));

  group('f0c4f7d: os/none commits survive a power cut', () {
    setUp(() {
      _modes = const [
        Durability.os,
        Durability.none,
        Durability.os,
        Durability.none,
        Durability.sync
      ];
      _vlogBytes = 64 << 10; // sync_window reached within a run
      _memEntries = null; // no flush mid-batch: commits are the boundaries
    });
    tearDown(() {
      _modes = const [Durability.sync];
      _vlogBytes = null;
      _memEntries = 64;
    });
    test('power cut after the run', () async {
      await _check('cut-end', (c, rng) => Plan());
    }, timeout: const Timeout(Duration(minutes: 10)));
    test('power cut at a random write', () async {
      await _check('cut-os', (c, rng) => Plan()..crashAtWrite = _below(rng, c.$1));
    }, timeout: const Timeout(Duration(minutes: 10)));
    test('a process kill loses nothing', () async {
      await _check('kill', (c, rng) => Plan(), kill: true);
    }, timeout: const Timeout(Duration(minutes: 10)));
    test('the same workload after a fall-back, then a second cut', () async {
      await _check('twice', (c, rng) => Plan(), twice: true);
    }, timeout: const Timeout(Duration(minutes: 10)));
    test('F-266: a power cut at every write, nonce raises mid-commit',
        () async {
      nonceGap = 16; // a rule-3 raise every 16 allocations
      final dir = Directory.systemTemp.createTempSync('fault-');
      final out = <String>[];
      try {
        for (final modes in [_modes, const [Durability.sync]]) {
          _modes = modes;
          for (final seed in [1, 3]) {
            final dry = '${dir.path}/n${modes.length}-$seed.cryptand';
            final d = await _create(dry, true);
            Faults.arm(dry, Plan());
            await _workload(d.engine, seed);
            final writes = Faults.counts(dry).$1;
            Faults.disarm(dry);
            _abandon(d);
            for (var k = 0; k < writes; k++) {
              if (await _one(dir, 'n${modes.length}-$k', seed,
                      (c, rng) => Plan()..crashAtWrite = k)
                  case final f?) {
                out.add('modes=${modes.length} k=$k $f');
              }
            }
          }
        }
      } finally {
        nonceGap = kNonceGap;
        dir.deleteSync(recursive: true);
      }
      expect(out, isEmpty, reason: out.take(5).join('\n'));
    }, timeout: const Timeout(Duration(minutes: 20)));
    test('F-266: the commit a nonce raise interrupts is synced', () async {
      nonceGap = 16;
      final dir = Directory.systemTemp.createTempSync('fault-');
      try {
        final path = '${dir.path}/r.cryptand';
        final db = await _create(path, true);
        final e = db.engine;
        // The session publish raises the id too: out of the way first.
        await e.put(700, CNitriteId(99), Uint8List(9));
        await e.commit(durability: Durability.os);
        var raised = 0;
        for (var i = 0; i < 40; i++) {
          final before = e.commitId;
          for (var j = 0; j < 12; j++) {
            await e.put(700, CNitriteId(i), Uint8List(5000));
          }
          final raise = e.commitId > before; // the raise's own superblock
          final synced = e.syncedSuperblocks;
          await e.commit(durability: Durability.os);
          if (raise) {
            raised++;
            // Its pages carry ids at or below the raise's: 01 §2.2 would
            // reject it as an unsynced U.
            expect(e.syncedSuperblocks, greaterThan(synced), reason: 'commit $i');
          }
        }
        expect(raised, greaterThan(0), reason: 'no commit was interrupted');
        _abandon(db);
      } finally {
        nonceGap = kNonceGap;
        dir.deleteSync(recursive: true);
      }
    });
    test('F-267: a power cut at every write keeps a prefix, and a second cut too',
        () async {
      // Java UnsyncedCutTest.aPowerCutKeepsAPrefixAndASecondCutToo: seed 0
      // (plain), os, small segments so tails are freed and cut; verify finds
      // any tree-1 extent past page_count or a cut below a tree-1 page.
      final keep = (_modes, _vlogBytes);
      // Two entries, both os: the harness then checks the replay up to the
      // reopened visible_seq (a power cut returns os commits to S, 01 §2.2).
      _modes = const [Durability.os, Durability.os];
      _vlogBytes = 16 << 10;
      final dir = Directory.systemTemp.createTempSync('fault-');
      final out = <String>[];
      try {
        final dry = '${dir.path}/dry.cryptand';
        final d = await _create(dry, false);
        Faults.arm(dry, Plan());
        await _workload(d.engine, 0);
        final writes = Faults.counts(dry).$1;
        Faults.disarm(dry);
        _abandon(d);
        for (var k = 0; k < writes; k++) {
          if (await _one(dir, 'f267-$k', 0, (c, rng) => Plan()..crashAtWrite = k,
                  twice: true)
              case final f?) {
            out.add('k=$k $f');
          }
        }
      } finally {
        _modes = keep.$1;
        _vlogBytes = keep.$2;
        dir.deleteSync(recursive: true);
      }
      expect(out, isEmpty, reason: out.take(5).join('\n'));
    }, timeout: const Timeout(Duration(minutes: 20)));
    test('F-264: a kill never splits a batch larger than the memtable cap',
        () async {
      _memEntries = 8; // batches run to 40 writes
      await _check('kill-cap', (c, rng) => Plan(), kill: true);
      await _check('cut-cap', (c, rng) => Plan());
    }, timeout: const Timeout(Duration(minutes: 10)));
  });

  test('fsync EIO, then a power cut', () async {
    await _check('eio', (c, rng) => Plan()..eioAtSync = _below(rng, c.$2));
  }, timeout: const Timeout(Duration(minutes: 10)));

  test('ENOSPC at a random write, then a power cut', () async {
    await _check('enospc', (c, rng) => Plan()..enospcAtWrite = _below(rng, c.$1));
  }, timeout: const Timeout(Duration(minutes: 10)));

  /// The control (PLAN rule 5): when fsync lies, acknowledged batches are
  /// lost, and the checks must say so.
  test('control: a lying fsync is caught', () async {
    final failures = await _sweep('control', 0, 20, (c, rng) {
      final w = c.$1 < 4 ? 4 : c.$1;
      return Plan()
        ..crashAtWrite = w - 1 - _below(rng, w ~/ 4)
        ..syncLies = true;
    });
    expect(failures, isNotEmpty, reason: 'a lying fsync went unnoticed in 20 seeds');
  }, timeout: const Timeout(Duration(minutes: 10)));
}

/// F-095: a publish that fails after numbering its commit must not skip a
/// number. Slots alternate by commit id, so the skipped retry overwrote the
/// last durable superblock.
void _f095() {
  test('a failed publish does not skip a commit id', () async {
    final dir = Directory.systemTemp.createTempSync('f095-');
    final path = '${dir.path}/db.cryptand';
    final db = await _create(path, false);
    final e = db.engine;
    try {
      await e.put(_tree, _k(1), Uint8List(8));
      await e.commit();
      // #0, #1: the barriers before the flush and after it; #2: the one
      // before the superblock write, after the commit is numbered.
      Faults.arm(path, Plan()..eioAtSync = 2);
      await e.put(_tree, _k(1), Uint8List(9));
      expect(() => e.commit(), throwsA(anything));
      Faults.disarm(path);
      await e.commit();
      final all = File(path).readAsBytesSync();
      final ps = e.store.pageSize;
      final a = Superblock.tryDecode(Uint8List.sublistView(all, 0, ps))!.commitId;
      final b = Superblock.tryDecode(Uint8List.sublistView(all, ps, 2 * ps))!.commitId;
      expect((a - b).abs(), 1, reason: 'slots hold commits $a and $b');
    } finally {
      await e.close();
      dir.deleteSync(recursive: true);
    }
  });
}
