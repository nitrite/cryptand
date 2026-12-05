/// `spec/13-operations.md` §8, PLAN A1.5: readers in other processes, run as
/// `tool/multiproc_child.dart`.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

import '../tool/multiproc_child.dart' as child;

final class Reader {
  final Process p;
  final StreamIterator<String> _out;
  Reader._(this.p)
      : _out = StreamIterator(
            p.stdout.transform(utf8.decoder).transform(const LineSplitter()));

  static Future<Reader> spawn(String db) async {
    final p = await Process.start(Platform.resolvedExecutable,
        ['run', 'tool/multiproc_child.dart', 'reader', db]);
    unawaited(p.stderr.drain<void>());
    return Reader._(p);
  }

  Future<String> line(String prefix) async {
    while (await _out.moveNext().timeout(const Duration(seconds: 120))) {
      final l = _out.current;
      if (l.startsWith(prefix)) return l;
    }
    throw StateError('reader exited before $prefix');
  }

  void go() => p.stdin.writeln('go');

  void kill() => p.kill(ProcessSignal.sigkill);
}

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('cryptand-mp-'));
  tearDown(() {
    try {
      dir.deleteSync(recursive: true);
    } on FileSystemException {
      // Windows: a killed child may still be letting go of its handles.
      if (!Platform.isWindows) rethrow;
    }
  });
  String db(String name) => '${dir.path}/$name.cryptand';
  int live(String path) {
    final s = Sidecar.openReader(path, defaultReaderHeartbeatMs, (_) {})!;
    try {
      return s.slots.where((x) => !x.isFree).length;
    } finally {
      s.close();
    }
  }

  test('a pinned reader process scans its snapshot while the writer reclaims', () async {
    final path = db('pin');
    final e = await child.populated(path);
    final pinned = e.commitId;
    final r = await Reader.spawn(path);
    try {
      final mode = await r.line('mode=');
      expect(mode, startsWith('mode=slotted'));
      expect(mode, endsWith('commit=$pinned'));
      await child.churn(e);
      expect(e.minRetainedCommit, lessThan(pinned), reason: 'the live slot must hold the floor');
      r.go();
      expect(await r.line('rows='), 'rows=${child.rows} bad=0');
    } finally {
      r.kill();
      await e.close();
    }
  }, timeout: const Timeout(Duration(minutes: 3)));

  test("a killed reader's slot is reclaimed after three heartbeats", () async {
    final path = db('kill');
    final e = await child.populated(path);
    final pinned = e.commitId;
    final r = await Reader.spawn(path);
    expect(await r.line('mode='), startsWith('mode=slotted'));
    r.kill();
    await r.p.exitCode;
    await e.put(child.tree, CNitriteId(0), child.doc(9));
    await e.commit();
    expect(e.minRetainedCommit, lessThan(pinned), reason: 'a fresh dead slot still pins');
    await Future<void>.delayed(
        const Duration(milliseconds: staleMultiplier * defaultReaderHeartbeatMs + 500));
    await e.put(child.tree, CNitriteId(0), child.doc(8));
    await e.commit();
    expect(e.minRetainedCommit, greaterThanOrEqualTo(pinned));
    expect(live(path), 0);
    await e.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('racing reader processes claim distinct slots', () async {
    final path = db('race');
    final e = await child.populated(path);
    final readers = await Future.wait([for (var i = 0; i < 8; i++) Reader.spawn(path)]);
    try {
      final idx = <String>{
        for (final r in readers) (await r.line('mode=slotted')).split(' ')[1]
      };
      expect(idx, hasLength(8));
    } finally {
      for (final r in readers) {
        r.kill();
      }
      await e.close();
    }
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('two readers in one process keep their own slots', () async {
    final path = db('same');
    final e = await child.populated(path);
    final a = DatabaseFile.openReadOnly(path).engine;
    await e.put(child.tree, CNitriteId(0), child.doc(9));
    await e.commit();
    final b = DatabaseFile.openReadOnly(path).engine;
    expect(live(path), 2);
    await a.close(flushMemtable: false);
    expect(live(path), 1);
    expect(b.multiproc!.slot!.commitId, e.commitId);
    await b.close(flushMemtable: false);
    expect(live(path), 0);
    await e.close();
    final s = Sidecar.openReader(path, defaultReaderHeartbeatMs, (_) {})!;
    expect(s.writerPid, 0, reason: 'closed: no live writer');
    s.close();
  });

  // F-220: pages reused under a reader fail its read, not hang it or end it
  // short. The slot is released behind the reader's back while the writer
  // churns, then restored, so neither rule 3 nor rule 4 sees anything.
  test('F-220: a read of reused pages fails loudly', () async {
    final path = db('f220');
    final e = await child.populated(path);
    final pinned = e.commitId;
    final v = DatabaseFile.openReadOnly(path).engine;
    final slot = v.multiproc!.slot!;
    final sc = Sidecar.openReader(path, defaultReaderHeartbeatMs, (_) {})!;
    sc.release(slot);
    await child.churn(e);
    expect(e.minRetainedCommit, greaterThan(pinned));
    expect(sc.claim(pinned, DateTime.now().millisecondsSinceEpoch)!.index, slot.index);
    expect(
        () => v.scanTree(child.tree).length,
        throwsA(isA<CorruptionException>().having(
            (x) => x.toString(), 'message', contains('reclaimed under'))));
    sc.close();
    await v.close(flushMemtable: false);
    await e.close();
  });

  // F-222: the writer keeps the claim lock from its read of the slots until
  // its superblock is written. Released in between, a claim landed unseen by
  // that commit's floor and by the reader's re-read, and the next window
  // reused the reader's pages.
  test('F-222: no claim lands while the writer holds its floor', () async {
    final path = db('f222');
    final e = await child.populated(path);
    final sw = Stopwatch()..start();
    final warm = await Reader.spawn(path);
    await warm.line('mode=slotted');
    final startup = sw.elapsed;
    final sc = Sidecar.openReader(path, defaultReaderHeartbeatMs, (_) {})!;
    sc.reclaimAndHold(DateTime.now().millisecondsSinceEpoch);
    final r = await Reader.spawn(path);
    try {
      var claimed = false;
      final mode = r.line('mode=').then((l) {
        claimed = true;
        return l;
      });
      await Future<void>.delayed(startup + const Duration(seconds: 2));
      expect(claimed, isFalse,
          reason: "a reader claimed a slot under the writer's floor computation");
      sc.releaseClaims();
      expect(await mode, startsWith('mode=slotted'));
    } finally {
      sc
        ..releaseClaims()
        ..close();
      warm.kill();
      r.kill();
      await e.close();
    }
  }, timeout: const Timeout(Duration(minutes: 2)));

  // 13 §8 rules 1 and 5: the beat is periodic, not only on this handle's own
  // operations. Idle past three intervals, the reader's slot was reclaimed at
  // the writer's next commit and the writer read as "no live writer".
  test('idle handles keep beating', () async {
    final path = db('idle');
    final e = await child.populated(path);
    final r = DatabaseFile.openReadOnly(path).engine;
    await Future<void>.delayed(
        const Duration(milliseconds: staleMultiplier * defaultReaderHeartbeatMs + 500));
    expect(r.multiproc!.writerAlive, isTrue, reason: 'rule 5: an idle writer is still live');
    await e.put(child.tree, CNitriteId(0), child.doc(9));
    await e.commit();
    expect(live(path), 1, reason: 'rule 1: an idle reader still holds its slot');
    expect(r.get(child.tree, CNitriteId(1)), isNotNull);
    await r.close(flushMemtable: false);
    await e.close();
  }, timeout: const Timeout(Duration(minutes: 1)));

  // The beat must not keep a process alive: a handle never closed would hang it.
  test('a reader never closed does not hold its process open', () async {
    final path = db('leak');
    await (await child.populated(path)).close();
    final p = await Process.start(Platform.resolvedExecutable,
        ['run', 'tool/multiproc_child.dart', 'leak', path]);
    unawaited(p.stderr.drain<void>());
    final out = await p.stdout.transform(utf8.decoder).join();
    expect(await p.exitCode.timeout(const Duration(seconds: 60)), 0);
    expect(out, contains('beats=true'));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a full sidecar opens volatile, says why, and revalidates', () async {
    final path = db('full');
    final e = await child.populated(path);
    final held = [for (var i = 0; i < 64; i++) DatabaseFile.openReadOnly(path).engine];
    final v = DatabaseFile.openReadOnly(path).engine;
    expect(v.multiproc!.volatileReason, VolatileReason.sidecarFull);
    expect(v.get(child.tree, CNitriteId(1)), isNotNull);
    for (final h in held) {
      await h.close(flushMemtable: false);
    }
    await child.churn(e);
    expect(() => v.get(child.tree, CNitriteId(1)), throwsA(isA<LockedException>()));
    await v.close(flushMemtable: false);
    await e.close();
  });

  test('a read-only sidecar opens volatile and says why', () async {
    final path = db('ro');
    await (await child.populated(path)).close();
    Process.runSync('chmod', ['0400', sidecarPath(path)]);
    final r = DatabaseFile.openReadOnly(path).engine;
    expect(r.multiproc!.volatileReason, VolatileReason.sidecarReadOnly);
    expect(r.multiproc!.writerAlive, isFalse);
    await r.close(flushMemtable: false);
  }, testOn: '!windows');

  test('a reader with no sidecar creates one with no writer', () async {
    final path = db('none');
    await (await child.populated(path)).close();
    File(sidecarPath(path)).deleteSync();
    final r = DatabaseFile.openReadOnly(path).engine;
    expect(r.multiproc!.slot, isNotNull);
    expect(r.multiproc!.writerAlive, isFalse);
    await r.close(flushMemtable: false);
  });

  test('the sidecar file is owner-only and refuses a symlink', () async {
    final path = db('perm');
    await (await child.populated(path)).close();
    if (!Platform.isWindows) {
      expect(File(sidecarPath(path)).statSync().modeString(), 'rw-------');
      final victim = File('${dir.path}/victim')..writeAsBytesSync([7]);
      final link = db('link');
      Link(sidecarPath(link)).createSync(victim.path);
      expect(() => Sidecar.openWriter(link, 2000, (_) {}), throwsA(isA<FileSystemException>()));
      expect(Sidecar.openReader(link, 2000, (_) {}), isNull);
      expect(victim.readAsBytesSync(), Uint8List.fromList([7]));
    }
  });
}
