// F-257: the schedule constants a file was made with come back from its
// superblock (01 §2), not from the profile.
import 'dart:io';

import 'package:cryptand/cryptand.dart';
import 'package:test/test.dart';

void main() {
  test('F-257: schedule constants round-trip through the superblock', () async {
    final path =
        '${Directory.systemTemp.createTempSync('cryptand-f257-').path}/db.cryptand';
    final e0 = Engine(
      segmentTargetBytes: 3 << 20,
      spaceBudgetPct: 170,
      inlineMax: 40,
      vlogSegmentBytes: 2 << 20,
      levels: const LevelPolicy(
          l0Trigger: 3, tierWidth: 5, overlapBound: 3, fanout: 7),
    )
      ..maintPace = 6
      ..compactionJobs = 3;
    await DatabaseFile.save(Database(engine: e0), path);
    final e = (await DatabaseFile.open(path)).engine;
    expect(e.segmentTargetBytes, 3 << 20);
    expect(e.maintPace, 6);
    expect(e.compactionJobs, 3);
    expect(e.spaceBudgetPct, 170);
    expect(e.inlineMax, 40);
    expect(e.vlog.segmentBytes, 2 << 20);
    expect(e.levels.l0Trigger, 3);
    expect(e.levels.tierWidth, 5);
    expect(e.levels.overlapBound, 3);
    expect(e.levels.fanout, 7);
    await e.close();
  });

  test('F-260: setProfile sets every schedule constant (12 §1)', () async {
    for (final p in [
      Profile.mobile,
      Profile.tablet,
      Profile.desktop,
      Profile.server
    ]) {
      final path =
          '${Directory.systemTemp.createTempSync('cryptand-f260-').path}/db.cryptand';
      await DatabaseFile.save(
          Database(engine: Engine(pageSize: p.pageSize)..setProfile(p)), path);
      final e = (await DatabaseFile.open(path)).engine;
      expect([
        e.levels.l0Trigger,
        e.levels.tierWidth,
        e.levels.overlapBound,
        e.levels.fanout,
        e.vlog.segmentBytes,
        e.segmentTargetBytes,
        e.compactionJobs,
        e.maintPace
      ], [
        p.l0Trigger,
        p.tierWidth,
        p.overlapBound,
        p.fanout,
        p.vlogSegmentBytes,
        p.segmentTargetBytes,
        p.compactionJobs,
        p.maintPace
      ], reason: p.name);
      await e.close();
    }
  });
}
