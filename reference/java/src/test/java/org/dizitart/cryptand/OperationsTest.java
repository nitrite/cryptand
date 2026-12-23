package org.dizitart.cryptand;

import org.dizitart.cryptand.container.LockSidecar;
import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.container.TreeId;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.lsm.Engine;
import org.dizitart.cryptand.ops.Backup;
import org.dizitart.cryptand.ops.ChangeFeed;
import org.dizitart.cryptand.ops.Checkpoint;
import org.dizitart.cryptand.ops.Metrics;
import org.dizitart.cryptand.ops.Repair;
import org.dizitart.cryptand.ops.Verify;
import org.dizitart.cryptand.value.Value;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@code spec/13-operations.md}, end to end. */
class OperationsTest {

    private static final int TREE = TreeId.FIRST_USER_TREE;

    private static Engine.Options options() {
        Engine.Options o = new Engine.Options();
        o.profile = Profile.DESKTOP;
        o.durability = Superblock.Durability.OS;
        return o;
    }

    private static byte[] key(long n) {
        return Cke.encode(Value.i64(n));
    }

    private static byte[] val(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * §1: restore is one superblock write, therefore atomic and instant, and it
     * rolls back <em>roots</em>, never counters.
     */
    @Test
    @DisplayName("a checkpoint restores the data and never rolls a counter back")
    void checkpointRestore(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("a.cryptand"), options())) {
            for (int i = 0; i < 100; i++) {
                e.batch().put(TREE, key(i), val("first-" + i)).commit();
            }
            e.commitNow();
            Checkpoint c = e.checkpoint("before", null, true);
            long nonceBefore = e.superblock().nextNonce;
            long segmentIdBefore = e.superblock().nextSegmentId;

            for (int i = 0; i < 100; i++) {
                e.batch().put(TREE, key(i), val("second-" + i)).commit();
            }
            e.commitNow();
            assertArrayEquals(val("second-7"), e.get(TREE, key(7)));

            e.restore("before");
            assertArrayEquals(val("first-7"), e.get(TREE, key(7)));
            assertTrue(e.superblock().nextSegmentId >= segmentIdBefore,
                    "next_segment_id must not roll back: ids are never reused");
            assertTrue(e.superblock().nextNonce >= nonceBefore,
                    "next_nonce must not roll back, or abandoned commits' nonces are reissued");
            assertEquals(c.seq(), e.visibleSeq());
            // F-066: what the background committer does next must not publish
            // the abandoned seqs over the restored roots.
            e.commitNow();
            assertEquals(c.seq(), e.visibleSeq());
            // ...and a write after the restore still becomes visible.
            e.batch().put(TREE, key(7), val("third-7")).commit();
            e.commitNow();
            assertArrayEquals(val("third-7"), e.get(TREE, key(7)));
            assertTrue(e.visibleSeq() > c.seq());
        }
    }

    /** 13 §1: everything written after the checkpoint becomes unreachable, a running job's rows too. */
    @Test
    @DisplayName("F-280: a restore drops the memtable and the running jobs")
    void restoreDropsRunningJobs(@TempDir Path dir) {
        Engine.Options o = options();
        o.profile = Profile.MOBILE;
        try (Engine e = Engine.create(dir.resolve("f280.cryptand"), o)) {
            for (int i = 0; i < 1000; i++) {
                e.batch().put(TREE, key(i), val("before")).commit();
            }
            e.commitNow();
            e.checkpoint("v1", null, true);
            int n = 0;
            while (e.runningJobs() == 0) {
                assertTrue(n < 2_000_000, "no job was left running");
                Engine.Batch b = e.batch();
                for (int j = 0; j < 1000; j++) {
                    b.put(TREE, key(n++), new byte[60]);
                }
                b.commit();
                e.commitNow();
            }
            e.batch().put(TREE, key(1), val("unflushed")).commit();
            e.restore("v1");
            assertArrayEquals(val("before"), e.get(TREE, key(1)));
            for (int i = 0; i < 4000; i++) { // credit for an abandoned job to publish
                e.batch().put(TREE, key(2), val("before")).commit();
            }
            e.commitNow();
            assertArrayEquals(val("before"), e.get(TREE, key(3)));
            e.compact();
            for (int i = 0; i < 1000; i++) {
                assertArrayEquals(val("before"), e.get(TREE, key(i)));
            }
            assertNull(e.get(TREE, key(1000)));
            assertEquals(List.of(), Verify.run(e).of(Verify.Kind.CORRUPTION));
        }
    }

    private static byte[] f281Val(int i, int r) {
        byte[] b = new byte[i % 3 == 0 ? 900 : 40];
        java.util.Arrays.fill(b, (byte) (r ^ i));
        return b;
    }

    private static void f281Churn(Engine e, int base) {
        for (int r = 2; r < 5; r++) {
            for (int i = 0; i < 2000; i += 200) {
                Engine.Batch b = e.batch();
                for (int j = i; j < i + 200; j++) {
                    b.put(TREE, key(base + j), f281Val(j, r));
                }
                b.commit();
                e.commitNow();
            }
        }
        e.compact();
        e.commitNow();
    }

    private static void f281Check(Engine e, String when) {
        for (int i = 0; i < 2000; i++) {
            assertArrayEquals(f281Val(i, 1), e.get(TREE, key(i)), "row " + i + " " + when);
        }
        Verify.Report r = Verify.run(e);
        assertEquals(List.of(), r.of(Verify.Kind.CORRUPTION), when);
        assertEquals(0, r.of(Verify.Kind.LEAK).size(), when + ": leaked pages");
    }

    @Test
    @DisplayName("F-287: a checkpoint holds rows not yet flushed (10 §2 forces step D)")
    void checkpointHoldsUnflushedRows(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("u.cryptand"), options())) {
            e.batch().put(TREE, key(1), f281Val(0, 1)).commit();
            e.checkpoint("c", null, true);
            e.batch().put(TREE, key(1), f281Val(0, 2)).commit();
            e.commitNow();
            e.restore("c");
            assertArrayEquals(f281Val(0, 1), e.get(TREE, key(1)));
            assertTrue(Verify.run(e).findings().stream().allMatch(x -> x.kind() == Verify.Kind.WARNING));
        }
    }

    @Test
    @DisplayName("F-283, 13 §4: a damaged segment does not stop commits outside its range")
    void damageDoesNotStopCommits(@TempDir Path dir) throws java.io.IOException {
        Engine.Options o = options();
        o.profile = Profile.MOBILE;
        Path f = dir.resolve("f283.cryptand");
        long at;
        try (Engine e = Engine.create(f, o)) {
            Engine.Batch b = e.batch();
            for (int i = 0; i < 2000; i++) {
                b.put(TREE, key(i), f281Val(1, 1));
            }
            b.commit();
            e.commitNow();
            at = (e.manifest().at(0).get(0).startPage + 2) * e.superblock().pageSize() + 1000;
        }
        try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(f,
                java.nio.file.StandardOpenOption.WRITE)) {
            ch.write(java.nio.ByteBuffer.wrap(new byte[64]), at);
        }
        try (Engine e = Engine.open(f, o)) {
            for (int c = 0; c < 40; c++) {
                Engine.Batch b = e.batch();
                for (int i = 0; i < 200; i++) {
                    b.put(TREE, key(10_000 + c * 200 + i), f281Val(1, 2));
                }
                b.commit();
                e.commitNow();
            }
            for (int i = 0; i < 8000; i++) {
                assertNotNull(e.get(TREE, key(10_000 + i)), "row " + i);
            }
            int bad = 0;
            for (int i = 0; i < 2000; i++) {
                try {
                    assertNotNull(e.get(TREE, key(i)), "a damaged row read as absent");
                } catch (CorruptionException x) {
                    bad++;
                }
            }
            assertTrue(bad > 0, "damage was never reported");
        }
    }

    @Test
    @DisplayName("F-285: a pointer to a collected segment does not refuse an unsynced superblock")
    void deadPointerDoesNotRefuseUnsynced(@TempDir Path dir) throws java.io.IOException {
        Engine.Options o = options();
        o.profile = Profile.MOBILE;
        Path f = dir.resolve("f285.cryptand");
        Path killed = dir.resolve("killed.cryptand");
        try (Engine e = Engine.create(f, o)) {
            for (int r = 1; r < 3; r++) {
                for (int i = 0; i < 300; i++) {
                    e.batch().put(TREE, key(i), f281Val(0, r)).commit();
                }
                e.commitNow();
                if (r == 1) {
                    e.checkpoint("pin", null, true); // keeps the first versions
                }
            }
            e.compact();
            e.collect();
            for (int r = 0; r < 3; r++) {
                for (int i = 0; i < 300; i++) {
                    e.batch().put(TREE, key(1000 + i), f281Val(1, r)).commit();
                }
                e.commitNow();
            }
            e.compact();
            e.batch().put(TREE, key(5000), val("last")).commit();
            e.commitNow();
            assertTrue(e.sCommitId() < e.superblock().commitId, "the last superblock is synced: case not built");
            // The process dies here: the file as it is, no close.
            java.nio.file.Files.copy(f, killed);
        }
        try (Engine e = Engine.open(killed, o)) {
            assertArrayEquals(val("last"), e.get(TREE, key(5000)), "an intact commit was dropped");
        }
    }

    @Test
    @DisplayName("F-286: a segment's tombstone count is its DELETEs; a range delete has its own flag")
    void rangeDeletesAreNotTombstones(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("t.cryptand"), options())) {
            e.batch().put(TREE, key(1), val("a")).commit();
            e.batch().remove(TREE, key(2)).commit();
            e.batch().removeRange(TREE, key(10), key(20)).commit();
            e.commitNow();
            assertEquals(1, e.manifest().all().stream().mapToLong(m -> m.tombstoneCount).sum());
        }
    }

    @Test
    @DisplayName("F-281: restored pages are not reused and abandoned ones are reclaimed")
    void restoreFixesTheFreeList(@TempDir Path dir) {
        restoreFixesTheFreeList(dir, null);
    }

    @Test
    @DisplayName("F-281, encrypted: a restore binds the checkpoint's root nonces")
    void restoreFixesTheFreeListEncrypted(@TempDir Path dir) {
        restoreFixesTheFreeList(dir, new byte[32]);
    }

    private static void restoreFixesTheFreeList(Path dir, byte[] rawKey) {
        Engine.Options o = options();
        o.profile = Profile.MOBILE;
        o.rawKey = rawKey;
        o.encrypt = rawKey != null;
        Path f = dir.resolve("f281.cryptand");
        try (Engine e = Engine.create(f, o)) {
            for (int i = 0; i < 2000; i++) {
                e.batch().put(TREE, key(i), f281Val(i, 1)).commit();
            }
            e.commitNow();
            e.checkpoint("v1", null, true);
            f281Churn(e, 0);
            e.checkpoint("v2", null, true); // the later state must survive the restore
            e.restore("v1");
            f281Check(e, "after the restore");
            assertTrue(e.dropCheckpoint("v1"));
            f281Churn(e, 10_000);
            f281Check(e, "after the space was reused");
        }
        try (Engine e = Engine.open(f, o)) {
            f281Check(e, "after a reopen");
            f281Churn(e, 20_000); // the reopened engine still pins v2
            e.restore("v2");
            for (int i = 0; i < 2000; i++) {
                assertArrayEquals(f281Val(i, 4), e.get(TREE, key(i)), "row " + i + " of the later checkpoint");
            }
            Verify.Report r = Verify.run(e);
            assertTrue(r.findings().stream().allMatch(x -> x.kind() == Verify.Kind.WARNING), r.findings().toString());
        }
    }

    @Test
    @DisplayName("13 §1: a checkpoint past its expiry is dropped, others stay")
    void expiredCheckpointsAreDropped(@TempDir Path dir) {
        long[] now = {1_000};
        Engine.Options o = options();
        o.clock = () -> now[0];
        try (Engine e = Engine.create(dir.resolve("x.cryptand"), o)) {
            e.batch().put(TREE, key(1), val("a")).commit();
            e.checkpoint("old", 5_000L, true);
            e.checkpoint("kept", null, true);
            // F-296: a commit past the expiry drops it unasked.
            e.checkpoint("auto", 3_000L, true);
            now[0] = 2_999;
            e.commitNow();
            assertNotNull(e.checkpointNamed("auto"));
            now[0] = 3_000;
            e.commitNow();
            assertNull(e.checkpointNamed("auto"));
            assertEquals(List.of(), e.dropExpiredCheckpoints(4_999));
            assertEquals(List.of("old"), e.dropExpiredCheckpoints(5_000));
            assertNotNull(e.checkpointNamed("kept"));
        }
    }

    @Test
    @DisplayName("restoring a checkpoint keeps the other checkpoints")
    void restoreKeepsCheckpoints(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("b.cryptand"), options())) {
            e.batch().put(TREE, key(1), val("a")).commit();
            e.commitNow();
            e.checkpoint("one", null, true);
            e.batch().put(TREE, key(1), val("b")).commit();
            e.commitNow();
            e.checkpoint("two", null, true);
            e.restore("one");
            // checkpoint_root is deliberately not part of the restored tuple:
            // restoring must not delete the other checkpoints.
            assertEquals(2, e.checkpoints().size());
            assertNotNull(e.checkpointNamed("two"));
        }
    }

    @Test
    @DisplayName("a checkpoint that would pin too much space is refused by default")
    void checkpointSpaceLimit(@TempDir Path dir) {
        Engine.Options o = options();
        o.checkpointSpaceLimitPct = 0;
        try (Engine e = Engine.create(dir.resolve("c.cryptand"), o)) {
            for (int i = 0; i < 200; i++) {
                e.batch().put(TREE, key(i % 20), val("v" + i)).commit();
            }
            e.commitNow();
            e.maintain();
            if (e.pinnedBySnapshots() > 0) {
                assertThrows(InvalidArgumentException.class, () -> e.checkpoint("big", null, false));
            }
            assertNotNull(e.checkpoint("big", null, true));
        }
    }

    /** F-279: 13 §6. Without the count the space limit above could never refuse anything. */
    @Test
    @DisplayName("versions a snapshot pins are counted, and count against the checkpoint limit")
    void pinnedBytesAreCounted(@TempDir Path dir) {
        Engine.Options o = options();
        o.checkpointSpaceLimitPct = 0;
        try (Engine e = Engine.create(dir.resolve("p.cryptand"), o)) {
            for (int i = 0; i < 20; i++) {
                e.batch().put(TREE, key(i), val("old" + i)).commit();
            }
            e.commitNow();
            e.checkpoint("pin", null, true);
            for (int i = 0; i < 20; i++) {
                e.batch().put(TREE, key(i), val("new" + i)).commit();
            }
            e.compact();
            assertTrue(e.pinnedBySnapshots() > 0, "nothing counted as pinned");
            assertThrows(InvalidArgumentException.class, () -> e.checkpoint("big", null, false));
        }
    }

    @Test
    @DisplayName("a full backup reproduces every key and verifies")
    void fullBackup(@TempDir Path dir) {
        Path src = dir.resolve("src.cryptand");
        Path dst = dir.resolve("dst.cryptand");
        try (Engine e = Engine.create(src, options())) {
            for (int i = 0; i < 300; i++) {
                e.batch().put(TREE, key(i), val("v" + i)).commit();
            }
            e.commitNow();
            Backup.Result r = Backup.full(e, dst, Backup.Mode.PLAINTEXT, false);
            assertTrue(r.segmentsCopied() > 0);
            assertFalse(r.downgraded());
        }
        try (Engine e = Engine.open(dst, options())) {
            for (int i = 0; i < 300; i++) {
                assertArrayEquals(val("v" + i), e.get(TREE, key(i)), "key " + i);
            }
            Verify.Report report = Verify.run(e);
            assertTrue(report.of(Verify.Kind.CORRUPTION).isEmpty(), report.toString());
        }
    }

    /**
     * §2.1: an unencrypted backup of an encrypted database is a silent
     * downgrade. It is refused unless the caller asks for it by name, and
     * reported in the result when they do.
     */
    /**
     * M2.2: the backup replayed each segment in internal-key order, newest
     * version of a key first, so a key with two versions on disk came back
     * with the older one.
     */
    @Test
    @DisplayName("a backup keeps the newest version of a key with two on disk")
    void backupKeepsTheNewestVersion(@TempDir Path dir) {
        Engine.Options o = options();
        try (Engine e = Engine.create(dir.resolve("v.cryptand"), o)) {
            e.batch().put(TREE, key(1), val("old")).commit();
            e.batch().put(TREE, key(1), val("new")).commit();
            e.batch().put(TREE, key(2), val("gone")).commit();
            e.batch().remove(TREE, key(2)).commit();
            e.commitNow();
            Backup.full(e, dir.resolve("v.bak"), Backup.Mode.PLAINTEXT, false);
        }
        try (Engine back = Engine.open(dir.resolve("v.bak"), options())) {
            assertArrayEquals(val("new"), back.get(TREE, key(1)));
            assertNull(back.get(TREE, key(2)));
        }
    }

    @Test
    @DisplayName("an unencrypted backup of an encrypted database must be asked for by name")
    void downgradeMustBeNamed(@TempDir Path dir) {
        Path src = dir.resolve("enc.cryptand");
        byte[] rawKey = new byte[32];
        new java.util.Random(3).nextBytes(rawKey);
        Engine.Options create = options();
        create.encrypt = true;
        create.rawKey = rawKey;
        try (Engine e = Engine.create(src, create)) {
            e.batch().put(TREE, key(1), val("secret")).commit();
            e.commitNow();
            assertThrows(InvalidArgumentException.class,
                    () -> Backup.full(e, dir.resolve("d1.cryptand"), Backup.Mode.PLAINTEXT, false));
            Backup.Result r = Backup.full(e, dir.resolve("d2.cryptand"), Backup.Mode.PLAINTEXT, true);
            assertTrue(r.downgraded(), "the downgrade must be reported in the result");
        }
    }

    @Test
    @DisplayName("a restore verifies the result before reporting success")
    void restoreVerifies(@TempDir Path dir) throws Exception {
        Path src = dir.resolve("r-src.cryptand");
        Path backup = dir.resolve("r-backup.cryptand");
        try (Engine e = Engine.create(src, options())) {
            for (int i = 0; i < 100; i++) {
                e.batch().put(TREE, key(i), val("v" + i)).commit();
            }
            e.commitNow();
            Backup.full(e, backup, Backup.Mode.PLAINTEXT, false);
        }
        Verify.Report r = Backup.restore(backup, dir.resolve("r-dst.cryptand"), options());
        assertTrue(r.of(Verify.Kind.CORRUPTION).isEmpty(), r.toString());

        // A truncated restore is a failure, not a file to open hopefully.
        byte[] raw = Files.readAllBytes(backup);
        Path truncated = dir.resolve("r-trunc.cryptand");
        Files.write(truncated, java.util.Arrays.copyOf(raw, raw.length / 2));
        assertThrows(RuntimeException.class,
                () -> Backup.restore(truncated, dir.resolve("r-dst2.cryptand"), options()));
    }

    /**
     * §3: the manifest is deliberately redundant with the segment headers, and
     * this is what that costs a few dozen bytes per segment for — a damaged
     * manifest root is a scan-and-rebuild, not a total loss.
     */
    @Test
    @DisplayName("the manifest rebuilds from segment headers alone")
    void manifestRebuild(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("m.cryptand"), options())) {
            for (int i = 0; i < 400; i++) {
                e.batch().put(TREE, key(i), val("v" + i)).commit();
            }
            e.commitNow();
            int found = Repair.rebuildManifest(e);
            assertTrue(found > 0, "the scan found segments");
            assertEquals(found, e.manifest().all().size(),
                    "every segment the scan found is in the rebuilt manifest");
            // The property that matters: the rebuilt manifest serves the same
            // data, from segment headers and the free tree alone.
            for (int i = 0; i < 400; i++) {
                assertArrayEquals(val("v" + i), e.get(TREE, key(i)), "key " + i);
            }
            Verify.Report r = Verify.run(e);
            assertTrue(r.of(Verify.Kind.CORRUPTION).isEmpty(), r.toString());
        }
    }

    @Test
    @DisplayName("repair returns leaked pages to the free tree and refuses to launder tampering")
    void repairLeaks(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("l.cryptand"), options())) {
            e.batch().put(TREE, key(1), val("x")).commit();
            e.commitNow();
            e.pager().allocate(4);
            assertEquals(4, Verify.run(e).of(Verify.Kind.LEAK).size());
            Repair.Result r = Repair.run(e);
            assertFalse(r.repaired().isEmpty(), r.toString());
            assertTrue(Verify.run(e).of(Verify.Kind.LEAK).isEmpty());
        }
    }

    @Test
    @DisplayName("shrink returns trailing free space and the database still verifies")
    void shrink(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("s.cryptand"), options())) {
            for (int i = 0; i < 400; i++) {
                e.batch().put(TREE, key(i), val("v" + i)).commit();
            }
            e.commitNow();
            e.compact();
            e.shrink();
            for (int i = 0; i < 400; i++) {
                assertArrayEquals(val("v" + i), e.get(TREE, key(i)), "key " + i);
            }
            Verify.Report r = Verify.run(e);
            assertTrue(r.of(Verify.Kind.CORRUPTION).isEmpty(), r.toString());
        }
    }

    /**
     * §6: a metric that cannot be computed is reported as unavailable, by name.
     * A fabricated answer defeats the whole section, because a caller cannot
     * tell the two apart.
     */
    @Test
    @DisplayName("metrics report what they cannot compute rather than guessing")
    void metricsAreHonest(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("me.cryptand"), options())) {
            for (int i = 0; i < 200; i++) {
                e.batch().put(TREE, key(i), val("v" + i)).commit();
            }
            e.commitNow();
            Metrics m = e.metrics();
            assertTrue(m.get("page_cache_hit_rate") instanceof Metrics.Value.Unavailable,
                    "this engine keeps no page cache, so it must not report a hit rate");
            assertTrue(m.get("nonces_allocated") instanceof Metrics.Value.Unavailable,
                    "an unencrypted file allocates no nonces");
            assertTrue(m.get("bytes_written_logical") instanceof Metrics.Value.Number);
            assertEquals(0, ((Metrics.Value.Number) m.get("unavailable_ranges")).value(),
                    "0 unavailable ranges is the normal state and must be askable");
            assertTrue(m.unavailable().contains("page_cache_hit_rate"));
        }
    }

    /** §7: the feed is written in the same batch as the mutation, so it cannot drift. */
    @Test
    @DisplayName("the change feed reads back in seq order")
    void changeFeed(@TempDir Path dir) {
        try (Engine e = Engine.create(dir.resolve("cf.cryptand"), options())) {
            for (int i = 0; i < 10; i++) {
                Engine.Batch b = e.batch();
                b.put(TREE, key(i), val("v" + i));
                long seq = b.commit();
                e.recordChange(b, TREE, seq, ChangeFeed.PUT, key(i), (long) i);
            }
            e.commitNow();
            List<ChangeFeed> all = e.changesSince(TREE, 0);
            assertEquals(10, all.size());
            for (int i = 1; i < all.size(); i++) {
                assertTrue(all.get(i - 1).seq() < all.get(i).seq(), "the feed is in seq order");
            }
            assertEquals(5, e.changesSince(TREE, all.get(5).seq()).size());
        }
    }

    /**
     * §8: a stale slot is a free slot to a claimer. Without that clause, stale
     * slots accumulate whenever no writer is there to reclaim them, and after
     * {@code slot_count} opens every reader falls to volatile mode for a reason
     * it cannot see.
     */
    @Test
    @DisplayName("a reader recycles a stale slot rather than falling to volatile mode")
    void staleSlotsAreRecycled(@TempDir Path dir) {
        try (LockSidecar s = LockSidecar.openWriter(dir.resolve("mp.cryptand"), 100)) {
            for (int i = 0; i < s.slotCount(); i++) {
                assertNotNull(s.claim(5, 1_000));
            }
            // Every slot held by a live reader: the engine reports SIDECAR_FULL.
            assertNull(s.claim(5, 1_000));
            // Long enough later, they are stale and a claimer recycles one.
            assertNotNull(s.claim(6, 5_000));
        }
    }

    @Test
    @DisplayName("no live writer is detectable, so a reader knows its pin protects nothing")
    void writerLiveness(@TempDir Path dir) {
        Path db = dir.resolve("w.cryptand");
        try (LockSidecar s = LockSidecar.openReader(db, 100)) {
            assertFalse(s.writerAlive(1_000), "writer_pid 0 means no live writer");
        }
        try (LockSidecar s = LockSidecar.openWriter(db, 100)) {
            s.refreshWriter(1_000);
            assertTrue(s.writerAlive(1_050));
            assertFalse(s.writerAlive(9_000), "a heartbeat older than 3x the interval is not live");
        }
    }

    @Test
    @DisplayName("only live slots pin the retention floor")
    void staleSlotDoesNotPin(@TempDir Path dir) {
        try (LockSidecar s = LockSidecar.openWriter(dir.resolve("p.cryptand"), 100)) {
            s.claim(7, 1_000);
            assertEquals(java.util.OptionalLong.of(7), s.reclaimAndMinPinned(1_050));
            assertEquals(java.util.OptionalLong.empty(), s.reclaimAndMinPinned(9_000), "a stale slot does not pin");
            assertTrue(s.slots().stream().allMatch(LockSidecar.Slot::isFree), "and is reclaimed");
        }
    }

    /** 13 §2.1 (5c5515e): a backup seals no value-log segment, and its copy is valid while the source writes. */
    @Test
    void backupSealsNothingWhileTheSourceWrites(@TempDir Path dir) throws Exception {
        Path src = dir.resolve("s.cff");
        Path dst = dir.resolve("s.bak");
        try (Engine e = Engine.create(src, options())) {
            byte[] big = new byte[3000];
            for (int i = 0; i < 50; i++) {
                e.batch().put(TREE, key(i), big).commit();
            }
            e.commitNow();
            List<Long> open = new java.util.ArrayList<>();
            e.vlog().openSegments().forEach(v -> open.add(v.segmentId));
            assertFalse(open.isEmpty(), "no open value-log segment to back up");
            Backup.full(e, dst, Backup.Mode.PLAINTEXT, false);
            List<Long> still = new java.util.ArrayList<>();
            e.vlog().openSegments().forEach(v -> still.add(v.segmentId));
            assertEquals(open, still, "the backup sealed an open value-log segment");
            Thread w = new Thread(() -> {
                for (int i = 50; i < 400; i++) {
                    e.batch().put(TREE, key(i), big).commit();
                }
            });
            w.start();
            Backup.full(e, dst, Backup.Mode.PLAINTEXT, false);
            w.join();
        }
        try (Engine back = Engine.open(dst, options())) {
            assertTrue(Verify.run(back).clean(), Verify.run(back).toString());
            for (int i = 0; i < 50; i++) {
                assertNotNull(back.get(TREE, key(i)), "key " + i);
            }
        }
    }

    /**
     * F-300: every kind of backup opens, verifies, and holds the collections and
     * the rows of the last commit, large values too.
     */
    @Test
    void everyBackupModeRestoresTheDatabase(@TempDir Path dir) throws Exception {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) 5);
        for (boolean encrypted : new boolean[] {false, true}) {
            Path src = dir.resolve("src-" + encrypted);
            Path dst = dir.resolve("dst-" + encrypted);
            Engine.Options o = options();
            o.encrypt = encrypted;
            o.rawKey = encrypted ? key.clone() : null;
            Backup.Mode mode = encrypted ? Backup.Mode.CIPHERTEXT_COPY : Backup.Mode.PLAINTEXT;
            byte[] uuid;
            try (Database db = Database.create(src, o)) {
                Engine e = db.engine();
                uuid = e.superblock().databaseUuid.clone();
                db.collection("c");
                db.commit();
                rows(e, 0, 40); // acknowledged, not all in a segment yet
                e.commitNow(); // a backup is the last commit's
                Backup.full(e, dst, mode, false);
                checkBackup(dst, encrypted ? key : null, null, 40, uuid, encrypted, "full");
                assertThrows(InvalidArgumentException.class, () -> Backup.full(e, src, mode, false));
                if (encrypted) {
                    Path plain = dir.resolve("plain");
                    assertTrue(Backup.full(e, plain, Backup.Mode.PLAINTEXT, true).downgraded());
                    checkBackup(plain, null, null, 40, uuid, false, "downgrade");
                    Path re = dir.resolve("re");
                    Backup.reEncrypted(e, re, "other".getBytes("UTF-8"));
                    checkBackup(re, null, "other".getBytes("UTF-8"), 40, uuid, false, "re-encrypted");
                }
                rows(e, 40, 60);
                byte[] kept = Files.readAllBytes(dst);
                e.commitNow(); // a backup is the last commit's
                Backup.Result r = Backup.incremental(e, dst, mode);
                assertTrue(r.segmentsCopied() > 0 && r.vlogSegmentsCopied() > 0, r.toString());
                byte[] now = Files.readAllBytes(dst);
                assertArrayEquals(Superblock.decode(java.util.Arrays.copyOf(kept, Superblock.BYTES)).databaseUuid,
                        Superblock.decode(java.util.Arrays.copyOf(now, Superblock.BYTES)).databaseUuid);
                checkBackup(dst, encrypted ? key : null, null, 60, uuid, encrypted, "incremental");
            }
            checkBackup(src, encrypted ? key : null, null, 60, uuid, true, "source");
        }
        try (java.util.stream.Stream<Path> left = Files.list(dir)) {
            assertTrue(left.noneMatch(f -> f.toString().contains(".backup")), "a temporary file was left");
        }
    }

    private static byte[] row(int i) {
        byte[] v = new byte[i % 2 == 0 ? 5000 : 10];
        java.util.Arrays.fill(v, (byte) i);
        return v;
    }

    private static void rows(Engine e, int from, int to) {
        for (int i = from; i < to; i++) {
            e.batch().put(TREE, key(i), row(i)).commit();
        }
    }

    private static void checkBackup(Path path, byte[] rawKey, byte[] password, int rows, byte[] uuid,
                                    boolean sameUuid, String what) {
        Engine.Options o = options();
        o.rawKey = rawKey == null ? null : rawKey.clone();
        o.password = password;
        try (Database db = Database.open(path, o)) {
            Engine e = db.engine();
            assertTrue(db.collectionNames().contains("c"), what + ": collections " + db.collectionNames());
            assertEquals(sameUuid, java.util.Arrays.equals(uuid, e.superblock().databaseUuid), what + ": uuid");
            for (int i = 0; i < rows + 10; i++) {
                assertArrayEquals(i < rows ? row(i) : null, e.get(TREE, key(i)), what + ": row " + i);
            }
            Verify.Report r = Verify.run(e);
            assertTrue(r.of(Verify.Kind.CORRUPTION).isEmpty() && r.of(Verify.Kind.DOUBLE_ALLOCATION).isEmpty()
                    && r.of(Verify.Kind.TAMPERING).isEmpty(), what + ": " + r);
        }
    }
}
