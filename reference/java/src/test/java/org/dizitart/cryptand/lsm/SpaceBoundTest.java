package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.ops.Verify;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 04 §6.7, 10 §6: the hard space bound, its wait, and that the wait cannot hang. */
class SpaceBoundTest {
    static final int KEYS = 256, VALUE = 8 * 1024, BATCH = 128;

    static Engine starved(Path f) {
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.durability = Superblock.Durability.NONE; // few commits: many overwrites per loop run
        Engine e = Engine.create(f, o);
        e.superblock().maintPace = 0; // maint_pace 0: the loop runs only on overshoot
        return e;
    }

    static byte[] key(int k) {
        return String.format("k%03d", k).getBytes();
    }

    static byte[] value(Random r) {
        byte[] v = new byte[VALUE];
        r.nextBytes(v); // incompressible: V grows by the full value
        return v;
    }

    @Test
    void starvedMaintenanceStaysUnderTheBound(@TempDir Path dir) {
        Engine e = starved(dir.resolve("s.cff"));
        Random r = new Random(1);
        long worst = 0;
        byte[][] last = new byte[KEYS][];
        for (int i = 0; i < 80; i++) {
            // 1 MiB a batch against mobile's 256 KiB step: the loop alone falls behind.
            Engine.Batch b = e.batch();
            for (int j = 0; j < BATCH; j++) {
                int k = r.nextInt(KEYS);
                last[k] = value(r);
                b.put(1, key(k), last[k]);
            }
            b.commit();
            worst = Math.max(worst, e.spaceUsed() - e.spaceBound());
        }
        // One batch may cross before the next writer waits: the batch plus a segment's opening.
        assertTrue(worst <= (long) BATCH * VALUE + e.superblock().vlogSegmentBytes, "used exceeded space_bound by " + worst);
        assertTrue(e.spaceWaits() > 0, "the test must reach the hard bound");
        e.commitNow(true);
        assertTrue(Verify.run(e).findings().isEmpty(), Verify.run(e).toString());
        for (int k = 0; k < KEYS; k++) {
            if (last[k] != null) {
                assertArrayEquals(last[k], e.get(1, key(k)));
            }
        }
        e.close();
    }

    /** F-258: victims half live take several steps, so a waiting writer finds one already being collected. */
    @Test
    void aWriterWaitsForTheVictimARunningCollectionHolds(@TempDir Path dir) {
        Engine e = starved(dir.resolve("h.cff"));
        Random r = new Random(4);
        long worst = 0;
        for (int i = 0; i < 90; i++) {
            Engine.Batch b = e.batch();
            for (int j = 0; j < BATCH; j++) {
                b.put(1, key(r.nextInt(8 * KEYS)), value(r));
            }
            b.commit();
            worst = Math.max(worst, e.spaceUsed() - e.spaceBound());
        }
        assertTrue(e.spaceWaitsOnRunningJob > 0, "no writer waited on a victim a running job held");
        assertTrue(worst <= (long) BATCH * VALUE + e.superblock().vlogSegmentBytes, "used exceeded space_bound by " + worst);
        e.close();
    }

    @Test
    void pinnedFreeSpaceIsNotUsedSoAReaderNeverCausesAWait(@TempDir Path dir) {
        assertTimeoutPreemptively(Duration.ofSeconds(120), () -> {
            Engine e = starved(dir.resolve("p.cff"));
            Random r = new Random(2);
            for (int k = 0; k < KEYS; k++) {
                e.batch().put(1, key(k), value(r)).commit();
            }
            org.dizitart.cryptand.Snapshot pin = e.pin(); // keeps every extent freed from here on
            long worst = 0;
            for (int i = 0; i < 80; i++) {
                Engine.Batch b = e.batch();
                for (int j = 0; j < BATCH; j++) {
                    b.put(1, key(r.nextInt(KEYS)), value(r));
                }
                b.commit();
                worst = Math.max(worst, e.spaceUsed() - e.spaceBound());
            }
            // 16841d6: pinned frees are free, so collection still brings used under the bound...
            assertTrue(worst <= (long) BATCH * VALUE + e.superblock().vlogSegmentBytes, "used over by " + worst);
            // ...while the file holds the pinned space on top of it.
            assertTrue(java.nio.file.Files.size(dir.resolve("p.cff")) > e.spaceUsed() + e.spaceBound() / 4,
                    "the pin should hold freed space outside used");
            e.unpin(pin);
            e.close();
        });
    }

    @Test
    void oneCommitMayCarryUsedPastTheBoundAndVerifyWarnsOnly(@TempDir Path dir) {
        Engine e = starved(dir.resolve("b.cff"));
        Random r = new Random(3);
        long bound = e.spaceBound();
        Engine.Batch b = e.batch();
        long bytes = 0;
        for (int i = 0; bytes < 2 * bound; i++) { // several segments in one batch, overwrites: L stays
            b.put(1, key(i % KEYS), value(r));
            bytes += VALUE;
        }
        b.commit(); // checked before the batch: used was under, so no wait
        assertEquals(0, e.spaceWaits(), "the check precedes the batch");
        assertTrue(e.spaceUsed() > e.spaceBound(), "the batch alone carried used over");
        Verify.Report rep = Verify.run(e);
        assertTrue(rep.clean(), rep.toString()); // invariant 11 is a warning, never corruption
        assertTrue(rep.findings().stream().anyMatch(f -> f.kind() == Verify.Kind.WARNING), rep.toString());
        e.close();
    }
}
