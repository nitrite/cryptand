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
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 04 §6.7, 10 §6: the hard space bound, its wait, and that the wait cannot hang. */
class SpaceBoundTest {
    static final int KEYS = 256, VALUE = 8 * 1024, BATCH = 128;

    static Engine starved(Path f) {
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.durability = Superblock.Durability.NONE; // few commits: many overwrites per loop run
        o.backgroundCompaction = false;
        Engine e = Engine.create(f, o);
        e.superblock().localityDebtPct = 0; // maint_pace 0: the loop runs only on overshoot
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

    @Test
    void aSnapshotPinningFreedSpaceDoesNotHangTheWriter(@TempDir Path dir) {
        assertTimeoutPreemptively(Duration.ofSeconds(120), () -> {
            Engine e = starved(dir.resolve("p.cff"));
            Random r = new Random(2);
            for (int k = 0; k < KEYS; k++) {
                e.batch().put(1, key(k), value(r)).commit();
            }
            org.dizitart.cryptand.Snapshot pin = e.pin(); // retains every extent freed from here on
            for (int i = 0; i < 80; i++) {
                Engine.Batch b = e.batch();
                for (int j = 0; j < BATCH; j++) {
                    b.put(1, key(r.nextInt(KEYS)), value(r));
                }
                b.commit();
            }
            assertTrue(e.spaceWaits() > 0, "the writer must reach the wait under the pin");
            e.unpin(pin);
            e.close();
        });
    }
}
