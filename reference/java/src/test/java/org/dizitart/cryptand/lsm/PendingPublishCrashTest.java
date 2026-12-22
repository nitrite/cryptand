package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.ops.Verify;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 10 §5 (83b9c5c): a publish inside the maintain loop writes no superblock; a
 * kill before the next commit reopens to the pre-job state, verify clean.
 */
class PendingPublishCrashTest {
    static byte[] key(int i) {
        return String.format("k%05d", i).getBytes();
    }

    /** The newest valid superblock slot's commit id, read without opening an engine. */
    static long commitOnDisk(Path f) {
        try (Engine r = Engine.open(f, readOnly())) {
            return r.superblock().commitId;
        }
    }

    static Engine.Options readOnly() {
        Engine.Options o = new Engine.Options();
        o.readOnly = true;
        return o;
    }

    @Test
    void killBeforeTheCarryingCommitReopensToThePreJobState(@TempDir Path dir) {
        Path f = dir.resolve("p.cff");
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.durability = Superblock.Durability.NONE; // commits only where the test makes them
        o.backgroundCompaction = false;
        Engine e = Engine.create(f, o);
        int n = 0;
        while (n < 2000 && !e.pendingCarry) {
            e.batch().put(1, key(n), ("v" + n).getBytes()).commit();
            n++;
            e.commitNow(true); // forced step D: one L0 run, then the loop on this thread
        }
        assertTrue(e.pendingCarry, "no loop publish happened; the test needs one");
        assertEquals(commitOnDisk(f), e.superblock().commitId, "the loop wrote no superblock");
        e.abandon(); // killed before the carrying commit
        Engine back = Engine.open(f, o);
        try {
            assertTrue(Verify.run(back).findings().stream().allMatch(x -> x.kind() == Verify.Kind.POLICY || x.kind() == Verify.Kind.WARNING),
                    Verify.run(back).toString());
            for (int i = 0; i < n; i++) {
                assertArrayEquals(("v" + i).getBytes(), back.get(1, key(i)), "key " + i);
            }
        } finally {
            back.close();
        }
    }
}
