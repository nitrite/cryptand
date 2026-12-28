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

    /**
     * F-319, 01 §6: a commit inside a compaction that has placed outputs lists
     * them as free, so a kill there leaks nothing; the writer never reuses them.
     */
    @Test
    void killInsideACompactionLeaksNoPlacedOutput(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("o.cff");
        Path copy = dir.resolve("killed.cff");
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.durability = Superblock.Durability.NONE;
        o.vlogMin = 1024; // values stay in the segments, so jobs are larger than one step
        int mid = 0;
        try (Engine e = Engine.create(f, o)) {
            e.superblock().segmentTargetBytes = 128 * 1024; // several outputs per job
            e.superblock().maintPace = 1; // slow, so a job spans commits
            for (int i = 0; i < 100 && mid < 15; i++) {
                var b = e.batch();
                for (int j = 0; j < 200; j++) {
                    b.put(1, key((i * 200 + j) * 7919 % 9000), new byte[1000]);
                }
                b.commit();
                e.commitNow(true);
                if (e.runningJobs() > 0) {
                    mid++;
                    java.nio.file.Files.copy(f, copy, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    try (Engine killed = Engine.open(copy, readOnly())) {
                        assertEquals(java.util.List.of(), Verify.run(killed).findings().stream()
                                .filter(x -> x.kind() != Verify.Kind.POLICY && x.kind() != Verify.Kind.WARNING)
                                .limit(3).collect(java.util.stream.Collectors.toList()), "killed after commit " + i);
                    }
                }
            }
            assertTrue(Verify.run(e).findings().stream().allMatch(x -> x.kind() == Verify.Kind.POLICY
                    || x.kind() == Verify.Kind.WARNING), "live engine");
        }
        assertTrue(mid >= 10, "only " + mid + " commits fell inside a job");
    }
}
