package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.container.TreeId;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.value.Value;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class LivenessIncrementalTest {
    /**
     * F-240: maintain() walked the whole value log under writeGate every
     * quarter segment of growth (O(n^2), P2 writer parked for minutes). Now
     * compaction decrements live_bytes as it drops records (Rust's
     * release_if_vlog), and no walk runs while the database grows.
     */
    @Disabled("1.x vlog machinery; CFF 2.0 accounting/collection (N3) replaces it")
    @Test
    void overwritesLowerLivenessWithoutAWholeLogWalk(@TempDir Path dir) {
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.backgroundCompaction = false;
        o.durability = Superblock.Durability.OS;
        o.memtableEntries = 256;
        int tree = TreeId.FIRST_USER_TREE;
        int n = 3000;
        try (Engine e = Engine.create(dir.resolve("f240.cryptand"), o)) {
            for (int round = 0; round < 3; round++) {
                for (int i = 0; i < n; i++) {
                    byte[] v = new byte[4096];
                    Arrays.fill(v, (byte) round);
                    e.batch().put(tree, Cke.encode(Value.i64(i)), v).commit();
                    if (i % 256 == 0) {
                        e.maintain();
                    }
                }
            }
            e.commitNow();
            // Before promotion retires the hot segments, which hides the count.
            assertEquals(0, e.livenessScans(), "whole-log liveness walks during maintain()");
            long live = 0;
            for (VlogStats s : e.vlog().allStats()) {
                live += s.liveBytes;
            }
            long exact = (long) n * 4096;
            assertTrue(live >= exact, "live_bytes understated: " + live);
            // Unfixed: 35.0 MB for 12.3 MB (no compaction drop counted).
            assertTrue(live < exact * 3 / 2, "live_bytes " + live + " for " + exact + " B live");
            for (int i = 0; i < 200; i++) {
                e.maintain();
            }
            for (int k = 0; k < n; k++) {
                assertEquals(2, e.get(tree, Cke.encode(Value.i64(k)))[0], "key " + k);
            }
        }
    }
}
