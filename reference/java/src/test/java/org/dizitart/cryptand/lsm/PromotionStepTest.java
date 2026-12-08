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

class PromotionStepTest {
    /**
     * F-239: before the fix one promotion step moved a whole hot segment
     * (64 MiB on desktop, 4 MiB here), 16 step budgets in one call.
     */
    @Disabled("1.x vlog machinery; CFF 2.0 accounting/collection (N3) replaces it")
    @Test
    void oneStepPromotesAtMostAStepBudget(@TempDir Path dir) {
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.backgroundCompaction = false;
        o.durability = Superblock.Durability.OS;
        // Two levels: every L0 compaction outputs the last level and queues
        // promotion. Keys written once, so collection finds nothing to move
        // and bytesWrittenGc counts promotion alone.
        o.levelCount = 2;
        o.memtableEntries = 256;
        int tree = TreeId.FIRST_USER_TREE;
        int n = 3000;
        try (Engine e = Engine.create(dir.resolve("f239.cryptand"), o)) {
            for (int i = 0; i < n; i++) {
                int k = (i * 7919) % n;
                byte[] v = new byte[4096];
                Arrays.fill(v, (byte) (k % 251));
                e.batch().put(tree, Cke.encode(Value.i64(k)), v).commit();
            }
            e.commitNow();
            long step = o.compactionStepBytes;
            long worst = 0;
            long total = 0;
            for (int i = 0; i < 200; i++) {
                long g = e.bytesWrittenGc();
                e.maintain();
                long d = e.bytesWrittenGc() - g;
                worst = Math.max(worst, d);
                total += d;
            }
            assertTrue(total > 2 * step, "nothing promoted: " + total);
            assertTrue(worst <= step + 8192, "one step promoted " + worst + " B, budget " + step);
            for (int k = 0; k < n; k++) {
                byte[] v = new byte[4096];
                Arrays.fill(v, (byte) (k % 251));
                assertArrayEquals(v, e.get(tree, Cke.encode(Value.i64(k))), "key " + k);
            }
        }
    }
}
