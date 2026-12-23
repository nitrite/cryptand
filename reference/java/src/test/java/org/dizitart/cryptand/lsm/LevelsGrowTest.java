package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.ops.Verify;
import org.dizitart.cryptand.value.Value;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LevelsGrowTest {

    /**
     * F-233: once the last level outgrows l0_trigger x segment_target_bytes x
     * fanout^last a new last level opens; data stays readable, verify stays
     * clean, and the superblock carries the count across a reopen.
     */
    @Test
    void levelsGrowWithTheLastLevelAndSurviveReopen(@TempDir Path dir) {
        Path path = dir.resolve("db.cff");
        Engine.Options o = new Engine.Options();
        o.durability = Superblock.Durability.NONE;
        o.backgroundCompaction = false;
        byte[] v = new byte[64]; // inline (12: inline_max 64), so the tree carries the bytes
        Arrays.fill(v, (byte) 7);
        int grown;
        Engine e = Engine.create(path, o);
        try {
            e.superblock().segmentTargetBytes = 16384; // cap at L3: 4 x 16 KiB x 4^3 = 4 MiB
            for (int i = 0; i < 60000; i++) {
                e.batch().put(16, key(i), v).commit();
            }
            e.commitNow(true); // 2.0: compact() flushes nothing first (10 §6.2)
            e.compact();
            e.commitNow();
            grown = e.superblock().levelCount;
            assertTrue(grown > 4, "level_count stayed " + grown);
            for (Verify.Kind k : Verify.Kind.values()) {
                if (k != Verify.Kind.POLICY && k != Verify.Kind.WARNING) {
                    assertTrue(Verify.run(e).of(k).isEmpty(), k + " findings");
                }
            }
        } finally {
            e.close();
        }
        Engine r = Engine.open(path, o);
        try {
            assertEquals(grown, r.superblock().levelCount);
            for (int i = 0; i < 60000; i += 97) {
                assertArrayEquals(v, r.get(16, key(i)));
            }
        } finally {
            r.close();
        }
    }

    private static byte[] key(int k) {
        return Cke.encode(new Value.NitriteId(k));
    }
}
