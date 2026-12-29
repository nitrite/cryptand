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

    /** F-315: one key's versions are never split over two outputs, so an output can outgrow its reservation. */
    @Test
    void anOutputThatOutgrowsItsReservationMoves(@TempDir Path dir) {
        Engine.Options o = new Engine.Options();
        o.durability = Superblock.Durability.NONE;
        Engine e = Engine.create(dir.resolve("db.cff"), o);
        try {
            e.superblock().segmentTargetBytes = 64 << 10;
            e.batch().put(16, key(1), new byte[] {9}).commit();
            e.commitNow(true);
            var s = e.pin();
            byte[] v = new byte[60];
            for (int i = 0; i < 40000; i++) {
                Arrays.fill(v, (byte) i);
                e.batch().put(16, key(1), v).commit();
                if (i % 10000 == 0) {
                    e.commitNow(true);
                }
            }
            e.commitNow(true);
            e.compact();
            e.commitNow();
            var refs = e.manifest().all();
            assertEquals(1, refs.size());
            assertTrue((long) refs.get(0).pages * e.superblock().pageSize() > 2 << 20, refs.get(0).pages + " pages");
            assertArrayEquals(v, e.get(16, key(1)));
            assertArrayEquals(new byte[] {9}, e.get(16, key(1), s.seq(), 0));
            for (Verify.Kind k : Verify.Kind.values()) {
                if (k != Verify.Kind.POLICY && k != Verify.Kind.WARNING) {
                    assertTrue(Verify.run(e).of(k).isEmpty(), k + " findings");
                }
            }
            e.unpin(s);
        } finally {
            e.close();
        }
    }

    /** F-323: full outputs of a level come out the same size; reserving more left gaps none of them fitted. */
    @Test
    void fullOutputsReserveTheSizeTheyFill(@TempDir Path dir) {
        Engine.Options o = new Engine.Options();
        o.durability = Superblock.Durability.NONE;
        Engine e = Engine.create(dir.resolve("db.cff"), o);
        try {
            e.superblock().segmentTargetBytes = 64 << 10;
            byte[] v = new byte[60];
            for (int i = 0; i < 20000; i++) {
                e.batch().put(16, key(i * 7919 % 20000 + 1), v).commit();
                if (i == 10000) {
                    e.commitNow(true);
                }
            }
            e.commitNow(true);
            var taken = new java.util.ArrayList<long[]>();
            e.pager().allocTrace = taken;
            e.compact();
            e.pager().allocTrace = null;
            var refs = e.manifest().all();
            long exact = refs.stream()
                    .filter(r -> taken.stream().anyMatch(t -> t[0] == r.startPage && t[1] == r.pages)).count();
            assertTrue(refs.size() > 10 && exact * 2 > refs.size(), exact + " of " + refs.size() + " exact");
        } finally {
            e.close();
        }
    }

    private static byte[] key(int k) {
        return Cke.encode(new Value.NitriteId(k));
    }
}
