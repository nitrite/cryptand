package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.Snapshot;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.container.TreeId;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.ops.Verify;
import org.dizitart.cryptand.value.Value;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * F-309: compaction and scans keep only the range deletes open at their position.
 * Nested, overlapping and touching ranges in two trees, against a model; the
 * range deletes go in the same pass, so a row kept in error shows.
 */
class RangeDeleteCompactionTest {

    private static final int T = TreeId.FIRST_USER_TREE;

    @Test
    void overlappingRangesMatchTheModel(@TempDir Path dir) {
        Random rnd = new Random(309);
        Engine.Options o = new Engine.Options();
        o.durability = Superblock.Durability.OS;
        for (int round = 0; round < 12; round++) {
            List<TreeMap<Integer, Integer>> model = List.of(new TreeMap<>(), new TreeMap<>());
            List<TreeMap<Integer, Integer>> then = null;
            Snapshot snap = null;
            try (Engine e = Engine.create(dir.resolve(round + ".cryptand"), o)) {
                for (int i = 0; i < 1500; i++) {
                    int t = rnd.nextInt(2);
                    int k = rnd.nextInt(300);
                    if (rnd.nextInt(6) == 0) {
                        int hi = k + 1 + rnd.nextInt(rnd.nextInt(4) == 0 ? 200 : 12);
                        e.batch().removeRange(T + t, key(k), key(hi)).commit();
                        model.get(t).subMap(k, hi).clear();
                    } else {
                        e.batch().put(T + t, key(k), val(i)).commit();
                        model.get(t).put(k, i);
                    }
                    if (i % 400 == 399) {
                        e.commitNow(true);
                    }
                    if (i == 900 && round % 2 == 1) {
                        snap = e.pin();
                        then = List.of(new TreeMap<>(model.get(0)), new TreeMap<>(model.get(1)));
                    }
                }
                // Scans first: the compaction below drops the range deletes.
                for (int t = 0; t < 2; t++) {
                    for (int[] b : new int[][]{{0, 300}, {40, 41}, {90, 210}}) {
                        for (boolean reverse : new boolean[]{false, true}) {
                            String at = "round " + round + ", tree " + t + ", scan " + b[0] + ".." + b[1] + ", " + reverse;
                            assertEquals(rows(model.get(t), b, reverse),
                                    rows(e.scan(T + t, key(b[0]), key(b[1]), reverse)), at);
                            if (snap != null) {
                                assertEquals(rows(then.get(t), b, reverse), rows(e.scan(T + t, key(b[0]), key(b[1]),
                                        reverse, snap.seq(), Engine.CLOCK_ON_DEMAND)), at + ", snapshot");
                            }
                        }
                    }
                }
                for (boolean compacted : new boolean[]{false, true}) {
                    if (compacted) {
                        e.commitNow(true);
                        e.compact();
                    }
                    for (int t = 0; t < 2; t++) {
                        for (int k = 0; k < 300; k++) {
                            String at = "round " + round + ", tree " + t + ", key " + k;
                            assertArrayEquals(val(model.get(t).get(k)), e.get(T + t, key(k)), at);
                            if (snap != null) {
                                assertArrayEquals(val(then.get(t).get(k)),
                                        e.get(T + t, key(k), snap.seq(), Engine.CLOCK_ON_DEMAND), at + ", snapshot");
                            }
                        }
                    }
                }
                if (snap != null) {
                    e.unpin(snap);
                }
            }
        }
    }

    /** F-310: verify's merge agrees with the counters the writes kept. */
    @Test
    void verifyCountsLiveRecordsInOneMerge(@TempDir Path dir) {
        Random rnd = new Random(310);
        Engine.Options o = new Engine.Options();
        o.durability = Superblock.Durability.OS;
        try (Engine e = Engine.create(dir.resolve("verify.cryptand"), o)) {
            for (int i = 0; i < 3000; i++) {
                int t = T + rnd.nextInt(2);
                int k = rnd.nextInt(400);
                int n = rnd.nextInt(10);
                if (n == 0) {
                    e.batch().remove(t, key(k)).commit();
                } else if (n == 1) {
                    e.batch().removeRange(t, key(k), key(k + 1 + rnd.nextInt(20))).commit();
                } else {
                    e.batch().put(t, key(k), new byte[n < 6 ? 2000 : 8]).commit();
                }
                if (i % 100 == 60) {
                    e.commitNow(true);
                }
                if (i % 500 == 499) {
                    assertEquals(List.of(), Verify.run(e).findings(), "write " + i);
                }
            }
        }
    }

    /**
     * F-310, F-311: values in eight interleaved key-sorted runs, as ageing
     * leaves them. A scan reads each page about once, and verify still names a
     * damaged value it read in file order.
     */
    @Test
    void scatteredValuesAreReadOnceAndVerified(@TempDir Path dir) throws Exception {
        Random rnd = new Random(311);
        Path f = dir.resolve("scattered.cryptand");
        Engine.Options o = new Engine.Options();
        try (Engine e = Engine.create(f, o)) {
            for (int run = 0; run < 8; run++) {
                Engine.Batch b = e.batch();
                for (int i = 0; i < 500; i++) {
                    byte[] v = new byte[600];
                    rnd.nextBytes(v);
                    b.put(T, key(run + i * 8), v);
                }
                b.commit();
            }
            e.commitNow(true);
            e.compact();
        }
        o.readOnly = true;
        long at;
        try (Engine e = Engine.open(f, o)) {
            int size = e.pager().pageSize();
            long pages = 0;
            for (VlogStats s : e.vlog().allStats()) {
                pages += s.bytes / size + 1;
            }
            for (SegmentMeta m : e.manifest().all()) {
                pages += m.pages;
            }
            at = (e.vlog().allStats().get(0).startPage + 50) * size;
            long reads = e.pager().pageReads();
            int n = 0;
            try (Engine.Cursor c = e.scan(T, null, null, false)) {
                while (c.next()) {
                    assertEquals(600, c.row().value().length);
                    n++;
                }
            }
            reads = e.pager().pageReads() - reads;
            assertEquals(4000, n);
            org.junit.jupiter.api.Assertions.assertTrue(reads <= pages * 23 / 20, reads + " page reads for " + pages + " pages");
            assertEquals(List.of(), Verify.run(e).findings());
        }
        try (java.io.RandomAccessFile raw = new java.io.RandomAccessFile(f.toFile(), "rw")) {
            raw.seek(at);
            int b = raw.read();
            raw.seek(at);
            raw.write(b ^ 1);
        }
        try (Engine e = Engine.open(f, o)) {
            List<Verify.Finding> found = Verify.run(e).findings();
            assertEquals(1, found.stream().filter(x -> x.message().startsWith("VLOG pointer in segment")).count(),
                    found.toString());
        }
    }

    private static List<String> rows(TreeMap<Integer, Integer> m, int[] bounds, boolean reverse) {
        List<String> out = new ArrayList<>();
        var part = m.subMap(bounds[0], true, bounds[1], true);
        (reverse ? part.descendingMap() : part).forEach((k, v) -> out.add(Arrays.toString(key(k)) + Arrays.toString(val(v))));
        return out;
    }

    private static List<String> rows(Engine.Cursor c) {
        List<String> out = new ArrayList<>();
        try (c) {
            while (c.next()) {
                out.add(Arrays.toString(c.row().key()) + Arrays.toString(c.row().value()));
            }
        }
        return out;
    }

    private static byte[] val(Integer i) {
        return i == null ? null : ByteBuffer.allocate(4).putInt(i).array();
    }

    private static byte[] key(int i) {
        return Cke.encode(new Value.NitriteId(i));
    }
}
