package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.BtreePage;
import org.dizitart.cryptand.key.Ikey;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** F-307: the packed memtable shard and count log behave as the collections they replaced. */
class MemtableTest {

    private static BtreePage.Leaf leaf(Random r, long seq, int valueLen) {
        byte[] cke = new byte[1 + r.nextInt(5)];
        for (int i = 0; i < cke.length; i++) {
            cke[i] = (byte) r.nextInt(256);
        }
        byte[] value = new byte[valueLen];
        r.nextBytes(value);
        boolean expires = r.nextInt(3) == 0;
        return new BtreePage.Leaf(Ikey.of(1 + r.nextInt(3), cke, seq, BtreePage.Op.PUT), BtreePage.Kind.INLINE,
                expires ? r.nextLong() : 0, expires, value, 0);
    }

    /** {@code Leaf.equals} compares its arrays by identity. */
    private static void sameLeaf(BtreePage.Leaf want, BtreePage.Leaf got) {
        assertArrayEquals(want.key(), got.key());
        assertArrayEquals(want.value(), got.value());
        assertEquals(want.kind(), got.kind());
        assertEquals(want.hasExpiry(), got.hasExpiry());
        assertEquals(want.expiryMs(), got.expiryMs());
    }

    private static void same(TreeMap<byte[], BtreePage.Leaf> want, Memtable.Cursor got) {
        for (Map.Entry<byte[], BtreePage.Leaf> e : want.entrySet()) {
            assertTrue(got.isValid());
            assertArrayEquals(e.getKey(), got.key());
            sameLeaf(e.getValue(), got.entry());
            got.next();
        }
        assertFalse(got.isValid());
    }

    @Test
    void behavesAsAMap() {
        Random r = new Random(7);
        Memtable m = new Memtable();
        TreeMap<byte[], BtreePage.Leaf> want = new TreeMap<>(BtreePage::memcmp);
        assertTrue(m.isEmpty());
        for (int i = 1; i <= 40_000; i++) {
            // One value larger than a chunk, and some keys written twice.
            BtreePage.Leaf e = leaf(r, i, i == 100 ? 600_000 : r.nextInt(200));
            assertNull(m.put(e));
            want.put(e.key(), e);
            if (i % 50 == 0) {
                BtreePage.Leaf again = BtreePage.Leaf.inline(e.key(), new byte[r.nextInt(9)]);
                sameLeaf(e, m.put(again));
                want.put(e.key(), again);
            }
        }
        same(want, m.from(null, Long.MAX_VALUE));
        for (int i = 0; i < 50; i++) {
            byte[] from = leaf(r, r.nextInt(40_000), 0).key();
            assertArrayEquals(want.ceilingKey(from), m.from(from, Long.MAX_VALUE).isValid()
                    ? m.from(from, Long.MAX_VALUE).key() : null);
        }
        TreeMap<byte[], BtreePage.Leaf> low = new TreeMap<>(want);
        low.keySet().removeIf(k -> Ikey.seqOf(k) > 30_000);
        same(low, m.from(null, 30_000));
        Memtable.Cursor held = m.from(null, Long.MAX_VALUE);
        m.dropThrough(30_000);
        same(want, held); // a reader keeps the body it started with
        want.keySet().removeIf(k -> Ikey.seqOf(k) <= 30_000);
        same(want, m.from(null, Long.MAX_VALUE));
        m.dropThrough(40_000);
        assertTrue(m.isEmpty());
    }

    @Test
    void readersSeeEveryFinishedPut() throws Exception {
        Memtable m = new Memtable();
        List<byte[]> keys = new ArrayList<>();
        Random r = new Random(3);
        for (int i = 1; i <= 150_000; i++) {
            keys.add(Ikey.of(1, new byte[]{(byte) r.nextInt(), (byte) r.nextInt(), (byte) r.nextInt()}, i, 1));
        }
        java.util.concurrent.atomic.AtomicInteger done = new java.util.concurrent.atomic.AtomicInteger();
        AtomicReference<Throwable> failed = new AtomicReference<>();
        Thread[] readers = new Thread[3];
        for (int t = 0; t < readers.length; t++) {
            Random q = new Random(t);
            readers[t] = new Thread(() -> {
                try {
                    for (int n = 0; (n = done.get()) < keys.size();) {
                        if (n > 0) {
                            byte[] k = keys.get(n - 1 - q.nextInt(Math.min(n, 1000)));
                            Memtable.Cursor c = m.from(k, Long.MAX_VALUE);
                            assertArrayEquals(k, c.key());
                            assertTrue(Arrays.equals(Ikey.ckeOf(k), c.entry().value()));
                        }
                    }
                } catch (Throwable x) {
                    failed.set(x);
                }
            });
            readers[t].start();
        }
        for (byte[] k : keys) {
            m.put(BtreePage.Leaf.inline(k, Ikey.ckeOf(k)));
            done.incrementAndGet();
        }
        for (Thread t : readers) {
            t.join();
        }
        assertNull(failed.get(), () -> String.valueOf(failed.get()));
    }

    @Test
    void deltaLogDrainsBySeq() {
        DeltaLog log = new DeltaLog(3);
        List<long[]> want = new ArrayList<>();
        Random r = new Random(5);
        for (int i = 0; i < 50_000; i++) {
            long[] row = {i + r.nextInt(5), r.nextLong() >> r.nextInt(64), i % 100 == 0 ? Long.MIN_VALUE : -i};
            log.add(row);
            want.add(row.clone());
        }
        for (long through : new long[]{20_000, 20_000, Long.MAX_VALUE}) {
            List<long[]> gone = new ArrayList<>(), kept = new ArrayList<>();
            log.drain(through, x -> gone.add(x.clone()), x -> kept.add(x.clone()));
            List<long[]> wantGone = new ArrayList<>(want);
            wantGone.removeIf(x -> x[0] > through);
            want.removeIf(x -> x[0] <= through);
            assertArrayEquals(wantGone.toArray(), gone.toArray());
            assertArrayEquals(want.toArray(), kept.toArray());
        }
    }
}
