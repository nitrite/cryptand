package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.BtreePage;
import org.dizitart.cryptand.key.Ikey;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.util.Arrays;

/**
 * One shard of the memtable ({@code spec/10-transactions.md} §2): entries in
 * internal-key order, their bytes packed in chunks under a skip list of ints.
 *
 * <p>F-307: a {@code ConcurrentSkipListMap<byte[], Leaf>} cost about 190 B for
 * a 37 B entry, so a 32 MiB budget held 170 MB of heap. Here an entry costs its
 * bytes, 3 B and about 2.3 ints.
 *
 * <p>One writer at a time (the monitor), any number of readers without a lock:
 * a node is complete before a release store links it. Nothing is unlinked; a
 * flush replaces {@link #body}, and a reader keeps the one it started with.
 */
final class Memtable {

    private static final VarHandle INTS = MethodHandles.arrayElementVarHandle(int[].class);
    private static final int DATA_BITS = 18; // 256 KiB
    private static final int LINK_BITS = 14; // 64 KiB of ints
    private static final int MAX_HEIGHT = 12;
    private static final int HAS_EXPIRY = 0x80;

    private volatile Body body = new Body();

    /** Adds {@code e}; returns the entry it replaced, or null. */
    synchronized BtreePage.Leaf put(BtreePage.Leaf e) {
        return body.put(e);
    }

    /** Drops every entry with {@code seq <= through}. The caller has published them (04 §2). */
    synchronized void dropThrough(long through) {
        Body kept = new Body();
        if (body.maxSeq > through) {
            for (Cursor c = new Cursor(body, null, Long.MAX_VALUE); c.isValid(); c.next()) {
                if (Ikey.seqOf(c.key()) > through) {
                    kept.put(c.entry());
                }
            }
        }
        body = kept;
    }

    synchronized void clear() {
        body = new Body();
    }

    boolean isEmpty() {
        return body.size == 0;
    }

    /** The entries at or above {@code from} (null: all) with {@code seq <= maxSeq}, in key order. */
    Cursor from(byte[] from, long maxSeq) {
        return new Cursor(body, from, maxSeq);
    }

    /** Node n is ints {@code [record address, next at height 0, next at height 1, ...]}; 0 is the head or the end. */
    private static final class Body {
        volatile int size;
        long maxSeq;
        private volatile byte[][] data = {};
        private int dataAt = 1 << DATA_BITS;
        private volatile int[][] links = {};
        private int linkAt = 1 << LINK_BITS;
        private final int[] head = new int[MAX_HEIGHT];
        private int random = 0x9E3779B9;

        int next(int node, int h) {
            return node == 0 ? (int) INTS.getAcquire(head, h)
                    : (int) INTS.getAcquire(links[node >>> LINK_BITS], (node & (1 << LINK_BITS) - 1) + 1 + h);
        }

        private void setNext(int node, int h, int to) {
            if (node == 0) {
                INTS.setRelease(head, h, to);
            } else {
                INTS.setRelease(links[node >>> LINK_BITS], (node & (1 << LINK_BITS) - 1) + 1 + h, to);
            }
        }

        private int address(int node) {
            return (int) INTS.getAcquire(links[node >>> LINK_BITS], node & (1 << LINK_BITS) - 1);
        }

        /** The first node at or above {@code key}, or 0; its predecessors go to {@code before} if given. */
        int ceiling(byte[] key, int[] before) {
            int at = 0;
            int known = 0; // the node last found to be above the key: not compared again
            for (int h = MAX_HEIGHT - 1; h >= 0; h--) {
                int n;
                while ((n = next(at, h)) != 0 && n != known && compare(n, key) < 0) {
                    at = n;
                }
                known = n;
                if (before != null) {
                    before[h] = at;
                }
            }
            return known;
        }

        private int compare(int node, byte[] key) {
            int a = address(node);
            byte[] d = data[a >>> DATA_BITS];
            int p = (a & (1 << DATA_BITS) - 1) + 1;
            int klen = 0;
            for (int shift = 0;; shift += 7) {
                byte b = d[p++];
                klen |= (b & 0x7F) << shift;
                if (b >= 0) {
                    break;
                }
            }
            while (d[p++] < 0) { // the value's length
            }
            p += (d[a & (1 << DATA_BITS) - 1] & HAS_EXPIRY) != 0 ? 8 : 0;
            return Arrays.compareUnsigned(d, p, p + klen, key, 0, key.length);
        }

        BtreePage.Leaf leaf(int node) {
            int a = address(node);
            byte[] d = data[a >>> DATA_BITS];
            int p = a & (1 << DATA_BITS) - 1;
            int kind = d[p++];
            int[] len = new int[2];
            for (int i = 0; i < 2; i++) {
                for (int shift = 0;; shift += 7) {
                    byte b = d[p++];
                    len[i] |= (b & 0x7F) << shift;
                    if (b >= 0) {
                        break;
                    }
                }
            }
            long expiry = 0;
            boolean hasExpiry = (kind & HAS_EXPIRY) != 0;
            if (hasExpiry) {
                for (int i = 0; i < 8; i++) {
                    expiry |= (d[p++] & 0xFFL) << (8 * i);
                }
            }
            byte[] key = Arrays.copyOfRange(d, p, p + len[0]);
            return new BtreePage.Leaf(key, kind & ~HAS_EXPIRY & 0xFF, expiry, hasExpiry,
                    Arrays.copyOfRange(d, p + len[0], p + len[0] + len[1]), 0);
        }

        /** Appends the record {@code u8 kind (| HAS_EXPIRY) || uvar key_len || uvar value_len || [u64 expiry] || key || value}. */
        private int write(BtreePage.Leaf e) {
            int need = 1 + 5 + 5 + 8 + e.key().length + e.value().length;
            byte[][] d = data;
            if (dataAt + need > 1 << DATA_BITS) {
                d = Arrays.copyOf(d, d.length + 1);
                d[d.length - 1] = new byte[Math.max(need, 1 << DATA_BITS)]; // a large record gets its own chunk
                data = d;
                dataAt = 0;
            }
            byte[] c = d[d.length - 1];
            int start = dataAt;
            int p = start;
            c[p++] = (byte) (e.kind() | (e.hasExpiry() ? HAS_EXPIRY : 0));
            for (int v : new int[]{e.key().length, e.value().length}) {
                for (; v >= 0x80; v >>>= 7) {
                    c[p++] = (byte) (v | 0x80);
                }
                c[p++] = (byte) v;
            }
            if (e.hasExpiry()) {
                for (int i = 0; i < 8; i++) {
                    c[p++] = (byte) (e.expiryMs() >>> (8 * i));
                }
            }
            System.arraycopy(e.key(), 0, c, p, e.key().length);
            p += e.key().length;
            System.arraycopy(e.value(), 0, c, p, e.value().length);
            dataAt = p + e.value().length;
            return (d.length - 1) << DATA_BITS | start;
        }

        BtreePage.Leaf put(BtreePage.Leaf e) {
            maxSeq = Math.max(maxSeq, Ikey.seqOf(e.key()));
            int[] before = new int[MAX_HEIGHT];
            int found = ceiling(e.key(), before);
            if (found != 0 && compare(found, e.key()) == 0) {
                BtreePage.Leaf old = leaf(found);
                INTS.setRelease(links[found >>> LINK_BITS], found & (1 << LINK_BITS) - 1, write(e));
                return old;
            }
            int height = 1;
            random ^= random << 13;
            random ^= random >>> 17;
            random ^= random << 5;
            for (int r = random; height < MAX_HEIGHT && (r & 3) == 0; r >>>= 2) {
                height++;
            }
            if (linkAt + 1 + height > 1 << LINK_BITS) {
                int[][] l = Arrays.copyOf(links, links.length + 1);
                l[l.length - 1] = new int[1 << LINK_BITS];
                links = l;
                linkAt = l.length == 1 ? 1 : 0; // node 0 is the head
            }
            int[] c = links[links.length - 1];
            int node = (links.length - 1) << LINK_BITS | linkAt;
            c[linkAt] = write(e);
            for (int h = 0; h < height; h++) {
                c[linkAt + 1 + h] = next(before[h], h);
            }
            linkAt += 1 + height;
            for (int h = 0; h < height; h++) {
                setNext(before[h], h, node);
            }
            size++;
            return null;
        }
    }

    /** A forward walk of one body; entries added behind it may or may not be seen. */
    static final class Cursor implements EntrySource {
        private final Body body;
        private final long maxSeq;
        private int node;
        private BtreePage.Leaf at;

        private Cursor(Body body, byte[] from, long maxSeq) {
            this.body = body;
            this.maxSeq = maxSeq;
            this.node = from == null ? body.next(0, 0) : body.ceiling(from, null);
            settle();
        }

        private void settle() {
            for (; node != 0; node = body.next(node, 0)) {
                at = body.leaf(node);
                if (maxSeq == Long.MAX_VALUE || Ikey.seqOf(at.key()) <= maxSeq) {
                    return;
                }
            }
            at = null;
        }

        @Override
        public boolean isValid() {
            return at != null;
        }

        @Override
        public byte[] key() {
            return at.key();
        }

        @Override
        public BtreePage.Leaf entry() {
            return at;
        }

        @Override
        public boolean next() {
            node = body.next(node, 0);
            settle();
            return at != null;
        }
    }
}
