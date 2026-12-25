package org.dizitart.cryptand.lsm;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

/**
 * Rows of {@code width} longs, the first a {@code seq}, kept until that seq is
 * in a segment. Zigzag varints, the seq as a difference: about 8 B a row where
 * a {@code long[]} took 56 (F-307). Not synchronized; its owner is.
 */
final class DeltaLog {
    private static final int CHUNK = 64 << 10;

    private final int width;
    private List<byte[]> chunks = new ArrayList<>();
    private byte[] open = {};
    private int used;
    private long lastSeq;

    DeltaLog(int width) {
        this.width = width;
    }

    void add(long... row) {
        if (used + width * 10 > open.length) {
            seal();
            open = new byte[CHUNK];
            used = 0;
        }
        for (int i = 0; i < width; i++) {
            long v = i == 0 ? row[0] - lastSeq : row[i];
            v = v << 1 ^ v >> 63;
            for (; (v & ~0x7FL) != 0; v >>>= 7) {
                open[used++] = (byte) (v | 0x80);
            }
            open[used++] = (byte) v;
        }
        lastSeq = row[0];
    }

    private void seal() {
        if (used > 0) {
            chunks.add(used == open.length ? open : Arrays.copyOf(open, used));
        }
    }

    /** Takes out every row with {@code seq <= through} and hands it to {@code gone}, the rest to {@code kept}. The array is reused. */
    void drain(long through, Consumer<long[]> gone, Consumer<long[]> kept) {
        seal();
        List<byte[]> old = chunks;
        chunks = new ArrayList<>();
        open = new byte[0];
        used = 0;
        lastSeq = 0;
        long seq = 0;
        long[] row = new long[width];
        for (byte[] c : old) {
            for (int p = 0; p < c.length;) {
                for (int i = 0; i < width; i++) {
                    long v = 0;
                    for (int shift = 0;; shift += 7) {
                        byte b = c[p++];
                        v |= (b & 0x7FL) << shift;
                        if (b >= 0) {
                            break;
                        }
                    }
                    row[i] = v >>> 1 ^ -(v & 1);
                }
                row[0] = seq += row[0];
                if (seq <= through) {
                    gone.accept(row);
                } else {
                    add(row);
                    kept.accept(row);
                }
            }
        }
    }
}
