package org.dizitart.cryptand.bench;

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Device bytes for appending {@code mb} MB, as 1 KB writes ({@code small}) or
 * 64 KB writes ({@code big}), with a {@code force(false)} every 64 MB
 * ({@code sync}) or none. Isolates what a sync costs below the file (G1).
 * {@code java … SyncCost FILE MB small|big sync|nosync}
 */
public final class SyncCost {
    public static void main(String[] a) throws Exception {
        Path p = Path.of(a[0]);
        long total = Long.parseLong(a[1]) << 20;
        int chunk = a.length > 4 ? Integer.parseInt(a[4]) : a[2].equals("big") ? 65536 : 1000;
        boolean hole = a[2].equals("hole"); // the extent's last byte written first, then filled from its start
        boolean below = a[2].equals("below"); // the tree pages fill a 512 KB gap left below each extent
        boolean sparse = hole || below || a[2].equals("sparse"); // 64 MB extents filled in place, 8 KB written past them per MB
        boolean sync = a[3].equals("sync");
        Files.deleteIfExists(p);
        long d0 = P2.deviceWritten(true);
        int syncs = 0;
        try (FileChannel f = FileChannel.open(p, StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
            ByteBuffer b = ByteBuffer.allocate(chunk);
            long gap = below ? 64 * 8192 : 0;
            long pos = gap, nextSync = 64L << 20, done = 0, seg = 64L << 20, base = gap, meta = below ? 0 : seg, metaMark = 1L << 20;
            ByteBuffer m = ByteBuffer.allocate(8192);
            while (done < total) {
                b.clear();
                while (b.hasRemaining()) {
                    int w = f.write(b, pos);
                    pos += w;
                    done += w;
                }
                if (sparse) {
                    if (hole && pos - base <= chunk) {
                        f.write(ByteBuffer.allocate(1), base + seg - 1);
                    }
                    if (!hole && pos - base >= metaMark) { // a tree page past the open extent
                        m.clear();
                        while (m.hasRemaining()) {
                            meta += f.write(m, meta);
                        }
                        done += 8192;
                        metaMark += 1L << 20;
                    }
                    if (pos - base >= seg - chunk) { // the extent is full: the next one starts past the tree pages
                        base = hole ? base + seg : below ? base + seg + gap : meta;
                        pos = base;
                        meta = below ? base - gap : base + seg;
                        metaMark = 1L << 20;
                    }
                }
                if (sync && done >= nextSync) {
                    f.force(false);
                    syncs++;
                    nextSync += 64L << 20;
                }
            }
        }
        long dev = P2.deviceWritten(true) - d0;
        System.out.printf("synccost chunk=%d sync=%b syncs=%d bytes=%d device=%d ratio=%.3f%n",
                chunk, sync, syncs, total, dev, (double) dev / total);
        Files.deleteIfExists(p);
    }
}
