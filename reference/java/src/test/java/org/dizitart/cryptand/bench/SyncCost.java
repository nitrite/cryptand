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
        int chunk = a[2].equals("small") ? 1000 : 65536;
        boolean sync = a[3].equals("sync");
        Files.deleteIfExists(p);
        long d0 = P2.deviceWritten(true);
        int syncs = 0;
        try (FileChannel f = FileChannel.open(p, StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
            ByteBuffer b = ByteBuffer.allocate(chunk);
            long pos = 0, nextSync = 64L << 20;
            while (pos < total) {
                b.clear();
                while (b.hasRemaining()) {
                    pos += f.write(b, pos);
                }
                if (sync && pos >= nextSync) {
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
