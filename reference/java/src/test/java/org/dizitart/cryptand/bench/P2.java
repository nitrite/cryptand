package org.dizitart.cryptand.bench;

import org.dizitart.cryptand.Database;
import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.lsm.Engine;
import org.dizitart.cryptand.value.Value;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * PLAN 6.8: the Rust {@code cryptand-compare p2} workload in Java, as Dart's
 * {@code tool/p2.dart}: N keys loaded in order, then N x MULT uniform-random
 * overwrites, a commit every 10^5 ops. Same output lines as Rust; device bytes
 * from the whole-disk {@code ioreg} counter (macOS, box idle), peak RSS from
 * {@code /usr/bin/time -l}.
 * {@code P2_VLOG_MIN=512 java ... P2 PATH N VALUE_BYTES MULT}.
 */
public final class P2 {
    private static final int BARRIER = 100_000;
    private static final int BATCH = 1000;

    private static long next(long s) {
        s ^= s << 13;
        s ^= s >>> 7;
        s ^= s << 17;
        return s;
    }

    /** Incompressible bytes, different per (key, revision), as Rust's `value`. */
    private static void value(long i, long rev, byte[] buf) {
        fill(i, rev, buf);
        if (COMPRESSIBLE) {
            // ponytail: a quarter random, the rest zeros (~4:1 under LZ4); a doc corpus if ratios matter
            java.util.Arrays.fill(buf, buf.length / 4, buf.length, (byte) 0);
        }
    }

    static final boolean COMPRESSIBLE = System.getenv("P2_COMPRESSIBLE") != null;

    private static void fill(long i, long rev, byte[] buf) {
        long s = (i * 0x9E3779B97F4A7C15L) ^ (rev * 0xD1B54A32D192ED03L) | 1;
        ByteBuffer bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
        for (int o = 0; o < buf.length; o += 8) {
            s = next(s);
            if (o + 8 <= buf.length) {
                bb.putLong(o, s);
            } else {
                for (int b = 0; o + b < buf.length; b++) {
                    buf[o + b] = (byte) (s >>> (8 * b));
                }
            }
        }
    }

    private static byte[] key(long i) {
        return Cke.encode(Value.id(1767225600000L * 4194304L + i * 4096 + 1));
    }

    static long logical;
    static Engine engine;
    static long dev0;
    static long loadLogical;
    static long loadDev;

    /** Whole-disk bytes written; {@code settle} syncs first (as Rust device_written). */
    static long deviceWritten(boolean settle) throws Exception {
        if (settle) {
            new ProcessBuilder("sync").inheritIO().start().waitFor();
        }
        Process p = new ProcessBuilder("ioreg", "-c", "IOBlockStorageDriver", "-r", "-k", "Statistics").start();
        String out = new String(p.getInputStream().readAllBytes());
        p.waitFor();
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"Bytes \\(Write\\)\"=(\\d+)").matcher(out);
        long sum = 0;
        while (m.find()) {
            sum += Long.parseLong(m.group(1));
        }
        return sum;
    }

    public static void main(String[] args) throws Exception {
        Path path = Path.of(args[0]);
        long n = Long.parseLong(args[1]);
        int vlen = Integer.parseInt(args[2]);
        long mult = Long.parseLong(args[3]);
        Engine.Options o = new Engine.Options();
        o.profile = Profile.DESKTOP;
        o.durability = Superblock.Durability.OS;
        String vm = System.getenv("P2_VLOG_MIN");
        if (vm != null) {
            o.vlogMin = Integer.parseInt(vm);
        }
        long t0 = System.nanoTime();
        try (Database db = Database.create(path, o)) {
            Engine e = db.engine();
            engine = e;
            int tree = db.collection("c").treeId();
            byte[] buf = new byte[vlen];
            long rec = key(0).length + vlen;
            dev0 = deviceWritten(true);
            System.out.printf("# p2 engine=cryptand-java n=%d value_bytes=%d overwrites=%d vlog_min=%s values=%s%n",
                    n, vlen, n * mult, vm, COMPRESSIBLE ? "compressible" : "random");
            Engine.Batch b = e.batch();
            int inBatch = 0;
            long loadEvery = Math.max(1, n / 20);
            for (long i = 0; i < n; i++) {
                value(i, 0, buf);
                b.put(tree, key(i), buf.clone());
                logical += rec;
                if (++inBatch == BATCH) {
                    b.commit();
                    b = e.batch();
                    inBatch = 0;
                }
                if ((i + 1) % BARRIER == 0) {
                    e.commitNow();
                }
                if ((i + 1) % loadEvery == 0) {
                    report("load", i + 1, path, t0);
                }
            }
            if (inBatch > 0) {
                b.commit();
                b = e.batch();
                inBatch = 0;
            }
            e.commitNow();
            report("load", n, path, t0);
            loadLogical = logical;
            loadDev = deviceWritten(true) - dev0;
            long total = n * mult;
            long every = Math.max(1, total / 60);
            long seed = 0x51EDC0DEL;
            for (long op = 0; op < total; op++) {
                seed = next(seed);
                long i = Long.remainderUnsigned(seed >>> 32, n);
                value(i, op + 1, buf);
                b.put(tree, key(i), buf.clone());
                logical += rec;
                if (++inBatch == BATCH) {
                    b.commit();
                    b = e.batch();
                    inBatch = 0;
                }
                if ((op + 1) % BARRIER == 0) {
                    e.commitNow();
                }
                if ((op + 1) % every == 0) {
                    report("overwrite", op + 1, path, t0);
                }
            }
            if (inBatch > 0) {
                b.commit();
            }
            e.commitNow();
            report("final", n + total, path, t0);
        }
        long dev = deviceWritten(true) - dev0;
        System.out.printf("cryptand-java_wa_steady=%.3f unit=ratio%n",
                (double) (dev - loadDev) / (logical - loadLogical));
        System.out.println("# done");
    }

    private static void report(String phase, long ops, Path path, long t0) throws Exception {
        Runtime rt = Runtime.getRuntime();
        long dev = deviceWritten(false) - dev0;
        System.out.printf("phase=%s ops=%d logical=%d device=%d wa=%.3f secs=%d file=%d heap_mb=%d%n",
                phase, ops, logical, dev, (double) dev / Math.max(1, logical),
                (System.nanoTime() - t0) / 1_000_000_000L, Files.size(path),
                (rt.totalMemory() - rt.freeMemory()) >> 20);
        Engine e = engine;
        if (e != null) {
            long used = e.spaceUsed();
            System.out.printf("  bytes vlog_user=%d gc=%d flush=%d compaction=%d cow=%d"
                    + " used=%d free=%d file=%d L=%d space_bound=%d space_waits=%d%n",
                    e.bytesWrittenValue(), e.bytesWrittenGc(), e.bytesWrittenFlush(), e.bytesWrittenCompaction(),
                    e.pager().pageBytesWritten(), used, Files.size(path) - used, Files.size(path),
                    e.liveLogicalBytes(), e.spaceBound(), e.spaceWaits());
        }
        System.out.flush();
    }
}
