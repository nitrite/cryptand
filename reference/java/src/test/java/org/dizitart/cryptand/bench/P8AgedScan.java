package org.dizitart.cryptand.bench;

import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.container.TreeId;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.lsm.Engine;
import org.dizitart.cryptand.value.Value;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;

/**
 * P8, the aged scan of 11 §6, with Rust's {@code p8_aged_scan} workload: N documents of 600 random
 * bytes, a full scan, 10xN random updates, the scan again. {@code P8AgedScan FILE [N]}; FILE is
 * created, and deleted at the end.
 */
public final class P8AgedScan {

    public static void main(String[] a) throws Exception {
        Path f = Path.of(a[0]);
        int n = a.length > 1 ? Integer.parseInt(a[1]) : 20_000;
        if (Files.exists(f)) {
            throw new IllegalArgumentException(f + " exists");
        }
        Engine.Options o = new Engine.Options();
        o.durability = Superblock.Durability.OS;
        Random fill = new Random(0xF111);
        Random pick = new Random(0xA6ED);
        try {
            try (Engine e = Engine.create(f, o)) {
                write(e, n, i -> i, fill);
                e.compact();
            }
            double[] fresh = scan(f, n);
            try (Engine e = Engine.open(f, o)) {
                write(e, 10L * n, i -> pick.nextInt(n), fill);
                e.compact();
            }
            double[] aged = scan(f, n);
            System.out.printf("n=%d fresh_pages=%.0f aged_pages=%.0f aged/fresh=%.2fx v/row fresh=%.3f aged=%.3f%n",
                    n, fresh[0], aged[0], aged[0] / fresh[0], fresh[1], aged[1]);
        } finally {
            Files.deleteIfExists(f);
            Files.deleteIfExists(Path.of(f + "-lock"));
        }
    }

    private static void write(Engine e, long count, java.util.function.LongUnaryOperator id, Random fill) {
        Engine.Batch b = e.batch();
        for (long i = 0; i < count; i++) {
            byte[] v = new byte[600];
            fill.nextBytes(v);
            b.put(TreeId.FIRST_USER_TREE, Cke.encode(new Value.NitriteId(id.applyAsLong(i))), v);
            if (b.size() >= 4000) {
                b.commit();
                b = e.batch();
            }
        }
        b.commit();
        e.commitNow();
    }

    /** Pages read and value reads per row, on a read-only open: no maintenance reads beside the scan's. */
    private static double[] scan(Path f, int n) {
        Engine.Options ro = new Engine.Options();
        ro.readOnly = true;
        try (Engine e = Engine.open(f, ro)) {
            long before = e.pager().pageReads();
            int seen = 0;
            try (Engine.Cursor c = e.scan(TreeId.FIRST_USER_TREE, null, null, false)) {
                while (c.next()) {
                    c.row().value();
                    seen++;
                }
            }
            if (seen != n) {
                throw new IllegalStateException("scan saw " + seen + " rows of " + n);
            }
            return new double[]{e.pager().pageReads() - before, e.valueReadsPerScannedRow()};
        }
    }
}
