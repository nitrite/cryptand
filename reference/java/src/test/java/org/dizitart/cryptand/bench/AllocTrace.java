package org.dizitart.cryptand.bench;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.lsm.Engine;
import org.dizitart.cryptand.value.Value;

/** Rust harness/alloc_trace.rs (e76f5ac): 01 §6 allocation order, same workload and lines. */
public final class AllocTrace {

    private static long s = 1;

    private static long splitmix() {
        s += 0x9e3779b97f4a7c15L;
        long z = s;
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
    }

    public static void main(String[] args) throws Exception {
        Path path = Path.of(args[0]);
        Files.deleteIfExists(path);
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.durability = Superblock.Durability.OS;
        o.backgroundCompaction = false;
        try (Engine e = Engine.create(path, o)) {
            e.pager().allocTrace = new ArrayList<>();
            for (int c = 0; c < 60; c++) {
                long commit = e.superblock().commitId + 1;
                long sId = e.sCommitId();
                for (int i = 0; i < 600; i++) {
                    long k = Long.remainderUnsigned(splitmix(), 3000);
                    byte[] v = new byte[2000];
                    for (int j = 0; j < 2000; j++) {
                        v[j] = (byte) splitmix();
                    }
                    e.batch().put(16, Cke.encode(new Value.NitriteId(k)), v).commit();
                }
                e.commitNow(false);
                List<long[]> got = e.pager().allocTrace;
                e.pager().allocTrace = new ArrayList<>();
                for (long[] a : got) {
                    System.out.println("alloc commit=" + commit + " s=" + sId + " pages=" + a[1] + " start=" + a[0]);
                }
                System.out.println("commit id=" + e.superblock().commitId + " s=" + e.sCommitId() + " synced="
                        + (e.sCommitId() == e.superblock().commitId) + " gc_bytes=" + e.bytesWrittenGc());
            }
        }
    }
}
