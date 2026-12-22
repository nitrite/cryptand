package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.ops.Verify;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.io.TempDir;

import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 01 §6: commits give the free tail back without close; a torn newest slot still opens. */
class TailCutTest {
    static byte[] key(int i) {
        return String.format("k%05d", i).getBytes();
    }

    static byte[] val(int i) {
        byte[] v = new byte[4000];
        java.util.Arrays.fill(v, (byte) i);
        return v;
    }

    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS, Superblock.Durability.SYNC})
    void commitsCutTheTailAndATornNewestSlotStillOpens(int durability, @TempDir Path dir) throws Exception {
        Path f = dir.resolve("t.cff");
        Engine.Options o = new Engine.Options();
        o.durability = durability;
        o.backgroundCompaction = false;
        Engine e = Engine.create(f, o);
        for (int i = 0; i < 3000; i++) {
            e.batch().put(1, key(i), val(i)).commit();
        }
        e.commitNow(true);
        long peak = e.pager().pageCount();
        e.batch().removeRange(1, key(0), key(3000)).commit();
        org.dizitart.cryptand.Snapshot pin = e.pin(); // the frees stay unreclaimable through compact()
        e.compact();
        assertTrue(e.pager().pageCount() == peak || e.pager().pageCount() > peak / 2, "cut under a pin");
        e.unpin(pin);
        long cut = e.pager().pageCount();
        for (int i = 0; i < 6 && cut > peak / 2; i++) {
            e.commitNow(false); // plain commits (none/os: no step D forced); stop at the one that cuts
            cut = e.pager().pageCount();
        }
        if (durability < Superblock.Durability.SYNC) {
            // 01 §6: the frees are newer than S, so no unsynced commit may reuse
            // them or cut past them; the cut waits for a synced superblock.
            // 01 §6: never below what S names. 04 §6.8 (fbca8e5) syncs a commit
            // carrying a collection's free, and that synced publish may cut.
            byte[] raw = java.nio.file.Files.readAllBytes(f);
            int ps = Superblock.decode(java.util.Arrays.copyOf(raw, Superblock.BYTES)).pageSize();
            long sPages = -1;
            for (int slot = 0; slot < 2; slot++) {
                Superblock sb = Superblock.decode(java.util.Arrays.copyOfRange(raw, slot * ps, slot * ps + Superblock.BYTES));
                if (sb.commitId == e.sCommitId()) {
                    sPages = sb.pageCount;
                }
            }
            assertTrue(sPages >= 0 && raw.length / ps >= sPages,
                    "the file was cut below what S references: " + raw.length / ps + " < " + sPages);
            e.abandon();
            try (Engine back = Engine.open(f, o)) {
                assertTrue(Verify.run(back).clean(), Verify.run(back).toString());
                back.compact(); // close is synced: the cut happens there
            }
            try (Engine back = Engine.open(f, o)) {
                assertTrue(back.pager().pageCount() < peak / 2, "close did not cut: " + back.pager().pageCount());
                assertTrue(Verify.run(back).clean(), Verify.run(back).toString());
            }
            return;
        }
        assertTrue(cut < peak / 2, "page_count not lowered by commits: " + cut + " of " + peak);
        long commit = e.superblock().commitId;
        int ps = e.superblock().pageSize();
        e.abandon(); // no close: the cut came from commits alone
        try (RandomAccessFile raf = new RandomAccessFile(f.toFile(), "rw")) { // tear the newest slot
            raf.seek(Superblock.slotOffsetFor(commit, ps) + 100);
            raf.write(new byte[64]);
        }
        Engine back = Engine.open(f, o);
        assertTrue(Verify.run(back).clean(), Verify.run(back).toString());
        for (int i = 0; i < 50; i++) {
            back.batch().put(1, key(i), val(i)).commit();
        }
        back.commitNow(true);
        assertTrue(Verify.run(back).clean(), Verify.run(back).toString());
        for (int i = 0; i < 50; i++) {
            assertArrayEquals(val(i), back.get(1, key(i)));
        }
        back.close();
    }
}
