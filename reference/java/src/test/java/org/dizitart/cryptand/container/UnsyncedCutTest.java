package org.dizitart.cryptand.container;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.lsm.Engine;
import org.dizitart.cryptand.ops.Verify;
import org.dizitart.cryptand.value.Value;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * f0c4f7d / ceff981 (01 §1, §2.2, §6; 10 §7): os and none commits survive a
 * power cut that keeps any subset of their unsynced writes. The file reopens,
 * verifies clean, and holds a state some prefix of the acknowledged batches
 * left; a process kill loses nothing that reached a superblock. A second
 * session after the cut, cut again, is the crc_seed case.
 */
class UnsyncedCutTest {

    private static final int TREE = TreeId.FIRST_USER_TREE;

    private static byte[] k(long n) {
        return Cke.encode(Value.i64(n));
    }

    private static Engine.Options options(int durability, boolean encrypted, boolean create) {
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.durability = durability;
        o.memtableEntries = 64;
        o.backgroundCompaction = false; // seeds must replay
        if (encrypted) {
            o.rawKey = new byte[32];
            Arrays.fill(o.rawKey, (byte) 9);
            o.encrypt = create;
        }
        return o;
    }

    /** One session of batches; {@code history} gets the model after each acked batch. */
    @SuppressWarnings("unchecked")
    private static void workload(Engine e, long[] rng, TreeMap<Long, byte[]> model,
                                 List<TreeMap<Long, byte[]>> history) {
        e.superblock().vlogSegmentBytes = 1 << 18; // a 256 KiB sync window: several per session
        for (int batch = 0; batch < 120; batch++) {
            Engine.Batch b = e.batch();
            long n = 1 + Long.remainderUnsigned(Faults.splitmix(rng), 12);
            for (long i = 0; i < n; i++) {
                long r = Faults.splitmix(rng);
                long key = Long.remainderUnsigned(r, 300);
                if (Long.remainderUnsigned(r, 6) == 0) {
                    model.remove(key);
                    b.remove(TREE, k(key));
                } else {
                    int len = Long.remainderUnsigned(r, 3) == 0 ? 40 : 600 + (int) Long.remainderUnsigned(r >>> 20, 3000);
                    byte[] v = new byte[len];
                    new java.util.Random(r).nextBytes(v); // incompressible: the sync window is crossed
                    model.put(key, v);
                    b.put(TREE, k(key), v);
                }
            }
            b.commit();
            history.add((TreeMap<Long, byte[]>) model.clone());
            long r = Faults.splitmix(rng);
            if (Long.remainderUnsigned(r, 9) == 0) {
                e.commitNow(Long.remainderUnsigned(r >>> 8, 2) == 0);
            }
            if (Long.remainderUnsigned(r >>> 16, 23) == 0) {
                e.compact();
            }
        }
    }

    private static TreeMap<Long, byte[]> read(Engine e) {
        TreeMap<Long, byte[]> got = new TreeMap<>();
        for (long i = 0; i < 300; i++) {
            byte[] v = e.get(TREE, k(i));
            if (v != null) {
                got.put(i, v);
            }
        }
        return got;
    }

    private static boolean same(TreeMap<Long, byte[]> a, TreeMap<Long, byte[]> b) {
        if (!a.keySet().equals(b.keySet())) {
            return false;
        }
        for (Long key : a.keySet()) {
            if (!Arrays.equals(a.get(key), b.get(key))) {
                return false;
            }
        }
        return true;
    }

    /** The newest history index {@code got} equals, or -1. */
    private static int match(TreeMap<Long, byte[]> got, List<TreeMap<Long, byte[]>> history) {
        for (int i = history.size() - 1; i >= 0; i--) {
            if (same(got, history.get(i))) {
                return i;
            }
        }
        return -1;
    }

    private static void cleanOrFail(Engine e, String ctx) {
        Verify.Report r = Verify.run(e);
        List<String> bad = new ArrayList<>();
        for (Verify.Finding f : r.findings()) {
            if (f.kind() != Verify.Kind.POLICY && f.kind() != Verify.Kind.WARNING) {
                bad.add(f.toString());
            }
        }
        assertTrue(bad.isEmpty(), ctx + ": verify: " + bad);
    }

    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void aPowerCutKeepsAPrefixAndASecondCutToo(int durability, @TempDir Path dir) throws Exception {
        for (long seed = 0; seed < 12; seed++) {
            boolean enc = seed % 3 == 2;
            long[] rng = {seed * 7919 + durability};
            Path p = dir.resolve("cut-" + durability + "-" + seed + ".cff");
            TreeMap<Long, byte[]> model = new TreeMap<>();
            List<TreeMap<Long, byte[]>> history = new ArrayList<>();
            history.add(new TreeMap<>());

            Engine e = Engine.create(p, options(durability, enc, true));
            Faults.arm(p, new Faults.Plan());
            workload(e, rng, model, history);
            e.abandon();
            int dropped = Faults.crash(p, Faults.splitmix(rng));
            String ctx = "seed " + seed + " mode " + durability + " enc=" + enc + " dropped=" + dropped;

            int at;
            try (Engine back = Engine.open(p, options(durability, enc, false))) {
                cleanOrFail(back, ctx + " first cut");
                at = match(read(back), history);
                assertTrue(at >= 0, ctx + ": state after the first cut is no prefix of the acked batches");
            }

            // Session 2 from the state the cut left, then a second cut.
            TreeMap<Long, byte[]> model2 = new TreeMap<>(history.get(at));
            List<TreeMap<Long, byte[]>> history2 = new ArrayList<>();
            history2.add(new TreeMap<>(model2));
            Engine e2 = Engine.open(p, options(durability, enc, false));
            Faults.arm(p, new Faults.Plan());
            workload(e2, rng, model2, history2);
            e2.abandon();
            dropped = Faults.crash(p, Faults.splitmix(rng));
            try (Engine back = Engine.open(p, options(durability, enc, false))) {
                cleanOrFail(back, ctx + " second cut, dropped=" + dropped);
                assertTrue(match(read(back), history2) >= 0,
                        ctx + ": state after the second cut is no prefix of session 2's batches");
            } finally {
                Faults.disarm(p);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void aProcessKillLosesNothingThatReachedASuperblock(int durability, @TempDir Path dir) {
        for (long seed = 0; seed < 4; seed++) {
            long[] rng = {seed + 101};
            Path p = dir.resolve("kill-" + durability + "-" + seed + ".cff");
            TreeMap<Long, byte[]> model = new TreeMap<>();
            List<TreeMap<Long, byte[]>> history = new ArrayList<>();
            Engine e = Engine.create(p, options(durability, seed % 2 == 1, true));
            workload(e, rng, model, history);
            e.commitNow(true); // step D: every acked batch is in a root
            e.abandon(); // the process dies; every write reached the file
            try (Engine back = Engine.open(p, options(durability, seed % 2 == 1, false))) {
                cleanOrFail(back, "seed " + seed);
                assertTrue(same(read(back), model), "seed " + seed + ": a process kill lost acked batches");
            }
        }
    }

    private static void batch(Engine e, long seed) {
        java.util.Random rnd = new java.util.Random(seed);
        Engine.Batch b = e.batch();
        for (int i = 0; i < 40; i++) {
            byte[] v = new byte[500];
            rnd.nextBytes(v);
            b.put(TREE, k(1000 + i), v);
        }
        b.commit();
        e.commitNow(true);
    }

    /**
     * 01 §2.2's session publish (+2^32) and 04 §6.2's crc_seed. Session A's
     * superblocks are lost and its pages kept; session B, from the same state,
     * makes the same moves in the same places, and keeps only its superblocks
     * ({@code records = false}) or also its whole pages but not its value-log
     * records ({@code records = true}). A's leftovers then sit exactly where B
     * expects its own: only the ids (rule 2) and the seed (rule 4) tell them
     * apart, and the file must not come back with A's values.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void leftoversOfALostSessionAreNeverTakenForTheNextOnes(boolean records, @TempDir Path dir) throws Exception {
        Path p = dir.resolve("lost-" + records + ".cff");
        Engine.Options o = options(Superblock.Durability.OS, false, true);
        o.profile = Profile.DESKTOP; // 4 KiB pages
        int ps;
        try (Engine base = Engine.create(p, o)) {
            batch(base, 1);
            ps = base.superblock().pageSize();
        }
        Engine.Options again = options(Superblock.Durability.OS, false, false);
        again.profile = Profile.DESKTOP;

        Faults.arm(p, new Faults.Plan()); // A's open commit is lost too: two ids to collide with
        Engine a = Engine.open(p, again);
        batch(a, 2); // X
        a.abandon();
        Faults.crashKeeping(p, (off, len) -> off >= 2L * ps); // A's superblocks lost, its pages kept

        Faults.arm(p, new Faults.Plan());
        Engine b = Engine.open(p, again);
        batch(b, 3); // Y: same keys, same sizes, other bytes
        b.abandon();
        // records: B's whole pages and the records inside them (its head page holds
        // the first ones) survive; its later records do not, so A's lie there.
        java.util.Set<Long> whole = new java.util.HashSet<>();
        Faults.crashKeeping(p, (off, len) -> {
            if (off < 2L * ps) {
                return true;
            }
            if (!records) {
                return false;
            }
            if (off % ps == 0 && len % ps == 0) {
                for (long q = off; q < off + len; q += ps) {
                    whole.add(q);
                }
                return true;
            }
            return whole.contains(off - off % ps);
        });

        java.util.Random x = new java.util.Random(2);
        try (Engine back = Engine.open(p, again)) {
            cleanOrFail(back, "records=" + records);
            for (int i = 0; i < 40; i++) {
                byte[] v = new byte[500];
                x.nextBytes(v);
                byte[] got = back.get(TREE, k(1000 + i));
                assertTrue(!Arrays.equals(v, got), "key " + i + " came back with the lost session's value");
            }
        }
    }

    /** 10 §7: none/os sync by themselves once sync_window bytes were written since S. */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void theSyncWindowSyncsOnItsOwn(int durability, @TempDir Path dir) {
        Path p = dir.resolve("window-" + durability + ".cff");
        Engine e = Engine.create(p, options(durability, false, true));
        e.superblock().vlogSegmentBytes = 1 << 18;
        Faults.arm(p, new Faults.Plan());
        try {
            java.util.Random rnd = new java.util.Random(durability);
            for (int i = 0; i < 2048; i++) { // 2 MiB of incompressible values: eight windows
                byte[] v = new byte[1024];
                rnd.nextBytes(v);
                e.batch().put(TREE, k(i), v).commit();
                if (i % 64 == 63) {
                    e.commitNow(false);
                }
            }
            long syncs = Faults.counts(p)[1];
            assertTrue(syncs >= 6 * 2, "only " + syncs + " flushes for eight sync windows");
        } finally {
            Faults.disarm(p);
            e.abandon();
        }
    }

    /** 01 §2.1 step 8, 04 §6.2: after a crash the open segment is sealed at its watermark, never appended to. */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS, Superblock.Durability.SYNC})
    void openSealsWhatACrashLeftOpen(int durability, @TempDir Path dir) {
        Path p = dir.resolve("seal-" + durability + ".cff");
        Engine e = Engine.create(p, options(durability, false, true));
        e.batch().put(TREE, k(1), new byte[2000]).commit();
        e.commitNow(true);
        java.util.Map<Long, long[]> open = new java.util.HashMap<>();
        for (org.dizitart.cryptand.lsm.VlogStats st : e.vlog().allStats()) {
            if (!st.sealed) {
                open.put(st.segmentId, new long[] {st.bytes, st.pages});
            }
        }
        assertTrue(!open.isEmpty(), "the fixture left no segment open");
        e.abandon();

        Engine.Options ro = options(durability, false, false);
        ro.readOnly = true;
        long size = p.toFile().length();
        long modified = p.toFile().lastModified();
        try (Engine r = Engine.open(p, ro)) {
            assertEquals(1, r.vlog().allStats().stream().filter(s -> open.containsKey(s.segmentId) && !s.sealed).count(),
                    "a read-only open must not seal");
        }
        assertEquals(size, p.toFile().length(), "a read-only open wrote to the file");
        assertEquals(modified, p.toFile().lastModified(), "a read-only open wrote to the file");

        try (Engine back = Engine.open(p, options(durability, false, false))) {
            for (org.dizitart.cryptand.lsm.VlogStats st : back.vlog().allStats()) {
                long[] was = open.get(st.segmentId);
                if (was != null) {
                    assertTrue(st.sealed, "segment " + st.segmentId + " not sealed at open");
                    assertEquals(was[0], st.bytes, "sealed off its watermark");
                    assertTrue(st.pages < was[1], "unused tail not freed: " + st.pages + " of " + was[1]);
                }
            }
            back.batch().put(TREE, k(2), new byte[2000]).commit();
            back.commitNow(true);
            for (org.dizitart.cryptand.lsm.VlogStats st : back.vlog().allStats()) {
                long[] was = open.get(st.segmentId);
                if (was != null) {
                    assertEquals(was[0], st.bytes, "a new record went to segment " + st.segmentId);
                }
            }
            cleanOrFail(back, "seal");
        }
    }

    /**
     * 10 §2.3: step D and the superblock's visible_seq cover only complete
     * batches, with no gap below. Writers race a background committer; the
     * process is killed mid-stream; every batch comes back whole or not at
     * all, and each writer's visible batches are a prefix of what it wrote.
     */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void aKillLeavesNoHalfBatchAndNoGap(int durability, @TempDir Path dir) throws Exception {
        final int writers = 4;
        final int perBatch = 8;
        for (int round = 0; round < 4; round++) {
            Path p = dir.resolve("batches-" + durability + "-" + round + ".cff");
            Engine.Options o = options(durability, false, true);
            o.memtableEntries = 16; // step D runs often, mid-stream
            o.backgroundCompaction = true;
            Engine e = Engine.create(p, o);
            java.util.concurrent.atomic.AtomicBoolean stop = new java.util.concurrent.atomic.AtomicBoolean();
            List<Thread> ts = new ArrayList<>();
            for (int t = 0; t < writers; t++) {
                final int w = t;
                Thread th = new Thread(() -> {
                    try {
                        for (int b = 0; !stop.get(); b++) {
                            Engine.Batch batch = e.batch();
                            for (int i = 0; i < perBatch; i++) {
                                batch.put(TREE, k((long) w << 40 | (long) b << 8 | i), Cke.encode(Value.i64(b)));
                            }
                            batch.commit();
                        }
                    } catch (RuntimeException killed) {
                        // the engine was abandoned under it
                    }
                });
                th.start();
                ts.add(th);
            }
            Thread.sleep(300 + 150L * round);
            e.abandon(); // the process dies
            stop.set(true);
            for (Thread th : ts) {
                th.join(5000);
            }
            try (Engine back = Engine.open(p, options(durability, false, false))) {
                cleanOrFail(back, "round " + round);
                // A later commit lifts visible_seq past whatever the kill left
                // above it: nothing a half batch flushed may surface then.
                back.batch().put(TREE, k(-1), new byte[] {1}).commit();
                back.commitNow(true);
                for (int w = 0; w < writers; w++) {
                    boolean ended = false;
                    for (int b = 0; b < 1_000_000; b++) {
                        int present = 0;
                        for (int i = 0; i < perBatch; i++) {
                            if (back.get(TREE, k((long) w << 40 | (long) b << 8 | i)) != null) {
                                present++;
                            }
                        }
                        assertTrue(present == 0 || present == perBatch, "round " + round + " writer " + w
                                + " batch " + b + ": half a batch (" + present + " of " + perBatch + ")");
                        if (present == 0) {
                            ended = true;
                        } else {
                            assertTrue(!ended, "round " + round + " writer " + w + " batch " + b
                                    + " is visible above a missing one");
                        }
                        if (ended && b > 64 && present == 0) {
                            // look a little past the first gap, then stop
                            boolean any = false;
                            for (int c = b; c < b + 64 && !any; c++) {
                                any = back.get(TREE, k((long) w << 40 | (long) c << 8)) != null;
                            }
                            assertTrue(!any, "writer " + w + ": a batch above the gap at " + b);
                            break;
                        }
                    }
                }
            }
        }
    }

    /**
     * 14 §4.1 rule 3 in the middle of a commit: the synced raise takes the id
     * the commit's earlier pages carry, so they are not newer than S. The §2.2
     * check of the commit that follows must still accept it after a kill.
     */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void aMidCommitNonceRaiseKeepsTheNextCommit(int durability, @TempDir Path dir) {
        org.dizitart.cryptand.crypto.FileCipher.raiseGapForTest = 16;
        try {
            for (long seed = 0; seed < 4; seed++) {
                long[] rng = {seed + 301};
                Path p = dir.resolve("raise-" + durability + "-" + seed + ".cff");
                TreeMap<Long, byte[]> model = new TreeMap<>();
                List<TreeMap<Long, byte[]>> history = new ArrayList<>();
                Engine e = Engine.create(p, options(durability, true, true));
                workload(e, rng, model, history);
                e.commitNow(true);
                // A last commit that wrote pages under the current id is not synced on its own.
                byte[] tail = new byte[600];
                java.util.Arrays.fill(tail, (byte) seed);
                tail[0] = 42;
                e.batch().put(TREE, k(299), tail).commit();
                model.put(299L, tail);
                e.commitNow(true);
                e.abandon();
                try (Engine back = Engine.open(p, options(durability, true, false))) {
                    cleanOrFail(back, "seed " + seed);
                    assertTrue(same(read(back), model), "seed " + seed + ": the kill lost acked batches");
                }
            }
        } finally {
            org.dizitart.cryptand.crypto.FileCipher.raiseGapForTest = org.dizitart.cryptand.crypto.Security.NONCE_GAP;
        }
    }

    /**
     * F-268: with a 16-nonce raise step, raises land while commits write
     * their trees. A power cut that keeps a random subset of unsynced writes
     * must leave a clean file in a state some prefix of the acked batches left.
     */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void aPowerCutWithRaisesInsideCommitsKeepsAPrefix(int durability, @TempDir Path dir) throws Exception {
        org.dizitart.cryptand.crypto.FileCipher.raiseGapForTest = 16;
        try {
            for (long seed = 0; seed < 8; seed++) {
                long[] rng = {seed * 31 + 7 + durability};
                Path p = dir.resolve("raisecut-" + durability + "-" + seed + ".cff");
                TreeMap<Long, byte[]> model = new TreeMap<>();
                List<TreeMap<Long, byte[]>> history = new ArrayList<>();
                history.add(new TreeMap<>());
                Engine e = Engine.create(p, options(durability, true, true));
                Faults.arm(p, new Faults.Plan());
                workload(e, rng, model, history);
                e.abandon();
                int dropped = Faults.crash(p, Faults.splitmix(rng));
                try (Engine back = Engine.open(p, options(durability, true, false))) {
                    cleanOrFail(back, "seed " + seed + " dropped=" + dropped);
                    assertTrue(match(read(back), history) >= 0, "seed " + seed + ": no prefix of the acked batches");
                } finally {
                    Faults.disarm(p);
                }
            }
        } finally {
            org.dizitart.cryptand.crypto.FileCipher.raiseGapForTest = org.dizitart.cryptand.crypto.Security.NONCE_GAP;
        }
    }

    /**
     * F-268, as Dart's sweep: a 16-nonce raise step, and power lost at every
     * k-th write of an encrypted session (unsynced writes then dropped at
     * random). Raises land inside commits; the file must come back clean and
     * in a state some prefix of the acked batches left.
     */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void powerLostAtEveryWriteWithRaisesInsideCommits(int durability, @TempDir Path dir) throws Exception {
        org.dizitart.cryptand.crypto.FileCipher.raiseGapForTest = 16;
        try {
            Path probe = dir.resolve("probe.cff");
            Engine pe = Engine.create(probe, options(durability, true, true));
            Faults.arm(probe, new Faults.Plan());
            workload(pe, new long[] {durability + 5L}, new TreeMap<>(), new ArrayList<>());
            long writes = Faults.counts(probe)[0];
            Faults.disarm(probe);
            pe.abandon();
            long step = Math.max(1, writes / 60);
            for (long k = 0; k < writes; k += step) {
                Path p = dir.resolve("w-" + durability + "-" + k + ".cff");
                TreeMap<Long, byte[]> model = new TreeMap<>();
                List<TreeMap<Long, byte[]>> history = new ArrayList<>();
                history.add(new TreeMap<>());
                Engine e = Engine.create(p, options(durability, true, true));
                Faults.Plan plan = new Faults.Plan();
                plan.crashAtWrite = k;
                Faults.arm(p, plan);
                try {
                    workload(e, new long[] {durability + 5L}, model, history);
                } catch (RuntimeException lost) {
                    // the power went
                }
                e.abandon();
                Faults.crash(p, k);
                try (Engine back = Engine.open(p, options(durability, true, false))) {
                    cleanOrFail(back, "write " + k);
                    assertTrue(match(read(back), history) >= 0, "write " + k + ": no prefix of the acked batches");
                }
            }
        } finally {
            org.dizitart.cryptand.crypto.FileCipher.raiseGapForTest = org.dizitart.cryptand.crypto.Security.NONCE_GAP;
        }
    }

    /**
     * F-264 (10 §2.3), directed: one writer is held with only the first entry
     * of its batch in the memtable while another thread forces step D, then the
     * process dies. After a reopen and a later commit, that batch must be
     * wholly absent.
     */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void aFlushDuringAHalfPublishedBatchExposesNoneOfIt(int durability, @TempDir Path dir) throws Exception {
        Path p = dir.resolve("half-" + durability + ".cff");
        Engine e = Engine.create(p, options(durability, false, true));
        for (int b = 0; b < 4; b++) {
            e.batch().put(TREE, k(b), new byte[] {1}).commit();
        }
        e.commitNow(true);
        java.util.concurrent.atomic.AtomicBoolean flushed = new java.util.concurrent.atomic.AtomicBoolean();
        e.midPublishHook = () -> {
            e.midPublishHook = null;
            Thread t = new Thread(() -> {
                try {
                    e.commitNow(true);
                    flushed.set(true);
                } catch (RuntimeException ignored) {
                    // abandoned under it
                }
            });
            t.start();
            try {
                t.join(3000);
            } catch (InterruptedException x) {
                Thread.currentThread().interrupt();
            }
            e.abandon(); // the process dies with the batch half published
            throw new IllegalStateException("killed");
        };
        Engine.Batch half = e.batch();
        for (int i = 0; i < 8; i++) {
            half.put(TREE, k(100 + i), new byte[] {2});
        }
        try {
            half.commit();
        } catch (RuntimeException killed) {
            // expected
        }
        try (Engine back = Engine.open(p, options(durability, false, false))) {
            cleanOrFail(back, "mode " + durability + " flushed=" + flushed.get());
            back.batch().put(TREE, k(200), new byte[] {3}).commit();
            back.commitNow(true);
            int present = 0;
            for (int i = 0; i < 8; i++) {
                if (back.get(TREE, k(100 + i)) != null) {
                    present++;
                }
            }
            assertEquals(0, present, "a killed half-published batch surfaced (flushed=" + flushed.get() + ")");
            for (int b = 0; b < 4; b++) {
                assertTrue(back.get(TREE, k(b)) != null, "an acked batch was lost");
            }
        }
    }

    /** 10 §10 step 4 (bd033b0): after a clean close, neither slot names a tail the file no longer has. */
    @ParameterizedTest
    @ValueSource(ints = {Superblock.Durability.NONE, Superblock.Durability.OS})
    void aCleanCloseLeavesBothSlotsAtTheTruncatedLength(int durability, @TempDir Path dir) throws Exception {
        Path p = dir.resolve("close-" + durability + ".cff");
        try (Engine e = Engine.create(p, options(durability, false, true))) {
            java.util.Random rnd = new java.util.Random(3);
            for (int b = 0; b < 40; b++) {
                Engine.Batch batch = e.batch();
                for (int i = 0; i < 20; i++) {
                    byte[] v = new byte[2000];
                    rnd.nextBytes(v);
                    batch.put(TREE, k(b * 20 + i), v);
                }
                batch.commit();
            }
            e.commitNow(true);
            Engine.Batch del = e.batch();
            for (int i = 0; i < 800; i++) {
                del.remove(TREE, k(i));
            }
            del.commit();
            e.compact();
        }
        byte[] raw = java.nio.file.Files.readAllBytes(p);
        Superblock a = Superblock.decode(Arrays.copyOfRange(raw, 0, Superblock.BYTES));
        int ps = a.pageSize();
        Superblock b = Superblock.decode(Arrays.copyOfRange(raw, ps, ps + Superblock.BYTES));
        Superblock newest = Long.compareUnsigned(a.commitId, b.commitId) > 0 ? a : b;
        Superblock other = newest == a ? b : a;
        // 10 §10 step 4: the other slot never names more pages than the newest.
        assertTrue(other.pageCount <= newest.pageCount, "the older slot names a tail the close released");
        assertEquals(newest.pageCount * (long) ps, raw.length, "the file is not truncated to page_count");
    }

    /**
     * 04 §6.8 (fbca8e5): under os the superblock that carries a collection's
     * free is synced, the move commit before it is not, and the next segment
     * reuses the freed extent instead of growing the file.
     */
    @Test
    void aCollectionsFreeIsSyncedAndReusedAtOnce(@TempDir Path dir) {
        Path p = dir.resolve("gcfree.cff");
        Engine.Options o = options(Superblock.Durability.OS, false, true);
        try (Engine e = Engine.create(p, o)) {
            java.util.Random rnd = new java.util.Random(11);
            for (int round = 0; round < 2; round++) { // the second round makes the first one's segments dead
                for (int i = 0; i < 2500; i++) {
                    byte[] v = new byte[2000];
                    rnd.nextBytes(v);
                    e.batch().put(TREE, k(i), v).commit();
                }
                e.commitNow(true);
            }
            int vlogPagesAll = (int) (Integer.toUnsignedLong(e.superblock().vlogSegmentBytes) / e.superblock().pageSize());
            e.pager().freeTrace = new ArrayList<>();
            List<long[]> freed = new ArrayList<>();
            long carrier = -1;
            for (int c = 0; c < 200; c++) {
                e.batch().put(TREE, k(8000 + c), new byte[] {1}).commit();
                if (c == 0) {
                    e.collect();
                } else {
                    e.commitNow(false);
                }
                long now = e.superblock().commitId;
                for (long[] f : e.pager().freeTrace) {
                    if (f[1] >= vlogPagesAll / 2 && f[2] <= now) { // a segment, carried by a published superblock
                        freed.add(f);
                        carrier = Math.max(carrier, f[2]);
                    }
                }
                if (carrier >= 0) {
                    break;
                }
            }
            assertTrue(carrier >= 0, "no segment was freed");
            // S cannot fall back, so S >= carrier means the carrier (or one after it) was synced;
            // with no commit between the carrier and now, it was the carrier itself.
            assertEquals(e.superblock().commitId, carrier, "the free was carried by an earlier superblock than the last");
            assertEquals(carrier, e.sCommitId(), "the superblock carrying the free was not synced");
            e.pager().freeTrace = null;
            e.batch().put(TREE, k(9001), new byte[] {1}).commit();
            e.commitNow(false);
            assertTrue(e.sCommitId() != e.superblock().commitId, "the commit after it was synced too");
            long pc = e.pager().pageCount();
            int vlogPages = (int) (Integer.toUnsignedLong(e.superblock().vlogSegmentBytes) / e.superblock().pageSize());
            e.pager().allocTrace = new ArrayList<>();
            for (int i = 0; i < 3000 && e.pager().allocTrace.stream().noneMatch(a -> a[1] >= vlogPages); i++) {
                byte[] v = new byte[2000];
                rnd.nextBytes(v);
                e.batch().put(TREE, k(10000 + i), v).commit();
            }
            long[] seg = e.pager().allocTrace.stream().filter(a -> a[1] >= vlogPages).findFirst().orElseThrow();
            assertTrue(seg[0] + seg[1] <= pc, "the next segment grew the file: page " + seg[0]
                    + ", page_count was " + pc);
            assertTrue(freed.stream().anyMatch(f -> seg[0] < f[0] + f[1] && f[0] < seg[0] + seg[1]),
                    "the next segment (page " + seg[0] + ") reused no freed segment");
        }
    }

    /**
     * A tail cut published while the other slot still names the old length
     * stays pending: the file follows once both slots name the new end (Rust's
     * bug after 04 §6.8). After each commit the file is never shorter than
     * either slot, and it ends at the larger slot's page_count.
     */
    @Test
    void aPendingCutWaitsForBothSlotsThenLands(@TempDir Path dir) throws Exception {
        Path p = dir.resolve("cut.cff");
        Engine.Options o = options(Superblock.Durability.OS, false, true);
        try (Engine e = Engine.create(p, o)) {
            java.util.Random rnd = new java.util.Random(5);
            for (int i = 0; i < 2500; i++) {
                byte[] v = new byte[2000];
                rnd.nextBytes(v);
                e.batch().put(TREE, k(i), v).commit();
            }
            e.commitNow(true);
            e.batch().removeRange(TREE, k(0), k(2500)).commit();
            e.compact();
            e.collect();
            boolean shrank = false;
            long last = java.nio.file.Files.size(p);
            for (int c = 0; c < 40; c++) {
                e.batch().put(TREE, k(9000 + c), new byte[] {1}).commit();
                if (c == 20) {
                    e.requireSyncedCommit(); // S moves to the slot naming the cut
                }
                e.commitNow(false);
                byte[] raw = java.nio.file.Files.readAllBytes(p);
                int ps = e.superblock().pageSize();
                long a = Superblock.decode(java.util.Arrays.copyOf(raw, Superblock.BYTES)).pageCount;
                long b = Superblock.decode(java.util.Arrays.copyOfRange(raw, ps, ps + Superblock.BYTES)).pageCount;
                long pages = raw.length / ps;
                assertTrue(pages >= Math.max(a, b), "the file is shorter than a slot: " + pages + " < " + Math.max(a, b));
                if (a == b && a == e.pager().pageCount()) {
                    assertEquals(a, pages, "both slots name " + a + " pages but the file keeps " + pages);
                }
                shrank |= raw.length < last;
                last = raw.length;
            }
            assertTrue(shrank, "the file never shrank");
        }
    }
}
