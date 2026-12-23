package org.dizitart.cryptand.lsm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.dizitart.cryptand.Snapshot;
import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.value.Value;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Model checker (PLAN M1.2), the Java port of Rust's {@code oplog_check}:
 * replays an op-log ({@code reference/conformance/oplog/}) against
 * {@link Engine} and a sorted map, comparing every read and the full-scan
 * digest at the end and after every {@code reopen}.
 *
 * <p>Replays {@code regress/*.jsonl}, and every {@code *.jsonl} in
 * {@code -Doplog.dir=DIR} when set ({@code tools/oplog_java.sh} fills one
 * from Rust's {@code oplog_gen}; ponytail: no Java generator, Rust's is the
 * one source of logs).
 */
class OplogCheckTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final byte[] KEY = new byte[32];
    private static final Comparator<byte[]> MEMCMP = Arrays::compareUnsigned;

    static {
        Arrays.fill(KEY, (byte) 7);
    }

    /** One model row: value and absolute expiry (0 = none). */
    static final class Cell {
        private final byte[] v;
        private final long x;

        public Cell(byte[] v, long x) {
            this.v = v;
            this.x = x;
        }

        public byte[] v() {
            return v;
        }

        public long x() {
            return x;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Cell)) {
                return false;
            }
            Cell that = (Cell) o;
            return java.util.Objects.equals(v, that.v)
                    && x == that.x;
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(v, x);
        }

        @Override
        public String toString() {
            return "Cell[" + "v=" + v + ", " + "x=" + x + "]";
        }
    }

    /** tree → key → cell. */
    static final class Model extends TreeMap<Integer, TreeMap<byte[], Cell>> {
        Model copy() {
            Model m = new Model();
            forEach((t, tree) -> m.put(t, new TreeMap<>(tree)));
            return m;
        }

        TreeMap<byte[], Cell> tree(int t) {
            return computeIfAbsent(t, k -> new TreeMap<>(MEMCMP));
        }
    }

    /** trace/README header options: {@code "half":1} compressible values, {@code "layout":1} extent positions. */
    static boolean half;
    static boolean layoutPositions;

    /** A value as the log names it, with {@code half} applied: odd 32-byte blocks repeat the one before. */
    static byte[] value(int n, long seed) {
        byte[] v = valueBytes(n, seed);
        if (half) {
            for (int i = 0; i < v.length; i++) {
                if ((i / 32) % 2 == 1) {
                    v[i] = v[i - 32];
                }
            }
        }
        return v;
    }

    static byte[] valueBytes(int n, long seed) {
        ByteBuffer b = ByteBuffer.allocate(n + 8).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        long state = seed;
        while (b.position() < n) {
            state += 0x9E3779B97F4A7C15L;
            long z = state;
            z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
            z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
            b.putLong(z ^ (z >>> 31));
        }
        return Arrays.copyOf(b.array(), n);
    }

    static byte[] unhex(String s) {
        return org.dizitart.cryptand.util.Hex.parse(s);
    }

    static String hex(byte[] b) {
        return org.dizitart.cryptand.util.Hex.format(b);
    }

    static byte[] cke(byte[] raw) {
        return Cke.encode(new Value.Bytes(raw));
    }

    static byte[] fromCke(byte[] k) {
        return ((Value.Bytes) Cke.decode(k)).value();
    }

    static String shortV(byte[] v) {
        return v == null ? "absent" : v.length + " bytes " + hex(Arrays.copyOf(v, Math.min(8, v.length))) + "…";
    }

    static final class Diverged extends RuntimeException {
        Diverged(String m) {
            super(m);
        }
    }

    static final class Run {
        final Path path;
        /** Changes with M2.2's encrypt/decrypt ops; the next reopen needs it. */
        boolean encrypted;
        /** After {@code erase} nothing can unlock the file; the replay stops there. */
        boolean erased;
        final Profile profile;
        final int trees;
        Engine e;
        Model model = new Model();
        /**
         * Model after each user batch, keyed by the batch's last seq: what a
         * snapshot at that seq or above (up to the next batch) sees. The
         * engine's own threads also take seqs, so tips are not contiguous.
         */
        final TreeMap<Long, Model> history = new TreeMap<>();
        /** Last seq → first seq of each user batch. */
        final TreeMap<Long, Long> batchFirst = new TreeMap<>();
        final Map<Long, Snapshot> snaps = new HashMap<>();
        long committedSeq = 0;
        final Map<Long, Model> snapModels = new HashMap<>();
        long clock;
        /** Run the background compactor's round after every op, at a deterministic point. */
        boolean maintain = Boolean.getBoolean("oplog.maintain");

        Run(Path path, boolean encrypted, Profile profile, int trees) {
            this.path = path;
            this.encrypted = encrypted;
            this.profile = profile;
            this.trees = trees;
        }

        Engine.Options options() {
            Engine.Options o = new Engine.Options();
            o.profile = profile;
            // `none`: the writer acknowledges itself, so a lone put is not an fsync.
            o.durability = Superblock.Durability.NONE;
            o.clock = () -> clock;
            if (encrypted) {
                o.encrypt = true;
                o.rawKey = KEY.clone();
            }
            return o;
        }

        /** Commits a user batch and records the model it leaves, keyed by its last seq. */
        void commit(Engine.Batch b) {
            int n = b.size();
            long last = b.commit();
            history.put(last, model.copy());
            batchFirst.put(last, last - n + 1);
        }

        List<byte[][]> modelScan(Model m, int t, byte[] lo, byte[] hi) {
            List<byte[][]> out = new ArrayList<>();
            TreeMap<byte[], Cell> tree = m.get(t);
            if (tree == null) {
                return out;
            }
            for (var en : tree.entrySet()) {
                byte[] k = en.getKey();
                if ((lo == null || MEMCMP.compare(k, lo) >= 0) && (hi == null || MEMCMP.compare(k, hi) < 0)
                        && (en.getValue().x == 0 || en.getValue().x > clock)) {
                    out.add(new byte[][]{k, en.getValue().v});
                }
            }
            return out;
        }

        List<byte[][]> engineScan(int t, byte[] lo, byte[] hi, Snapshot s) {
            List<byte[][]> out = new ArrayList<>();
            byte[] l = lo == null ? null : cke(lo);
            byte[] h = hi == null ? null : cke(hi);
            try (Engine.Cursor c = s == null ? e.scan(t, l, h, false) : e.scan(t, l, h, false, s.seq(), clock)) {
                while (c.next()) {
                    // Java's cursor includes its upper bound (F-025); the op-log's is exclusive.
                    if (h != null && Arrays.equals(c.row().key(), h)) {
                        break;
                    }
                    out.add(new byte[][]{fromCke(c.row().key()), c.row().value()});
                }
            }
            return out;
        }

        void compareScan(int t, List<byte[][]> want, List<byte[][]> got) {
            int n = Math.min(want.size(), got.size());
            int i = 0;
            while (i < n && Arrays.equals(want.get(i)[0], got.get(i)[0]) && Arrays.equals(want.get(i)[1], got.get(i)[1])) {
                i++;
            }
            if (i == n && want.size() == got.size()) {
                return;
            }
            throw new Diverged("scan t=" + t + ": model " + want.size() + " rows, engine " + got.size()
                    + " rows; first difference at row " + i + ": model " + row(want, i) + " engine " + row(got, i));
        }

        static String row(List<byte[][]> rows, int i) {
            return i < rows.size() ? "k=" + hex(rows.get(i)[0]) + " " + shortV(rows.get(i)[1]) : "end";
        }

        /** §9's integrity pass: damage diverges; a LEAK (repairable) and POLICY (maintenance not run in idle replays) do not. */
        void verify() {
            for (var f : org.dizitart.cryptand.ops.Verify.run(e).findings()) {
                if (f.kind() != org.dizitart.cryptand.ops.Verify.Kind.LEAK && f.kind() != org.dizitart.cryptand.ops.Verify.Kind.POLICY && f.kind() != org.dizitart.cryptand.ops.Verify.Kind.WARNING) {
                    throw new Diverged("verify: " + f.kind() + " " + f.message());
                }
            }
        }

        String digestCheck() throws Exception {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            for (int t = 1; t <= trees; t++) {
                List<byte[][]> got = engineScan(t, null, null, null);
                compareScan(t, modelScan(model, t, null, null), got);
                for (byte[][] r : got) {
                    d.update(ByteBuffer.allocate(8).putInt(t).putInt(r[0].length).array());
                    d.update(r[0]);
                    d.update(ByteBuffer.allocate(4).putInt(r[1].length).array());
                    d.update(r[1]);
                }
            }
            return hex(d.digest());
        }

        void write(JsonNode w, Engine.Batch b) {
            int t = w.get("t").asInt();
            byte[] k = unhex(w.get("k").asText());
            switch (w.get("op").asText()) {
                case "put": {
                    byte[] v = value(w.get("v").get("n").asInt(), w.get("v").get("s").asLong());
                    long x = w.has("x") ? w.get("x").asLong() : 0;
                    model.tree(t).put(k, new Cell(v, x));
                    if (x != 0) {
                        b.putWithExpiry(t, cke(k), v, x);
                    } else {
                        b.put(t, cke(k), v);
                    }
                }
                    break;
                case "del": {
                    model.tree(t).remove(k);
                    b.remove(t, cke(k));
                }
                    break;
                default: throw new Diverged(w.get("op") + " not allowed here");
            }
        }

        Snapshot at(JsonNode j) {
            if (!j.has("at")) {
                return null;
            }
            Snapshot s = snaps.get(j.get("at").asLong());
            if (s == null) {
                throw new IllegalArgumentException("invalid log");
            }
            return s;
        }

        void step(JsonNode j) throws Exception {
            switch (j.get("op").asText()) {
                case "put": case "del": {
                    Engine.Batch b = e.batch();
                    write(j, b);
                    commit(b);
                }
                    break;
                case "range_del": {
                    int t = j.get("t").asInt();
                    byte[] lo = unhex(j.get("lo").asText()), hi = unhex(j.get("hi").asText());
                    model.tree(t).subMap(lo, hi).clear();
                    commit(e.batch().removeRange(t, cke(lo), cke(hi)));
                }
                    break;
                case "batch": {
                    Engine.Batch b = e.batch();
                    for (JsonNode w : j.get("ops")) {
                        write(w, b);
                    }
                    commit(b);
                }
                    break;
                case "get": {
                    int t = j.get("t").asInt();
                    byte[] k = unhex(j.get("k").asText());
                    Snapshot s = at(j);
                    Model m = s == null ? model : snapModels.get(j.get("at").asLong());
                    Cell c = m.containsKey(t) ? m.get(t).get(k) : null;
                    byte[] want = c == null || (c.x != 0 && c.x <= clock) ? null : c.v;
                    byte[] got = s == null ? e.get(t, cke(k)) : e.get(t, cke(k), s.seq(), clock);
                    if (!Arrays.equals(want, got)) {
                        throw new Diverged("get t=" + t + " k=" + hex(k) + ": model " + shortV(want) + " engine " + shortV(got));
                    }
                }
                    break;
                case "scan": {
                    int t = j.get("t").asInt();
                    byte[] lo = j.has("lo") ? unhex(j.get("lo").asText()) : null;
                    byte[] hi = j.has("hi") ? unhex(j.get("hi").asText()) : null;
                    Snapshot s = at(j);
                    Model m = s == null ? model : snapModels.get(j.get("at").asLong());
                    compareScan(t, modelScan(m, t, lo, hi), engineScan(t, lo, hi, s));
                }
                    break;
                case "snapshot": {
                    long id = j.get("id").asLong();
                    if (snaps.containsKey(id)) {
                        throw new IllegalArgumentException("invalid log");
                    }
                    Snapshot s = e.pin(committedSeq);
                    // A snapshot sees the published superblock's visible_seq: some earlier step's tip.
                    Map.Entry<Long, Long> inside = batchFirst.ceilingEntry(s.seq());
                    if (inside != null && inside.getValue() <= s.seq() && s.seq() < inside.getKey()) {
                        throw new Diverged("snapshot seq " + s.seq() + " splits batch "
                                + inside.getValue() + ".." + inside.getKey());
                    }
                    Model m = history.floorEntry(s.seq()).getValue();
                    snaps.put(id, s);
                    snapModels.put(id, m);
                }
                    break;
                case "release": {
                    Snapshot s = snaps.remove(j.get("id").asLong());
                    if (s == null) {
                        throw new IllegalArgumentException("invalid log");
                    }
                    snapModels.remove(j.get("id").asLong());
                    e.unpin(s);
                }
                    break;
                // trace/README: commit forces step D only for sync/full; checkpoint is flush + full.
                case "commit": {
                    String d = j.get("d").asText();
                    e.commitNow(d.equals("sync") || d.equals("full"));
                }
                    break;
                case "checkpoint": e.commitNow(true); break;
                case "compact": e.compact(); break;
                case "shrink": e.shrink(); break;
                case "ttl_advance": clock += j.get("ms").asLong(); break;
                // M2.2's maintenance ops: no model effect; skipped where they do
                // not apply, as an application would not call them.
                case "gc":
                    if (snaps.isEmpty()) { // collect() refuses under a live snapshot
                        e.collect();
                        committedSeq = e.visibleSeq();
                    }
                    break;
                case "encrypt":
                    if (!encrypted) {
                        e.encrypt(null, KEY.clone());
                        while (e.convertStep()) {
                            // until nothing plaintext remains
                        }
                        encrypted = true;
                        committedSeq = e.visibleSeq(); // conversion commits
                    }
                    break;
                case "decrypt":
                    if (encrypted) {
                        e.decrypt(Engine.ConfirmDecrypt.REMOVE_ENCRYPTION);
                        while (e.convertStep()) {
                            // until nothing encrypted remains
                        }
                        encrypted = false;
                        committedSeq = e.visibleSeq();
                    }
                    break;
                case "rotate":
                    if (encrypted && snaps.isEmpty()) {
                        e = Engine.rotateMasterKey(e, null, KEY.clone());
                        committedSeq = e.visibleSeq();
                    }
                    break;
                case "backup": {
                    Path dest = path.resolveSibling(path.getFileName() + ".bak");
                    Files.deleteIfExists(dest);
                    if (trace == null) {
                        e.commitNow(true); // a backup is the last commit's: publish the log's writes first
                    }
                    // The file's cipher, not the log's: a decrypt waits for pinned segments (14 §8.3).
                    org.dizitart.cryptand.ops.Backup.full(e, dest, e.superblock().cipher != 0
                            ? org.dizitart.cryptand.ops.Backup.Mode.CIPHERTEXT_COPY
                            : org.dizitart.cryptand.ops.Backup.Mode.PLAINTEXT, false);
                    if (!erased && trace == null) {
                        // F-300: a backup nobody opens proves nothing.
                        Engine live = e;
                        e = Engine.open(dest, options());
                        try {
                            digestCheck();
                        } finally {
                            e.close();
                            e = live;
                        }
                    }
                }
                    break;
                case "erase":
                    if (encrypted) {
                        e.cryptoErase();
                        erased = true;
                    }
                    break;
                case "reopen": {
                    if (!snaps.isEmpty()) {
                        throw new IllegalArgumentException("invalid log");
                    }
                    e.commitNow(true);
                    layout(e, -1); // the wait counter does not survive the reopen
                    e.close();
                    e = Engine.open(path, options());
                    history.clear();
                    batchFirst.clear();
                    history.put(Snapshot.of(e.superblock()).seq(), model.copy());
                    verify();
                    digestCheck();
                }
                    break;
                default: throw new Diverged("unknown op " + j.get("op"));
            }
            // oplog README: a snapshot sees only what a commit-like op committed.
            switch (j.get("op").asText()) {
                case "commit": case "checkpoint": case "compact": case "shrink": case "reopen":
                    committedSeq = e.visibleSeq();
                    break;
                default:
                    break;
            }
            if (maintain) {
                // CFF 2.0: the loop runs inside commits (10 §6.2); nothing to add between ops.
            }
            // Nothing below the last committed seq can be snapshotted again.
            Long floor = history.floorKey(committedSeq);
            if (floor != null) {
                history.headMap(floor).clear();
                batchFirst.headMap(floor).clear();
            }
        }
    }

    /** Replays one log; returns the digest or throws Diverged("line N: …"). */
    /** Set by {@code --trace}: one layout line per traced op ({@code conformance/trace/README.md}). */
    static List<String> trace;
    static final java.util.Set<String> TRACED = java.util.Set.of("commit", "checkpoint", "compact", "gc", "shrink", "reopen");

    /** The manifest in tree-6 order, then the value-log segments not yet retired, by id. */
    static String layout(Engine e, int line) {
        if (e.spaceWaits() > 0) { // 10 §6.1: a conformance vector MUST NOT reach the hard space bound
            throw new AssertionError("line " + line + ": a writer waited at the hard space bound");
        }
        StringBuilder s = new StringBuilder("@" + line + " lsm");
        for (SegmentMeta m : e.manifest().all()) {
            s.append(' ').append(m.segmentId).append(':').append(m.level).append('.').append(m.group).append(':')
                    .append(hex(m.minKey)).append('-').append(hex(m.maxKey)).append(':').append(m.entryCount);
            if (layoutPositions) {
                s.append(':').append(m.pages); // d713b83: page counts only
            }
        }
        s.append(" vlog");
        List<VlogStats> v = new ArrayList<>(e.vlog().currentStats());
        v.sort(java.util.Comparator.comparingLong(x -> x.segmentId));
        for (VlogStats x : v) {
            s.append(' ').append(x.segmentId).append(':').append(x.bytes).append(':').append(x.liveBytes);
            if (layoutPositions) {
                s.append(':').append(x.pages);
            }
        }
        return s.toString();
    }

    static String replay(List<String> lines, Path dir) throws Exception {
        return replay(lines, dir, Boolean.getBoolean("oplog.maintain"));
    }

    static String replay(List<String> lines, Path dir, boolean maintain) throws Exception {
        JsonNode h = JSON.readTree(lines.get(0));
        half = h.path("half").asInt(0) == 1;
        layoutPositions = h.path("layout").asInt(0) == 1;
        if (h.path("oplog").asInt() != 1) {
            throw new Diverged("line 1: not an oplog v1");
        }
        Profile profile;
        switch (h.path("profile").asText("desktop")) {
            case "mobile": profile = Profile.MOBILE; break;
            case "tablet": profile = Profile.TABLET; break;
            case "server": profile = Profile.SERVER; break;
            default: profile = Profile.DESKTOP; break;
        }
        Path path = dir.resolve("oplog-" + h.path("seed").asText() + ".cff");
        Files.deleteIfExists(path);
        Run r = new Run(path, h.path("encrypted").asBoolean(), profile, h.path("trees").asInt(1));
        r.maintain = maintain;
        r.e = Engine.create(path, r.options());
        try {
            r.history.put(0L, new Model());
            for (int n = 1; n < lines.size(); n++) {
                if (lines.get(n).isBlank()) {
                    continue;
                }
                JsonNode j = JSON.readTree(lines.get(n));
                try {
                    r.step(j);
                } catch (RuntimeException x) {
                    if (Boolean.getBoolean("oplog.trace")) {
                        x.printStackTrace();
                    }
                    throw new Diverged("line " + (n + 1) + ": " + j.get("op") + " — " + x);
                }
                if (trace != null && TRACED.contains(j.get("op").asText())) {
                    trace.add(layout(r.e, n + 1));
                }
                if (r.erased) {
                    return "erased"; // nothing readable remains
                }
            }
            try {
                r.verify();
                return r.digestCheck();
            } catch (RuntimeException x) {
                throw new Diverged("end: " + x);
            }
        } finally {
            for (Snapshot s : r.snaps.values()) {
                r.e.unpin(s);
            }
            try {
                r.e.close();
            } catch (RuntimeException ignored) {
                // already failing
            }
            Files.deleteIfExists(path);
        }
    }

    /** The model effect of one op without an engine: lines another language played (M1.3). */
    static long modelApply(Model m, long clock, JsonNode j) {
        switch (j.get("op").asText()) {
            case "put": m.tree(j.get("t").asInt()).put(unhex(j.get("k").asText()),
                    new Cell(value(j.get("v").get("n").asInt(), j.get("v").get("s").asLong()),
                            j.has("x") ? j.get("x").asLong() : 0)); break;
            case "del": m.tree(j.get("t").asInt()).remove(unhex(j.get("k").asText())); break;
            case "range_del": m.tree(j.get("t").asInt())
                    .subMap(unhex(j.get("lo").asText()), unhex(j.get("hi").asText())).clear(); break;
            case "batch": {
                for (JsonNode w : j.get("ops")) {
                    clock = modelApply(m, clock, w);
                }
            }
                break;
            case "ttl_advance": clock += j.get("ms").asLong(); break;
            default: {
            }
                break;
        }
        return clock;
    }

    /**
     * M1.3, one leg of a cross-language hop, as Rust's {@code oplog_check --hop}:
     * lines before {@code from} (1-based, header = 1) update only the model;
     * {@code db} is created ({@code from} = 2) or opened as another language
     * left it and its digest checked; lines {@code [from, to)} are replayed;
     * then commit, close, keep the file.
     */
    static String hop(List<String> lines, Path db, int from, int to) throws Exception {
        JsonNode h = JSON.readTree(lines.get(0));
        half = h.path("half").asInt(0) == 1;
        layoutPositions = h.path("layout").asInt(0) == 1;
        Profile profile;
        switch (h.path("profile").asText("desktop")) {
            case "mobile": profile = Profile.MOBILE; break;
            case "tablet": profile = Profile.TABLET; break;
            case "server": profile = Profile.SERVER; break;
            default: profile = Profile.DESKTOP; break;
        }
        Run r = new Run(db, h.path("encrypted").asBoolean(), profile, h.path("trees").asInt(1));
        for (String l : lines.subList(1, from - 1)) {
            r.clock = modelApply(r.model, r.clock, JSON.readTree(l));
        }
        r.e = from == 2 ? Engine.create(db, r.options()) : Engine.open(db, r.options());
        try {
            r.history.put(Snapshot.of(r.e.superblock()).seq(), r.model.copy());
            try {
                r.digestCheck();
            } catch (RuntimeException x) {
                throw new Diverged("at open: " + x.getMessage());
            }
            for (int n = from - 1; n < to - 1; n++) {
                JsonNode j = JSON.readTree(lines.get(n));
                try {
                    r.step(j);
                } catch (RuntimeException x) {
                    throw new Diverged("line " + (n + 1) + ": " + j.get("op") + " — " + x);
                }
            }
            r.e.commitNow(true);
            r.verify();
            return r.digestCheck();
        } finally {
            r.e.close();
        }
    }

    static Run torturedRun(List<String> lines, Path db) throws Exception {
        JsonNode h = JSON.readTree(lines.get(0));
        half = h.path("half").asInt(0) == 1;
        layoutPositions = h.path("layout").asInt(0) == 1;
        Profile profile;
        switch (h.path("profile").asText("desktop")) {
            case "mobile": profile = Profile.MOBILE; break;
            case "tablet": profile = Profile.TABLET; break;
            case "server": profile = Profile.SERVER; break;
            default: profile = Profile.DESKTOP; break;
        }
        return new Run(db, h.path("encrypted").asBoolean(), profile, h.path("trees").asInt(1));
    }

    /** Whether an op returns only once it is durable: what the torture parent may count as acknowledged. */
    static boolean durable(JsonNode j) {
        switch (j.get("op").asText()) {
            case "commit": return j.get("d").asText().equals("sync") || j.get("d").asText().equals("full");
            case "checkpoint": case "reopen": return true;
            default: return false;
        }
    }

    /** M2.2 child, as Rust's {@code oplog_check --child}: replay, printing {@code ack N} after each durable op. */
    static void tortureChild(List<String> lines, Path db) throws Exception {
        Run r = torturedRun(lines, db);
        r.e = Engine.create(db, r.options());
        System.out.println("created"); // before this, a kill may leave a file that is not yet a database
        System.out.flush();
        r.history.put(0L, new Model());
        // The harness's own control: acknowledge a commit that never ran.
        boolean fault = System.getenv("TORTURE_FAULT") != null;
        for (int n = 1; n < lines.size(); n++) {
            JsonNode j = JSON.readTree(lines.get(n));
            if (!(fault && j.get("op").asText().equals("commit"))) {
                r.step(j);
            }
            if (durable(j) || r.erased) {
                System.out.println("ack " + (n + 1));
                System.out.flush();
            }
            if (r.erased) {
                return;
            }
        }
        r.e.close();
    }

    /**
     * M2.2 check after the kill: {@code db} opens, verify finds nothing but
     * policy notes, and its data equals the model after some line at or past
     * {@code ack}. Returns that line.
     */
    static int tortureCheck(List<String> lines, Path db, int ack) throws Exception {
        Run r = torturedRun(lines, db);
        // A conversion may be cut anywhere, so the file may be either; and from
        // an acknowledged-or-later `erase` on, nothing may unlock it.
        r.encrypted = false;
        // As Rust and Dart: the child's clock moved, and an entry it saw expire
        // may already point at a collected segment.
        r.clock = System.currentTimeMillis();
        try {
            r.e = Engine.open(db, r.options());
        } catch (RuntimeException plain) {
            r.encrypted = true;
            try {
                r.e = Engine.open(db, r.options());
            } catch (RuntimeException x) {
                // The child stops at the erase it runs, so it is the one at or past `ack`.
                for (int n = ack; n <= lines.size(); n++) {
                    if (lines.get(n - 1).contains("\"op\":\"erase\"")) {
                        return n;
                    }
                }
                throw new Diverged("open: " + x);
            }
        }
        try {
            for (var f : org.dizitart.cryptand.ops.Verify.run(r.e).findings()) {
                if (f.kind() != org.dizitart.cryptand.ops.Verify.Kind.POLICY && f.kind() != org.dizitart.cryptand.ops.Verify.Kind.WARNING) {
                    throw new Diverged("verify: " + f.kind() + " " + f.message());
                }
            }
            Model m = new Model();
            long clock = 0;
            String last = "";
            for (int p = 1; p <= lines.size(); p++) {
                if (p > 1) {
                    clock = modelApply(m, clock, JSON.readTree(lines.get(p - 1)));
                }
                if (p < ack) {
                    continue;
                }
                // F-181: the child may have run past line p, advancing its clock
                // and compacting expired entries away, before the kill; time never
                // goes back, so any clock it reached at or after p is a valid now.
                r.model = m.copy();
                long now = clock;
                for (int q = p; q <= lines.size(); q++) {
                    if (q > p) {
                        JsonNode j = JSON.readTree(lines.get(q - 1));
                        if (!j.path("op").asText().equals("ttl_advance")) {
                            continue;
                        }
                        now += j.get("ms").asLong();
                    }
                    r.clock = now;
                    try {
                        r.digestCheck();
                        return p;
                    } catch (RuntimeException x) {
                        last = x.getMessage();
                    }
                }
            }
            throw new Diverged("matches no state at or after line " + ack + "; last: " + last);
        } finally {
            r.e.close();
        }
    }

    static List<Path> logs(Path dir) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.filter(p -> p.toString().endsWith(".jsonl")).sorted().collect(java.util.stream.Collectors.toList());
        }
    }

    static void replayAll(List<Path> files, Path tmp, boolean... maintain) throws Exception {
        List<String> fails = new ArrayList<>();
        for (Path f : files) {
            for (boolean m : maintain.length == 0 ? new boolean[]{Boolean.getBoolean("oplog.maintain")} : maintain) {
                try {
                    replay(Files.readAllLines(f), tmp, m);
                } catch (RuntimeException x) {
                    fails.add(f.getFileName() + (m ? " (maintain)" : "") + ": " + x.getMessage());
                }
            }
        }
        assertTrue(fails.isEmpty(), fails.size() + "/" + files.size() + " logs diverge:\n" + String.join("\n", fails));
    }

    /**
     * {@code java -cp … OplogCheckTest FILE.jsonl…} replays; {@code --shrink FILE}
     * prints a minimal still-failing log (greedy chunk removal, as Rust's).
     */
    public static void main(String[] args) throws Exception {
        if (args[0].equals("--hop")) {
            try {
                System.out.println("ok digest " + hop(Files.readAllLines(Path.of(args[1])), Path.of(args[2]),
                        Integer.parseInt(args[3]), Integer.parseInt(args[4])));
            } catch (Diverged x) {
                System.out.println("FAIL " + x.getMessage());
                System.exit(1);
            }
            return;
        }
        if (args[0].equals("--child")) {
            tortureChild(Files.readAllLines(Path.of(args[1])), Path.of(args[2]));
            System.out.println("done");
            return;
        }
        if (args[0].equals("--after-kill")) {
            try {
                System.out.println("ok state after line " + tortureCheck(Files.readAllLines(Path.of(args[1])),
                        Path.of(args[2]), Integer.parseInt(args[3])));
            } catch (RuntimeException x) {
                System.out.println("FAIL " + x.getMessage());
                System.exit(1);
            }
            return;
        }
        Path tmp = Files.createTempDirectory("oplog_check");
        if (args[0].equals("--trace")) {
            trace = new ArrayList<>();
            try {
                replay(Files.readAllLines(Path.of(args[1])), tmp);
                trace.forEach(System.out::println);
            } catch (RuntimeException x) {
                System.out.println("FAIL " + x.getMessage());
                System.exit(1);
            }
            return;
        }
        if (args[0].equals("--shrink")) {
            List<String> lines = new ArrayList<>(Files.readAllLines(Path.of(args[1])));
            lines.removeIf(String::isBlank);
            for (int chunk = (lines.size() - 1) / 2; chunk >= 1; ) {
                boolean dropped = false;
                for (int i = 1; i < lines.size(); ) {
                    int end = Math.min(i + chunk, lines.size());
                    List<String> trial = new ArrayList<>(lines.subList(0, i));
                    trial.addAll(lines.subList(end, lines.size()));
                    if (fails(trial, tmp)) {
                        lines = trial;
                        dropped = true;
                    } else {
                        i = end;
                    }
                }
                if (!dropped) {
                    chunk /= 2;
                }
            }
            lines.forEach(System.out::println);
            System.err.println(lines.size() + " lines");
            return;
        }
        for (String f : args) {
            try {
                System.out.println(f + ": ok digest " + replay(Files.readAllLines(Path.of(f)), tmp));
            } catch (RuntimeException x) {
                System.out.println(f + ": FAIL " + x.getMessage());
            }
        }
    }

    /** Fails in any of 5 replays: the engine's own threads make some divergences racy. */
    private static boolean fails(List<String> lines, Path tmp) throws Exception {
        for (int i = 0; i < 5; i++) {
            try {
                replay(lines, tmp);
            } catch (RuntimeException x) {
                if (x.getMessage() != null && x.getMessage().contains("invalid log")) {
                    return false;
                }
                return true;
            }
        }
        return false;
    }

    @Test
    void valueBytesMatchTheRustVector() {
        assertArrayEquals(ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                .putLong(0xE220A8397B1DCDAFL).array(), valueBytes(8, 0));
        assertArrayEquals(new byte[]{(byte) 0xAF, (byte) 0xCD, 0x1D}, valueBytes(3, 0));
        assertEquals(0, valueBytes(0, 5).length);
    }

    @Test
    void regressLogsReplay(@TempDir Path tmp) throws Exception {
        List<Path> files = logs(Path.of("../conformance/oplog/regress"));
        assertFalse(files.isEmpty());
        // Twice: as logged, and with maintain() after every op (F-031 needs a
        // maintenance round between its writes; Rust compacts synchronously).
        replayAll(files, tmp, false, true);
    }

    @Test
    void generatedLogsReplay(@TempDir Path tmp) throws Exception {
        String dir = System.getProperty("oplog.dir");
        org.junit.jupiter.api.Assumptions.assumeTrue(dir != null, "set -Doplog.dir to replay generated logs");
        replayAll(logs(Path.of(dir)), tmp);
    }
}
