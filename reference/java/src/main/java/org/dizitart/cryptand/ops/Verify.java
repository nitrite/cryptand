package org.dizitart.cryptand.ops;

import org.dizitart.cryptand.TamperingException;
import org.dizitart.cryptand.TreeDescriptor;
import org.dizitart.cryptand.container.Blob;
import org.dizitart.cryptand.container.BtreePage;
import org.dizitart.cryptand.container.Pager;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.key.Ikey;
import org.dizitart.cryptand.lsm.BlockedBloom;
import org.dizitart.cryptand.container.PageHeader;
import org.dizitart.cryptand.lsm.Engine;
import org.dizitart.cryptand.value.Value;
import org.dizitart.cryptand.lsm.Segment;
import org.dizitart.cryptand.lsm.SegmentMeta;
import org.dizitart.cryptand.lsm.VlogPointer;
import org.dizitart.cryptand.lsm.VlogSegment;
import org.dizitart.cryptand.lsm.VlogStats;
import org.dizitart.cryptand.util.ByteReader;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The verification pass — {@code spec/01-container.md} §9 and
 * {@code spec/04-segments.md} §11.
 *
 * <p>Verification <strong>reports</strong>; {@code spec/13-operations.md} §3
 * specifies repair. The distinction is load-bearing for one class of finding: a
 * failed AEAD tag or {@code sb_mac} is neither corruption nor a leak, it is
 * tampering, and repairing tampered data is laundering it.
 *
 * <p>Steps 1–7 run on an encrypted file <em>without</em> a key. That is the
 * payoff for leaving page headers in the clear, and it is why
 * {@code 14-security.md} §7 is willing to pay the metadata leak.
 */
public final class Verify {

    /** What a finding is, so that a caller can respond differently to each. */
    public enum Kind {
        /** Accidental damage. Repairable. */
        CORRUPTION,
        /** Someone edited the file. MUST NOT be repaired. */
        TAMPERING,
        /** A page that is neither reachable nor free. Repairable. */
        LEAK,
        /** One page claimed twice. Not repairable; report precisely what is affected. */
        DOUBLE_ALLOCATION,
        /** A bound the format states as a MUST that this file is outside. */
        POLICY,
        /** Possibly within the rules; the file cannot say (04 §11 invariant 11). Never corruption. */
        WARNING
    }

    public static final class Finding {
        private final Kind kind;
        private final String message;

        public Finding(Kind kind, String message) {
            this.kind = kind;
            this.message = message;
        }

        public Kind kind() {
            return kind;
        }

        public String message() {
            return message;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Finding)) {
                return false;
            }
            Finding that = (Finding) o;
            return java.util.Objects.equals(kind, that.kind)
                    && java.util.Objects.equals(message, that.message);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(kind, message);
        }

        @Override
        public String toString() {
            return kind + ": " + message;
        }
    }

    public static final class Report {
        private final List<Finding> findings;
        private final long pagesReachable;
        private final long pagesFree;
        private final long segments;

        public Report(List<Finding> findings, long pagesReachable, long pagesFree, long segments) {
            this.findings = findings;
            this.pagesReachable = pagesReachable;
            this.pagesFree = pagesFree;
            this.segments = segments;
        }

        public List<Finding> findings() {
            return findings;
        }

        public long pagesReachable() {
            return pagesReachable;
        }

        public long pagesFree() {
            return pagesFree;
        }

        public long segments() {
            return segments;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Report)) {
                return false;
            }
            Report that = (Report) o;
            return java.util.Objects.equals(findings, that.findings)
                    && pagesReachable == that.pagesReachable
                    && pagesFree == that.pagesFree
                    && segments == that.segments;
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(findings, pagesReachable, pagesFree, segments);
        }

        public boolean clean() {
            return findings.stream().allMatch(f -> f.kind() == Kind.WARNING);
        }

        public List<Finding> of(Kind kind) {
            List<Finding> out = new ArrayList<>();
            for (Finding f : findings) {
                if (f.kind() == kind) {
                    out.add(f);
                }
            }
            return out;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(segments).append(" segments, ").append(pagesReachable)
                    .append(" pages reachable, ").append(pagesFree).append(" free");
            for (Finding f : findings) {
                sb.append("\n  ").append(f);
            }
            return sb.toString();
        }
    }

    private final Engine engine;
    private final Pager pager;
    private final List<Finding> findings = new ArrayList<>();
    /**
     * F-165: owned runs, not a map entry per page (two boxed entries per page
     * cost O(pages): ~8.6M at 10^8 documents). Swept once in
     * {@link #verifyFreeSpace}.
     */
    private final List<Run> owned = new ArrayList<>();
    private long reachable;

    private Verify(Engine engine) {
        this.engine = engine;
        this.pager = engine.pager();
    }

    /** 01 §2.2: set when checking an unsynced superblock against {@code S}; -1 otherwise. */
    private long sCommit = -1;
    private long sPageCount;
    private List<long[]> sFree = List.of();

    /**
     * 01 §2.2's check of an unsynced newest superblock {@code U} (the engine's)
     * against the last synced one {@code S}: everything §9 checks, plus the
     * commit id of every new page and the seq of every VLOG pointer.
     * ponytail: walks the whole database, not only what is new since S; bound
     * it by sync_window if open after a power cut is ever too slow.
     */
    public static boolean unsyncedClean(Engine engine, long sCommit, long sPageCount, List<long[]> sFree) {
        Verify v = new Verify(engine);
        v.sCommit = sCommit;
        v.sPageCount = sPageCount;
        v.sFree = sFree;
        Report r;
        try {
            r = v.go();
            v.checkNewPages();
        } catch (RuntimeException e) {
            return false;
        }
        return r.clean() && v.findings.stream().allMatch(f -> f.kind() == Kind.WARNING);
    }

    private boolean isNew(long p) {
        if (p >= sPageCount) {
            return true;
        }
        for (long[] e : sFree) {
            if (p >= e[0] && p < e[0] + e[1]) {
                return true;
            }
        }
        return false;
    }

    private void checkNewPages() {
        long uCommit = engine.superblock().commitId;
        for (Run r : owned) {
            if (r.what == null || r.what.startsWith("superblock") || r.what.equals("blob")) {
                continue; // a blob's pointer crc32c covers it (rule 3)
            }
            // A value-log segment and a vector region carry one header, on their first page.
            boolean headOnly = r.what.contains("value-log segment") || r.what.startsWith("vector region");
            long end = headOnly ? r.start + 1 : r.end;
            for (long p = r.start; p < end; p++) {
                if (!isNew(p)) {
                    continue;
                }
                long c = PageHeader.parse(pager.readRaw(p), 0).commitId; // the walk above checked contents
                if (Long.compareUnsigned(c, sCommit) <= 0 || Long.compareUnsigned(c, uCommit) > 0) {
                    findings.add(new Finding(Kind.CORRUPTION, "new page " + p + " of " + r.what
                            + " carries commit_id " + Long.toUnsignedString(c) + ", outside ("
                            + sCommit + ", " + uCommit + "] (01 §2.2)"));
                }
            }
        }
    }

    /**
     * Runs the pass against a consistent view.
     *
     * <p>The structure lock is held throughout, because the checks that matter
     * most are cross-structural: a page is a leak only relative to the free
     * tree, and a double allocation only relative to the manifest. A compaction
     * publishing between two of those reads produces findings that describe no
     * state the database was ever in.
     */
    public static Report run(Engine engine) {
        engine.lockStructure();
        try {
            return runLocked(engine);
        } finally {
            engine.unlockStructure();
        }
    }

    /** As {@link #run}, for a caller that already holds the structure lock. */
    public static Report runLocked(Engine engine) {
        return runRestored(engine, null);
    }

    /** As {@link #runLocked}, after a restore: gives {@code live_key_bytes} instead of checking it. */
    public static Report runRestored(Engine engine, java.util.function.LongConsumer liveKeyBytes) {
        Verify v = new Verify(engine);
        v.recounted = liveKeyBytes;
        v.held = new ArrayList<>();
        Report r = v.go();
        if (r == null) { // a held pointer failed: once more in key order, which names the cell
            v = new Verify(engine);
            v.recounted = liveKeyBytes;
            r = v.go();
        }
        return r;
    }

    /**
     * F-310: value-log pointers held back to be read in file order; null to
     * read each at its cell. Updates scatter the values of neighbouring keys
     * over the file, and one random read per scattered row took minutes on an
     * aged file.
     */
    private List<Held> held;
    private boolean heldFailed;
    /** Where the last pointer into each segment ended: one at or just after it is read ahead by the disk. */
    private final Map<Long, Long> ends = new HashMap<>();
    private final Map<Long, Boolean> exists = new HashMap<>();

    private static final class Held {
        final VlogPointer p;
        final long keyHash;

        Held(VlogPointer p, long keyHash) {
            this.p = p;
            this.keyHash = keyHash;
        }
    }

    private static final int HELD = 1 << 18;
    /** Reading through a gap this small beats a second read. */
    private static final long GAP = 128 << 10;
    /** The most read at once (one record may be longer). */
    private static final long CHUNK = 1 << 20;

    private boolean hold(VlogPointer p, BtreePage.Leaf cell) {
        if (held == null || !exists.computeIfAbsent(p.segmentId(), engine.vlog()::exists)) {
            return false;
        }
        Long end = ends.put(p.segmentId(), p.offset() + p.len());
        if (end != null && p.offset() >= end && p.offset() < end + GAP) {
            return false;
        }
        held.add(new Held(p, org.dizitart.cryptand.util.Cfh64.hash(Ikey.ckeOf(cell.key()))));
        if (held.size() == HELD) {
            checkHeld();
        }
        return true;
    }

    /** Checks and forgets every held pointer. */
    private void checkHeld() {
        if (held == null || heldFailed) {
            return;
        }
        held.sort(java.util.Comparator.comparingLong((Held h) -> h.p.segmentId())
                .thenComparingLong(h -> h.p.offset()));
        try {
            for (int i = 0; i < held.size();) {
                VlogPointer first = held.get(i).p;
                List<VlogPointer> run = new ArrayList<>();
                long to = first.offset();
                for (int n = i; n < held.size(); n++) {
                    VlogPointer p = held.get(n).p;
                    long end = p.offset() + p.len();
                    if (p.segmentId() != first.segmentId() || p.offset() > to + GAP
                            || n > i && end > first.offset() + CHUNK) {
                        break;
                    }
                    run.add(p);
                    to = Math.max(to, end);
                }
                for (VlogSegment.Record rec : engine.vlog().readRun(run)) {
                    if (org.dizitart.cryptand.util.Cfh64.hash(rec.key()) != held.get(i++).keyHash) {
                        heldFailed = true;
                        return;
                    }
                }
            }
        } catch (RuntimeException e) {
            heldFailed = true;
        }
        held.clear();
    }

    /** 04 §6.7: Σ over current entries of key plus inline value bytes. */
    private long keyBytes;
    private java.util.function.LongConsumer recounted;
    /** {@link Engine#quietSeq} at the start: a write during the walk changes what the counters count. */
    private long quiet;

    /** 04 §6.7: each value-log segment's live (bytes, raw, records); null when damage hides entries. */
    private Map<Long, long[]> live;

    private boolean sound() {
        return findings.stream().allMatch(f -> f.kind() == Kind.LEAK || f.kind() == Kind.WARNING);
    }

    private void tallyLive() {
        if (!sound()) {
            return;
        }
        live = new HashMap<>();
        engine.eachCurrent(cell -> {
            int cke = Ikey.ckeOf(cell.key()).length;
            keyBytes += cke + (cell.kind() == BtreePage.Kind.INLINE ? cell.value().length : 0);
            if (cell.kind() == BtreePage.Kind.VLOG) {
                VlogPointer p = VlogPointer.decode(cell.value());
                long[] t = live.computeIfAbsent(p.segmentId(), k -> new long[3]);
                t[0] += p.len();
                t[1] += cke + p.rawLen();
                t[2]++;
            }
        });
    }

    private boolean quiet() {
        return quiet >= 0 && engine.quietSeq() == quiet;
    }

    private void checkKeyBytes() {
        long have = engine.liveKeyBytes();
        if (live == null || !quiet() || !sound()) {
            return; // damage hides entries
        }
        if (recounted != null) {
            recounted.accept(keyBytes);
        } else if (have != keyBytes) {
            findings.add(new Finding(Kind.CORRUPTION,
                    "live_key_bytes is " + have + ", the index holds " + keyBytes));
        }
    }

    private Report go() {
        quiet = engine.quietSeq();
        Superblock sb = engine.superblock();
        claim(0, 1, "superblock slot A");
        claim(1, 1, "superblock slot B");

        List<SegmentMeta> segments = engine.manifest().all();
        for (SegmentMeta m : segments) {
            verifySegment(m);
            if (heldFailed) {
                return null;
            }
        }
        checkHeld();
        if (heldFailed) {
            return null;
        }
        verifyDisjointness(segments);
        verifyInternalTrees(sb);
        tallyLive();
        verifyValueLog();
        checkKeyBytes();
        verifyFreeSpace(sb);
        if (engine.overSpaceBound()) { // 04 §11 invariant 11
            findings.add(new Finding(Kind.WARNING, "used > space_bound while an eligible victim exists"
                    + " (04 §6.7; the last commit alone may have carried it over)"));
        }

        long free = 0;
        for (Pager.FreeExtent e : pager.freeList()) {
            free += e.pages();
        }
        return new Report(List.copyOf(findings), reachable, free, segments.size());
    }

    // ==================================================================
    // §9 step 2 and 04 §11 invariants 1–7
    // ==================================================================

    private void verifySegment(SegmentMeta m) {
        Segment seg;
        try {
            seg = Segment.open(pager, m.startPage, m.nonce);
        } catch (RuntimeException e) {
            report(e, "segment " + m.segmentId + " at page " + m.startPage);
            return;
        }
        claim(m.startPage, m.pages, "segment " + m.segmentId);

        // Invariant 5: the header must agree with the manifest on every
        // duplicated field. The duplication is what turns a damaged manifest
        // into a scan-and-rebuild rather than a total loss, and it rots
        // unnoticed unless something checks it.
        SegmentMeta h = seg.meta();
        if (h.segmentId != m.segmentId || h.level != m.level || h.group != m.group) {
            findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId
                    + " header says (id " + h.segmentId + ", level " + h.level + ", group " + h.group
                    + "), manifest says (id " + m.segmentId + ", level " + m.level
                    + ", group " + m.group + ")"));
        }
        if (BtreePage.memcmp(h.minKey, m.minKey) != 0 || BtreePage.memcmp(h.maxKey, m.maxKey) != 0) {
            findings.add(new Finding(Kind.CORRUPTION,
                    "segment " + m.segmentId + "'s key bounds differ between header and manifest"));
        }

        byte[] previous = null;
        long entries = 0;
        long minSeq = Long.MAX_VALUE;
        long maxSeq = 0;
        long minExpiry = 0;
        BlockedBloom filter = seg.filter();
        try {
            Segment.Cursor c = seg.cursor();
            c.seekFirst();
            while (c.isValid()) {
                byte[] ik = c.key();
                // Invariant 1: internal keys strictly increase within and across
                // pages.
                if (previous != null && BtreePage.memcmp(previous, ik) >= 0) {
                    findings.add(new Finding(Kind.CORRUPTION,
                            "segment " + m.segmentId + " has non-increasing internal keys"));
                    break;
                }
                previous = ik;
                entries++;
                long seq = Ikey.seqOf(ik);
                minSeq = Math.min(minSeq, seq);
                maxSeq = Math.max(maxSeq, seq);
                BtreePage.Leaf cell = c.entry();
                if (cell.hasExpiry()) {
                    minExpiry = minExpiry == 0 ? cell.expiryMs() : Math.min(minExpiry, cell.expiryMs());
                }
                // Invariant 7: every key in a segment passes that segment's own
                // filter. A false negative silently loses a key, which is the
                // one direction this structure may never be wrong in.
                if (filter != null && !filter.mayContain(Ikey.userKeyOf(ik))) {
                    findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId
                            + " holds a key its own filter rejects"));
                    break;
                }
                // Invariant 5: min_key and max_key BOUND the contents. §2.1
                // permits shortening, so equality is not required.
                if (BtreePage.memcmp(ik, h.minKey) < 0 || BtreePage.memcmp(h.maxKey, ik) < 0) {
                    findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId
                            + " holds a key outside its declared bounds"));
                    break;
                }
                verifyValuePointer(m, cell);
                if (!c.next()) {
                    break;
                }
            }
        } catch (RuntimeException e) {
            report(e, "segment " + m.segmentId);
            return;
        }

        if (entries != h.entryCount) {
            findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId + " holds " + entries
                    + " entries, its header declares " + h.entryCount));
        }
        if (entries > 0 && (minSeq != h.minSeq || maxSeq != h.maxSeq)) {
            findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId + " spans seq "
                    + minSeq + ".." + maxSeq + ", its header declares " + h.minSeq + ".." + h.maxSeq));
        }
        if (minExpiry != h.minExpiry) {
            findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId + "'s min_expiry is "
                    + h.minExpiry + ", its contents give " + minExpiry));
        }
        verifySubtreeEntries(seg, m);
    }

    /**
     * Whether an entry is already logically gone: superseded by a newer version
     * and below {@code min_retained_seq}, so no reader and no snapshot can
     * reach it.
     *
     * <p>§9 step 4 says "every {@code VLOG} pointer", and taking that at face
     * value makes the check unsatisfiable: {@code 04-segments.md} §6.8 frees a
     * record as soon as the tree's <em>current</em> entry stops pointing at it,
     * and the entry that used to point at it stays in its segment until a
     * compaction happens to drop it. GC's own pointer rewrite creates one such
     * entry per surviving record, so a verifier that follows those reports
     * every healthy database that has ever collected as corrupt - and a
     * verifier that is wrong about the common case is worse than none.
     *
     * <p>Only genuinely unreachable entries are exempted. A superseded version
     * at or above {@code min_retained_seq} is still readable through a snapshot,
     * so its pointer MUST resolve and is still checked.
     */
    private boolean isDead(BtreePage.Leaf cell) {
        byte[] ik = cell.key();
        long seq = Ikey.seqOf(ik);
        if (seq >= engine.superblock().minRetainedSeq) {
            return false;
        }
        // F-121: at the read horizon, the view the containsKey below and every
        // get use. At visibleSeq a published rewrite above it was invisible, so
        // a superseded cell read as live and its collected segment as corruption.
        BtreePage.Leaf newest = engine.newestVersion(Ikey.treeIdOf(ik), Ikey.ckeOf(ik));
        if (newest != null && Ikey.seqOf(newest.key()) > seq) {
            return true;
        }
        // F-043: the newest version, but range-deleted or expired. No reader
        // resolves it, so GC (§6.8 step 2) may already have freed its record.
        return !engine.containsKey(Ikey.treeIdOf(ik), Ikey.ckeOf(ik));
    }

    /** Invariant 3: {@code subtree_entries} sums correctly and every leaf is at one depth. */
    private void verifySubtreeEntries(Segment seg, SegmentMeta m) {
        Set<Integer> depths = new HashSet<>();
        long counted = walk(seg, m, m.rootPage, 0, depths);
        if (counted >= 0 && counted != m.entryCount) {
            findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId
                    + "'s subtree_entries sum to " + counted + ", its header declares " + m.entryCount));
        }
        if (depths.size() > 1) {
            findings.add(new Finding(Kind.CORRUPTION,
                    "segment " + m.segmentId + " has leaves at depths " + depths));
        }
    }

    private long walk(Segment seg, SegmentMeta m, long relativePage, int depth, Set<Integer> depths) {
        // F-119: F-111's bound, here too; a child that points back up recursed until the stack overflowed.
        if (depth > 64) {
            findings.add(new Finding(Kind.CORRUPTION,
                    "segment " + m.segmentId + "'s tree is deeper than 64 levels"));
            return -1;
        }
        byte[] payload;
        try {
            payload = pager.readPage(m.startPage + relativePage);
        } catch (RuntimeException e) {
            report(e, "segment " + m.segmentId + " page " + relativePage);
            return -1;
        }
        BtreePage p = BtreePage.parse(payload, 0, payload.length);
        if (p.isLeaf()) {
            depths.add(depth);
            return p.cellCount();
        }
        long total = 0;
        byte[] previousSeparator = null;
        for (int i = 0; i < p.cellCount(); i++) {
            BtreePage.Internal cell = p.internal(i);
            // Invariant 2: separators are ordered.
            if (previousSeparator != null && BtreePage.memcmp(previousSeparator, cell.separator()) >= 0) {
                findings.add(new Finding(Kind.CORRUPTION,
                        "segment " + m.segmentId + " has non-increasing separators"));
            }
            previousSeparator = cell.separator();
            long child = walk(seg, m, cell.childPage(), depth + 1, depths);
            if (child < 0) {
                return -1;
            }
            if (child != cell.childSubtreeEntries()) {
                findings.add(new Finding(Kind.CORRUPTION, "segment " + m.segmentId
                        + " declares " + cell.childSubtreeEntries() + " entries under page "
                        + cell.childPage() + ", which holds " + child));
            }
            total += child;
        }
        return total;
    }

    /**
     * Invariant 6 and §9 step 3: a levelled level's segments MUST NOT overlap
     * <strong>in user keys</strong>.
     *
     * <p>Testing whole internal keys is wrong and the error is invisible: an
     * internal key carries {@code seq}, so two segments holding different
     * versions of the same key occupy disjoint internal-key ranges and an
     * overlap test on them reports two overlapping segments as disjoint. The
     * consequence is a wrong answer, not a slow one — §4's early exit rests on
     * at most one segment per group covering a key.
     */
    private void verifyDisjointness(List<SegmentMeta> segments) {
        int last = Math.max(1, engine.superblock().levelCount - 1);
        Map<String, List<SegmentMeta>> groups = new HashMap<>();
        for (SegmentMeta m : segments) {
            if (m.level == 0) {
                continue;
            }
            groups.computeIfAbsent(m.level + "/" + m.group, k -> new ArrayList<>()).add(m);
        }
        for (Map.Entry<String, List<SegmentMeta>> e : groups.entrySet()) {
            List<SegmentMeta> group = e.getValue();
            for (int i = 0; i < group.size(); i++) {
                for (int j = i + 1; j < group.size(); j++) {
                    if (SegmentMeta.userRangesOverlap(group.get(i), group.get(j))) {
                        findings.add(new Finding(Kind.CORRUPTION, "segments "
                                + group.get(i).segmentId + " and " + group.get(j).segmentId
                                + " overlap in user keys at level-group " + e.getKey()
                                + (group.get(i).level == last ? " (the levelled last level)" : "")));
                    }
                }
            }
        }
    }

    // ==================================================================
    // §9 steps 4, 5 and 6
    // ==================================================================

    /**
     * As Rust's F-048: a version a checkpoint pins may name a segment collected
     * since (the checkpoint's own tree 7 still does, 04 §6.8). It is corruption
     * only if a read of the key fails.
     */
    private boolean readsNow(BtreePage.Leaf cell) {
        try {
            engine.get(Ikey.treeIdOf(cell.key()), Ikey.ckeOf(cell.key()));
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void verifyValuePointer(SegmentMeta m, BtreePage.Leaf cell) {
        switch (cell.kind()) {
            case BtreePage.Kind.VLOG: {
                VlogPointer p = VlogPointer.decode(cell.value());
                // F-285, 01 §2.2 rule 4: only pointers into new bytes. A dead
                // record may name a segment collected since; U does not name it.
                if (sCommit >= 0 && !engine.vlog().exists(p.segmentId())) {
                    break;
                }
                if (hold(p, cell)) {
                    break;
                }
                try {
                    VlogSegment.Record rec = engine.vlog().read(p);
                    byte[] cke = Ikey.ckeOf(cell.key());
                    // A dead cell may point into a collected segment whose
                    // extent has since been reused (F-037 keeps it readable
                    // for old snapshots); no reader resolves it.
                    if (sCommit >= 0 && rec.seq() != Ikey.seqOf(cell.key()) && !isDead(cell)) {
                        findings.add(new Finding(Kind.CORRUPTION, "a VLOG pointer in segment "
                                + m.segmentId + " resolves to a record with a different seq (01 §2.2)"));
                    }
                    if (BtreePage.memcmp(rec.key(), cke) != 0 && !isDead(cell)) {
                        findings.add(new Finding(Kind.CORRUPTION, "a VLOG pointer in segment "
                                + m.segmentId + " resolves to a record with a different key"));
                    }
                } catch (RuntimeException e) {
                    if (!isDead(cell) && (engine.vlog().exists(p.segmentId()) || !readsNow(cell))) {
                        report(e, "VLOG pointer in segment " + m.segmentId);
                    }
                }
            }
                break;
            case BtreePage.Kind.BLOB: {
                Blob b = Blob.decode(cell.value());
                claim(b.startPage(), b.extentPages(pager), "blob");
                try {
                    b.read(pager);
                } catch (RuntimeException e) {
                    report(e, "blob at page " + b.startPage());
                }
            }
                break;
            default: {
            }
                break;
        }
    }

    /**
     * §9 steps 4 and 5, plus {@code 04-segments.md} §11 invariants 8b, 9 and 10.
     */
    private void verifyValueLog() {
        java.util.Set<Long> named = new java.util.HashSet<>();
        for (VlogStats s : engine.vlog().allStats()) {
            named.add(s.segmentId);
        }
        for (VlogSegment open : engine.vlog().openSegments()) {
            if (!named.contains(open.segmentId)) { // live engine: not yet published
                claim(open.startPage, open.pages, "open value-log segment " + open.segmentId);
            }
        }
        java.util.Map<Long, VlogStats> current = new java.util.HashMap<>();
        for (VlogStats s : engine.vlog().currentStats()) {
            current.put(s.segmentId, s); // tree 7 lags unflushed overwrites on purpose (Vlog.countDead)
        }
        for (VlogStats s : engine.vlog().allStats()) {
            claim(s.startPage, s.pages, "value-log segment " + s.segmentId);
            VlogSegment head;
            try {
                head = engine.vlog().segment(s.segmentId);
            } catch (RuntimeException e) {
                report(e, "value-log segment " + s.segmentId);
                continue;
            }
            // 01 §2.2 rule 2: a new head's crc_seed lies in (S, U].
            long uCommit = engine.superblock().commitId;
            if (sCommit >= 0 && isNew(s.startPage) && (Long.compareUnsigned(head.crcSeed, sCommit) <= 0
                    || Long.compareUnsigned(head.crcSeed, uCommit) > 0)) {
                findings.add(new Finding(Kind.CORRUPTION, "new value-log segment " + s.segmentId + " has crc_seed "
                        + Long.toUnsignedString(head.crcSeed) + ", outside (" + sCommit + ", " + uCommit + "] (01 §2.2)"));
            }
            // Invariant 8b: a head page and a tree-7 entry that disagree on
            // identity is corruption, not a discrepancy to reconcile.
            // CFF 2.0: tree 7 carries `stream` (head byte 36), not heat or created_seq.
            if (head.segmentId != s.segmentId || head.stream != s.stream) {
                findings.add(new Finding(Kind.CORRUPTION, "value-log segment " + s.segmentId
                        + "'s head page and tree-7 entry disagree on immutable identity: head("
                        + head.segmentId + ", stream " + head.stream
                        + ", created " + head.createdSeq + ") tree7(" + s.segmentId + ", stream "
                        + s.stream + ", created " + s.createdSeq + ")"));
            }
            long offset = head.dataOffset;
            VlogStats now = current.get(s.segmentId);
            long end = head.dataOffset + now.bytes;
            int before = findings.size();
            while (offset < end) {
                int total;
                try {
                    byte[] lead = new byte[(int) Math.min(16, end - offset)];
                    pager.file().readFully(pager.offsetOf(head.startPage) + offset, lead, 0, lead.length);
                    ByteReader r = new ByteReader(lead);
                    long len = r.uvar();
                    if (len < 0 || len > end - offset - r.consumed()) { // F-138: before the cast
                        findings.add(new Finding(Kind.CORRUPTION, "value-log segment " + s.segmentId
                                + " has a record running past its durable watermark"));
                        break;
                    }
                    total = (int) (len + r.consumed());
                    byte[] buf = new byte[total];
                    pager.file().readFully(pager.offsetOf(head.startPage) + offset, buf, 0, total);
                    engine.vlog().decodeAt(head, buf, offset);
                } catch (RuntimeException e) {
                    report(e, "value-log segment " + s.segmentId + " at " + offset);
                    break;
                }
                offset += total;
            }
            // Invariant 10 (04 §6.7, CFF 2.0): exact. A walk cut short is a finding, and proves nothing.
            long[] t = live == null ? null : live.getOrDefault(s.segmentId, new long[3]);
            if (t != null && findings.size() == before && quiet() && (now.liveBytes != t[0] || now.liveRaw != t[1] || now.liveRecords != t[2])) {
                findings.add(new Finding(Kind.CORRUPTION, "value-log segment " + s.segmentId + ": tree 7 counts live "
                        + now.liveBytes + "/" + now.liveRaw + "/" + now.liveRecords + " (bytes/raw/records), the index holds "
                        + t[0] + "/" + t[1] + "/" + t[2]));
            }
        }
    }

    // ==================================================================
    // §9 step 7
    // ==================================================================

    private void verifyInternalTrees(Superblock sb) {
        claimTree(sb.catalogRoot, "catalog");
        claimTree(sb.freelistRoot, "free tree");
        claimTree(sb.attributesRoot, "attributes");
        claimTree(sb.manifestRoot, "manifest");
        claimTree(sb.vlogStatsRoot, "value-log stats");
        claimTree(sb.checkpointRoot, "checkpoints");
        claimTree(sb.changefeedRoot, "change feed");
        for (Map.Entry<byte[], byte[]> e : engine.catalogTree().map().entrySet()) {
            TreeDescriptor d = TreeDescriptor.decode(e.getValue(), null);
            Long root = d.root();
            if (root != null && root != 0) {
                if (TreeDescriptor.IndexType.SPATIAL.equals(d.indexType())) {
                    // F-079: an R-tree is not a B+tree; walk it in its own format.
                    try {
                        for (long p : Engine.indexTreePages(pager, d)) {
                            claim(p, 1, "R-tree " + d.treeId());
                        }
                    } catch (RuntimeException ex) {
                        report(ex, "R-tree " + d.treeId());
                    }
                } else {
                    claimTree(root, "tree " + d.treeId());
                }
            }
            // F-079: a vector region owns its whole extent (09-vector §2).
            Value.Doc params = d.params();
            Value at = params == null ? null : params.field("vector_region");
            if (at != null && SegmentMeta.longOf(at) != 0) {
                long start = SegmentMeta.longOf(at);
                try {
                    PageHeader h = PageHeader.parse(pager.readRaw(start), 0);
                    claim(start, Math.max(1, h.extentPages), "vector region of tree " + d.treeId());
                } catch (RuntimeException ex) {
                    report(ex, "vector region at page " + start);
                }
            }
        }
        // Trees 3, 4 and 5 are reached through their catalog descriptors above,
        // like every other non-superblock tree. Claiming them again here would
        // report the same page twice and call it a double allocation.
    }

    private void claimTree(long root, String what) {
        if (root == 0) {
            return;
        }
        byte[] payload;
        try {
            payload = pager.readPage(root);
        } catch (RuntimeException e) {
            report(e, what + " page " + root);
            return;
        }
        claim(root, 1, what);
        BtreePage p = BtreePage.parse(payload, 0, payload.length);
        if (!p.isLeaf()) {
            for (int i = 0; i < p.cellCount(); i++) {
                claimTree(p.internalCow(i).childPage(), what);
            }
        }
    }

    /**
     * §9 step 7: reachable pages, value-log extents and free extents partition
     * {@code page_count} with no overlaps and no leaks.
     *
     * <p>A leak is repairable. A double allocation is corruption, and the
     * report names precisely what is affected rather than only counting.
     */
    private void verifyFreeSpace(Superblock sb) {
        List<Run> runs = new ArrayList<>(owned);
        for (Pager.FreeExtent e : pager.freeAndHeld()) { // 01 §6: a running job's placed outputs are free
            // F-114: the free list is the file's word; an extent past the page
            // space is a finding, not four billion entries.
            if (e.startPage() < 0 || e.pages() < 0 || e.startPage() + e.pages() > pager.pageCount()) {
                findings.add(new Finding(Kind.CORRUPTION, "free extent of " + e.pages() + " pages from "
                        + e.startPage() + " runs past the " + pager.pageCount() + "-page file"));
                continue;
            }
            runs.add(new Run(e.startPage(), e.startPage() + e.pages(), null, e.commitId()));
        }
        runs.sort((x, y) -> Long.compare(x.start, y.start));
        // One sweep in start order, keeping the furthest-reaching owned and
        // free run seen so far: an overlap with either is a double allocation.
        // The pager's count, not the superblock's: a verifier run on a live
        // engine must see pages allocated since the last superblock write, or
        // it reports a database as whole while an allocation is in flight.
        Run lastOwned = null;
        Run lastFree = null;
        long covered = 2;
        for (Run r : runs) {
            for (long p = covered; p < r.start; p++) {
                findings.add(new Finding(Kind.LEAK, "page " + p + " is neither reachable nor free"));
            }
            if (lastOwned != null && r.start < lastOwned.end) {
                for (long p = r.start; p < Math.min(r.end, lastOwned.end); p++) {
                    if (r.what == null) {
                        findings.add(new Finding(Kind.DOUBLE_ALLOCATION, "page " + p
                                + " is both free (from commit " + r.commitId + ") and in use by " + lastOwned.what));
                    } else if (!r.what.equals(lastOwned.what)) {
                        findings.add(new Finding(Kind.DOUBLE_ALLOCATION,
                                "page " + p + " is claimed by both " + lastOwned.what + " and " + r.what));
                    }
                }
            }
            if (lastFree != null && r.start < lastFree.end) {
                for (long p = r.start; p < Math.min(r.end, lastFree.end); p++) {
                    findings.add(new Finding(Kind.DOUBLE_ALLOCATION, r.what == null
                            ? "page " + p + " appears in the free tree twice"
                            : "page " + p + " is both free (from commit " + lastFree.commitId
                                    + ") and in use by " + r.what));
                }
            }
            if (r.what != null) {
                reachable += Math.max(0, r.end - Math.max(r.start, lastOwned == null ? 0 : lastOwned.end));
                if (lastOwned == null || r.end > lastOwned.end) {
                    lastOwned = r;
                }
            } else if (lastFree == null || r.end > lastFree.end) {
                lastFree = r;
            }
            covered = Math.max(covered, r.end);
        }
        for (long p = covered; p < pager.pageCount(); p++) {
            findings.add(new Finding(Kind.LEAK, "page " + p + " is neither reachable nor free"));
        }
    }

    /** Pages {@code [start, end)}: owned by {@code what}, or free when it is null. */
    private static final class Run {
        final long start;
        final long end;
        final String what;
        final long commitId;

        Run(long start, long end, String what, long commitId) {
            this.start = start;
            this.end = end;
            this.what = what;
            this.commitId = commitId;
        }
    }


    private void claim(long start, int pages, String what) {
        // `start` and `pages` come out of the file and are untrusted:
        // `14-security.md` §9.1's "MUST bounds-check ... **before allocating**"
        // applies to the verifier's own working set, not only to its decoders.
        long limit = pager.pageCount();
        if (pages < 0 || start < 0 || pages > limit || start > limit || start + pages > limit) {
            findings.add(new Finding(Kind.CORRUPTION,
                    what + " claims " + Integer.toUnsignedString(pages) + " pages from " + start
                            + ", but the file holds " + limit));
            return;
        }
        owned.add(new Run(start, start + pages, what, 0));
    }

    /**
     * Sorts a thrown exception into the taxonomy. Tampering is reported as its
     * own class: "your disk has a bad sector" and "someone edited your database"
     * call for different responses, and repairing the second is laundering it.
     */
    private void report(RuntimeException e, String where) {
        Kind kind = e instanceof TamperingException ? Kind.TAMPERING : Kind.CORRUPTION;
        findings.add(new Finding(kind, where + ": " + e.getMessage()));
    }
}
