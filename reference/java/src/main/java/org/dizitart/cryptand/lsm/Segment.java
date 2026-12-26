package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.CorruptionException;
import org.dizitart.cryptand.InvalidArgumentException;
import org.dizitart.cryptand.container.BtreePage;
import org.dizitart.cryptand.container.PageHeader;
import org.dizitart.cryptand.container.Pager;
import org.dizitart.cryptand.key.Ikey;
import org.dizitart.cryptand.util.ByteReader;
import org.dizitart.cryptand.util.ByteWriter;
import org.dizitart.cryptand.util.Cfh64;

import java.util.ArrayList;
import java.util.List;

/**
 * An immutable, sorted, page-indexed B+tree over a contiguous range of internal
 * keys — {@code spec/04-segments.md} §2.
 *
 * <p>Written once as one extent and never modified. Immutability is what makes
 * concurrency tractable: a reader holding a segment never coordinates with a
 * writer, a compaction never blocks a read, and there is no page-level locking
 * anywhere in the format.
 *
 * <pre>
 *   page 0        SEGMENT_HEADER
 *   pages 1..a    B+tree leaves and internal pages
 *   pages a+1..b  filter pages
 * </pre>
 */
public final class Segment {

    private final Pager pager;
    private final long startPage;
    private final SegmentMeta meta;
    /** 04 §2.1, F-128: every headed page of the extent carries this commit id. */
    private final long headCommit;
    /**
     * F-166: the filter's header and page layout, not its blocks. A decoded
     * filter per open segment was O(keys) of heap for the engine's life (Java
     * keeps every live segment open): ~125 MB at 10^8 documents, an OOM at
     * -Xmx128m. A probe reads its one block through the pager's page cache.
     */
    private volatile FilterLayout layout;

    /** Block count, probes, and where each filter page's payload starts in the filter. */
    private static final class FilterLayout {
        final int blockCount;
        final int probes;
        final long[] starts; // starts[i] = offset in the filter of page filterPage + i

        FilterLayout(int blockCount, int probes, long[] starts) {
            this.blockCount = blockCount;
            this.probes = probes;
            this.starts = starts;
        }
    }

    private Segment(Pager pager, long startPage, SegmentMeta meta, long headCommit) {
        this.pager = pager;
        this.startPage = startPage;
        this.meta = meta;
        this.headCommit = headCommit;
    }

    /** A segment its manifest entry names, with the nonce that entry recorded (14 §5.5). */
    /**
     * F-220: {@link #open} for the segment manifest entry {@code m} names; the
     * extent there must be that segment, not another one moved into pages
     * reused under a reader.
     */
    public static Segment open(Pager pager, SegmentMeta m) {
        Segment s = open(pager, m.startPage, m.nonce);
        if (s.meta().segmentId != m.segmentId) {
            throw new CorruptionException("page " + m.startPage + " holds segment " + s.meta().segmentId
                    + ", the manifest names " + m.segmentId, m.startPage, null);
        }
        return s;
    }

    public static Segment open(Pager pager, long startPage, long nonce) {
        PageHeader h = pager.readHeader(startPage);
        pager.checkNonce(startPage, h, nonce);
        byte[] payload = pager.readPage(startPage);
        SegmentMeta m = SegmentMeta.decodeHeadPayload(payload);
        m.startPage = startPage;
        m.nonce = nonce;
        if (h.pageType != PageHeader.Type.SEGMENT_HEADER) {
            throw new CorruptionException("page " + startPage + " has type " + h.pageType
                    + ", expected SEGMENT_HEADER", startPage, null);
        }
        m.pages = h.extentPages;
        return new Segment(pager, startPage, m, h.commitId);
    }

    public SegmentMeta meta() {
        return meta;
    }

    public long startPage() {
        return startPage;
    }

    private long absolute(long relative) {
        if (relative < 0 || relative >= meta.pages) {
            throw new CorruptionException("segment page " + relative + " is outside a "
                    + meta.pages + "-page extent", startPage, null);
        }
        return startPage + relative;
    }

    /**
     * The whole membership filter, decoded afresh on every call (verify reads
     * it once per segment; probes go through {@link #mayContainHash}).
     *
     * <p>{@code filter_page = 0} means no filter, and a reader MUST then treat
     * every probe as a hit — never as a miss, which would lose keys.
     */
    public BlockedBloom filter() {
        return meta.filterPage == 0 ? null : readFilter();
    }

    private BlockedBloom readFilter() {
        long first = absolute(meta.filterPage);
        byte[] head = readOwn(first);
        ByteReader r = new ByteReader(head);
        r.u32();
        int blockCount = r.u32();
        long needed = BlockedBloom.HEADER_BYTES + (long) blockCount * BlockedBloom.BLOCK_BYTES;
        if (needed <= head.length) {
            return BlockedBloom.decode(head);
        }
        // The blocks span pages of the extent (§2.4). Each filter page carries
        // its own 40-byte header: 01 §3's exception is for value-log, blob and
        // vector extents, and does not name filter pages.
        ByteWriter w = new ByteWriter((int) needed);
        w.bytes(head);
        long page = first + 1;
        while (w.length() < needed) {
            byte[] more = readOwn(page++);
            w.bytes(more, 0, (int) Math.min(more.length, needed - w.length()));
        }
        return BlockedBloom.decode(w.toBytes());
    }

    /** The header checks of {@link BlockedBloom#decode}, once per segment, and the page layout. */
    private FilterLayout layout() {
        FilterLayout l = layout;
        if (l != null) {
            return l;
        }
        long first = absolute(meta.filterPage);
        byte[] h = new byte[BlockedBloom.HEADER_BYTES];
        int len = pager.copyPayload(first, headCommit, 0, h, 0, 0);
        if (len < BlockedBloom.HEADER_BYTES) {
            throw new CorruptionException("filter page shorter than its 20-byte header", first, null);
        }
        pager.copyPayload(first, headCommit, 0, h, 0, BlockedBloom.HEADER_BYTES);
        ByteReader r = new ByteReader(h);
        int magic = r.u32();
        if (magic != BlockedBloom.MAGIC) {
            throw new CorruptionException(String.format(
                    "filter page magic is %08x, expected %08x", magic, BlockedBloom.MAGIC));
        }
        int blockCount = r.u32();
        r.u16();
        int probes = r.u16();
        if (blockCount < 1) {
            throw new CorruptionException("filter block_count is " + blockCount);
        }
        if (probes < 1 || probes > 16) {
            throw new CorruptionException("filter probes is " + probes + ", outside 1..16");
        }
        long needed = BlockedBloom.HEADER_BYTES + (long) blockCount * BlockedBloom.BLOCK_BYTES;
        java.util.List<Long> starts = new java.util.ArrayList<>();
        long have = 0;
        long page = first;
        while (have < needed) {
            starts.add(have);
            // absolute() bounds the walk to the extent.
            have += pager.copyPayload(absolute(page - startPage), headCommit, 0, h, 0, 0);
            page++;
        }
        long[] s = new long[starts.size()];
        for (int i = 0; i < s.length; i++) {
            s[i] = starts.get(i);
        }
        l = new FilterLayout(blockCount, probes, s);
        layout = l;
        return l;
    }

    /** A page of this extent: 04 §2.1, F-128, it carries the head's commit id. */
    private byte[] readOwn(long page) {
        byte[] raw = pager.readRaw(page);
        PageHeader h = PageHeader.verify(raw, page);
        pager.checkCommit(page, h, headCommit);
        return pager.decodePayload(raw, h, page);
    }

    /** Whether this segment may hold {@code userKey}; a segment with no filter always may. */
    public boolean mayContain(byte[] userKey) {
        return mayContainHash(org.dizitart.cryptand.util.Cfh64.hash(userKey));
    }

    /** {@link #mayContain} given the user key's {@code cfh64}: one block, through the page cache. */
    public boolean mayContainHash(long hash) {
        if (meta.filterPage == 0) {
            return true;
        }
        FilterLayout l = layout();
        long off = BlockedBloom.HEADER_BYTES
                + (long) BlockedBloom.blockOf(hash, l.blockCount) * BlockedBloom.BLOCK_BYTES;
        byte[] block = new byte[BlockedBloom.BLOCK_BYTES];
        int got = 0;
        // A block may straddle two filter pages.
        int i = java.util.Arrays.binarySearch(l.starts, off);
        if (i < 0) {
            i = -i - 2;
        }
        long first = absolute(meta.filterPage);
        while (got < block.length) {
            int from = (int) (off + got - l.starts[i]);
            int n = (int) Math.min(block.length - got,
                    (i + 1 < l.starts.length ? l.starts[i + 1] : Long.MAX_VALUE) - (off + got));
            pager.copyPayload(first + i, headCommit, from, block, got, n);
            got += n;
            i++;
        }
        return BlockedBloom.probeBlock(block, 0, hash, l.probes);
    }

    /**
     * What {@link #pointLookup} returns when it cannot answer and the ordered
     * seek must. Compared by identity.
     */
    public static final BtreePage.Leaf UNINDEXED = new BtreePage.Leaf(new byte[0], 0, 0, false, new byte[0], 0);

    /** An index that could not be built; the segment is read by the ordered seek. */
    private static final long[] NO_INDEX = new long[0];

    /**
     * A hash table from user key to that key's <strong>first</strong> cell --
     * its newest version, by §1's inverted seq. Not part of the format: a
     * segment is immutable, so a table built from its cells cannot go stale.
     * It turns a point read's B+tree descent, about fifteen binary-search
     * probes over three pages, into one hash, usually one slot and one
     * in-place cell comparison.
     *
     * <p>Each slot is {@code relative_page << 32 | cell << 16 | tag}, zero when
     * empty (page 0 is the segment header, never a leaf); {@code tag} is
     * sixteen more bits of the hash. Linear probing at a load factor of at
     * most one half. {@code volatile} so a table built by one reader is seen
     * whole by the others; two readers racing to build it build it twice.
     */
    private volatile long[] pointIndex;

    /** Lookups served before the index existed. Racy on purpose: it only decides when to build. */
    private int pointLookups;

    /**
     * The entry the ordered seek to {@code seekAt(userKey, snapshotSeq)} would
     * land on, when that entry is {@code userKey}'s; {@code null} when the
     * segment holds no entry for {@code userKey} at all; {@link #UNINDEXED}
     * when only the seek can say.
     *
     * <p>The key's first cell is the seek's answer exactly when its seq is at
     * or below the snapshot, which for a read at the current horizon is
     * always. Until the segment has served one lookup per 32 entries there is
     * no index: building it is one pass over every cell, and by then the
     * descents already paid for cost about as much.
     */
    public BtreePage.Leaf pointLookup(byte[] userKey, long hash, long snapshotSeq) {
        long[] ix = pointIndex;
        if (ix == null) {
            if (++pointLookups < Math.max(8, meta.entryCount / 32)) {
                return UNINDEXED;
            }
            ix = chargedPointIndex();
        }
        if (ix.length == 0) {
            return UNINDEXED;
        }
        int mask = ix.length - 1;
        long tag = hash >>> 48;
        for (int i = (int) hash & mask; ; i = (i + 1) & mask) {
            long s = ix[i];
            if (s == 0) {
                // Every user key in the segment is in the table.
                return null;
            }
            if ((s & 0xFFFF) != tag) {
                continue;
            }
            BtreePage b = pager.readTreePage(absolute(s >>> 32), headCommit);
            int cell = (int) (s >>> 16) & 0xFFFF;
            if (!b.isLeaf() || cell >= b.cellCount()) {
                throw new CorruptionException("point index names cell " + cell + " of a page that does not hold it",
                        startPage, null);
            }
            long seq = b.seqIfUserKey(cell, userKey);
            if (seq != BtreePage.NOT_THIS_KEY) {
                return seq <= snapshotSeq ? b.leaf(cell) : UNINDEXED;
            }
        }
    }

    /** F-007: builds the index if it fits {@link Pager#pointIndexBytes}' cap; never retried once it does not. */
    private synchronized long[] chargedPointIndex() {
        long[] ix = pointIndex;
        if (ix != null) {
            return ix;
        }
        // Charged before it is built: two slots or more per entry, a power of two.
        int cap = Integer.highestOneBit((int) Math.min(1 << 28, Math.max(8, meta.entryCount))) << 2;
        ix = NO_INDEX;
        if (pager.chargePointIndex(cap * 8L)) {
            ix = buildPointIndex(cap);
            pager.pointIndexBytes.addAndGet((ix.length - (long) cap) * 8L); // damaged: none was built
        }
        pointIndex = ix;
        return ix;
    }

    /** F-007: returns this segment's index bytes to the cap; called once it leaves the cache. */
    synchronized void releasePointIndex() {
        long[] ix = pointIndex;
        if (ix != null) {
            pager.pointIndexBytes.addAndGet(-ix.length * 8L);
        }
        pointIndex = NO_INDEX;
    }

    private long[] buildPointIndex(int cap) {
        long[] slots = new long[cap];
        int mask = cap - 1;
        int keys = 0;
        byte[] prev = null;
        try {
            Cursor c = cursor();
            c.seekFirst();
            while (c.isValid()) {
                byte[] uk = Ikey.userKeyOf(c.key());
                if (prev == null || !java.util.Arrays.equals(prev, uk)) {
                    prev = uk;
                    if (++keys > cap / 2) {
                        return NO_INDEX; // more keys than the header's entry_count: a damaged file
                    }
                    long h = Cfh64.hash(uk);
                    int i = (int) h & mask;
                    while (slots[i] != 0) {
                        i = (i + 1) & mask;
                    }
                    slots[i] = (c.page() - startPage) << 32 | (long) c.cell() << 16 | (h >>> 48);
                }
                if (!c.next()) {
                    break;
                }
            }
        } catch (CorruptionException e) {
            // Left to the ordered seek, which reports it for the key that
            // actually lands on the damage and takes the range out of service
            // by name -- not for every read of the segment.
            return NO_INDEX;
        }
        return slots;
    }

    /** Whether the point index has been built, so a test can prove it read through one. */
    public boolean pointIndexed() {
        long[] ix = pointIndex;
        return ix != null && ix.length > 0;
    }

    public Cursor cursor() {
        return new Cursor();
    }

    private Ranges rangeDeletes;

    /**
     * The segment's range deletes, computed once and held in memory —
     * {@code spec/04-segments.md} §4's "per-segment range-delete summary
     * alongside the manifest entry".
     *
     * <p>It exists because a segment that may hold a covering range delete MUST
     * NOT be pruned by its filter: the filter contains the segment's
     * <em>point</em> keys, a {@code RANGE_DELETE} covers keys that are not in
     * it, and filtering such a segment out resurrects a deleted key.
     * {@code flags.HAS_RANGE_DELETES} is what keeps that test free — a segment
     * without the flag never reaches this method at all, and range deletes are
     * rare, so the summary is normally empty.
     */
    public List<RangeDelete> rangeDeletes() {
        return ranges().all;
    }

    /**
     * Those of {@code treeId} that reach into {@code [lo, hi]} (null: no bound). They are in start
     * order: back from the last that starts in time, until none before it ends late enough (F-309).
     */
    List<RangeDelete> rangeDeletesIn(int treeId, byte[] lo, byte[] hi) {
        Ranges r = ranges();
        int n = 0;
        for (int top = r.all.size(); n < top; ) {
            int mid = (n + top) >>> 1;
            RangeDelete rd = r.all.get(mid);
            int c = Integer.compareUnsigned(rd.treeId(), treeId);
            if (c < 0 || c == 0 && (hi == null || BtreePage.memcmp(rd.start(), hi) <= 0)) {
                n = mid + 1;
            } else {
                top = mid;
            }
        }
        List<RangeDelete> out = new ArrayList<>();
        while (--n >= 0 && endsAfter(r.all.get(r.reach[n]), treeId, lo)) {
            if (endsAfter(r.all.get(n), treeId, lo)) {
                out.add(r.all.get(n));
            }
        }
        return out;
    }

    private static boolean endsAfter(RangeDelete rd, int treeId, byte[] lo) {
        return rd.treeId() == treeId && (lo == null || BtreePage.memcmp(rd.end(), lo) > 0);
    }

    private Ranges ranges() {
        if (rangeDeletes == null) {
            List<RangeDelete> out = new ArrayList<>();
            if (meta.hasRangeDeletes()) {
                Cursor c = cursor();
                c.seekFirst();
                while (c.isValid()) {
                    if (Ikey.opOf(c.key()) == BtreePage.Op.RANGE_DELETE) {
                        out.add(RangeDelete.fromCell(c.entry()));
                    }
                    if (!c.next()) {
                        break;
                    }
                }
            }
            rangeDeletes = new Ranges(out);
        }
        return rangeDeletes;
    }

    /** The range deletes in start order; {@code reach[i]} indexes the greatest end up to {@code i}. */
    private static final class Ranges {
        final List<RangeDelete> all;
        final int[] reach;

        Ranges(List<RangeDelete> rds) {
            all = List.copyOf(rds);
            reach = new int[all.size()];
            for (int i = 1; i < reach.length; i++) {
                RangeDelete rd = all.get(i);
                reach[i] = endsAfter(all.get(reach[i - 1]), rd.treeId(), rd.end()) ? reach[i - 1] : i;
            }
        }
    }

    /**
     * A path stack from the segment's root — {@code spec/04-segments.md} §8.
     *
     * <p>There are no sibling pointers in the format, so iteration is a stack
     * walk. {@code skip(n)} costs O(height) rather than O(n) because every
     * internal cell carries {@code child_subtree_entries}.
     */
    public final class Cursor {

        // A primitive stack, not `List<Long>`/`List<Integer>`. A point read
        // opens a cursor, and the boxed pair meant two lists, their backing
        // arrays and a `Long` and an `Integer` per level, all garbage the
        // moment the read returned. Depth is bounded by the tree's height;
        // 16 levels of a B+tree over 8 KiB pages is far past any real file, and
        // the stack grows if one ever gets there.
        private long[] pages = new long[16];
        private int[] cells = new int[16];
        private int depth;
        private BtreePage leafPage;
        private boolean valid;
        /**
         * F-111: leaves already walked by this iteration. A tree reaches each
         * leaf once; children shared between internal cells would otherwise
         * make a walk exponential in the height. Created on the first step to
         * a second leaf, so a point read allocates nothing.
         */
        private java.util.HashSet<Long> leaves;

        private void leaving() {
            if (leaves == null) {
                leaves = new java.util.HashSet<>();
            }
            leaves.add(pages[depth - 1]);
        }

        private void push(long page, int cell) {
            // F-111: a child that points back up would descend forever.
            if (depth > 64) {
                throw new CorruptionException("segment tree is deeper than 64 levels");
            }
            if (depth == pages.length) {
                pages = java.util.Arrays.copyOf(pages, depth * 2);
                cells = java.util.Arrays.copyOf(cells, depth * 2);
            }
            pages[depth] = page;
            cells[depth] = cell;
            depth++;
        }

        private BtreePage page(long absolutePage) {
            // Shared and parsed once — see `Pager.readTreePage`. A segment is
            // written once and never edited, so the page a descent reads is the
            // page that was built.
            return pager.readTreePage(absolutePage, headCommit);
        }

        public boolean isValid() {
            return valid;
        }

        public void seekFirst() {
            depth = 0;
            leaves = null;
            descendFrom(absolute(meta.rootPage), true);
        }

        public void seekLast() {
            depth = 0;
            leaves = null;
            descendFrom(absolute(meta.rootPage), false);
        }

        /** Positions on the first entry with an internal key {@code >= target}. */
        public void seek(byte[] target) {
            depth = 0;
            leaves = null;
            long p = absolute(meta.rootPage);
            while (true) {
                BtreePage b = page(p);
                if (b.cellCount() == 0) {
                    valid = false;
                    return;
                }
                if (b.isLeaf()) {
                    int i = b.lowerBound(target);
                    push(p, i);
                    leafPage = b;
                    if (i >= b.cellCount()) {
                        valid = true;
                        // Past the end of this leaf: step forward, which either
                        // lands on the next leaf or exhausts the cursor.
                        advance();
                        // F-191: that step walked nothing, so a reverse source's
                        // prev() back into this leaf is not a revisit.
                        leaves = null;
                        return;
                    }
                    valid = true;
                    return;
                }
                int i = b.childIndexFor(target);
                push(p, i);
                p = absolute(b.internal(i).childPage());
            }
        }

        public byte[] key() {
            require();
            return leafPage.key(cells[depth - 1]);
        }

        /** The absolute page the cursor stands on. */
        long page() {
            require();
            return pages[depth - 1];
        }

        /** The cell the cursor stands on, within {@link #page()}. */
        int cell() {
            require();
            return cells[depth - 1];
        }

        public BtreePage.Leaf entry() {
            require();
            return leafPage.leaf(cells[depth - 1]);
        }

        private void require() {
            if (!valid) {
                throw new IllegalStateException("cursor is not positioned on an entry");
            }
        }

        public boolean next() {
            if (!valid) {
                return false;
            }
            cells[depth - 1]++;
            return advance();
        }

        /** Repairs the stack after the leaf index ran past the end of its page. */
        private boolean advance() {
            if (cells[depth - 1] < leafPage.cellCount()) {
                return true;
            }
            leaving();
            for (int d = depth - 2; d >= 0; d--) {
                BtreePage b = page(pages[d]);
                int i = cells[d] + 1;
                if (i < b.cellCount()) {
                    cells[d] = i;
                    depth = d + 1;
                    descendFrom(absolute(b.internal(i).childPage()), true);
                    return valid;
                }
            }
            valid = false;
            return false;
        }

        public boolean prev() {
            if (!valid) {
                return false;
            }
            if (cells[depth - 1] > 0) {
                cells[depth - 1]--;
                return true;
            }
            leaving();
            for (int d = depth - 2; d >= 0; d--) {
                BtreePage b = page(pages[d]);
                int i = cells[d] - 1;
                if (i >= 0) {
                    cells[d] = i;
                    depth = d + 1;
                    descendFrom(absolute(b.internal(i).childPage()), false);
                    return valid;
                }
            }
            valid = false;
            return false;
        }

        private void descendFrom(long p, boolean leftmost) {
            while (true) {
                BtreePage b = page(p);
                if (b.cellCount() == 0) {
                    valid = false;
                    return;
                }
                int i = leftmost ? 0 : b.cellCount() - 1;
                push(p, i);
                if (b.isLeaf()) {
                    if (leaves != null && leaves.contains(p)) {
                        throw new CorruptionException("segment leaf " + p + " is reached twice");
                    }
                    leafPage = b;
                    valid = true;
                    return;
                }
                p = absolute(b.internal(i).childPage());
            }
        }

        /**
         * Advances {@code n} entries in O(height) using {@code subtree_entries}
         * rather than O(n) steps — §8's one non-amortized-O(1) requirement, and
         * the reason that field MUST be accurate.
         */
        public boolean skip(long n) {
            if (n < 0) {
                throw new InvalidArgumentException("skip takes a non-negative count, got " + n);
            }
            long remaining = n;
            while (remaining > 0 && valid) {
                int last = depth - 1;
                long within = leafPage.cellCount() - cells[last];
                if (remaining < within) {
                    cells[last] = (int) (cells[last] + remaining);
                    return true;
                }
                remaining -= within;
                cells[last] = leafPage.cellCount();
                if (!advance()) {
                    return false;
                }
                // advance() lands on the first cell of the next leaf, which
                // consumed nothing; the loop re-measures from there.
            }
            return valid;
        }
    }

    /** Every entry of the segment, in internal-key order. Used by compaction and by the verifier. */
    public List<BtreePage.Leaf> readAll() {
        List<BtreePage.Leaf> out = new ArrayList<>();
        Cursor c = cursor();
        c.seekFirst();
        while (c.isValid()) {
            out.add(c.entry());
            if (!c.next()) {
                break;
            }
        }
        return out;
    }
}
