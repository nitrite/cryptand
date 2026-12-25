package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.InvalidArgumentException;
import org.dizitart.cryptand.LimitException;
import org.dizitart.cryptand.container.BtreePage;
import org.dizitart.cryptand.container.PageHeader;
import org.dizitart.cryptand.container.Pager;
import org.dizitart.cryptand.key.Ikey;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Bulk construction of a segment — {@code spec/04-segments.md} §2.3.
 *
 * <p>A segment is always built <strong>bottom-up from a sorted stream</strong>:
 * leaves are filled and emitted in order, internal pages are built from the
 * separators as leaves complete, and the extent is written with one sequential
 * write. There is therefore no insertion path into a segment, no split
 * algorithm, no rebalancing and no in-place page update anywhere in the format.
 *
 * <p>§5.2 makes interruptibility a MUST rather than a nicety: wherever the
 * database shares its execution context with a UI, a compaction that runs to
 * completion before yielding drops frames, and a dropped frame is visible in a
 * way a throughput difference is not. The caller stops between two entries once
 * {@code compaction_step_bytes} have accumulated. Because the output is built
 * bottom-up from a sorted stream, the partially built segment is just a prefix:
 * abandoning it costs the work done and nothing else, and no reader can see it.
 */
public final class SegmentBuilder {

    private final Pager pager;
    private final SegmentMeta meta = new SegmentMeta();
    private final int payloadSize;

    private final List<byte[]> treePages = new ArrayList<>();
    private int treePageCount;
    private final List<BtreePage.Leaf> batch = new ArrayList<>();
    private final List<BtreePage.Internal> leafSeparators = new ArrayList<>();
    /** The real least / greatest internal key under each entry of {@link #leafSeparators}. */
    private final List<byte[]> leafMins = new ArrayList<>();
    private final List<byte[]> leafMaxes = new ArrayList<>();
    private byte[] prevLeafMax;

    /**
     * 04 §2.3: the shortest prefix of {@code next} greater than {@code prev};
     * empty for a level's first child (no left neighbour).
     */
    static byte[] shortestSeparator(byte[] prev, byte[] next) {
        if (prev == null || next.length == 0) {
            return new byte[0];
        }
        int n = Math.min(prev.length, next.length);
        for (int i = 0; i < n; i++) {
            if (prev[i] != next[i]) {
                return Arrays.copyOf(next, i + 1);
            }
        }
        return prev.length >= next.length ? next : Arrays.copyOf(next, prev.length + 1);
    }
    /**
     * {@code Cfh64} of each distinct user key, for the filter — not the keys
     * themselves. See {@link BlockedBloom#sized}. In blocks, so no growth copies them.
     */
    private final List<long[]> distinctHashes = new ArrayList<>();
    private int distinctCount;
    private static final int HASHES = 8192;
    private int lastTreeId = -1;
    private long lastTreeCount;
    private final Map<Integer, Long> treeSpan = new TreeMap<>();

    /** Running state for the fit test in {@link #add}. */
    private int batchPrefix;
    private int batchBytes;

    private byte[] lastKey;
    private byte[] lastUserKey;
    private byte[] firstKey;
    private long entryCount;
    private long tombstones;
    private long minSeq = Long.MAX_VALUE;
    private long maxSeq;
    private long minExpiry;
    private long valueBytes;
    private long vlogBytes;
    private int flags;

    public SegmentBuilder(Pager pager, long segmentId, int level, int group, int filterBitsPerKey) {
        this.pager = pager;
        this.payloadSize = pager.payloadSize();
        meta.segmentId = segmentId;
        meta.level = level;
        meta.group = group;
        meta.filterBitsPerKey = filterBitsPerKey;
    }

    // F-307: a flush builds its segment twice. The first pass keeps no page and
    // only counts them; the second writes each into an extent of that size as
    // it fills, so neither holds the segment.
    private boolean measuring;
    private int measuredPages;
    private Stream streamed;
    private BlockedBloom filter;

    /** A pass over the entries that only counts pages: {@link #streaming} then builds the segment. */
    static SegmentBuilder measuring(Pager pager, int filterBitsPerKey) {
        SegmentBuilder b = new SegmentBuilder(pager, 0, 0, 0, filterBitsPerKey);
        b.measuring = true;
        return b;
    }

    /** After every {@link #add} to a measuring builder: the builder that writes the same entries to L0. */
    SegmentBuilder streaming(long segmentId) {
        finish();
        SegmentBuilder b = new SegmentBuilder(pager, segmentId, 0, 0, meta.filterBitsPerKey);
        if (meta.filterBitsPerKey > 0) {
            b.filter = BlockedBloom.sized(distinctCount, meta.filterBitsPerKey);
        }
        b.streamed = new Stream(measuredPages);
        return b;
    }

    /** Gives a streaming builder's extent back when its segment will not be finished (M2.3). */
    void abandon() {
        pager.abandonExtent(streamed.start, streamed.pages);
    }

    /** An extent written front to back in chunks, page 0 last. */
    private final class Stream {
        final int pages;
        final long start;
        final long commit = pager.writeCommitId(); // one for the whole extent (F-128)
        private final byte[] chunk;
        private final List<byte[]> held = new ArrayList<>(); // the chunk's tree pages, for the cache
        private int chunkStart = 1;
        private int next = 1;

        Stream(int pages) {
            this.pages = pages;
            this.start = pager.allocate(pages);
            this.chunk = new byte[Math.min(pages, CHUNK_PAGES) * pager.pageSize()];
        }

        void page(int type, byte[] payload) {
            if (next == pages) {
                throw new IllegalStateException("a streamed segment outgrew its " + pages + " measured pages");
            }
            if (next - chunkStart == CHUNK_PAGES) {
                flush();
            }
            PageHeader h = new PageHeader();
            h.pageType = type;
            pager.buildExtentPageInto(start + next, h, payload, chunk, (next - chunkStart) * pager.pageSize(), commit);
            if (type != PageHeader.Type.SEGMENT_FILTER) {
                held.add(payload);
            }
            next++;
        }

        void flush() {
            int n = (next - chunkStart) * pager.pageSize();
            pager.writeAt(pager.offsetOf(start + chunkStart), n == chunk.length ? chunk : Arrays.copyOf(chunk, n));
            for (int i = 0; i < held.size(); i++) {
                pager.admitTreePage(start + chunkStart + i, held.get(i)); // tree pages precede the filter's
            }
            held.clear();
            chunkStart = next;
        }
    }

    /** One finished tree page; returns its index in the extent. */
    private long emit(byte[] payload) {
        if (streamed != null) {
            streamed.page(typeOf(payload), payload);
        } else if (!measuring) {
            treePages.add(payload);
        }
        return ++treePageCount;
    }

    private static int typeOf(byte[] payload) {
        return BtreePage.isLeafPayload(payload) ? PageHeader.Type.BTREE_LEAF : PageHeader.Type.BTREE_INTERNAL;
    }

    public long entryCount() {
        return entryCount;
    }

    /** Bytes of tree pages emitted so far — what a caller sizes an output segment by. */
    public long emittedBytes() {
        return (long) treePageCount * pager.pageSize();
    }

    /**
     * Appends one entry. The stream MUST be strictly increasing in internal
     * key; a segment whose keys do not increase fails
     * {@code 01-container.md} §9 step 2, so the check is here rather than in a
     * verifier that runs later, if at all.
     */
    public void add(BtreePage.Leaf cell) {
        byte[] ik = cell.key();
        if (lastKey != null && BtreePage.memcmp(lastKey, ik) >= 0) {
            throw new InvalidArgumentException("segment input is not strictly increasing: "
                    + org.dizitart.cryptand.util.Hex.format(lastKey) + " then "
                    + org.dizitart.cryptand.util.Hex.format(ik));
        }
        lastKey = ik;
        if (firstKey == null) {
            firstKey = ik;
        }

        long seq = Ikey.seqOf(ik);
        int op = Ikey.opOf(ik);
        minSeq = Math.min(minSeq, seq);
        maxSeq = Math.max(maxSeq, seq);
        entryCount++;
        if (op == BtreePage.Op.DELETE) { // as Rust and Dart; range deletes have their own flag
            tombstones++;
        }
        if (op == BtreePage.Op.RANGE_DELETE) {
            flags |= SegmentMeta.HAS_RANGE_DELETES;
        }
        if (cell.hasExpiry()) {
            flags |= SegmentMeta.HAS_TTL;
            minExpiry = minExpiry == 0 ? cell.expiryMs() : Math.min(minExpiry, cell.expiryMs());
        }
        switch (cell.kind()) {
            case BtreePage.Kind.INLINE: case BtreePage.Kind.OVERFLOW: valueBytes += cell.value().length; break;
            case BtreePage.Kind.VLOG: vlogBytes += VlogPointer.decode(cell.value()).len(); break;
            default: {
            }
                break;
        }
        // Almost every segment holds one tree, and consecutive entries of one
        // tree are adjacent because `tree_id` leads the internal key. Counting
        // through `Map.merge` boxed an `Integer` and a `Long` and ran a lambda
        // per entry to increment the same bucket 20 000 times in a row.
        int tid = Ikey.treeIdOf(ik);
        if (tid == lastTreeId) {
            lastTreeCount++;
        } else {
            flushTreeSpan();
            lastTreeId = tid;
            lastTreeCount = 1;
        }

        if (lastUserKey == null || !Ikey.sameUserKey(lastUserKey, ik)) {
            if (!measuring) {
                long hash = org.dizitart.cryptand.util.Cfh64.hash(ik, 0, ik.length - 9);
                if (streamed != null) {
                    if (filter != null) {
                        filter.addHash(hash);
                    }
                } else {
                    if (distinctCount % HASHES == 0) {
                        distinctHashes.add(new long[HASHES]);
                    }
                    distinctHashes.get(distinctCount / HASHES)[distinctCount % HASHES] = hash;
                }
            }
            distinctCount++;
            lastUserKey = ik;
        }

        // **Does it fit? — answered by arithmetic, not by encoding.**
        //
        // This used to append the cell and then call
        // `BtreePage.encodeLeaves(batch, ...)`, which re-encodes **every cell in
        // the page** to discover whether the newest one fits. Adding the k-th
        // cell encoded k cells, so filling a page of K cells cost K^2/2
        // cell-encodings against the K it needs — and then `emitLeaf` encoded
        // them once more. At a hundred-odd cells to a page that is a ~50x
        // multiplier, and it made `encodeLeaves` the single top frame in the
        // profile of *both* the compactor and the foreground.
        //
        // The packed size is computable directly:
        //
        //     HEADER + prefix_len + sum(leafCellBytes(cell, prefix_len))
        //
        // which is exactly `pack`'s `free_start + total`, because
        // `leafCellBytes` already counts each cell's two-byte pointer. The
        // prefix is the one moving part: keys arrive sorted, so it is the
        // common prefix of the batch's first key and its newest, and it only
        // ever shrinks. When it does, every earlier cell's suffix grows, and
        // the running total is recomputed in one pass — rare, and O(k) rather
        // than O(k) per add.
        int newPrefix = batchPrefixLen(cell.key());
        if (newPrefix != batchPrefix) {
            batchPrefix = newPrefix;
            batchBytes = 0;
            for (BtreePage.Leaf c : batch) {
                batchBytes += BtreePage.leafCellBytes(c, newPrefix);
            }
        }
        int cost = BtreePage.leafCellBytes(cell, newPrefix);
        if (BtreePage.HEADER + newPrefix + batchBytes + cost > payloadSize) {
            if (batch.isEmpty()) {
                throw new LimitException("a single segment entry of " + BtreePage.leafCellBytes(cell, 0)
                        + " bytes does not fit a " + pager.pageSize() + "-byte page");
            }
            emitLeaf();
            // A fresh page: the prefix is this cell's whole key.
            batchPrefix = batchPrefixLen(cell.key());
            batchBytes = 0;
            cost = BtreePage.leafCellBytes(cell, batchPrefix);
        }
        batch.add(cell);
        batchBytes += cost;
    }

    /**
     * The prefix length {@link BtreePage#commonPrefix} would return for the
     * batch once {@code newKey} joins it — the shared prefix of the batch's
     * first key and {@code newKey}, since the input is sorted, capped where
     * {@code prefix_len} stops fitting a u16.
     */
    private int batchPrefixLen(byte[] newKey) {
        if (batch.isEmpty()) {
            return Math.min(newKey.length, 0xFFFF);
        }
        byte[] first = batch.get(0).key();
        int max = Math.min(first.length, newKey.length);
        int i = java.util.Arrays.mismatch(first, 0, max, newKey, 0, max);
        return Math.min(i < 0 ? max : i, 0xFFFF);
    }

    private void emitLeaf() {
        byte[] payload = measuring ? null : BtreePage.encodeLeaves(batch, payloadSize, batch.size());
        if (payload == null && !measuring) {
            // The arithmetic above and `pack` disagreed, which they must not.
            // Failing loudly here beats writing a short page: a segment whose
            // last cell silently vanished passes every checksum.
            throw new IllegalStateException("leaf page overflowed after the fit test said it would not: "
                    + batch.size() + " cells, prefix " + batchPrefix + ", " + batchBytes + " body bytes");
        }
        long index = emit(payload);
        byte[] min = batch.get(0).key();
        byte[] max = batch.get(batch.size() - 1).key();
        // 04 §2.3 (CFF 2.0): the shortest separator against the previous
        // leaf's greatest key; the first leaf's is empty.
        leafSeparators.add(new BtreePage.Internal(shortestSeparator(prevLeafMax, min), index, batch.size()));
        leafMins.add(min);
        leafMaxes.add(max);
        prevLeafMax = max;
        batch.clear();
        batchPrefix = 0;
        batchBytes = 0;

    }

    /**
     * Finishes the segment, allocates its extent and writes it with one
     * sequential write. Returns the metadata, {@code startPage} and
     * {@code pages} filled in.
     */
    public SegmentMeta finish() {
        flushTreeSpan();
        if (!batch.isEmpty()) {
            emitLeaf();
        }
        if (entryCount == 0) {
            throw new InvalidArgumentException("an empty segment is not a segment; nothing to publish");
        }

        // Internal pages, from the separators, as the level below completes.
        List<BtreePage.Internal> level = leafSeparators;
        List<byte[]> mins = leafMins;
        List<byte[]> maxes = leafMaxes;
        while (level.size() > 1) {
            List<BtreePage.Internal> next = new ArrayList<>();
            List<byte[]> nextMins = new ArrayList<>();
            List<byte[]> nextMaxes = new ArrayList<>();
            List<BtreePage.Internal> group = new ArrayList<>();
            int groupFirst = 0;
            int idx = 0;
            // The fit test is arithmetic, not a trial encode. This asked
            // `encodeInternals(group, ...)` whether the group still fitted
            // after **every** cell added to it, and that call re-encodes every
            // cell in the group and allocates a whole `payload_size` page to
            // do it — so building one internal page of k separators cost
            // O(k^2) encoding and k page allocations. It is the same mistake
            // `add` already fixed for leaves, in the sibling loop, and it put
            // `encodeInternals`, `pack` and `ByteWriter.uvar` at the top of the
            // write profile.
            //
            // A page holds `HEADER + prefix_len + sum(internalCellBytes(c,
            // prefix_len))`, and `internalCellBytes` counts each cell's
            // two-byte pointer. Keys arrive sorted, so the prefix is the common
            // prefix of the group's first separator and its newest and only
            // ever shrinks; when it does, every earlier suffix grows by the
            // same amount and the total is recomputed in one pass.
            int prefix = 0;
            int bytes = 0;
            for (BtreePage.Internal c : level) {
                int newPrefix = groupPrefixLen(group, c.separator());
                if (newPrefix != prefix) {
                    prefix = newPrefix;
                    bytes = 0;
                    for (BtreePage.Internal g : group) {
                        bytes += BtreePage.internalCellBytes(g, newPrefix);
                    }
                }
                int cost = BtreePage.internalCellBytes(c, newPrefix);
                if (!group.isEmpty() && BtreePage.HEADER + newPrefix + bytes + cost > payloadSize) {
                    emitInternalPage(group, mins.get(groupFirst), maxes.get(idx - 1), next, nextMins, nextMaxes);
                    groupFirst = idx;
                    group = new ArrayList<>();
                    prefix = groupPrefixLen(group, c.separator());
                    bytes = 0;
                    cost = BtreePage.internalCellBytes(c, prefix);
                }
                group.add(c);
                bytes += cost;
                idx++;
            }
            if (!group.isEmpty()) {
                emitInternalPage(group, mins.get(groupFirst), maxes.get(idx - 1), next, nextMins, nextMaxes);
            }
            level = next;
            mins = nextMins;
            maxes = nextMaxes;
        }
        meta.rootPage = level.get(0).childPage();
        meta.entryCount = entryCount;
        meta.tombstoneCount = tombstones;
        meta.minSeq = minSeq == Long.MAX_VALUE ? 0 : minSeq;
        meta.maxSeq = maxSeq;
        meta.minExpiry = minExpiry;
        meta.valueBytes = valueBytes;
        meta.vlogBytes = vlogBytes;
        meta.treeSpan = new LinkedHashMap<>(treeSpan);
        if (treeSpan.size() == 1) {
            flags |= SegmentMeta.SINGLE_TREE;
        }
        meta.flags = flags;
        meta.minKey = firstKey;
        meta.maxKey = lastKey;

        // The filter, over distinct user keys only, so all versions of a key
        // share one entry.
        if (measuring) {
            int filterBytes = meta.filterBitsPerKey == 0 ? 0 : BlockedBloom.HEADER_BYTES
                    + BlockedBloom.blockCountFor(distinctCount, meta.filterBitsPerKey) * BlockedBloom.BLOCK_BYTES;
            measuredPages = 1 + treePageCount + (filterBytes + payloadSize - 1) / payloadSize;
            return meta;
        }
        List<byte[]> filterPages = new ArrayList<>();
        if (meta.filterBitsPerKey > 0) {
            BlockedBloom f = filter;
            if (f == null) {
                f = BlockedBloom.sized(distinctCount, meta.filterBitsPerKey);
                for (int i = 0; i < distinctCount; i++) {
                    f.addHash(distinctHashes.get(i / HASHES)[i % HASHES]);
                }
            }
            byte[] encoded = f.encode();
            meta.filterPage = 1 + treePageCount;
            for (int off = 0; off < encoded.length; off += payloadSize) {
                filterPages.add(Arrays.copyOfRange(encoded, off, Math.min(encoded.length, off + payloadSize)));
            }
        }

        shortenBoundsToFit();

        int pages = 1 + treePageCount + filterPages.size();
        if (streamed != null) {
            return finishStream(pages, filterPages);
        }
        long start = pager.allocate(pages);
        meta.startPage = start;
        meta.pages = pages;

        // F-164: written in chunks, not one extent-sized buffer. F-161 caps
        // outputs at segment_target_bytes (32 MiB Desktop), and a second copy of
        // every tree page ran the compactor out of a 128 MiB heap.
        int ps = pager.pageSize();
        byte[] chunk = new byte[Math.min(pages, CHUNK_PAGES) * ps];
        PageHeader head = new PageHeader();
        head.pageType = PageHeader.Type.SEGMENT_HEADER;
        head.flags = PageHeader.Flags.EXTENT_HEAD;
        head.extentPages = pages;
        long commit = pager.writeCommitId(); // one for the whole extent (F-128)
        byte[] headPage = pager.buildExtentPage(start, head, meta.encodeHeadPayload(), commit);
        meta.nonce = head.nonce; // F-128: what the manifest entry records
        System.arraycopy(headPage, 0, chunk, 0, headPage.length);

        try {
            int index = 1;
            int chunkStart = 0;
            for (int i = 0; i < treePages.size() + filterPages.size(); i++, index++) {
                if (index - chunkStart == CHUNK_PAGES) {
                    pager.writeAt(pager.offsetOf(start + chunkStart), chunk);
                    chunkStart = index;
                }
                PageHeader h = new PageHeader();
                byte[] payload;
                if (i < treePages.size()) {
                    payload = treePages.get(i);
                    h.pageType = typeOf(payload);
                } else {
                    payload = filterPages.get(i - treePages.size());
                    h.pageType = PageHeader.Type.SEGMENT_FILTER;
                }
                pager.buildExtentPageInto(start + index, h, payload, chunk, (index - chunkStart) * ps, commit);
            }
            pager.writeAt(pager.offsetOf(start + chunkStart),
                    Arrays.copyOf(chunk, (index - chunkStart) * ps));
        } catch (RuntimeException x) {
            // ENOSPC (M2.3): owned by nothing, the extent would leak.
            pager.abandonExtent(start, pages);
            throw x;
        }
        // The write invalidated every page it covered; put the tree pages back,
        // parsed, because the read path is about to ask for them. See
        // `Pager.admitTreePage`.
        for (int i = 0; i < treePages.size(); i++) {
            pager.admitTreePage(start + 1 + i, treePages.get(i));
        }
        return meta;
    }

    private SegmentMeta finishStream(int pages, List<byte[]> filterPages) {
        Stream s = streamed;
        if (pages != s.pages) {
            throw new IllegalStateException("a streamed segment has " + pages + " pages, " + s.pages + " measured");
        }
        for (byte[] p : filterPages) {
            s.page(PageHeader.Type.SEGMENT_FILTER, p);
        }
        s.flush();
        meta.startPage = s.start;
        meta.pages = pages;
        PageHeader head = new PageHeader();
        head.pageType = PageHeader.Type.SEGMENT_HEADER;
        head.flags = PageHeader.Flags.EXTENT_HEAD;
        head.extentPages = pages;
        byte[] page = pager.buildExtentPage(s.start, head, meta.encodeHeadPayload(), s.commit);
        meta.nonce = head.nonce; // F-128: what the manifest entry records
        pager.writeAt(pager.offsetOf(s.start), page);
        return meta;
    }

    private static final int CHUNK_PAGES = 128;

    /**
     * F-207, 04 §2.1: true when {@code ik} starts a tree this segment lacks and
     * its {@code tree_span[]} entry would leave the head page under 256 bytes
     * for the bounds: the writer MUST split here.
     */
    public boolean treeSpanFull(byte[] ik) {
        int tid = Ikey.treeIdOf(ik);
        if (tid == lastTreeId || treeSpan.containsKey(tid)) {
            return false;
        }
        int trees = treeSpan.size() + (lastTreeCount > 0 && !treeSpan.containsKey(lastTreeId) ? 1 : 0);
        // Fixed header fields, then the two bound lengths.
        int fixed = 8 + 8 + 1 + 1 + 2 + 4 + 9 * 8 + 1 + 7 + 8 + 8;
        return fixed + (trees + 1) * 12 + 256 > payloadSize;
    }

    private void flushTreeSpan() {
        if (lastTreeCount > 0) {
            treeSpan.merge(lastTreeId, lastTreeCount, Long::sum);
            lastTreeCount = 0;
        }
    }

    /** {@link #batchPrefixLen}, for a group of separators rather than the leaf batch. */
    private static int groupPrefixLen(List<BtreePage.Internal> group, byte[] newKey) {
        if (group.isEmpty()) {
            return Math.min(newKey.length, 0xFFFF);
        }
        byte[] first = group.get(0).separator();
        int max = Math.min(first.length, newKey.length);
        int i = java.util.Arrays.mismatch(first, 0, max, newKey, 0, max);
        return Math.min(i < 0 ? max : i, 0xFFFF);
    }

    /** Emits one internal page; its parent cell's separator is shortest against the previous page's max. */
    private void emitInternalPage(List<BtreePage.Internal> cells, byte[] min, byte[] max,
                                  List<BtreePage.Internal> next, List<byte[]> nextMins, List<byte[]> nextMaxes) {
        BtreePage.Internal page = emitInternal(cells);
        byte[] prev = nextMaxes.isEmpty() ? null : nextMaxes.get(nextMaxes.size() - 1);
        next.add(new BtreePage.Internal(shortestSeparator(prev, min), page.childPage(), page.childSubtreeEntries()));
        nextMins.add(min);
        nextMaxes.add(max);
    }

    private BtreePage.Internal emitInternal(List<BtreePage.Internal> cells) {
        byte[] payload = measuring ? null : BtreePage.encodeInternals(cells, payloadSize);
        if (payload == null && !measuring) {
            // As in `emitLeaf`: the arithmetic and `pack` must not disagree.
            throw new IllegalStateException("internal page overflowed after the fit test said it "
                    + "would not: " + cells.size() + " cells");
        }
        long index = emit(payload);
        long entries = 0;
        for (BtreePage.Internal c : cells) {
            entries += c.childSubtreeEntries();
        }
        return new BtreePage.Internal(cells.get(0).separator(), index, entries);
    }

    /**
     * §2.1: the whole header MUST fit in the head page. With 4 KiB pages and
     * the key limit at a quarter page, two exact 1 KiB keys plus
     * {@code tree_span[]} can overflow it, so a writer MUST shorten the bounds.
     * Shortening only ever widens the range a pruner considers, so it costs a
     * candidate, never a correct answer.
     */
    private void shortenBoundsToFit() {
        int limit = payloadSize;
        while (meta.encodeHeadPayload().length > limit) {
            int shorter = Math.max(0, Math.max(meta.minKey.length, meta.maxKey.length) - 1);
            if (shorter == 0 && meta.minKey.length <= 1 && meta.maxKey.length <= 1) {
                throw new LimitException("segment header does not fit a " + pager.pageSize()
                        + "-byte page even with empty key bounds; split the segment");
            }
            meta.minKey = truncateDown(meta.minKey, Math.min(meta.minKey.length, shorter));
            meta.maxKey = extendUp(meta.maxKey, Math.min(meta.maxKey.length, shorter));
        }
    }

    /** A prefix of {@code k}, which is always {@code <= k}. */
    static byte[] truncateDown(byte[] k, int len) {
        return Arrays.copyOf(k, Math.min(len, k.length));
    }

    /**
     * The shortest string {@code >= k} of at most {@code len} bytes: take the
     * prefix, then increment its last byte below {@code 0xFF} and drop what
     * follows. If every byte of the prefix is {@code 0xFF}, {@code k} itself is
     * kept — there is no shorter upper bound.
     */
    static byte[] extendUp(byte[] k, int len) {
        if (len >= k.length) {
            return k;
        }
        for (int i = len - 1; i >= 0; i--) {
            if ((k[i] & 0xFF) != 0xFF) {
                byte[] out = Arrays.copyOf(k, i + 1);
                out[i] = (byte) ((k[i] & 0xFF) + 1);
                return out;
            }
        }
        return k;
    }
}
