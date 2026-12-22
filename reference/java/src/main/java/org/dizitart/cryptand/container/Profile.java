package org.dizitart.cryptand.container;

import org.dizitart.cryptand.CorruptionException;
import org.dizitart.cryptand.crypto.Argon2id;

/**
 * A device profile — {@code spec/12-profiles.md} §1.
 *
 * <p>A profile is a named set of tuning constants. It is recorded in the
 * superblock, it changes only <em>how a writer behaves</em>, and it changes
 * <strong>nothing about how a file is read</strong>. A file written under
 * {@code MOBILE} and one written under {@code SERVER} are the same format,
 * mutually readable, and either converts to the other by ordinary compaction.
 *
 * <p>Every constant below is written to the superblock as its own field and is
 * <strong>never derived from the profile on read</strong>
 * ({@code spec/01-container.md} §2). A reader uses the stored values; the
 * profile byte is metadata for tooling and for a writer picking defaults. That
 * is what makes a phone-written and a server-written database the same format.
 *
 * <p>The defining choice is {@code vlogMin}, and <strong>every profile now sits
 * at its ceiling</strong> — a quarter page, so 1024 bytes at 4 KiB and 2048 at
 * 8 KiB. Documents stay inline and a point read costs <em>one</em> I/O rather
 * than two.
 *
 * <p>{@code DESKTOP} and {@code SERVER} used to separate at 256 bytes, which put
 * {@code design/performance-model.md} §1's own 639-byte document in the value
 * log: every write of one cost a {@code pwrite} of its own, every read of one
 * cost a second fetch, and a 64 MiB value-log segment was preallocated to hold
 * what fits in the tree. Measured on the CRUD matrix at 20 000 of them, moving
 * the cut-off above the document was worth <strong>2.5x on create and 2x on
 * read</strong>. Write amplification is what separation buys, and it is worth
 * buying for attachments; it is not worth two I/Os per document fetch.
 */
public enum Profile {

    /** 0 — the constants were set individually and match no named profile. */
    CUSTOM(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),

    MOBILE(1, 4096, 1, 64, 65536, 2, 4, 2, 1, 2 * 1024 * 1024, 4 * 1024 * 1024,
            12, 10, 150, 4, 128, 8, 4 * 1024 * 1024),

    TABLET(2, 4096, 2, 64, 131072, 4, 6, 3, 2, 8 * 1024 * 1024, 16 * 1024 * 1024,
            14, 10, 150, 4, 256, 8, 16 * 1024 * 1024),

    DESKTOP(3, 8192, 8, 64, 262144, 4, 4, 4, 2, 32 * 1024 * 1024, 64 * 1024 * 1024,
            16, 10, 150, 4, 256, 25, 64 * 1024 * 1024),

    SERVER(4, 16384, 32, 64, 262144, 8, 10, 6, 3, 128 * 1024 * 1024, 256 * 1024 * 1024,
            16, 10, 150, 4, 1024, 100, 512 * 1024 * 1024);

    private final int id;
    private final int pageSize;
    private final int memtableShards;
    private final int vlogMin;
    private final int blobThreshold;
    private final int l0Trigger;
    private final int fanout;
    private final int tierWidth;
    private final int overlapBound;
    private final int segmentTargetBytes;
    private final int vlogSegmentBytes;
    private final int filterBitsUpper;
    private final int filterBitsLast;
    private final int vlogSpaceTargetPct;
    private final int localityDebtPct;
    private final int readaheadWindow;
    private final int maxForegroundStallMs;
    /**
     * {@code 12-profiles.md} §1's "page cache budget" row — 4 / 16 / 64 /
     * 512 MiB.
     *
     * <p>It was missing here and unread in the other two implementations, which
     * made a normative row of the profile table a decoration. See
     * {@link org.dizitart.cryptand.container.Pager} for what now honours it.
     */
    private final int pageCacheBytes;

    Profile(int id, int pageSize, int memtableShards, int vlogMin, int blobThreshold,
            int l0Trigger, int fanout, int tierWidth, int overlapBound,
            int segmentTargetBytes, int vlogSegmentBytes, int filterBitsUpper,
            int filterBitsLast, int vlogSpaceTargetPct, int localityDebtPct,
            int readaheadWindow, int maxForegroundStallMs, int pageCacheBytes) {
        this.id = id;
        this.pageSize = pageSize;
        this.memtableShards = memtableShards;
        this.vlogMin = vlogMin;
        this.blobThreshold = blobThreshold;
        this.l0Trigger = l0Trigger;
        this.fanout = fanout;
        this.tierWidth = tierWidth;
        this.overlapBound = overlapBound;
        this.segmentTargetBytes = segmentTargetBytes;
        this.vlogSegmentBytes = vlogSegmentBytes;
        this.filterBitsUpper = filterBitsUpper;
        this.filterBitsLast = filterBitsLast;
        this.vlogSpaceTargetPct = vlogSpaceTargetPct;
        this.localityDebtPct = localityDebtPct;
        this.readaheadWindow = readaheadWindow;
        this.maxForegroundStallMs = maxForegroundStallMs;
        this.pageCacheBytes = pageCacheBytes;
    }

    public int id() {
        return id;
    }

    /** Fixed at creation and never changed; {@code page_size_log2} is 12..16. */
    public int pageSize() {
        return pageSize;
    }

    public int memtableShards() {
        return memtableShards;
    }

    /**
     * The inline / value-log cut-off. MUST be at most {@code pageSize / 4}: it
     * is the largest value a leaf cell can hold, so a higher threshold would
     * name values that cannot be stored inline.
     */
    public int vlogMin() {
        return vlogMin;
    }

    /** 12 §1 "memtable budget (total)"; CUSTOM takes MOBILE's. */
    public long memtableBudget() {
        switch (this) {
            case TABLET: return 8L << 20;
            case DESKTOP: return 32L << 20;
            case SERVER: return 256L << 20;
            default: return 2L << 20;
        }
    }

    /** 12 §1 {@code compaction_step_bytes}; CUSTOM takes MOBILE's. */
    public long compactionStepBytes() {
        switch (this) {
            case TABLET: return 1L << 20;
            case DESKTOP: return 8L << 20;
            case SERVER: return 32L << 20;
            default: return 256L << 10;
        }
    }

    public int blobThreshold() {
        return blobThreshold;
    }

    public int l0Trigger() {
        return l0Trigger;
    }

    public int fanout() {
        return fanout;
    }

    public int tierWidth() {
        return tierWidth;
    }

    public int overlapBound() {
        return overlapBound;
    }

    public int segmentTargetBytes() {
        return segmentTargetBytes;
    }

    public int vlogSegmentBytes() {
        return vlogSegmentBytes;
    }

    public int filterBitsUpper() {
        return filterBitsUpper;
    }

    public int filterBitsLast() {
        return filterBitsLast;
    }

    public int vlogSpaceTargetPct() {
        return vlogSpaceTargetPct;
    }

    public int localityDebtPct() {
        return localityDebtPct;
    }

    public int readaheadWindow() {
        return readaheadWindow;
    }

    /**
     * {@code spec/12-profiles.md} §4's foreground stall budget. 8 ms on a phone
     * because a UI thread that blocks for 16 ms drops a frame.
     */
    /** {@code 12-profiles.md} §1's page cache budget, in bytes. */
    public int pageCacheBytes() {
        return pageCacheBytes;
    }

    public int maxForegroundStallMs() {
        return maxForegroundStallMs;
    }

    /**
     * {@code page_codec} — {@code spec/12-profiles.md} §1's row, and
     * {@code 01-container.md} §7.
     *
     * <p><strong>0 in every profile, and measured rather than assumed.</strong>
     * A page is a fixed-size slot addressed by page id, so a compressed page
     * occupies the same slot and is written with the same
     * {@code page_size}-byte write: 20 000 documents at codec 0 and codec 1
     * produced identical bytes to device, identical page count and identical
     * file size. It cost CPU and leaked compressibility through the cleartext
     * {@code payload_len}.
     *
     * <p>The write path stays implemented and a writer may set this field
     * deliberately; the <strong>read</strong> path is not optional, because
     * another SDK or a future minor version may write a compressed page, and
     * refusing it turns a readable file into an unreadable one.
     */
    public int pageCodec() {
        return Superblock.Codec.NONE;
    }

    /**
     * Argon2id cost — {@code spec/14-security.md} §3.2, a per-device decision
     * and therefore a profile default. Stored per keyslot, so a file created on
     * a phone still opens on a phone after a desktop has written to it.
     *
     * <p>The memory cost is transient and much larger than the engine's entire
     * steady-state budget: 64 MiB against {@code MOBILE}'s 4 MiB page cache. It
     * is allocated, used and released before opening proceeds.
     */
    public int argon2TCost() {
        switch (this) {
            case MOBILE: case TABLET: return 3;
            case DESKTOP: case SERVER: return 4;
            case CUSTOM: return 3;
            default: throw new AssertionError(this);
        }
    }

    public int argon2MCostKib() {
        switch (this) {
            case MOBILE: return 65536;
            case TABLET: return 131072;
            case DESKTOP: case SERVER: return 262144;
            case CUSTOM: return 65536;
            default: throw new AssertionError(this);
        }
    }

    public int argon2Parallelism() {
        switch (this) {
            case MOBILE: return 1;
            case TABLET: return 2;
            case DESKTOP: case SERVER: return 4;
            case CUSTOM: return 1;
            default: throw new AssertionError(this);
        }
    }

    /** {@code value_codec} — spec 12 §1: LZ4 in every profile; the writer stores 0 when encrypted. */
    public int valueCodec() {
        return Superblock.Codec.LZ4;
    }

    /** {@code compaction_jobs} — spec 12 §1, 04 §5.4. */
    public int compactionJobs() {
        switch (this) {
            case MOBILE: case CUSTOM: return 1;
            case TABLET: return 2;
            case DESKTOP: return 4;
            case SERVER: return 8;
            default: throw new AssertionError(this);
        }
    }

    public static Profile byId(int id) {
        for (Profile p : values()) {
            if (p.id == id) {
                return p;
            }
        }
        throw new CorruptionException("unknown profile id " + id);
    }
}
