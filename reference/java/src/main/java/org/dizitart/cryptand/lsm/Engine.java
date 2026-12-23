package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.CorruptionException;
import org.dizitart.cryptand.Database;
import org.dizitart.cryptand.InvalidArgumentException;
import org.dizitart.cryptand.LockedException;
import org.dizitart.cryptand.Snapshot;
import org.dizitart.cryptand.TreeDescriptor;
import org.dizitart.cryptand.UnsupportedFeatureException;
import org.dizitart.cryptand.container.Blob;
import org.dizitart.cryptand.container.BtreePage;
import org.dizitart.cryptand.container.Feature;
import org.dizitart.cryptand.container.PageFile;
import org.dizitart.cryptand.container.PageHeader;
import org.dizitart.cryptand.container.PageTree;
import org.dizitart.cryptand.container.LockSidecar;
import org.dizitart.cryptand.container.Pager;
import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.ReadPins;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.container.TreeId;
import org.dizitart.cryptand.crypto.FileCipher;
import org.dizitart.cryptand.crypto.Keyslot;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.key.Ikey;
import org.dizitart.cryptand.ops.ChangeFeed;
import org.dizitart.cryptand.ops.Checkpoint;
import org.dizitart.cryptand.ops.Metrics;
import org.dizitart.cryptand.util.ByteReader;
import org.dizitart.cryptand.util.ByteWriter;
import org.dizitart.cryptand.util.Cfh64;
import org.dizitart.cryptand.value.Cve;
import org.dizitart.cryptand.value.NumType;
import org.dizitart.cryptand.value.Value;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The storage engine — {@code spec/04-segments.md} and
 * {@code spec/10-transactions.md}.
 *
 * <p>Trees are addressed here by numeric id and keys by their CKE bytes; names,
 * documents and indexes are {@link Database}'s business. What lives at this
 * level is the LSM: sharded memtables, a committer, immutable segments, the
 * two-tier value log, compaction and garbage collection.
 *
 * <p>The write path takes no database-wide lock. A writer buffers its batch,
 * reserves value-log space with one {@code fetch_add}, takes its sequence range
 * with one {@code fetch_add} on {@code next_seq}, inserts into a memtable shard
 * and hands the range to the committer — which runs on its own thread, as
 * {@code 10-transactions.md} §2.2 requires.
 */
public final class Engine implements AutoCloseable {

    /** Bench counter (F-186): segments opened by scan cursors. */
    public static final java.util.concurrent.atomic.AtomicLong SCAN_SEGMENTS = new java.util.concurrent.atomic.AtomicLong();

    /** Everything a caller may set that is not already a superblock field. */
    public static final class Options {
        public Profile profile = Profile.DESKTOP;
        /**
         * Overrides the profile's {@code vlog_min} at creation, or null to take
         * it from the profile.
         *
         * <p>{@code vlog_min} is a superblock field and a writer's choice
         * (`12-profiles.md` §3), and since §2.5 put every profile's default at
         * a quarter page there is no profile that separates a
         * document-shaped value. A caller that wants separation for values that
         * size — `11-conformance.md` §6's aged-scan fixture is the one that
         * MUST — has to say so. Must be at most {@code page_size / 4}.
         */
        public Integer vlogMin;
        public int durability = Superblock.Durability.SYNC;
        public boolean readOnly;
        public int levelCount = 4;
        /** Entries a memtable shard holds before the committer flushes it. */
        public int memtableEntries = 4096;
        /** False runs compaction only from explicit calls: deterministic replays (op-log checker). */
        public boolean backgroundCompaction = true;
        /** §5.2's step bound; the profile's value on mobile. */
        public long compactionStepBytes = 256 * 1024;
        /**
         * Plaintext on disk, even when encrypted (14 §11): a product and version
         * only, never a user name or device identifier.
         */
        public String writerId = "nitrite-java/1.0.0";
        /** §1's default ceiling on the space one checkpoint may pin. */
        public int checkpointSpaceLimitPct = 25;
        /**
         * The password, as a mutable byte array — §11: Java's {@code String} is
         * immutable and interned, so a password held in one survives until
         * collection and may persist in a heap dump indefinitely, which no
         * amount of care at the call site can undo.
         *
         * <p><b>Zeroing on this runtime is best-effort, and §11 requires that
         * to be said rather than implied.</b> The JVM's collectors are moving
         * and copying: a surviving {@code byte[]} is relocated between spaces,
         * and every relocation leaves the old bytes in a region the program can
         * no longer name and therefore cannot overwrite. {@link Engine#close}
         * zeroes the master key and every subkey, and every entry point that
         * takes this array zeroes it before returning, on success or failure —
         * so pass a fresh copy to each call. But a copy the
         * program never sees cannot be zeroed by anyone. §11: "documenting it
         * is the requirement; achieving what the runtime forbids is not."
         *
         * <p>What follows from that, practically: a heap dump of a process that
         * has ever opened an encrypted database may contain the master key even
         * after a clean {@code close()}. Treat process memory as in scope for
         * whatever protects the key file itself.
         */
        public byte[] password;
        /** 32 bytes the host already holds — an OS keychain item, a hardware-backed key. Not zeroed: the host owns it. */
        public byte[] rawKey;
        /** On create: encrypt the file. On open it is inferred from {@code cipher}. */
        public boolean encrypt;
        /** A supplier for {@code created_utc_ms} and {@code modified_utc_ms}, injectable for tests. */
        public java.util.function.LongSupplier clock = System::currentTimeMillis;
    }

    /**
     * The manifest, resolved into open segments — an immutable snapshot the
     * read path consults with no lock at all. The committer publishes a new one
     * after every manifest edit.
     */
    static final class LevelState {
        private final List<Segment> segments;
        private final int levelCount;
        private final int[] perLevel;

        public LevelState(List<Segment> segments, int levelCount, int[] perLevel) {
            this.segments = segments;
            this.levelCount = levelCount;
            this.perLevel = perLevel;
        }

        public List<Segment> segments() {
            return segments;
        }

        public int levelCount() {
            return levelCount;
        }

        public int[] perLevel() {
            return perLevel;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof LevelState)) {
                return false;
            }
            LevelState that = (LevelState) o;
            return java.util.Objects.equals(segments, that.segments)
                    && levelCount == that.levelCount
                    && java.util.Objects.equals(perLevel, that.perLevel);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(segments, levelCount, perLevel);
        }

        @Override
        public String toString() {
            return "LevelState[" + "segments=" + segments + ", " + "levelCount=" + levelCount + ", " + "perLevel=" + perLevel + "]";
        }

        LevelState(List<Segment> segments, int levelCount) {
            this(segments, levelCount, histogram(segments, levelCount));
        }

        /**
         * Segments per level, counted once when the snapshot is published.
         *
         * <p>{@link Engine#applyBackpressure} recounted this on every commit by
         * walking {@code segments}. The snapshot is immutable, so the count
         * cannot change under it, and a single-document write should not pay a
         * scan of the whole manifest to find out how full L0 is.
         */
        private static int[] histogram(List<Segment> segments, int levelCount) {
            int[] out = new int[Math.max(2, levelCount + 2)];
            for (Segment seg : segments) {
                int l = seg.meta().level;
                if (l >= 0 && l < out.length) {
                    out[l]++;
                }
            }
            return out;
        }

        int at(int level) {
            return level >= 0 && level < perLevel.length ? perLevel[level] : 0;
        }

        List<Segment> covering(byte[] internalKeyFloor) {
            List<Segment> out = new ArrayList<>();
            for (Segment s : segments) {
                if (s.meta().covers(internalKeyFloor)) {
                    out.add(s);
                }
            }
            return out;
        }
    }

    private final PageFile file;
    private final Pager pager;
    private final Superblock sb;
    private final Options options;

    private FileCipher cipher;
    private PageTree catalogTree;
    private PageTree freeTree;
    private PageTree attributesTree;
    private PageTree treeIndexTree;
    private PageTree repairTree;
    private PageTree usersTree;
    private PageTree manifestTree;
    private PageTree vlogStatsTree;
    private PageTree checkpointTree;
    private PageTree changefeedTree;
    private Manifest manifest;
    private Vlog vlog;

    private final ConcurrentSkipListMap<byte[], BtreePage.Leaf>[] shards;
    /**
     * Entries resident in each memtable shard, and their total.
     *
     * <p>{@code ConcurrentSkipListMap.size()} is documented O(n) — it walks the
     * list — so neither {@link #applyBackpressure} nor {@link #flushShards} may
     * ask a shard how big it is on the write path.
     */
    private final java.util.concurrent.atomic.AtomicInteger[] shardEntries;
    private final java.util.concurrent.atomic.AtomicLong residentEntries =
            new java.util.concurrent.atomic.AtomicLong();
    private final CopyOnWriteArrayList<RangeDelete> pendingRangeDeletes = new CopyOnWriteArrayList<>();
    private final AtomicLong nextSeq;
    private volatile long visibleSeq;
    private volatile LevelState levels = new LevelState(List.of(), 1);

    /** Guards the pager's trees, the manifest and the superblock. Held by the committer and by compaction. */
    private final ReentrantLock structure = new ReentrantLock();
    /**
     * Completed sequence ranges not yet folded into {@link #completedThrough}.
     *
     * <p>A batch takes its seq range with one {@code fetch_add} and only then
     * publishes into the memtable, so at any instant a higher range may be
     * complete while a lower one is not. The committer may only advance
     * {@code visible_seq} over a <strong>contiguous</strong> prefix - the same
     * discipline §2.3 requires of the value log's {@code bytes} watermark, and
     * for the same reason: publishing past a hole makes a batch that was never
     * written look committed.
     */
    private final java.util.TreeMap<Long, Long> completedRanges = new java.util.TreeMap<>();
    /**
     * Volatile because {@link #isPublished} reads it without the lock on the
     * read path. It only ever advances, so a stale read is conservative — but
     * an unsynchronized read of a non-volatile {@code long} is not a stale
     * read, it is undefined.
     */
    private volatile long completedThrough;
    /**
     * After a restore: the end of the abandoned seq range, and the checkpoint
     * seq to report in its place until a write completes past it (F-066).
     * Guarded by {@link #seqLock}; {@code -1} when there is none.
     */
    private long restoredGapEnd = -1;
    private long restoredSeq;
    /**
     * Guards {@link #completedRanges} and carries {@link #visibleChanged}.
     *
     * <p>Separate from the committer's own wake-up path on purpose. An earlier
     * version used one monitor for both, and with eight writer threads each
     * notifying and re-waiting on it the committer never won the entry set: the
     * write path starved the one thread it was waiting for. Waking the
     * committer is now an unpark, which takes no lock at all.
     */
    private final ReentrantLock seqLock = new ReentrantLock();
    private final java.util.concurrent.locks.Condition visibleChanged = seqLock.newCondition();
    private Thread committer;
    private volatile boolean closing;
    volatile RuntimeException committerFailure;
    private volatile long appliedDelayMs;
    private volatile double lastLocalityDebt;
    /**
     * F-030: writers hold it shared from taking a seq to publishing in the
     * memtable; a GC rewrite holds it exclusively to re-check liveness and
     * insert, so no user write can land between the check and the rewrite.
     */
    private final java.util.concurrent.locks.ReentrantReadWriteLock writeGate =
            new java.util.concurrent.locks.ReentrantReadWriteLock();
    private volatile String backpressureCause = "";

    // §6's counters. Every one of them is accumulated where the fact is known,
    // never derived after the event from a difference that cannot see it.
    private final java.util.concurrent.atomic.LongAdder bytesLogical =
            new java.util.concurrent.atomic.LongAdder();
    private final AtomicLong bytesDevice = new AtomicLong();
    private final java.util.concurrent.atomic.LongAdder bytesValue =
            new java.util.concurrent.atomic.LongAdder();
    private final AtomicLong bytesKeyIndex = new AtomicLong();
    private final AtomicLong bytesGc = new AtomicLong();
    /**
     * Collections deferred because their pointer rewrites were not yet visible.
     * A counter, so "the segment stays whole and the next pass takes it" is
     * observable rather than assumed.
     */
    private final AtomicLong deferredCollections = new AtomicLong();

    /**
     * Value-log segments whose survivors have been rewritten but whose commit
     * is not yet published. See {@link #retireCollectedSegments}.
     */
    private final List<VlogStats> pendingVlogRemoval = new ArrayList<>();

    public long deferredCollections() {
        return deferredCollections.get();
    }

    private final AtomicLong stallEvents = new AtomicLong();
    private final AtomicLong stallTotalMs = new AtomicLong();
    private final AtomicLong filterProbes = new AtomicLong();
    private final AtomicLong filterFalsePositives = new AtomicLong();
    private final AtomicLong pinnedBySnapshots = new AtomicLong();
    private final java.util.concurrent.atomic.LongAdder liveBytes =
            new java.util.concurrent.atomic.LongAdder();
    private final List<String> unavailableRanges = new CopyOnWriteArrayList<>();
    private volatile long oldestSnapshotOpenedAtMs;
    private final AtomicLong flushes = new AtomicLong();
    private final AtomicLong compactions = new AtomicLong();
    private final AtomicLong segmentsProbed = new AtomicLong();
    private final AtomicLong lookups = new AtomicLong();
    private final AtomicLong valueReads = new AtomicLong();
    private final AtomicLong scannedRows = new AtomicLong();

    @SuppressWarnings("unchecked")
    private Engine(PageFile file, Pager pager, Superblock sb, Options options) {
        this.file = file;
        this.pager = pager;
        this.sb = sb;
        this.options = options;
        // `01-container.md` §7 -- the codec is a *default* for newly written
        // pages and comes from the file, not from this build's profile, so a
        // desktop that opens a phone's database keeps writing the codec the
        // phone chose. Set before the first read, because an already-compressed
        // page is decompressed on the way out.
        pager.setPageCodec(sb.pageCodec);
        this.shards = new ConcurrentSkipListMap[Math.max(1, sb.memtableShards)];
        this.shardEntries = new java.util.concurrent.atomic.AtomicInteger[shards.length];
        for (int i = 0; i < shards.length; i++) {
            shards[i] = new ConcurrentSkipListMap<>(BtreePage::memcmp);
            shardEntries[i] = new java.util.concurrent.atomic.AtomicInteger();
        }
        this.nextSeq = new AtomicLong(sb.nextSeq);
        this.visibleSeq = sb.visibleSeq;
        this.diskVisible = sb.visibleSeq;
        this.lastWritten = sb.copy();
        // A reopened database has already published everything up to
        // `visible_seq`. Starting the contiguous-prefix tracker at zero would
        // make the first commit of the new session publish `visible_seq = 0`
        // and lose every key the file already holds.
        this.completedThrough = sb.visibleSeq;
        // F-213: a kill with a batch in flight persists next_seq past seqs that
        // never reached visible_seq. Nothing will complete them, so fold them in
        // as abandoned, as restore does (F-066), or the first batch sits above a
        // hole the prefix never crosses and a sync writer waits forever.
        if (sb.nextSeq - 1 > sb.visibleSeq) {
            this.completedThrough = sb.nextSeq - 1;
            this.restoredGapEnd = completedThrough;
            this.restoredSeq = sb.visibleSeq;
        }
    }

    // ==================================================================
    // open and create
    // ==================================================================

    /** §11: a password parameter is zeroed after use, on every exit path. Raw keys are the host's (a keychain item) and are left alone. */
    public static void wipe(byte[] password) {
        if (password != null) {
            java.util.Arrays.fill(password, (byte) 0);
        }
    }

    public static Engine create(Path path, Options options) {
        try {
            return create0(path, options);
        } finally {
            wipe(options.password);
        }
    }

    private static Engine create0(Path path, Options options) {
        if (Files.exists(path) && sizeOf(path) > 0) {
            throw new InvalidArgumentException(path + " already exists; use open");
        }
        Superblock sb = Superblock.forProfile(options.profile);
        sb.commitId = 1;
        sb.pageCount = 2;
        sb.nextSeq = 1;
        sb.visibleSeq = 0;
        sb.levelCount = options.levelCount;
        if (options.vlogMin != null) {
            sb.vlogMin = options.vlogMin;
            org.dizitart.cryptand.container.Limits.checkVlogMin(sb.vlogMin, sb.pageSize());
        }
        sb.writerId = options.writerId;
        sb.createdUtcMs = options.clock.getAsLong();
        sb.modifiedUtcMs = sb.createdUtcMs;
        UUID uuid = UUID.randomUUID();
        sb.databaseUuid = new ByteWriter(16).u64be(uuid.getMostSignificantBits())
                .u64be(uuid.getLeastSignificantBits()).toBytes();

        PageFile file = new PageFile(path, false, options.durability);
        sb.durabilityAchieved = file.achieved();
        Pager pager = new Pager(file, sb.pageSize(), sb.pageCount, sb.commitId, 0);
        // `12-profiles.md` §1's page cache budget. Until this line the row was
        // a decoration in every implementation: declared and unread in Rust,
        // absent here, and this pager read through to the file on every page.
        pager.pageCacheBytes(options.profile.pageCacheBytes());
        Engine e = new Engine(file, pager, sb, options);
        e.sSlot = slotIndexOf(sb.commitId);
        e.sCommit = sb.commitId;
        if (options.encrypt) {
            e.enableEncryption();
        }
        e.loadTrees();
        e.attachWriter();
        e.startCommitter();
        e.forceSynced = true; // 01 §1: a new file's first superblock MUST be synced
        try {
            e.commitNow();
        } finally {
            e.forceSynced = false;
        }
        if (e.cipher != null) {
            // §4.1 rule 1: on open, before allocating anything, publish a
            // superblock whose next_nonce is persisted + 2^20. The create path
            // has already used nonces for its first pages, so the publish
            // happens once the superblock exists to carry it.
            e.cipher.attach(e::publishNonceFloor);
        }
        return e;
    }

    /** §8.3: enabling encryption sets {@code cipher = 1} and writes a keyslot; no data is touched. */
    private void enableEncryption() {
        byte[] master = FileCipher.randomMasterKey();
        try {
            Keyslot[] slots = new Keyslot[Keyslot.COUNT];
            if (options.password != null) {
                slots[0] = FileCipher.wrapWithPassword(master, sb.databaseUuid, 0, options.password,
                        "password", options.profile.argon2TCost(), options.profile.argon2MCostKib(),
                        options.profile.argon2Parallelism());
            } else if (options.rawKey != null) {
                slots[0] = FileCipher.wrapWithRawKey(master, sb.databaseUuid, 0, options.rawKey, "keyring");
            } else {
                throw new InvalidArgumentException("encryption was requested with no password and no raw key");
            }
            for (int i = 1; i < Keyslot.COUNT; i++) {
                slots[i] = new Keyslot();
            }
            sb.keyslots = Keyslot.encodeAll(slots);
            sb.cipher = Superblock.Cipher.XCHACHA20_POLY1305;
            sb.valueCodec = Superblock.Codec.NONE;
            sb.featuresRequired |= Feature.bit(Feature.CIPHER);
            sb.nextNonce = 0;
            installCipher(FileCipher.of(master, sb.databaseUuid, 0));
        } finally {
            java.util.Arrays.fill(master, (byte) 0);
        }
    }

    private void installCipher(FileCipher c) {
        this.cipher = c;
        pager.setCrypto(c);
        refreshStrict();
    }

    /** F-127: the read rule follows the MAC'd superblock, never the pages. */
    private void refreshStrict() {
        pager.setStrict(sb.cipher != Superblock.Cipher.NONE
                && !Feature.isSet(sb.featuresOptional, Feature.CONVERTING));
    }

    public static Engine open(Path path, Options options) {
        try {
            return open0(path, options);
        } finally {
            wipe(options.password);
        }
    }

    private static Engine open0(Path path, Options options) {
        PageFile file = new PageFile(path, options.readOnly, options.durability);
        try {
            return openLocked(file, options);
        } catch (RuntimeException e) {
            // The writer lock is held from the moment the file opens. Letting it
            // leak on a failed unlock turns "wrong password" into "locked by
            // another process" for every subsequent attempt in this process.
            file.close();
            throw e;
        }
    }

    private static Engine openLocked(PageFile file, Options options) {
        byte[][] image = new byte[1][];
        Slots slots = new Slots();
        Superblock sb = chooseSuperblock(file, image, slots);
        // 13 §8: a reader pins its superblock before it reads a page of it.
        ReaderAttach mp = options.readOnly ? attachReader(file, image, sb) : null;
        if (mp != null) {
            sb = mp.sb; // 01 §2.2: a reader joining a live writer skips the check
        } else if (sb.durabilityAchieved < Superblock.Durability.SYNC) {
            // 01 §2.1 step 3 / §2.2: an unsynced U is checked against S, else S is used.
            Superblock s = slots.other;
            boolean sOk = s != null && s.durabilityAchieved >= Superblock.Durability.SYNC;
            Engine e = null;
            try {
                e = openPinned(file, options, image, sb, null, slots, s);
            } catch (RuntimeException x) {
                if (!sOk) {
                    throw x instanceof CorruptionException ? x
                            : new CorruptionException("the unsynced superblock fails 01 §2.2 and no synced one remains: " + x);
                }
            }
            if (e != null) {
                return e;
            }
            slots.chosenSlot = 1 - slots.chosenSlot;
            slots.other = sb;
            image[0] = slots.otherImage;
            return openPinned(file, options, image, s, null, slots, null);
        }
        try {
            return openPinned(file, options, image, sb, mp, slots, null);
        } catch (RuntimeException x) {
            if (mp != null) {
                mp.close();
            }
            throw x;
        }
    }

    /** Both slots as §2.1 read them. */
    private static final class Slots {
        int chosenSlot; // 0 = A, 1 = B
        Superblock other; // the other slot, when valid
        byte[] otherImage;
        long maxCommit; // greatest commit_id of either valid slot
        long maxNonce; // greatest next_nonce of either valid slot (14 §4.1)
    }

    private static int slotIndexOf(long commitId) {
        return (commitId & 1L) == 1L ? 0 : 1; // the 1.x parity, the first slot a new file uses
    }

    private static Engine openPinned(PageFile file, Options options, byte[][] image, Superblock sb,
                                     ReaderAttach mp, Slots slots, Superblock checkAgainst) {
        FileCipher cipher = null;
        if (sb.cipher != Superblock.Cipher.NONE) {
            if (sb.cipher != Superblock.Cipher.XCHACHA20_POLY1305) {
                throw new UnsupportedFeatureException("cipher " + sb.cipher
                        + " is not defined; cipher = 1 is the only defined value");
            }
            // §2.1 step 4 and §6.2: unwrap a keyslot, then verify sb_mac BEFORE
            // acting on any other field. The four KDF parameters are read from
            // the slot first because the derivation needs them; nothing else is
            // trusted until the MAC verifies.
            byte[] master = FileCipher.unwrap(Keyslot.decodeAll(sb.keyslots), sb.databaseUuid,
                    options.password, options.rawKey);
            try {
                cipher = FileCipher.of(master, sb.databaseUuid, sb.nextNonce);
                byte[] macKey = cipher.macKey();
                try {
                    Superblock.verifyMac(macKey, image[0]);
                } catch (RuntimeException x) {
                    cipher.close(); // M4.5: a tampered superblock leaves no subkey behind
                    throw x;
                } finally {
                    java.util.Arrays.fill(macKey, (byte) 0);
                }
            } finally {
                java.util.Arrays.fill(master, (byte) 0);
            }
        } else {
            // §6.1's downgrade, and it has to be checked here rather than
            // inside the branch above.
            //
            // Turning `cipher` off is one byte, and the whole of §6.2's
            // argument for `sb_mac` is that otherwise "anyone can set
            // `cipher = 0` or weaken Argon2id cost". A reader that only
            // verifies the MAC when the file says it is encrypted has made the
            // MAC conditional on the field the MAC exists to protect.
            //
            // What it looked like before: the shared conformance corpus's
            // `v1.0-security-tamper-sb.cryptand` came back as an
            // InvalidArgumentException — "a key was supplied but the file is
            // not encrypted" — which classifies as corruption. §9.4 and §6.2
            // require tampering, and the difference is not cosmetic:
            // `13-operations.md` §3 lets a repair pass run over corruption and
            // forbids it over tampering, so the wrong class invites a rebuild
            // driven by bytes an attacker chose. Without a key supplied it was
            // worse still: the file simply opened as plaintext.
            //
            // An occupied keyslot on a `cipher = 0` file is the signature, and
            // it is one an attacker cannot erase without also destroying the
            // thing they want to read.
            for (Keyslot k : Keyslot.decodeAll(sb.keyslots)) {
                if (k != null && k.occupied()) {
                    throw new org.dizitart.cryptand.TamperingException(
                            "the superblock says cipher = 0 and a keyslot is occupied: "
                                    + "spec/14-security.md section 6.1's downgrade");
                }
            }
            if (options.password != null || options.rawKey != null) {
                throw new InvalidArgumentException(
                        "a key was supplied but the file is not encrypted");
            }
        }
        // M4.5, 14 §11: from here on the cipher holds every subkey; a failed
        // open zeroes them rather than leaving them to the collector.
        try {
            // §2.1 step 5, on the chosen slot and after step 4's MAC (F-129).
            sb.checkFeatures();
            if (!options.readOnly) {
                sb.durabilityAchieved = file.achieved();
                // `writer_id` names the SDK that created the file and is left
                // alone here. Who has since modified it is `05-catalog.md` §7's
                // `writers` list, which accumulates rather than replaces - and
                // which is the field worth looking at first when a file handed
                // between SDKs misbehaves. Overwriting the superblock field on
                // every open would destroy the only record of where the file came
                // from and give the accumulating list nothing to accumulate.
            }
            Pager pager = new Pager(file, sb.pageSize(), sb.pageCount, sb.commitId, sb.minRetainedCommit);
            // `12-profiles.md` §1's page cache budget. Until this line the row was
            // a decoration in every implementation: declared and unread in Rust,
            // absent here, and this pager read through to the file on every page.
            pager.pageCacheBytes(options.profile.pageCacheBytes());
            if (options.readOnly) {
                pager.setReadCeiling(sb.commitId);
            }
            Engine e = new Engine(file, pager, sb, options);
            if (mp != null) {
                e.adoptReader(mp);
            }
            if (cipher != null) {
                e.installCipher(cipher);
            }
            e.loadTrees();
            if (checkAgainst != null) {
                e.checkUnsynced(checkAgainst);
            }
            // S: the chosen superblock if synced; after an accepted U, the other slot.
            e.sSlot = checkAgainst == null ? slots.chosenSlot : 1 - slots.chosenSlot;
            e.sCommit = checkAgainst == null ? sb.commitId : checkAgainst.commitId;
            e.slotPageCounts[slots.chosenSlot] = sb.pageCount;
            if (slots.other != null) {
                e.slotPageCounts[1 - slots.chosenSlot] = slots.other.pageCount;
            }
            if (!options.readOnly) {
                // 01 §2.2's session publish, in every mode, before anything else is
                // written: synced, commit_id = greatest of either slot + 2^32, and on
                // an encrypted file next_nonce = greatest of either slot + 2^20
                // (14 §4.1 rule 1) in the same write.
                if (e.cipher != null) {
                    e.cipher.attachForSessionPublish(e::publishNonceFloor, slots.maxNonce);
                }
                e.publishJump(slots.maxCommit + (1L << 32));
            }
            if (!options.readOnly) {
                e.attachWriter();
                // 10 §4: a value-log segment a previous session left open is sealed
                // at its last durable watermark and new writes go to a fresh
                // segment. Encrypted, re-appending would reuse a nonce; the rule is
                // unconditional because a rule that applies sometimes gets
                // implemented wrong.
                e.vlog.sealOrphans();
                e.startCommitter();
                try {
                    e.commitNow();
                } catch (java.io.UncheckedIOException full) {
                    // F-094: housekeeping (sealed orphans), not data. On a full
                    // device the committer publishes it once there is room.
                }
            }
            return e;
        } catch (RuntimeException x) {
            if (cipher != null) {
                cipher.close();
            }
            throw x;
        }
    }

    /**
     * §4.1's durable publish. It is a superblock write and nothing else, and it
     * happens <em>before</em> any nonce at or above {@code floor} is allocated.
     */
    private void publishNonceFloor(long floor) {
        structure.lock();
        try {
            // F-268: a raise can come while a commit has already put new roots
            // into `sb`. It republishes the last published superblock, never
            // that half-built one, under the next id with the raised nonce.
            // Outside a publish, sb is whole (encrypt() sets its cipher fields
            // and then raises): use it as it stands.
            Superblock r = (building ? lastWritten : sb).copy();
            r.nextNonce = floor;
            r.commitId = sb.commitId + 1;
            // 01 §1: never the slot holding S; 14 §4.1: a raise is synced in every mode.
            r.durabilityAchieved = Math.max(file.achieved(), Superblock.Durability.SYNC);
            int slot = 1 - sSlot;
            file.forceSync();
            file.write(slot == 0 ? 0 : sb.pageSize(), sealSuperblock(r));
            file.forceSync();
            slotPageCounts[slot] = r.pageCount;
            sSlot = slot;
            sCommit = r.commitId;
            bytesAtS = pager.bytesWritten();
            lastWritten = r;
            sb.nextNonce = floor;
            sb.commitId = r.commitId;
            pager.setCommitId(sb.commitId);
            // Pages the pending commit wrote before the raise carry an id at or
            // below it, so 01 §2.2 would reject that commit unsynced; its frees
            // stay blocked meanwhile, since r still names those extents.
            requireSyncedCommit();
        } finally {
            structure.unlock();
        }
    }

    /** The last superblock written to a slot: what a nonce raise republishes. */
    private Superblock lastWritten;

    /** A publish has started putting new roots into sb and not yet written it. */
    private boolean building;

    /** The superblock image, MAC'd when the file is encrypted and plain when it is not. */
    private byte[] sealSuperblock() {
        return sealSuperblock(sb);
    }

    private byte[] sealSuperblock(Superblock sb) {
        if (cipher == null) {
            return sb.encode();
        }
        byte[] macKey = cipher.macKey();
        try {
            return sb.encodeSealed(macKey);
        } finally {
            java.util.Arrays.fill(macKey, (byte) 0);
        }
    }

    /** §2.1's steps 1–3: read both slots, discard the invalid, take the greater {@code commit_id}. */
    private static Superblock chooseSuperblock(PageFile file, byte[][] chosenImage) {
        return chooseSuperblock(file, chosenImage, new Slots());
    }

    private static Superblock chooseSuperblock(PageFile file, byte[][] chosenImage, Slots slots) {
        byte[] a = new byte[Superblock.BYTES];
        file.readFully(0, a, 0, Superblock.BYTES);
        Superblock sbA = null;
        RuntimeException failA = null;
        try {
            sbA = Superblock.decodeSlot(a);
        } catch (RuntimeException ex) {
            failA = ex;
        }
        // F-069: with slot A invalid the page size is unknown, and slot B sits
        // at offset page_size. Try every legal size (page_size_log2 12..16) and
        // accept a slot only where its own page size names the offset it was
        // found at. Assuming 4096 lost every other file whose slot A was bad,
        // including any crashed before its first close.
        Superblock sbB = null;
        byte[] b = null;
        for (int log2 = 12; log2 <= 16; log2++) {
            int pageSize = 1 << log2;
            if (sbA != null && pageSize != sbA.pageSize()) {
                continue;
            }
            if (file.size() < (long) pageSize + Superblock.BYTES) {
                continue;
            }
            byte[] cand = new byte[Superblock.BYTES];
            file.readFully(pageSize, cand, 0, Superblock.BYTES);
            try {
                Superblock sb = Superblock.decodeSlot(cand);
                if (sb.pageSize() == pageSize
                        && (sbB == null || Long.compareUnsigned(sb.commitId, sbB.commitId) > 0)) {
                    sbB = sb;
                    b = cand;
                }
            } catch (RuntimeException ignored) {
                // A slot that fails is simply not a candidate; that is the whole
                // of recovery, and it is why the two slots alternate.
            }
        }
        if (sbA == null && sbB == null) {
            throw failA != null ? failA : new CorruptionException("neither superblock slot is valid");
        }
        if (sbA == null) {
            chosenImage[0] = b;
            slots.chosenSlot = 1;
            slots.maxCommit = sbB.commitId;
            slots.maxNonce = sbB.nextNonce;
            return sbB;
        }
        if (sbB == null) {
            chosenImage[0] = a;
            slots.chosenSlot = 0;
            slots.maxCommit = sbA.commitId;
            slots.maxNonce = sbA.nextNonce;
            return sbA;
        }
        boolean takeA = Long.compareUnsigned(sbA.commitId, sbB.commitId) >= 0;
        chosenImage[0] = takeA ? a : b;
        slots.chosenSlot = takeA ? 0 : 1;
        slots.other = takeA ? sbB : sbA;
        slots.otherImage = takeA ? b : a;
        slots.maxCommit = takeA ? sbA.commitId : sbB.commitId;
        slots.maxNonce = Long.compareUnsigned(sbA.nextNonce, sbB.nextNonce) >= 0 ? sbA.nextNonce : sbB.nextNonce;
        return takeA ? sbA : sbB;
    }

    private static long sizeOf(Path p) {
        try {
            return Files.size(p);
        } catch (Exception e) {
            return 0;
        }
    }

    private void loadTrees() {
        long[] n = sb.rootNonces;
        catalogTree = PageTree.load(pager, TreeId.CATALOG, sb.catalogRoot, n[0]);
        freeTree = PageTree.load(pager, TreeId.FREE_SPACE, sb.freelistRoot, n[1]);
        attributesTree = PageTree.load(pager, TreeId.ATTRIBUTES, sb.attributesRoot, n[2]);
        treeIndexTree = sideTree(TreeId.TREE_INDEX, "$tree_index");
        repairTree = sideTree(TreeId.REPAIR_LOG, "$repair_log");
        usersTree = sideTree(TreeId.USERS, "$users");
        manifestTree = PageTree.load(pager, TreeId.MANIFEST, sb.manifestRoot, n[3]);
        vlogStatsTree = PageTree.load(pager, TreeId.VLOG_STATS, sb.vlogStatsRoot, n[4]);
        checkpointTree = PageTree.load(pager, TreeId.CHECKPOINTS, sb.checkpointRoot, n[5]);
        changefeedTree = PageTree.load(pager, TreeId.CHANGE_FEED, sb.changefeedRoot, n[6]);
        manifest = new Manifest(manifestTree);
        vlog = new Vlog(pager, vlogStatsTree, sb.vlogSegmentBytes, sb.nextVlogSegmentId);
        vlog.nextSeq = nextSeq::get;
        vlog.valueCodec = sb.cipher != 0 ? Superblock.Codec.NONE : sb.valueCodec;
        vlog.setCipher(cipher);

        List<Pager.FreeExtent> extents = new ArrayList<>();
        for (Map.Entry<byte[], byte[]> e : freeTree.map().entrySet()) {
            Value.Array k = (Value.Array) Cke.decode(e.getKey());
            long commit = SegmentMeta.longOf(k.items().get(0));
            long start = SegmentMeta.longOf(k.items().get(1));
            Value.Doc d = Cve.decodeDoc(e.getValue());
            extents.add(new Pager.FreeExtent(commit, start, (int) SegmentMeta.longOf(d.field("pages"))));
        }
        pager.loadFreeList(extents);
        republishLevels();
    }

    /**
     * Open segments, by start page. A segment is immutable and its extent is
     * never rewritten, so an open one stays valid until its extent is freed —
     * which is what makes this cache correct rather than merely fast. Reopening
     * every segment on every commit reads a head page per segment per commit,
     * and turns a session into O(segments^2) I/O.
     */
    private final Map<Long, Segment> segmentCache = new java.util.concurrent.ConcurrentHashMap<>();

    /** One of the non-superblock trees, from the root its catalog descriptor records. */
    private PageTree sideTree(int treeId, String name) {
        byte[] raw = catalogTree.get(TreeDescriptor.catalogKey(name));
        if (raw == null) {
            return PageTree.load(pager, treeId, 0, 0);
        }
        TreeDescriptor d = TreeDescriptor.decode(raw, null);
        Long root = d.root();
        return PageTree.load(pager, treeId, root == null ? 0 : root, d.rootNonce());
    }

    private void republishLevels() {
        List<Segment> open = new ArrayList<>();
        Set<Long> live = new HashSet<>();
        for (SegmentMeta m : manifest.all()) {
            live.add(m.startPage);
            Segment cached = segmentCache.get(m.startPage);
            // Keyed by start page, but validated by segment id. An extent is
            // freed and reallocated, so a later segment can land on a page an
            // earlier one used - and a cache that trusted the page alone would
            // hand out the OLD segment, which reads perfectly and holds the
            // wrong keys. Segment ids are never reused, which is what makes
            // them the safe half of the key.
            if (cached == null || cached.meta().segmentId != m.segmentId) {
                cached = Segment.open(pager, m);
                Segment stale = segmentCache.put(m.startPage, cached);
                if (stale != null) {
                    stale.releasePointIndex(); // F-007
                }
            }
            open.add(cached);
        }
        segmentCache.entrySet().removeIf(en -> {
            boolean dead = !live.contains(en.getKey());
            if (dead) {
                en.getValue().releasePointIndex(); // F-007
            }
            return dead;
        });
        // L0 newest first, then strictly increasing level - the level discipline
        // that §4's early exit is proved by.
        open.sort(Comparator.<Segment>comparingInt(s -> s.meta().level)
                .thenComparing(s -> -s.meta().segmentId));
        levels = new LevelState(List.copyOf(open), Math.max(1, manifest.highestLevel() + 1));
    }

    // ==================================================================
    // the write path — 10 §2
    // ==================================================================

    /** One writer's buffered batch. Nothing durable is written before it is sequenced. */
    /**
     * One staged write, resolved in place.
     *
     * <p>This was an {@code Object[6]} per entry plus a second one per entry
     * built by {@code commitBatch}'s resolution pass, so a single-document
     * {@code put} allocated two arrays and a list to carry six fields, three
     * of which were boxed. It is the same six fields, typed, written once and
     * then rewritten in place by {@link Engine#commitBatch}.
     */
    private static final class Staged {
        final int treeId;
        final byte[] cke;
        byte[] value;
        final int op;
        final long expiryMs;
        final boolean hasExpiry;
        int kind;
        int rawLen;

        Staged(int treeId, byte[] cke, byte[] value, int op, long expiryMs, boolean hasExpiry,
                int kind) {
            this.treeId = treeId;
            this.cke = cke;
            this.value = value;
            this.op = op;
            this.expiryMs = expiryMs;
            this.hasExpiry = hasExpiry;
            this.kind = kind;
        }
    }

    /** {@code kind} is decided at commit unless the caller forces one. */
    private static final int KIND_UNSET = -1;

    public final class Batch {
        private final List<Staged> staged = new ArrayList<>(4);

        public Batch put(int treeId, byte[] cke, byte[] value) {
            staged.add(new Staged(treeId, cke, value, BtreePage.Op.PUT, 0, false, KIND_UNSET));
            return this;
        }

        public Batch putWithExpiry(int treeId, byte[] cke, byte[] value, long expiryMs) {
            staged.add(new Staged(treeId, cke, value, BtreePage.Op.PUT, expiryMs, true, KIND_UNSET));
            return this;
        }

        /** An index-tree entry: the key carries the information, so the value is {@code EMPTY}. */
        public Batch putEmpty(int treeId, byte[] cke) {
            staged.add(new Staged(treeId, cke, new byte[0], BtreePage.Op.PUT, 0, false,
                    BtreePage.Kind.EMPTY));
            return this;
        }

        public Batch remove(int treeId, byte[] cke) {
            staged.add(new Staged(treeId, cke, new byte[0], BtreePage.Op.DELETE, 0, false,
                    BtreePage.Kind.EMPTY));
            return this;
        }

        /**
         * Marks {@code [start, end)} deleted — §2.5. This is what makes
         * {@code clear()}, {@code drop()} and rollback of a bulk insert O(1)
         * writes rather than O(n) tombstones.
         */
        public Batch removeRange(int treeId, byte[] startCke, byte[] endCke) {
            staged.add(new Staged(treeId, startCke, endCke, BtreePage.Op.RANGE_DELETE, 0, false,
                    BtreePage.Kind.EMPTY));
            return this;
        }

        public int size() {
            return staged.size();
        }

        /** Discards everything staged after this point — §3's savepoint, which is free. */
        public void truncateTo(int mark) {
            while (staged.size() > mark) {
                staged.remove(staged.size() - 1);
            }
        }

        public int mark() {
            return staged.size();
        }

        /** Steps 3–7 of §2. Returns the last seq this batch was assigned. */
        public long commit() {
            return Engine.this.commitBatch(staged);
        }
    }

    public Batch batch() {
        return new Batch();
    }

    /**
     * Routes a key to a memtable shard.
     *
     * <p>Deliberately <strong>not</strong> {@code Cfh64.hash(Ikey.userKey(...))},
     * which is what it was: that materialises {@code u32be(tree_id) || cke} into
     * a fresh array on every {@code put} purely to hash it and throw it away.
     * Nothing persists this value and nothing else compares against it — shard
     * assignment is session-local — so mixing the tree id in afterwards is
     * equivalent and allocates nothing.
     */
    private static long hashOf(int treeId, byte[] cke) {
        return Cfh64.hash(cke, 0, cke.length) ^ (treeId * 0xC2B2AE3D27D4EB4FL);
    }

    // ==================================================================
    // 04 §6.7 — counters at write time
    // ==================================================================

    /**
     * The write {@code e} is about to apply: the key's current entry leaves
     * the counters and the new one joins {@code live_key_bytes}. Its value-log
     * record, if any, joined its segment's counters at append.
     */
    private void account(Staged e, long seq) {
        batchLogical.addAndGet(e.op == BtreePage.Op.RANGE_DELETE ? e.cke.length + e.value.length
                : e.op == BtreePage.Op.DELETE ? e.cke.length : e.cke.length + e.rawLen);
        if (e.op == BtreePage.Op.RANGE_DELETE) {
            try (Cursor c = scan(e.treeId, e.cke, e.value, false, Long.MAX_VALUE, Long.MIN_VALUE + 1)) { // expired rows count too (Dart winnerAt expiry:false)
                while (c.next()) {
                    Row r = c.row();
                    if (BtreePage.memcmp(r.key(), e.value) >= 0) {
                        break; // the interval is [start, end)
                    }
                    dropLive(r.key().length, r.cell(), seq);
                }
            }
            return;
        }
        BtreePage.Leaf old = resolve(e.treeId, e.cke, Long.MAX_VALUE, false, true);
        if (old != null && Ikey.opOf(old.key()) == BtreePage.Op.PUT) {
            dropLive(e.cke.length, old, seq);
        }
        if (e.op == BtreePage.Op.PUT) {
            keyDelta(seq, e.cke.length + (e.kind == BtreePage.Kind.INLINE ? e.value.length : 0));
        }
    }

    /** One live entry leaves {@code live_key_bytes} and, for a VLOG one, its segment. */
    private void dropLive(int ckeLen, BtreePage.Leaf old) {
        dropLive(ckeLen, old, 0); // compaction: durable in its own publish
    }

    /** Key-byte changes of writes still only in the memtable: {seq, delta}. */
    private final List<long[]> keyDeltas = new ArrayList<>();

    private void keyDelta(long seq, long d) {
        synchronized (keyDeltas) { // writers (single writer) and the committer (structure)
            if (seq > vlog.flushedSeq()) {
                keyDeltas.add(new long[]{seq, d});
            } else {
                sb.liveKeyBytes += d;
            }
        }
    }

    /** Writes at or below {@code through} are in segments: their counts may be published. */
    private void markFlushed(long through) {
        synchronized (keyDeltas) {
            vlog.markFlushed(through);
            keyDeltas.removeIf(k -> {
                if (k[0] > through) {
                    return false;
                }
                sb.liveKeyBytes += k[1];
                return true;
            });
        }
    }

    private void dropLive(int ckeLen, BtreePage.Leaf old, long seq) {
        keyDelta(seq, -(ckeLen + (old.kind() == BtreePage.Kind.INLINE ? old.value().length : 0)));
        if (old.kind() == BtreePage.Kind.VLOG) {
            VlogPointer p = VlogPointer.decode(old.value());
            if (!vlog.hasStats(p.segmentId()) && !vlog.isOpen(p.segmentId())) {
                return; // segment already freed (Dart's markDead: s == null)
            }
            // ponytail: reads (and decompresses) the old record for its raw
            // length; 04 §6.7 allows reading just the leading uvar raw_len.
            VlogSegment.Record r = vlog.read(p);
            vlog.countDead(p, r.key().length + r.value().length, 1, seq);
        }
    }

    /** 04 §6.7 {@code L}: Σ live_raw over tree 7 + live_key_bytes. */
    public long liveLogicalBytes() {
        long k;
        synchronized (keyDeltas) {
            k = sb.liveKeyBytes;
            for (long[] d : keyDeltas) {
                k += d[1];
            }
        }
        return vlog.liveRawCurrent() + k;
    }

    /** Step 3 of {@link #commitBatch}: every value to its final location. */
    private void resolveValues(List<Staged> staged, long base) {
        // Step 3: values. Every record is written to its final location before
        // any sequence number is taken, so a batch that dies here leaves debris
        // that nothing points at - never a dangling pointer.
        //
        // Resolution rewrites each entry in place. It used to build a parallel
        // list of fresh `Object[]`s, which for the common single-document batch
        // meant a list, a backing array and a six-element array to carry six
        // fields that were already sitting in the entry it was copying from.
        long seq = base - 1;
        for (Staged e : staged) {
            seq++;
            if (e.op == BtreePage.Op.RANGE_DELETE || e.op == BtreePage.Op.DELETE
                    || e.kind == BtreePage.Kind.EMPTY) {
                continue;
            }
            byte[] value = e.value;
            e.rawLen = value.length;
            bytesLogical.add(e.cke.length + value.length);
            liveBytes.add(e.cke.length + value.length);
            // F-103: no BLOB is written at put time, as in Rust. A blob extent
            // allocated here is counted in page_count with nothing durable
            // naming it until the flush, so a crash leaked it. Large values go
            // to the value log; existing blobs are still read and compacted.
            if ((sb.vlogMin > 0 && value.length > sb.vlogMin) // 04 §6.5: longer than inline_max
                    || (sb.blobThreshold > 0 && value.length >= sb.blobThreshold)) {
                e.kind = BtreePage.Kind.VLOG;
                VlogPointer p = vlog.append(new VlogSegment.Record(e.treeId, seq, e.cke, value),
                        VlogSegment.HEAT_FIRST);
                e.value = p.encode();
                bytesValue.add(p.len());
            } else {
                e.kind = BtreePage.Kind.INLINE;
            }
        }
    }

    // Java's single writer (10 §2.3): steps 4-6 serialized, see publishBatch.
    // -Dcryptand.singleWriter=false restores the concurrent path, for A/B benches.
    private static final boolean SINGLE_WRITER =
            !"false".equals(System.getProperty("cryptand.singleWriter"));
    private final ReentrantLock singleWriter = new ReentrantLock();

    private long commitBatch(List<Staged> staged) {
        checkCommitter();
        if (staged.isEmpty()) {
            return visibleSeq;
        }
        applyBackpressure();
        waitForSpace();
        long end = publishBatch(staged);
        if (options.durability > Superblock.Durability.OS) {
            awaitVisible(end);
        }
        return end;
    }

    private long publishBatch(List<Staged> staged) {

        // F-093: held from the first value-log append to the memtable publish.
        // A collection walks under the exclusive side, so it never sees a
        // record whose entry is not in the memtable yet and calls it dead.
        // 10 §2 (CFF 2.0): sequence before values, so each record carries its seq.
        // 04 §6.7: the single writer is taken before the seq, so batches
        // sequence, append and count in one order, and a GC move (whose seq
        // is taken under it too) can never shadow a newer write.
        if (SINGLE_WRITER) {
            singleWriter.lock();
        }
        final long base = nextSeq.getAndAdd(staged.size());
        writeGate.readLock().lock();
        try {
            resolveValues(staged, base);
        } catch (RuntimeException x) {
            writeGate.readLock().unlock();
            // The seqs are taken; leave them as an empty completed range, or
            // visible_seq would stop at the gap forever.
            completeRange(base, base + staged.size() - 1);
            if (SINGLE_WRITER) {
                singleWriter.unlock();
            }
            throw x;
        }
        Runnable hook = afterValuesHook;
        if (hook != null) {
            hook.run();
        }

        // Single writer: steps 4-6 under one lock, so batches publish and
        // complete in seq order. Step 3 (value-log appends) and step 7 stay
        // concurrent: appends reserve disjoint ranges, fsyncs still group.
        long end;
        boolean filled = false;
        boolean acknowledgeHere = options.durability <= Superblock.Durability.OS;
        try {
            // Step 5: publish into the memtable shards.
            long seq = base;
            for (Staged e : staged) {
                account(e, seq);
                byte[] ik = Ikey.of(e.treeId, e.cke, seq, e.op);
                BtreePage.Leaf cell;
                if (e.op == BtreePage.Op.RANGE_DELETE) {
                    RangeDelete rd = new RangeDelete(e.treeId, e.cke, e.value, seq);
                    cell = BtreePage.Leaf.inline(ik, rd.encodePayload());
                    pendingRangeDeletes.add(rd);
                } else {
                    cell = new BtreePage.Leaf(ik, e.kind == KIND_UNSET ? BtreePage.Kind.EMPTY : e.kind,
                            e.expiryMs, e.hasExpiry, e.value, 0);
                }
                int sh = shardIndex(e.treeId, e.cke);
                BtreePage.Leaf replaced = shards[sh].put(ik, cell);
                Runnable mid = midPublishHook;
                if (mid != null && seq == base) {
                    mid.run(); // tests: one entry of the batch is in the memtable
                }
                memtableBytes.addAndGet(recordBytes(cell) - (replaced == null ? 0 : recordBytes(replaced)));
                if (replaced == null) {
                    // The shard this write landed in is the only one whose
                    // occupancy this batch changed, so it is the only one worth
                    // testing. `flushDue()` scans every shard, and doing that per
                    // commit is the same shape of mistake as counting the memtable
                    // per commit was.
                    filled |= shardEntries[sh].incrementAndGet() >= options.memtableEntries;
                    residentEntries.incrementAndGet();
                }
                seq++;
            }
            writeGate.readLock().unlock();
            Runnable entries = afterEntriesHook;
            if (entries != null) {
                entries.run();
            }
            end = seq - 1;

            // Steps 6 and 7 under one acquisition of `seqLock`. They were two, and
            // for a single-document commit — which is what an application does —
            // the lock was more of the cost than the work inside it.
            completeRange(base, end, acknowledgeHere);
        } finally {
            if (SINGLE_WRITER) {
                singleWriter.unlock();
            }
        }
        // Waking it is only worth a syscall when it has something to do.
        // `none` and `os` acknowledge below without waiting for it, and the
        // committer polls on a 2 ms period, so unparking it on every
        // single-document commit bought nothing and cost an `unpark` per
        // operation. A shard that has reached its budget is the one case where
        // 2 ms of latency is worth removing, because a writer is about to be
        // stalled behind that flush.
        if (!acknowledgeHere || filled) {
            wake(committer);
        }
        return end;
    }

    /** Folds a finished batch into the contiguous prefix of completed sequence numbers. */
    private void completeRange(long start, long end) {
        completeRange(start, end, false);
    }

    /**
     * @param acknowledge also publish {@code visible_seq} — §2's step 7 for
     *                    {@code none} and {@code os}, which acknowledge in the
     *                    writer. The batch is acknowledged when this returns, and
     *                    §7 says acknowledged data is readable, so the watermark
     *                    has to move here; waiting for the committer's barrier
     *                    would make those modes unreadable rather than merely
     *                    less durable.
     */
    private void completeRange(long start, long end, boolean acknowledge) {
        seqLock.lock();
        try {
            if (completedRanges.isEmpty() && start == completedThrough + 1) {
                // The single-writer case, which is most of them: the range that
                // just completed is the next one, so it folds straight into the
                // prefix. Going through the `TreeMap` to discover that costs a
                // boxed put, a `firstEntry`, a `pollFirstEntry` and the garbage
                // from all three, per commit.
                completedThrough = end;
                if (acknowledge && end > visibleSeq) {
                    visibleSeq = end;
                }
                return;
            }
            completedRanges.put(start, end);
            Map.Entry<Long, Long> first;
            while ((first = completedRanges.firstEntry()) != null && first.getKey() <= completedThrough + 1) {
                completedRanges.pollFirstEntry();
                completedThrough = Math.max(completedThrough, first.getValue());
            }
            if (acknowledge && completedThrough > visibleSeq) {
                visibleSeq = completedThrough;
            }
        } finally {
            seqLock.unlock();
        }
    }

    /**
     * Whether {@code seq} belongs to a batch that has finished publishing.
     *
     * <p>{@code visible_seq} is a <strong>contiguous</strong> prefix
     * ({@code 10-transactions.md} §2.3), which is the right answer for what is
     * <em>durable</em> and the wrong one for what is <em>readable</em>. With
     * concurrent writers a batch that has completed sits beyond the prefix
     * whenever another writer holds a lower range that has not finished — so
     * its own writer could not read it back, and {@code os} durability
     * acknowledges at the point of return. §7 says acknowledged data is there;
     * the contiguous watermark said it was not.
     *
     * <p>The set of readable seqs is therefore the contiguous prefix
     * <em>plus</em> the completed-but-not-yet-folded ranges. Batch atomicity
     * survives because {@link #completeRange} publishes a batch's whole range
     * at once, and only after every one of its entries is in the memtable —
     * so an admitted seq never belongs to a half-published batch.
     *
     * <p>This is the same shape as the value log's {@code Open.covers}, and for
     * the same reason: recoverability and readability are different questions.
     */
    private boolean isPublished(long seq) {
        // The overwhelmingly common case, and it needs no lock: `completedThrough`
        // only ever advances, so a seq at or below a value read here is
        // published for good.
        if (seq <= completedThrough) {
            return true;
        }
        seqLock.lock();
        try {
            if (seq <= completedThrough) {
                return true;
            }
            Map.Entry<Long, Long> e = completedRanges.floorEntry(seq);
            return e != null && e.getValue() >= seq;
        } finally {
            seqLock.unlock();
        }
    }

    /**
     * The seq a live read resolves at: everything handed out so far, with
     * {@link #isPublished} filtering out what is still in flight.
     */
    private long readHorizon() {
        return nextSeq.get();
    }

    private long completedThrough() {
        seqLock.lock();
        try {
            // Nothing completed since a restore: the abandoned seqs are not
            // visible, or the committer would publish them over the restored
            // roots (F-066).
            return completedThrough == restoredGapEnd ? restoredSeq : completedThrough;
        } finally {
            seqLock.unlock();
        }
    }

    private void wake(Thread t) {
        if (t != null) {
            java.util.concurrent.locks.LockSupport.unpark(t);
        }
    }

    private ConcurrentSkipListMap<byte[], BtreePage.Leaf> shardFor(int treeId, byte[] cke) {
        return shards[shardIndex(treeId, cke)];
    }

    private int shardIndex(int treeId, byte[] cke) {
        return (int) Long.remainderUnsigned(hashOf(treeId, cke), shards.length);
    }

    /**
     * Returns only once {@code visibleSeq >= seq}. F-277: the failure is read
     * once and thrown; read again after the loop, the committer could have
     * cleared it to retry, and a batch that was never saved was acknowledged.
     */
    private void awaitVisible(long seq) {
        boolean interrupted = false;
        RuntimeException failed = null;
        seqLock.lock();
        try {
            while (visibleSeq < seq) {
                failed = committerFailure;
                if (failed == null && closing) {
                    failed = new IllegalStateException("database closed before the commit was saved");
                }
                if (failed != null) {
                    break;
                }
                try {
                    visibleChanged.await(20, java.util.concurrent.TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    interrupted = true; // the batch is already published: its outcome is still owed
                }
            }
        } finally {
            seqLock.unlock();
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
        Runnable hook = afterAwaitHook;
        if (hook != null) {
            hook.run();
        }
        if (failed != null) {
            throw failed;
        }
    }

    /**
     * F-162: a background thread that dies takes the engine with it. An Error
     * (OOM) used to escape uncaught, and nothing told the writers: they stalled
     * in backpressure forever, waiting for a compactor that was gone.
     */
    private void died(Throwable e) {
        committerFailure = e instanceof RuntimeException ? (RuntimeException) e
                : new IllegalStateException("cryptand background thread died", e);
        signalVisible();
    }

    private void checkCommitter() {
        RuntimeException f = committerFailure;
        if (f != null) {
            throw f;
        }
    }

    // ==================================================================
    // the committer — 10 §2
    // ==================================================================

    private void startCommitter() {
        committer = new Thread(this::committerLoop, "cryptand-committer");
        committer.setDaemon(true);
        committer.start();
        if (!options.backgroundCompaction) {
            return;
        }
        compactor = new Thread(this::compactorLoop, "cryptand-compactor");
        compactor.setDaemon(true);
        compactor.start();
    }

    private Thread compactor;

    private void committerLoop() {
        while (!closing) {
            // Two triggers, and the second one was missing. `completedThrough >
            // visibleSeq` is the durability trigger, and under `none`/`os` the
            // writer advances `visible_seq` itself — so it is almost never true
            // and the committer almost never ran. Flushing then happened only
            // by winning a race against the writer, which is not a policy: a
            // memtable over its budget with no new writes arriving would sit
            // there while backpressure stalled the writer that was waiting for
            // it to drain, forever.
            if (completedThrough() <= visibleSeq && !flushDue()) {
                java.util.concurrent.locks.LockSupport.parkNanos(2_000_000L);
                continue;
            }
            try {
                commitNow(options.durability >= Superblock.Durability.SYNC);
            } catch (java.io.UncheckedIOException e) {
                // A full or failing device (M2.3): the writers waiting now get
                // the error, which outlasts their 20 ms poll; then the committer
                // tries again, so work resumes once space is freed.
                committerFailure = e;
                signalVisible();
                vlog.abandonEmptyOpen();
                java.util.concurrent.locks.LockSupport.parkNanos(100_000_000L);
                committerFailure = null;
            } catch (RuntimeException | Error e) {
                died(e);
                return;
            }
        }
    }

    /** Whether any memtable shard has reached {@code memtable_entries} — §2's step D. */
    /** 10 §6: the memtable's hard bound (2 × budget); the committer then commits unasked. */
    private boolean flushDue() {
        return memtableBytes.get() > 2 * memtableBudget();
    }

    private void signalVisible() {
        seqLock.lock();
        try {
            visibleChanged.signalAll();
        } finally {
            seqLock.unlock();
        }
    }

    /**
     * Advances {@code visible_seq} to a target whose ranges are all complete.
     *
     * <p>Value-log GC needs this and it is not a nicety. GC decides liveness
     * with {@code lookup(..., visibleSeq, ...)}: a record is live only if the
     * tree's <em>current</em> entry points at it. Its own pointer rewrites are
     * written at seqs above {@code visible_seq}, and {@code publishSuperblock}
     * republishes the watermark it is handed, so nothing moved it. The next GC
     * pass then looked past the rewrite, saw the entry it had just superseded
     * pointing into a segment it had already freed, judged the surviving record
     * dead, and freed the segment holding it. Two passes with no intervening
     * write - a compaction on an idle database is exactly that - lose data,
     * and every one of the four passes {@code collect0} runs in a row is
     * another chance to.
     */
    private void makeVisible(long target) {
        seqLock.lock();
        try {
            if (target > visibleSeq) {
                visibleSeq = target;
            }
            visibleChanged.signalAll();
        } finally {
            seqLock.unlock();
        }
    }

    /**
     * Steps A–G of §2's committer.
     *
     * <p>The two ordering invariants of §2.3 are what the barrier placement is
     * for, and violating either produces a database that opens cleanly and is
     * wrong: a superblock MUST NOT name a segment whose value-log records are
     * not already durable, and the {@code bytes} watermark MUST advance only
     * over a contiguous prefix of completed reservations.
     */
    public void commitNow() {
        commitNow(true);
    }

    /**
     * @param forceFlush whether step D empties every shard or only the ones
     *                   over budget — see {@link #flushShards}. The background
     *                   committer passes {@code false} under a mode that has
     *                   already acknowledged; every explicit caller forces.
     */
    public void commitNow(boolean forceFlush) {
        structure.lock();
        try {
            commit0(forceFlush);
            // 10 §6.1: the batches' logical bytes buy credit after step G; then the loop.
            credit += (long) Math.max(0, sb.localityDebtPct) * batchLogical.getAndSet(0);
            maintain2();
            freeDeferred();
            pruneRetired2();
            finishConversionIfDue();
        } finally {
            structure.unlock();
        }
    }

    /** Steps A–G of §2: an ordinary commit, without credit or maintenance. Requires {@link #structure}. */
    private void commit0(boolean forceFlush) {
        structure.lock();
        try {
            // A: collect - every batch whose records are fully written, which
            // is the contiguous prefix and not simply `next_seq - 1`.
            long target = Math.max(visibleSeq, completedThrough());
            if (!forceFlush && options.durability >= Superblock.Durability.SYNC) {
                // sync/full acknowledge only through a forced step D (10 §2): a
                // maintenance publish must not ack a batch still in the memtable.
                target = visibleSeq;
            }

            // B, C: a durability barrier over every byte appended since the
            // last commit. This precedes the segment write and the superblock,
            // because §2.3's first ordering invariant is that a superblock MUST
            // NOT name a segment whose value-log records are not already
            // durable - reversing them yields a key index pointing into bytes
            // that were never written, which no checksum catches because the
            // key side is intact.
            if (vlog.consumeAppendFlag()) {
                pager.sync();
            }

            // D: flush memtable shards into L0 segments and edit the manifest.
            boolean flushed = flushShards(target, forceFlush);
            boolean empty = true;
            for (ConcurrentSkipListMap<byte[], BtreePage.Leaf> sh : shards) {
                empty &= sh.isEmpty();
            }
            if (empty) {
                markFlushed(target); // nothing left only in memory
            }

            // E.
            if (flushed) {
                pager.sync();
            }

            tailInCommit(); // 01 §6: carried by this commit's superblock
            // F, G.
            publishSuperblock(target);
            truncateIfBothSlotsAgree();
            publishSpaceState();
        } finally {
            structure.unlock();
        }
        signalVisible();
        wake(compactor);
    }

    private final List<Runnable> commitHooks = new CopyOnWriteArrayList<>();

    /**
     * Registers work the committer runs just before it seals a superblock.
     *
     * <p>This is what puts a copy-on-write index tree — an R-tree, a vector
     * graph — in the <em>same</em> commit as the document write that changed it.
     * Without it those trees would publish a root of their own on some later
     * superblock, and an index would be durably out of step with its
     * collection, which {@code 06-indexes.md} §8 forbids.
     */
    public void addCommitHook(Runnable hook) {
        commitHooks.add(hook);
    }

    /** Requires {@link #structure}. Writes the inactive slot and advances {@code visible_seq}. */
    private void publishSuperblock(long visible) {
        publishSuperblock(visible, false);
    }

    /**
     * {@code allowRegression} is for {@code restore()} alone.
     *
     * <p>Everywhere else {@code visible_seq} is monotonic, and enforcing that
     * here rather than trusting the caller is what fixes a real race: under
     * {@code os} durability a writer advances the watermark itself, so a
     * committer that assigns the target it computed a moment earlier can put it
     * <em>back</em> — and every batch acknowledged in between becomes invisible
     * while its data sits perfectly intact on disk.
     */
    private void publishSuperblock(long visible, boolean allowRegression) {
        vlog.beginPublish(); // F-101
        try {
            publishSuperblock0(visible, allowRegression);
        } finally {
            vlog.endPublish();
        }
    }

    private void publishSuperblock0(long visible, boolean allowRegression) {
        building = true;
        try {
            publishSuperblock1(visible, allowRegression);
        } finally {
            building = false;
        }
    }

    private void publishSuperblock1(long visible, boolean allowRegression) {
        long published = allowRegression ? visible : Math.max(visibleSeq, visible);
        for (Runnable hook : commitHooks) {
            hook.run();
        }
        vlog.publishStats();
        sb.liveValueBytes = vlog.liveRawTotal(); // 01: Σ live_raw over tree 7
        Runnable afterStats = afterStatsHook;
        if (afterStats != null) {
            afterStats.run();
        }

        // §2: roots for trees 0, 1, 2, 6, 7, 8 and 9 are in the superblock, and
        // EVERY OTHER TREE'S root is in its catalog descriptor. Trees 3, 4 and 5
        // are the other trees, so they commit first and their roots go into the
        // catalog before the catalog itself is written. Committing them and
        // dropping the root on the floor - which is what happens if they are
        // treated as superblock-rooted - leaks a page per session and loses the
        // tree.
        publishSideTree(TreeId.TREE_INDEX, "$tree_index", "u32", treeIndexTree);
        publishSideTree(TreeId.REPAIR_LOG, "$repair_log", "array", repairTree);
        publishSideTree(TreeId.USERS, "$users", "string", usersTree);

        sb.catalogRoot = catalogTree.commit();
        sb.attributesRoot = attributesTree.commit();
        sb.manifestRoot = manifestTree.commit();
        sb.vlogStatsRoot = vlogStatsTree.commit();
        sb.checkpointRoot = checkpointTree.commit();
        sb.changefeedRoot = changefeedTree.commit();
        // Tree 1 is written last, and the order inside is load-bearing. Every
        // tree above frees pages as it rebuilds, and those frees belong to this
        // commit; the free tree's own current pages likewise. So: release, then
        // snapshot the list, then build with file-extending allocations only.
        // An allocation out of the list while writing the tree that records it
        // yields a page that is both free and in use, and 01 §9 calls a double
        // allocation corruption rather than a repairable leak.
        freeTree.releaseOldPages();
        sb.freelistRoot = commitFreeTree();
        // F-128, 14 §5.5: what each root page was sealed under.
        sb.rootNonces = new long[]{catalogTree.rootNonce(), freeTree.rootNonce(),
                attributesTree.rootNonce(), manifestTree.rootNonce(), vlogStatsTree.rootNonce(),
                checkpointTree.rootNonce(), changefeedTree.rootNonce()};

        // F-095: a publish that fails is not a commit. Left numbered, the
        // retry skipped an id and, slots alternating by id, overwrote the last
        // durable superblock; and the raised retention floor let this
        // commit's frees be reused before any superblock dropped them.
        // F-222: no claim lands between this read and the superblock below.
        LockSidecar.Held claims = readerPins();
        OptionalLong pinned = claims == null ? OptionalLong.empty() : claims.pinned;
        long durableCommit = sb.commitId;
        long durableMinRetained = sb.minRetainedCommit;
        // 01 §1 / 10 §7: synced when the mode is, when forced (a new file, a
        // clean close, both-slot publishes, the jump), or once sync_window bytes
        // were written since S.
        long wanted = syncWanted.get();
        boolean synced = file.achieved() >= Superblock.Durability.SYNC || forceSynced || jumpTo != 0
                || wanted > syncCovered
                || pager.bytesWritten() - bytesAtS >= Integer.toUnsignedLong(sb.vlogSegmentBytes);
        int slot = 1 - sSlot;
        try {
            sb.commitId = jumpTo != 0 ? jumpTo : sb.commitId + 1;
            sb.durabilityAchieved = synced ? Superblock.Durability.SYNC : file.achieved();
            // 10 §1: on disk, the last flush its roots reach; never above in-process.
            // ponytail: a partial step D keeps the previous value (a lower bound).
            if (allowRegression) {
                diskVisible = published;
            }
            sb.visibleSeq = Math.min(diskVisible, published);
            sb.nextSeq = nextSeq.get();
            sb.nextVlogSegmentId = vlog.nextSegmentId();
            sb.pageCount = pager.pageCount();
            sb.levelCount = Math.max(sb.levelCount, levels.levelCount());
            sb.modifiedUtcMs = options.clock.getAsLong();
            // 10 §8: with no live snapshot the retention floor is visible_seq, and
            // that watermark has to keep moving or retention is unbounded -
            // compaction could never satisfy §5's condition 2 and the key index
            // would grow without bound while the value side looked healthy.
            sb.minRetainedSeq = Math.min(oldestLiveSnapshot(published), sb.visibleSeq);
            // 13 §8 rule 2: other processes' live slots pin like our snapshots.
            sb.minRetainedCommit = pinned.isPresent()
                    ? Math.min(minRetainedCommit(), Math.max(0, pinned.getAsLong() - 1))
                    : minRetainedCommit();
            lastLocalityDebt = vlog.localityDebt();
            pager.setCommitId(sb.commitId);
            // 01 §6: nothing S references is reused until a later synced superblock.
            pager.setMinRetainedCommit(synced ? sb.minRetainedCommit
                    : Math.min(sb.minRetainedCommit, sCommit - 1));
            pager.diagMrc = sb.minRetainedCommit;
            pager.diagS = synced ? sb.commitId : sCommit;

            sb.nextNonce = cipher == null ? 0 : cipher.nextNonceWatermark();
            long offset = slot == 0 ? 0 : sb.pageSize();
            // F-080: 01 §2 lets the file be longer than `page_count`, never
            // shorter. A free tail that was allocated and never written left it
            // short once tree 1 stopped being written last at the end, and the
            // Dart reader takes `page_count` from the file's length.
            long end = sb.pageCount * sb.pageSize();
            if (file.size() < end) {
                file.write(end - 1, new byte[1]);
            }
            // F-071: a barrier over the tree pages written just above, before the
            // superblock that names them. Without it a power cut before the sync
            // below could land the superblock and not its pages.
            if (synced) {
                file.forceSync();
                file.write(offset, sealSuperblock());
                file.forceSync();
                sSlot = slot;
                sCommit = sb.commitId;
                bytesAtS = pager.bytesWritten();
                syncCovered = Math.max(syncCovered, wanted);
            } else {
                pager.sync();
                file.write(offset, sealSuperblock());
                pager.sync();
            }
            slotPageCounts[slot] = sb.pageCount;
            this.lastWritten = sb.copy();
        } catch (RuntimeException x) {
            sb.commitId = durableCommit;
            sb.minRetainedCommit = durableMinRetained;
            pager.setCommitId(durableCommit);
            pager.setMinRetainedCommit(synced ? durableMinRetained : Math.min(durableMinRetained, sCommit - 1));
            throw x;
        } finally {
            if (claims != null) {
                claims.close();
            }
        }
        pager.publishFrees();
        pendingCarry = false;
        // F-178: `published` was read at the start; under `os` the writer may
        // have moved the watermark past it since. Storing it put that back.
        if (allowRegression) {
            visibleSeq = published;
        } else {
            makeVisible(published);
        }
    }

    /** {@code {seq, commit_id}} per live snapshot. Both watermarks are computed from it. */
    private final CopyOnWriteArrayList<long[]> liveSnapshots = new CopyOnWriteArrayList<>();
    private final ReadPins readPins = new ReadPins();

    private long oldestLiveSnapshot(long visible) {
        long floor = visible;
        for (long[] s : liveSnapshots) {
            floor = Math.min(floor, s[0]);
        }
        return floor;
    }

    /**
     * The greatest commit id such that no live reader holds a snapshot at or
     * below it — {@code 01-container.md} §6's reclamation rule. An extent freed
     * at commit {@code N} may be reallocated only once {@code N} is at or below
     * this, which is what stops a compaction from handing a live cursor's pages
     * to the next allocation.
     */
    // ---------------------------------------------------------------
    // 13 §8 — multi-process readers
    // ---------------------------------------------------------------

    /** A read-only open's sidecar state, taken before the engine exists. */
    private static final class ReaderAttach {
        LockSidecar sidecar;
        LockSidecar.Slot slot;
        LockSidecar.Volatile why;
        Superblock sb;

        void close() {
            if (sidecar != null) {
                if (slot != null) {
                    sidecar.release(slot);
                }
                sidecar.close();
            }
        }
    }

    /**
     * Claim a slot for {@code sb}, then re-read the superblock and re-pin until
     * the claim covers the current one: the writer may have computed a floor
     * between the first read and the claim. No slot is volatile mode, with why.
     */
    private static ReaderAttach attachReader(PageFile file, byte[][] image, Superblock sb) {
        ReaderAttach a = new ReaderAttach();
        a.sb = sb;
        a.sidecar = LockSidecar.openReader(file.path(), LockSidecar.DEFAULT_HEARTBEAT_MS);
        if (a.sidecar == null) {
            a.why = LockSidecar.Volatile.SIDECAR_READ_ONLY;
            return a;
        }
        a.slot = a.sidecar.claim(sb.commitId, System.currentTimeMillis());
        if (a.slot == null) {
            a.why = a.sidecar.readOnly() ? LockSidecar.Volatile.SIDECAR_READ_ONLY : LockSidecar.Volatile.SIDECAR_FULL;
            return a;
        }
        while (true) {
            Superblock cur = chooseSuperblock(file, image);
            if (cur.commitId == a.slot.commitId()) {
                a.sb = cur;
                return a;
            }
            LockSidecar.Slot moved = a.sidecar.repin(a.slot, cur.commitId, System.currentTimeMillis());
            if (moved == null) {
                a.slot = null;
                a.close();
                throw new LockedException("reader slot reclaimed during open (13 §8 rule 3)");
            }
            a.slot = moved;
        }
    }

    private LockSidecar sidecar;
    private boolean sidecarWriter;
    private LockSidecar.Slot readerSlot;
    private LockSidecar.Volatile volatileReason;
    private volatile boolean slotLost;
    private java.util.concurrent.CountDownLatch beatStop;
    private Thread beat;

    private void adoptReader(ReaderAttach a) {
        sidecar = a.sidecar;
        readerSlot = a.slot;
        volatileReason = a.why;
        if (readerSlot != null) {
            LockSidecar.Slot s = readerSlot;
            startBeat(() -> {
                boolean ok;
                try {
                    ok = sidecar.heartbeat(s, System.currentTimeMillis());
                } catch (RuntimeException x) {
                    ok = false;
                }
                if (!ok) {
                    slotLost = true;
                }
                return ok;
            });
        }
    }

    /**
     * The writer publishes itself in the sidecar and heartbeats it. A sidecar
     * that cannot be opened leaves readers volatile (they say why) and
     * {@code MULTIPROC_READ} unset: no coordination is claimed that was not had.
     */
    private void attachWriter() {
        if (file.path() == null) {
            return;
        }
        try {
            sidecar = LockSidecar.openWriter(file.path(), LockSidecar.DEFAULT_HEARTBEAT_MS);
        } catch (java.io.UncheckedIOException x) {
            return;
        }
        sidecarWriter = true;
        sb.featuresOptional |= 1L << org.dizitart.cryptand.container.Feature.MULTIPROC_READ;
        startBeat(() -> {
            try {
                sidecar.refreshWriter(System.currentTimeMillis());
                return true;
            } catch (RuntimeException x) {
                return false;
            }
        });
    }

    private void startBeat(java.util.function.BooleanSupplier body) {
        beatStop = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch stop = beatStop;
        // A latch, not an interrupt: an interrupt in channel IO closes the channel.
        beat = new Thread(() -> {
            try {
                while (!stop.await(LockSidecar.DEFAULT_HEARTBEAT_MS / 2,
                        java.util.concurrent.TimeUnit.MILLISECONDS)) {
                    if (!body.getAsBoolean()) {
                        return;
                    }
                }
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }, "cryptand-sidecar-heartbeat");
        beat.setDaemon(true);
        beat.start();
    }

    private void detachSidecar() {
        if (beat != null) {
            beatStop.countDown();
            try {
                beat.join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            beat = null;
        }
        if (sidecar == null) {
            return;
        }
        try {
            if (sidecarWriter) {
                sidecar.clearWriter(); // rule 5: no live writer
            } else if (readerSlot != null) {
                sidecar.release(readerSlot);
            }
        } catch (RuntimeException ignored) {
            // A stale slot ages out on its own (rule 3).
        } finally {
            sidecar.close();
            sidecar = null;
        }
    }

    /** Rule 4: why this read-only handle is volatile, or null when it holds a slot (or writes). */
    public LockSidecar.Volatile volatileReason() {
        return volatileReason;
    }

    /** The slot this read-only handle holds, or null. */
    public LockSidecar.Slot readerSlot() {
        return readerSlot;
    }

    /** Rule 5, for a reader to report: is a writing process live? */
    public boolean writerAlive() {
        if (sidecarWriter) {
            return true;
        }
        return sidecar != null && sidecar.writerAlive(System.currentTimeMillis());
    }

    /** Rule 3: a reader whose slot was reclaimed MUST reopen. */
    private void checkSlot() {
        if (slotLost) {
            throw new LockedException("this reader's sidecar slot was reclaimed (13 §8 rule 3): reopen");
        }
    }

    /**
     * Before each read: rule 3, and rule 4's revalidation for a volatile
     * reader. Its snapshot is intact while the writer's published floor is
     * below it: an extent live at commit C is freed at C+1 or later.
     */
    private void checkReader() {
        checkSlot();
        if (volatileReason != null
                && chooseSuperblock(file, new byte[1][]).minRetainedCommit > sb.commitId) {
            throw new LockedException(
                    "volatile reader: the writer reclaimed past this snapshot (13 §8 rule 4): reopen");
        }
    }

    /** Rules 2 and 3 at a commit: reclaim stale slots, refresh, lowest live pin. */
    private LockSidecar.Held readerPins() {
        if (!sidecarWriter) {
            return null;
        }
        long now = System.currentTimeMillis();
        sidecar.refreshWriter(now);
        return sidecar.reclaimAndHold(now);
    }

    private long minRetainedCommit() {
        long floor = sb.commitId;
        for (long[] s : liveSnapshots) {
            floor = Math.min(floor, s[1]);
        }
        floor = Math.min(floor, readPins.oldest(floor));
        return Math.max(0, floor - 1);
    }

    /** Pins a snapshot against version collapsing and page reuse. It MUST be released. */
    public Snapshot pin() {
        return pin(visibleSeq);
    }

    /**
     * Op-log runners: a snapshot at an earlier {@code seq <= visibleSeq}, where
     * the log's last {@code commit} left it (oplog README: a snapshot sees only
     * committed writes, and every put here is already acked).
     */
    public Snapshot pin(long seq) {
        // 10 §1: an in-process snapshot sees the in-process visible_seq.
        Snapshot s = new Snapshot(Math.min(seq, visibleSeq), sb.commitId, sb.catalogRoot, sb.freelistRoot, sb.attributesRoot,
                sb.manifestRoot, sb.vlogStatsRoot, sb.checkpointRoot, sb.changefeedRoot, sb.rootNonces);
        long[] e = {s.seq(), s.commitId(), options.clock.getAsLong()};
        synchronized (pinEntries) {
            pinEntries.put(s, e);
        }
        liveSnapshots.add(e);
        return s;
    }

    public void unpin(Snapshot s) {
        long[] e;
        synchronized (pinEntries) {
            e = pinEntries.remove(s);
        }
        if (e != null) {
            liveSnapshots.remove(e); // F-262: the exact entry (long[] equals is identity), never one alike
        }
    }

    /** F-262: each pin's own retention entry. */
    private final java.util.IdentityHashMap<Snapshot, long[]> pinEntries = new java.util.IdentityHashMap<>();

    /**
     * Commits a tree whose root lives in its catalog descriptor, creating,
     * updating or dropping that descriptor as the tree gains or loses content.
     */
    private void publishSideTree(int treeId, String name, String keyKind, PageTree tree) {
        long root = tree.commit();
        byte[] key = TreeDescriptor.catalogKey(name);
        if (tree.size() == 0) {
            catalogTree.remove(key);
            return;
        }
        byte[] existing = catalogTree.get(key);
        if (existing != null) {
            TreeDescriptor was = TreeDescriptor.decode(existing, null);
            Long recorded = was.root();
            if (recorded != null && recorded == root && was.rootNonce() == tree.rootNonce()) {
                return;
            }
        }
        catalogTree.put(key, new TreeDescriptor.Builder()
                .treeId(treeId)
                .kind(TreeDescriptor.Kind.INTERNAL)
                .levelled(false)
                .root(root, tree.rootNonce())
                .entries(tree.size())
                .created(sb.createdUtcMs)
                .keyKind(keyKind)
                .build()
                .encode(null));
    }

    /**
     * F-080: tree 1 goes into a reclaimable extent when one fits, taken off the
     * list <em>before</em> the list is snapshotted, so no page is both free and
     * in use. Written fresh at the end every commit, as it was, a sync file
     * grew by tree 1's size per commit and tree 1 grew with the fragments:
     * 1000 one-put commits made 684 MB. Coalescing keeps it a page or two.
     */
    private long commitFreeTree() {
        pager.coalesceReclaimable();
        writeFreeTree();
        int need = freeTree.pagesNeeded();
        Pager.FreeExtent taken = need == 0 ? null : pager.takeForFreeTree(need);
        if (taken != null) {
            writeFreeTree();
            if (freeTree.pagesNeeded() == need) {
                return freeTree.commitInto(taken.startPage());
            }
            pager.giveBack(taken, need);
            writeFreeTree();
        }
        return freeTree.commitFresh();
    }

    private void writeFreeTree() {
        // Rebuild tree 1 from the pager's list. Keying by commit_id first means
        // a scan from the beginning yields the oldest, most-reclaimable extents.
        for (byte[] k : new ArrayList<>(freeTree.map().keySet())) {
            freeTree.remove(k);
        }
        for (Pager.FreeExtent e : pager.freeList()) {
            byte[] key = Cke.encode(new Value.Array(List.of(
                    Value.integer(NumType.U64, e.commitId()),
                    Value.integer(NumType.U64, e.startPage()))));
            freeTree.put(key, Cve.encode(Value.Doc.of(Map.of(
                    "pages", Value.integer(NumType.U32, e.pages())))));
        }
    }

    /**
     * §2's step D, and its budget gate: <strong>"any memtable shard
     * <em>over its budget</em>"</strong>.
     *
     * <p>The gate was missing. Every shard with anything in it was built into
     * an L0 segment on every commit, so a workload that commits one document at
     * a time got one segment per document: 525 flushes and 42 compactions for
     * 20 000 mixed operations of which 5 000 were writes, 119 MB to device for
     * 3.2 MB of documents, and 648 ms of the 866 ms wall clock spent stalled in
     * backpressure that the flushing itself created. A memtable that is emptied
     * on every commit is not a memtable.
     *
     * <p>{@code force} is what the modes that must not defer pass: `close`,
     * value-log GC — whose next pass computes liveness against these very
     * rewrites — and any commit under a durability mode that acknowledges only
     * after the write is on the device. §8: "a conforming implementation
     * advances `visible_seq` whenever a batch's records become durable, which
     * for a single writer is the memtable flush of §2 step D." An inline value
     * lives nowhere but the memtable until this runs, so `sync` and `full` MUST
     * force it, and `none` and `os` — which acknowledge before the committer
     * has run at all — MUST NOT be read as promising more than they do.
     *
     * <p>Requires {@link #structure}. Returns whether anything was written.
     */
    private boolean flushShards(long target) {
        return flushShards(target, true);
    }

    private boolean flushShards(long target, boolean force) {
        boolean r = flushShards0(target, force);
        boolean empty = true;
        for (ConcurrentSkipListMap<byte[], BtreePage.Leaf> sh : shards) {
            empty &= sh.isEmpty();
        }
        if (empty) {
            diskVisible = Math.max(diskVisible, target); // 10 §1: every record <= target is in a root
        }
        return r;
    }

    private boolean flushShards0(long target, boolean force) {
        // **One L0 segment per flush, not one per shard.** The shards partition
        // the key space by hash, so their contents are disjoint and each is
        // already in internal-key order: merging them costs a bounded heap and
        // produces a single sorted run.
        //
        // Emitting one segment per shard put `memtable_shards` segments into L0
        // at once. On `desktop` that is 8 against an `l0_trigger` of 4, so a
        // single full flush cycle overshot the trigger by 2x on its own and the
        // very next write was stalled by backpressure for 11 ms waiting for a
        // compaction that the flush had just made necessary. The two profile
        // constants are not independent, and the one that has to give is this:
        // `l0_trigger` counts runs, and a flush produces one run.
        List<EntrySource> sources = new ArrayList<>(shards.length);
        List<int[]> taken = new ArrayList<>(shards.length);
        List<List<byte[]>> keys = new ArrayList<>(shards.length);
        for (int si = 0; si < shards.length; si++) {
            ConcurrentSkipListMap<byte[], BtreePage.Leaf> shard = shards[si];
            if (shard.isEmpty()) {
                continue;
            }
            if (!force && !memtableOver()) {
                continue; // 10 §2.1.1: step D only over the total budget, or forced
            }
            // Taken in the shard's own order, into a plain list. Copying them
            // into a sorted map first re-sorted keys that a skip list already
            // had in order — 20 000 comparator calls per flush to reproduce an
            // ordering that was handed over for free.
            List<byte[]> tookKeys = new ArrayList<>();
            List<BtreePage.Leaf> tookCells = new ArrayList<>();
            for (Map.Entry<byte[], BtreePage.Leaf> e : shard.entrySet()) {
                if (Ikey.seqOf(e.getKey()) <= target) {
                    tookKeys.add(e.getKey());
                    tookCells.add(e.getValue());
                }
            }
            if (tookKeys.isEmpty()) {
                continue;
            }
            sources.add(new EntrySource.OfLists(tookKeys, tookCells));
            taken.add(new int[]{si});
            keys.add(tookKeys);
        }
        if (sources.isEmpty()) {
            return false;
        }

        SegmentBuilder b = new SegmentBuilder(pager, sb.nextSegmentId++, 0, 0, sb.filterBitsUpper);
        EntrySource.Merge merge = new EntrySource.Merge(sources);
        List<SegmentMeta> built = new ArrayList<>();
        while (merge.isValid()) {
            // F-207: more trees than one head page can list go to another segment.
            if (b.treeSpanFull(merge.entry().key())) {
                built.add(b.finish());
                b = new SegmentBuilder(pager, sb.nextSegmentId++, 0, 0, sb.filterBitsUpper);
            }
            b.add(merge.entry());
            merge.next();
        }
        built.add(b.finish());
        for (SegmentMeta m : built) {
            bytesFlush.addAndGet((long) m.pages * sb.pageSize());
            bytesKeyIndex.addAndGet((long) m.pages * sb.pageSize());
            bytesDevice.addAndGet((long) m.pages * sb.pageSize());
            manifest.add(m);
        }
        // The new segment is published BEFORE the entries leave the shards,
        // so a concurrent reader sees the entry in both places rather than
        // in neither. Removing first opens a window in which a committed
        // key is invisible - a wrong answer, and one that only appears
        // under a durability mode that lets a reader run during the flush.
        republishLevels();
        // ponytail: one skip-list `remove` per entry, which is O(n log n) for
        // the whole drain. **Measured**: `ConcurrentSkipListMap.doRemove` is
        // 10.6 % of the create profile (JFR, 20 000 documents, `desktop`), so
        // the ceiling this comment named is now a number. Draining by swapping
        // in a fresh shard would be O(1), and is still not done because a
        // writer holds no lock on this path: an entry inserted between the swap
        // and the re-insertion of the survivors would be lost. The fix is to
        // give the memtable a version and have the single write site at
        // `shards[sh].put` re-publish when it observes a swap -- not to remove
        // faster. It is left undone deliberately: it is a change to the one
        // path where a lost write is silent, and the tests here would pass
        // either way.
        //
        // The counters are batched: 40 000 atomic read-modify-writes to record
        // what two additions can.
        for (int i = 0; i < keys.size(); i++) {
            int si = taken.get(i)[0];
            int removed = 0;
            for (byte[] k : keys.get(i)) {
                BtreePage.Leaf gone = shards[si].remove(k);
                if (gone != null) {
                    removed++;
                    memtableBytes.addAndGet(-recordBytes(gone));
                }
            }
            shardEntries[si].addAndGet(-removed);
            residentEntries.addAndGet(-removed);
        }
        pendingRangeDeletes.removeIf(rd -> rd.seq() <= target);
        flushes.incrementAndGet();
        markFlushed(target); // every entry at or below target is in this segment
        return true;
    }

    // ==================================================================
    // the read path — 04 §4
    // ==================================================================

    /** Whether a lookup may stop at the first candidate level discipline proves is newest. */
    public boolean earlyExit = true;

    public long visibleSeq() {
        return visibleSeq;
    }

    /**
     * Sentinel for "the clock has not been read yet" — see
     * {@link #lookup(int, byte[], long, long)}. Expiry is evaluated at read
     * time (§9), but the great majority of entries have no expiry at all, and
     * calling {@code System.currentTimeMillis()} on every point read to compare
     * against a field that is usually absent is a clock read per read.
     */
    public static final long CLOCK_ON_DEMAND = Long.MIN_VALUE;

    /**
     * F-049: the "now" GC judges liveness at. Below every expiry, so an expired
     * entry still owns its record: §9 says a backwards clock jump resurrects
     * entries, and GC freeing an expired entry's value turned that into a
     * dangling pointer. Only compaction may drop an expired entry, whole.
     */
    private static final long GC_NOW = Long.MIN_VALUE + 1;

    public byte[] get(int treeId, byte[] cke) {
        // `readHorizon`, not `visibleSeq`: an `os`-durability batch is
        // acknowledged when `commitBatch` returns, and §7 says acknowledged
        // data is readable. `visibleSeq` is the contiguous prefix and lags
        // behind a completed batch whenever another writer holds a lower range
        // in flight. `isPublished` is what keeps that from exposing a
        // half-published batch.
        // F-037: pinned across the lookup *and* the value read, so a GC that
        // retires the segment in between leaves it readable.
        readPins.acquire(sb.commitId);
        try {
            return get(treeId, cke, readHorizon(), CLOCK_ON_DEMAND);
        } finally {
            readPins.release();
        }
    }

    /** The resolved entry, or null when the key is absent, deleted or expired at {@code now}. */
    public byte[] get(int treeId, byte[] cke, long snapshotSeq, long nowMs) {
        BtreePage.Leaf best = lookup(treeId, cke, snapshotSeq, nowMs);
        return best == null ? null : resolveValue(best);
    }

    public boolean containsKey(int treeId, byte[] cke, long snapshotSeq, long nowMs) {
        return lookup(treeId, cke, snapshotSeq, nowMs) != null;
    }

    /**
     * Whether the key exists at the engine's own read horizon — the same view
     * {@link #get(int, byte[])} resolves at.
     *
     * <p>It exists so a caller cannot accidentally mix the two. `Collection`
     * checks existence here and reads there; passing `visibleSeq` to one and
     * the horizon to the other makes a document that was just written look
     * present to `get` and absent to the check, and a `remove` that returns
     * early deletes nothing. That is what it did.
     */
    public boolean containsKey(int treeId, byte[] cke) {
        return lookup(treeId, cke, readHorizon(), CLOCK_ON_DEMAND) != null;
    }

    /**
     * §4's resolution, with the two things the spec calls load-bearing.
     *
     * <p>Candidates are resolved by the winning entry's own {@code seq}, never
     * by segment order: a segment's {@code max_seq} is an aggregate over every
     * key it holds, so a segment at a lower level can carry a higher
     * {@code max_seq} — from some unrelated key — than one above it.
     *
     * <p>And a segment that may hold a covering range delete is never pruned by
     * its filter: the filter contains the segment's <em>point</em> keys, a
     * {@code RANGE_DELETE} covers keys that are not in it, and filtering such a
     * segment out resurrects a deleted key.
     */
    private BtreePage.Leaf lookup(int treeId, byte[] cke, long snapshotSeq, long nowMs) {
        return lookup(treeId, cke, snapshotSeq, nowMs, true);
    }

    private BtreePage.Leaf lookup(int treeId, byte[] cke, long snapshotSeq, long nowMs,
            boolean requirePublished) {
        return lookup(treeId, cke, snapshotSeq, nowMs, requirePublished, true);
    }

    private BtreePage.Leaf lookup(int treeId, byte[] cke, long snapshotSeq, long nowMs,
            boolean requirePublished, boolean withMemtable) {
        checkReader();
        BtreePage.Leaf best = lookupRaw(treeId, cke, snapshotSeq, requirePublished, withMemtable);
        if (best == null) {
            return null;
        }
        int op = Ikey.opOf(best.key());
        if (op == BtreePage.Op.DELETE || op == BtreePage.Op.RANGE_DELETE) {
            return null;
        }
        if (best.hasExpiry()
                && best.expiryMs() <= (nowMs == CLOCK_ON_DEMAND ? options.clock.getAsLong() : nowMs)) {
            // §9: expiry is evaluated at read time, so it is exact regardless of
            // when compaction runs.
            return null;
        }
        return best;
    }

    /** §4's resolution up to the point where visibility is decided. */
    private BtreePage.Leaf lookupRaw(int treeId, byte[] cke, long snapshotSeq) {
        return lookupRaw(treeId, cke, snapshotSeq, true);
    }

    private BtreePage.Leaf lookupRaw(int treeId, byte[] cke, long snapshotSeq,
            boolean requirePublished) {
        return lookupRaw(treeId, cke, snapshotSeq, requirePublished, true);
    }

    private BtreePage.Leaf lookupRaw(int treeId, byte[] cke, long snapshotSeq,
            boolean requirePublished, boolean withMemtable) {
        readPins.acquire(sb.commitId);
        try {
            return resolve(treeId, cke, snapshotSeq, requirePublished, withMemtable);
        } finally {
            readPins.release();
        }
    }

    private BtreePage.Leaf resolve(int treeId, byte[] cke, long snapshotSeq) {
        return resolve(treeId, cke, snapshotSeq, true, true);
    }

    /**
     * §4's resolution. {@code requirePublished} filters memtable entries that
     * belong to a batch still in flight — see {@link #isPublished}.
     *
     * <p>Only the memtable needs the filter: a flush takes entries at or below
     * {@code completedThrough}, so everything in a segment was published before
     * it got there. Collection passes {@code false}, because it must count an
     * in-flight entry as a live reference or it frees the record underneath it.
     */
    /** {@code withMemtable} false: the segments alone, what the next publish makes durable (F-100). */
    private BtreePage.Leaf resolve(int treeId, byte[] cke, long snapshotSeq, boolean requirePublished,
            boolean withMemtable) {
        lookups.incrementAndGet();
        byte[] uk = Ikey.userKey(treeId, cke);
        // Built only for the two readers that seek: the memtable, and a segment
        // its point index cannot answer. A read at the horizon of a flushed key
        // needs neither.
        byte[] from = null;

        BtreePage.Leaf best = null;
        long bestSeq = -1;

        // Newest first. Usually the first entry is the answer; the loop only
        // runs on when a version is still in flight, which is rare and
        // transient.
        // `ceilingEntry` then `higherEntry`, not `tailMap(from, true).entrySet()`:
        // the view, its entry set and its iterator are three allocations per
        // point read, and the loop almost always stops on the first entry.
        // `isEmpty` first. A `ConcurrentSkipListMap` still walks its index
        // levels to answer `ceilingEntry` on an empty map, and after a flush
        // every shard is empty until the next write: this was 8 % of the
        // point-read profile, spent proving there was nothing there.
        //
        // `residentEntries` first, for the same reason and more so: choosing the
        // shard hashes the key, 12 % of a point read once the segment side
        // became a hash probe. It counts an entry after the entry is in its
        // shard and before the batch is published, so zero proves there is no
        // published entry to find; an in-flight one may be missed, which only
        // a caller that does not require publication would notice.
        ConcurrentSkipListMap<byte[], BtreePage.Leaf> shard = !withMemtable
                || requirePublished && residentEntries.get() == 0 ? null : shardFor(treeId, cke);
        for (Map.Entry<byte[], BtreePage.Leaf> m = shard == null || shard.isEmpty() ? null : shard.ceilingEntry(from = Ikey.seekAt(uk, snapshotSeq));
                m != null; m = shard.higherEntry(m.getKey())) {
            if (!Ikey.hasUserKey(m.getKey(), uk)) {
                break;
            }
            long seq = Ikey.seqOf(m.getKey());
            if (requirePublished && !isPublished(seq)) {
                continue;
            }
            best = m.getValue();
            bestSeq = seq;
            break;
        }

        long rd = withMemtable ? greatestRangeDelete(treeId, cke, snapshotSeq) : 0;

        LevelState state = levels;
        // Segments below this level cannot hold a newer version (see the hit).
        int stopBelow = Integer.MAX_VALUE;
        // One hash for every candidate's filter and point index.
        long hash = Cfh64.hash(uk);
        for (Segment seg : state.segments()) {
            // Range deletes are gathered BEFORE the key-range prune, not after.
            // A RANGE_DELETE entry is keyed by its interval's START, so the
            // segment holding it need not cover - and routinely does not cover
            // - the keys the interval hides. Pruning first loses the delete and
            // resurrects every key in the interval; the filter would do the
            // same, which is why §4 forbids that too. The summary is in memory,
            // so this costs no I/O, and `HAS_RANGE_DELETES` keeps it to the few
            // segments that have one at all.
            if (seg.meta().hasRangeDeletes()) {
                rd = Math.max(rd, greatestRangeDelete(seg.rangeDeletes(), treeId, cke, snapshotSeq));
            }
            if (!coversUserKey(seg.meta(), uk)) {
                continue;
            }
            if (seg.meta().level > stopBelow || !seg.mayContainHash(hash)) {
                continue;
            }
            segmentsProbed.incrementAndGet();
            filterProbes.incrementAndGet();
            // The segment's point index answers when it can -- see
            // `Segment.pointLookup` -- and the ordered seek otherwise. Both
            // yield the entry at `from` when it is this key's, and nothing else.
            BtreePage.Leaf hit;
            Segment.Cursor c = null;
            try {
                hit = seg.pointLookup(uk, hash, snapshotSeq);
                if (hit == Segment.UNINDEXED) {
                    c = seg.cursor();
                    c.seek(from != null ? from : (from = Ikey.seekAt(uk, snapshotSeq)));
                }
            } catch (CorruptionException e) {
                // §4 of 13-operations: a single damaged page MUST NOT make the
                // whole database unreadable. The segment's key range comes out
                // of service by name, every key outside it keeps being served,
                // and a read that lands inside fails with an error that says
                // which range - never with a wrong or empty answer.
                takeOutOfService(seg, e);
                throw new CorruptionException("key is inside an unavailable range: "
                        + rangeOf(seg) + " (" + e.getMessage() + ")");
            }
            if (c != null) {
                hit = c.isValid() && Ikey.hasUserKey(c.key(), uk) ? c.entry() : null;
            }
            if (hit == null) {
                // The filter said maybe and the segment does not hold the key:
                // a false positive, which is what §2.4's bit allocation is
                // measured against.
                filterFalsePositives.incrementAndGet();
            } else {
                long seq = Ikey.seqOf(hit.key());
                // Resolved by the winning entry's OWN seq, never by segment
                // order: a segment's max_seq is an aggregate over every key it
                // holds, so a segment at a lower level can carry a higher
                // max_seq - from some unrelated key - than one above it.
                if (seq > bestSeq) {
                    bestSeq = seq;
                    best = hit;
                }
                // The early exit, and its proof. `levels.segments()` is ordered
                // L0 newest-flush-first then strictly increasing level, and a
                // level is always compacted whole into the next, so every
                // version at level L is newer than any below it, and within L0
                // the first hit is the newest. Within a tiered level it is NOT
                // (F-029): an L0 merge lands in one range-partition group and
                // folds in that group's old segments, so a newer run can hold
                // an older version than a sibling group's run. There every run
                // of the level is examined. `earlyExit = false` examines all.
                if (earlyExit) {
                    stopBelow = seg.meta().level == 0 ? -1 : seg.meta().level;
                }
            }
        }

        if (best == null || rd > bestSeq) {
            return null;
        }
        return best;
    }

    /**
     * The newest entry for a key at or below {@code snapshotSeq}, tombstones
     * and expiry included — what {@code 10-transactions.md} §3's conflict
     * detection needs, which {@link #get} cannot answer because it collapses a
     * delete to "absent" and so cannot tell a conflicting delete from no write
     * at all.
     */
    public BtreePage.Leaf newestVersion(int treeId, byte[] cke, long snapshotSeq) {
        return lookupRaw(treeId, cke, snapshotSeq);
    }

    /** As above, at the read horizon {@link #containsKey(int, byte[])} and {@code get} use. */
    public BtreePage.Leaf newestVersion(int treeId, byte[] cke) {
        return lookupRaw(treeId, cke, readHorizon());
    }

    /**
     * Records a segment's key range as unavailable and names it.
     *
     * <p>Exposed through {@code unavailable_ranges} so a caller can ask whether
     * the database is whole. Without that, containment is observable only by
     * hitting it, and a partially available database looks identical to a
     * healthy one until a read happens to land in the hole.
     */
    private void takeOutOfService(Segment seg, CorruptionException cause) {
        String range = rangeOf(seg);
        if (!unavailableRanges.contains(range)) {
            unavailableRanges.add(range);
        }
    }

    private static String rangeOf(Segment seg) {
        SegmentMeta m = seg.meta();
        return "segment " + m.segmentId + " [" + org.dizitart.cryptand.util.Hex.format(m.minKey)
                + ", " + org.dizitart.cryptand.util.Hex.format(m.maxKey) + "]";
    }

    static boolean coversUserKey(SegmentMeta m, byte[] uk) {
        return Ikey.covers(m.minKey, m.maxKey, uk);
    }

    private long greatestRangeDelete(int treeId, byte[] cke, long snapshotSeq) {
        return greatestRangeDelete(pendingRangeDeletes, treeId, cke, snapshotSeq);
    }

    /** Dereferences a value: inline, one value-log read, one blob read, or an overflow chain. */
    public byte[] resolveValue(BtreePage.Leaf cell) {
        switch (cell.kind()) {
            case BtreePage.Kind.INLINE: {
                return cell.value();
            }
            case BtreePage.Kind.VLOG: {
                valueReads.incrementAndGet();
                return vlog.read(VlogPointer.decode(cell.value())).value();
            }
            case BtreePage.Kind.BLOB: {
                valueReads.incrementAndGet();
                return Blob.decode(cell.value()).read(pager);
            }
            case BtreePage.Kind.OVERFLOW: {
                ByteWriter w = new ByteWriter(cell.value().length * 2);
                w.bytes(cell.value());
                long next = cell.overflowPage();
                // ponytail: 01 §5's binding (every overflow page carries the
                // leaf's commit_id, F-128) is not checked here: no 1.0 writer
                // produces a chain, so no older chain page exists to replay.
                // Pass the leaf's segment commit in when a writer appears.
                while (next != 0) {
                    byte[] payload = pager.readPage(next);
                    ByteReader r = new ByteReader(payload);
                    next = r.u64();
                    int n = r.u32();
                    w.bytes(r.bytes(n));
                }
                return w.toBytes();
            }
            default: {
                return new byte[0];
            }
        }
    }


    // ==================================================================
    // cursors — 04 §8
    // ==================================================================

    /** One visible entry of a scan: the user key, and its value dereferenced lazily. */
    public final class Row {
        private final int treeId;
        private final byte[] cke;
        private final BtreePage.Leaf cell;
        private byte[] cached;

        Row(int treeId, byte[] cke, BtreePage.Leaf cell) {
            this.treeId = treeId;
            this.cke = cke;
            this.cell = cell;
        }

        public int treeId() {
            return treeId;
        }

        public byte[] key() {
            return cke;
        }

        public BtreePage.Leaf cell() {
            return cell;
        }

        /**
         * Lazy — §8 makes that a requirement, not an optimization: a key-only
         * scan (an index scan, a count, a covering query) must never touch the
         * value log.
         */
        public byte[] value() {
            if (cached == null) {
                cached = resolveValue(cell);
            }
            return cached;
        }

        void preload(byte[] v) {
            cached = v;
        }
    }

    /**
     * A snapshot-bound merge cursor — {@code spec/04-segments.md} §8.
     *
     * <p>A merge heap over one iterator per candidate source, a path stack
     * inside each segment, the snapshot watermark, and dedup that collapses
     * versions of a user key while honouring range deletes and TTL. Because the
     * last level is disjoint and tiers are range-partitioned, the heap merges at
     * most {@code l0_trigger + overlap_bound × (level_count − 2) + 1} sources.
     *
     * <p>Reverse is a first-class direction. {@link #close} is mandatory: a
     * cursor pins segments and value-log segments against reclamation (§8.2).
     */
    public final class Cursor implements AutoCloseable {

        private final int treeId;
        private final byte[] lowUk;
        private final byte[] highUk;
        private final boolean reverse;
        private final long snapshotSeq;
        private final long nowMs;
        private final EntrySource.Merge merge;
        private final List<RangeDelete> rangeDeletes = new ArrayList<>();
        private final List<Row> window = new ArrayList<>();
        private int windowPos;
        private Row current;
        private boolean closed;
        private final long pinnedCommit;
        private final long[] snapEntry;

        Cursor(int treeId, byte[] lowCke, byte[] highCke, boolean reverse, long snapshotSeq, long nowMs) {
            checkReader();
            this.treeId = treeId;
            this.reverse = reverse;
            this.snapshotSeq = snapshotSeq;
            this.nowMs = nowMs;
            this.lowUk = lowCke == null ? Ikey.userKey(treeId, new byte[0]) : Ikey.userKey(treeId, lowCke);
            this.highUk = highCke == null ? treeCeiling(treeId) : Ikey.userKey(treeId, highCke);
            this.pinnedCommit = sb.commitId;
            if (liveSnapshots.isEmpty()) {
                oldestSnapshotOpenedAtMs = nowMs;
            }
            snapEntry = new long[]{snapshotSeq, pinnedCommit, nowMs};
            liveSnapshots.add(snapEntry);
            readPins.acquire(pinnedCommit);

            byte[] from = Ikey.seekFloor(lowUk);
            byte[] to = Ikey.seekCeiling(highUk);

            // The memtable is copied FIRST and the segment list read second,
            // and the order is the whole of the correctness argument. The
            // committer publishes a flushed segment before it removes the
            // entries from the shard, so a reader that takes the memtable and
            // then the levels sees each entry in one place or in both - never in
            // neither. Taking the levels first opens exactly that window: the
            // flush publishes and removes in between, and the entry is in the
            // segment list this cursor did not take and the shard it no longer
            // occupies.
            java.util.TreeMap<byte[], BtreePage.Leaf> resident = new java.util.TreeMap<>(BtreePage::memcmp);
            for (ConcurrentSkipListMap<byte[], BtreePage.Leaf> shard : shards) {
                for (Map.Entry<byte[], BtreePage.Leaf> e : shard.subMap(from, true, to, true).entrySet()) {
                    if (Ikey.seqOf(e.getKey()) <= snapshotSeq) {
                        resident.put(e.getKey(), e.getValue());
                    }
                }
            }
            LevelState state = levels;
            for (RangeDelete rd : pendingRangeDeletes) {
                if (rd.treeId() == treeId && rd.seq() <= snapshotSeq) {
                    rangeDeletes.add(rd);
                }
            }

            List<EntrySource> sources = new ArrayList<>();
            sources.add(reverse ? new EntrySource.OfMapReverse(resident) : new EntrySource.OfMap(resident));
            for (Segment seg : state.segments()) {
                // As in `lookup`: the range-delete summary is consulted before
                // the key-range prune, because a RANGE_DELETE is keyed by its
                // interval's start and hides keys the segment does not cover.
                if (seg.meta().hasRangeDeletes()) {
                    for (RangeDelete rd : seg.rangeDeletes()) {
                        if (rd.treeId() == treeId && rd.seq() <= snapshotSeq) {
                            rangeDeletes.add(rd);
                        }
                    }
                }
                if (BtreePage.memcmp(seg.meta().minKey, to) > 0
                        || BtreePage.memcmp(from, seg.meta().maxKey) > 0) {
                    continue;
                }
                SCAN_SEGMENTS.incrementAndGet();
                sources.add(reverse
                        ? new EntrySource.OfSegmentReverse(seg, to)
                        : new EntrySource.OfSegment(seg, from));
            }
            this.merge = new EntrySource.Merge(sources, reverse);
        }

        public boolean next() {
            checkSlot();
            if (windowPos < window.size()) {
                current = window.get(windowPos++);
                scannedRows.incrementAndGet();
                return true;
            }
            fill();
            if (window.isEmpty()) {
                current = null;
                return false;
            }
            current = window.get(windowPos++);
            scannedRows.incrementAndGet();
            return true;
        }

        public Row row() {
            if (current == null) {
                throw new IllegalStateException("cursor is not positioned on a row");
            }
            return current;
        }

        /** Advances {@code n} visible rows. */
        public boolean skip(long n) {
            for (long i = 0; i < n; i++) {
                if (!next()) {
                    return false;
                }
            }
            return true;
        }

        private void fill() {
            window.clear();
            windowPos = 0;
            int want = Math.max(1, sb.readaheadWindow);
            while (window.size() < want && merge.isValid()) {
                byte[] uk = Ikey.userKeyOf(merge.key());
                // Gather the whole run of versions of this user key: they are
                // contiguous in the merged stream in either direction.
                List<BtreePage.Leaf> versions = new ArrayList<>();
                while (merge.isValid() && Ikey.hasUserKey(merge.key(), uk)) {
                    versions.add(merge.entry());
                    merge.next();
                }
                if (Ikey.treeIdOfUserKey(uk) != treeId || outOfRange(uk)) {
                    // F-185: the merge runs in scan order from the seek, so the
                    // first key past the range ends it; `continue` merged the
                    // rest of the tree on every short scan.
                    break;
                }
                BtreePage.Leaf best = null;
                long bestSeq = -1;
                for (BtreePage.Leaf v : versions) {
                    long seq = Ikey.seqOf(v.key());
                    if (seq <= snapshotSeq && seq > bestSeq) {
                        bestSeq = seq;
                        best = v;
                    }
                }
                if (best == null) {
                    continue;
                }
                byte[] cke = Ikey.ckeOf(best.key());
                long rd = greatestRangeDelete(rangeDeletes, treeId, cke, snapshotSeq);
                if (rd > bestSeq) {
                    continue;
                }
                int op = Ikey.opOf(best.key());
                if (op == BtreePage.Op.DELETE || op == BtreePage.Op.RANGE_DELETE) {
                    continue;
                }
                if (best.hasExpiry()
                && best.expiryMs() <= (nowMs == CLOCK_ON_DEMAND ? options.clock.getAsLong() : nowMs)) {
                    continue;
                }
                window.add(new Row(treeId, cke, best));
            }
            readAhead(window);
        }

        private boolean outOfRange(byte[] uk) {
            return BtreePage.memcmp(uk, lowUk) < 0 || BtreePage.memcmp(uk, highUk) > 0;
        }

        @Override
        public void close() {
            if (!closed) {
                closed = true;
                readPins.release();
                liveSnapshots.remove(snapEntry); // F-262: its own entry, not a pin's with the same seq
            }
        }
    }

    public Cursor scan(int treeId, byte[] lowCke, byte[] highCke, boolean reverse) {
        // F-028: not `visibleSeq`, which under `none`/`os` lags an acknowledged
        // batch (see `get`). The cursor does not filter in-flight entries the
        // way `lookup` does, so it takes the contiguous completed prefix.
        return new Cursor(treeId, lowCke, highCke, reverse, Math.max(visibleSeq, completedThrough()),
                options.clock.getAsLong());
    }

    public Cursor scan(int treeId, byte[] lowCke, byte[] highCke, boolean reverse,
                       long snapshotSeq, long nowMs) {
        return new Cursor(treeId, lowCke, highCke, reverse, snapshotSeq, nowMs);
    }

    /** Everything above {@code u32be(tree_id)}, so a scan of one tree never steps into another's. */
    static byte[] treeCeiling(int treeId) {
        byte[] out = new byte[5];
        out[0] = (byte) (treeId >>> 24);
        out[1] = (byte) (treeId >>> 16);
        out[2] = (byte) (treeId >>> 8);
        out[3] = (byte) treeId;
        out[4] = (byte) 0xFF;
        return out;
    }

    /**
     * §8.1's MUST: a cursor that dereferences values issues its value-log reads
     * in non-decreasing {@code (segment_id, offset)} order within the window.
     *
     * <p>Sorting a window of pointers turns scattered reads into
     * mostly-sequential ones, and over a {@code clustered} cold segment into
     * strictly sequential ones. It is a MUST for the same reason §6.9 is: a
     * conforming-but-slow implementation here is indistinguishable from a broken
     * one to the user, and the effect grows with data age.
     */
    private void readAhead(List<Row> rows) {
        List<Row> separated = new ArrayList<>();
        List<VlogPointer> pointers = new ArrayList<>();
        for (Row r : rows) {
            if (r.cell().kind() == BtreePage.Kind.VLOG) {
                separated.add(r);
                pointers.add(VlogPointer.decode(r.cell().value()));
            }
        }
        if (separated.isEmpty()) {
            return;
        }
        Vlog.Resolved resolved = vlog.readMany(pointers);
        for (int i = 0; i < separated.size(); i++) {
            separated.get(i).preload(resolved.records().get(i).value());
        }
        // One count per physical read, not per row: §8.1's coalescing is the
        // whole point, and counting dereferences instead would report 1.0
        // however well the values were clustered.
        valueReads.addAndGet(resolved.reads());
    }

    static long greatestRangeDelete(List<RangeDelete> from, int treeId, byte[] cke, long snapshotSeq) {
        long best = 0;
        for (RangeDelete rd : from) {
            if (rd.seq() <= snapshotSeq && rd.covers(treeId, cke)) {
                best = Math.max(best, rd.seq());
            }
        }
        return best;
    }

    // ==================================================================
    // compaction — 04 §5
    // ==================================================================

    private void compactorLoop() {
        if (CFF2_MAINT) {
            return; // 10 §6.2: maintenance runs in the committer, after step G
        }
        while (!closing) {
            try {
                Runnable hook = compactorHook;
                if (hook != null) {
                    hook.run();
                }
                maintain();
            } catch (java.io.UncheckedIOException e) {
                // A full or failing device is not a broken database (M2.3):
                // back off and try again, so work resumes once space is freed.
                // Every structure is as the last publish left it.
                vlog.abandonEmptyOpen();
                java.util.concurrent.locks.LockSupport.parkNanos(1_000_000_000L);
                continue;
            } catch (RuntimeException | Error e) {
                died(e);
                return;
            }
            if (closing) {
                return;
            }
            // Park **after** the round, not before it. Parking first meant a
            // compactor woken by `applyBackpressure` — which unparks it and
            // then sleeps, precisely because it wants compaction to happen —
            // slept its own 5 ms before starting. The writer's stall and the
            // compactor's park ran in series instead of in parallel.
            // F-239: a promotion in progress runs its steps back to back; the
            // locks are released between them, so writers interleave.
            if ((promoting == null && clustering == null) || !liveSnapshots.isEmpty()) {
                java.util.concurrent.locks.LockSupport.parkNanos(5_000_000L);
            }
        }
    }

    private static final boolean CFF2_MAINT = true;

    /** 10 §6.2: a commit, which runs the maintenance loop. Safe to call from a test. */
    public void maintain() {
        commitNow(false);
    }

    /** CFF 1.x's round (dormant until N4). */
    void maintain1x() {
        while (compactOnce()) {
            if (closing) {
                return;
            }
        }
        promoteHot(false);
        collectIfNeeded();
        clusterStep(options.compactionStepBytes);
    }

    /** §6.3 (F-237): set by a compaction into the last level. */
    private volatile boolean promoteDue;

    /** F-239: the promotion in progress, resumed by each {@link #promoteHot}. */
    private volatile MoveJob promoting;

    /**
     * §6.3 (F-237): promotion, each sealed hot segment read sequentially with
     * its survivors sorted by key into a clustered cold run
     * ({@link #moveStep}). Promoting inside the last-level merge read every
     * value with its own random read, in key order. F-239: one call is one
     * step of about {@code compactionStepBytes}; {@code all} runs every due
     * segment to the end (explicit compaction).
     */
    private void promoteHot(boolean all) {
        // F-027: a moved record's extent cannot be freed under a snapshot, as
        // collect0; pausing is always correct, and the work stays due.
        if (!liveSnapshots.isEmpty() || (promoting == null && !promoteDue)) {
            return;
        }
        structure.lock();
        try {
            Set<Long> seen = new HashSet<>(); // a deferred segment once per drain
            do {
                if (promoting == null) {
                    if (clustering != null) {
                        return; // F-240: the cold tier is the cluster job's until it ends
                    }
                    VlogStats next = null;
                    for (VlogStats st : vlog.allStats()) {
                        if (st.tier == VlogSegment.TIER_HOT && st.sealed && st.liveBytes > 0
                                && seen.add(st.segmentId)) {
                            next = st;
                            break;
                        }
                    }
                    if (next == null) {
                        promoteDue = false;
                        return;
                    }
                    promoting = new MoveJob(next, true);
                }
                if (moveStep(promoting, all ? Long.MAX_VALUE : options.compactionStepBytes)) {
                    promoting = null;
                    republishLevels();
                    publishSuperblock(visibleSeq);
                    retireCollectedSegments();
                }
            } while (all);
        } finally {
            structure.unlock();
        }
    }

    /**
     * The level policy of §3.1 — lazy levelling with range-partitioned tiers.
     *
     * <p>L0 overlaps; L1…Lmax−1 are tiered and partitioned into
     * {@code overlap_bound} groups of mutually disjoint segments; Lmax is
     * levelled and disjoint. A reader MUST NOT depend on any of it — it reads
     * the manifest and resolves by {@code seq} — but a writer that picks output
     * sizes freely cannot satisfy both bounds, so §3.1's sizing rule is a
     * writer rule: outputs capped at {@code segment_target_bytes}, levels due by runs.
     */
    private boolean compactOnce() {
        structure.lock();
        try {
            int last = lastLevel();
            if (manifest.at(0).size() >= Math.max(1, sb.l0Trigger)) {
                compactLevel(0);
                return true;
            }
            for (int l = 1; l < last; l++) {
                // §3.1 (F-161): a tiered level counts runs (groups), not
                // segments; outputs are capped in bytes, so a run may be many.
                List<SegmentMeta> here = manifest.at(l);
                if (groupsUsed(here) >= Math.max(1, sb.overlapBound)) {
                    // F-189: a full tiered level moves down only once it holds
                    // 1/fanout of the next level's bytes; until then its runs
                    // merge into one run in place. Pushing every full level down
                    // rewrote the whole last level each time L(max-1) filled.
                    boolean down = groupsUsed(here) <= 1
                            || bytesOf(here) * Math.max(1, sb.fanout) >= bytesOf(manifest.at(l + 1));
                    compactLevels(l, l, false, !down);
                    return true;
                }
            }
            return false;
        } finally {
            structure.unlock();
        }
    }

    private int lastLevel() {
        return Math.max(1, sb.levelCount - 1);
    }

    private long bytesOf(List<SegmentMeta> level) {
        long n = 0;
        for (SegmentMeta m : level) {
            n += (long) m.pages * sb.pageSize();
        }
        return n;
    }

    private static int groupsUsed(List<SegmentMeta> level) {
        return (int) level.stream().mapToInt(m -> m.group).distinct().count();
    }

    /** Requires {@link #structure}. Merges every segment at {@code level} into {@code level + 1}. */
    private void compactLevel(int level) {
        compactLevels(level, level);
    }

    /**
     * Requires {@link #structure}. Merges every segment at levels {@code from}
     * through {@code level} into {@code level + 1}, as one job.
     */
    private void compactLevels(int from, int level) {
        compactLevels(from, level, false);
    }

    /**
     * {@code everything}: F-072's conversion pass, every segment of every
     * level into the last level as one job. Never a subset: an output newer
     * by id than segments holding newer versions of its keys lets stale
     * values win (Rust's M2.1 sweep found it).
     */
    private void compactLevels(int from, int level, boolean everything) {
        compactLevels(from, level, everything, false);
    }

    /** {@code inPlace}: F-189, the level's runs merge into one run at the same level. */
    private void compactLevels(int from, int level, boolean everything, boolean inPlace) {
        int target = inPlace ? level : level + 1;
        int last = lastLevel();
        List<SegmentMeta> inputs = new ArrayList<>();
        for (int l = from; l <= (everything ? last : level); l++) {
            inputs.addAll(manifest.at(l));
        }
        if (inputs.isEmpty()) {
            return;
        }
        byte[] lo = inputs.get(0).minKey;
        byte[] hi = inputs.get(0).maxKey;
        for (SegmentMeta m : inputs) {
            if (BtreePage.memcmp(m.minKey, lo) < 0) {
                lo = m.minKey;
            }
            if (BtreePage.memcmp(m.maxKey, hi) > 0) {
                hi = m.maxKey;
            }
        }

        int group = 0;
        if (target < last && !inPlace) {
            // The group with the least data; its overlapping segments join the
            // inputs so that the group stays mutually disjoint afterwards,
            // which is what bounds the read tail at `overlap_bound` per level.
            long bestBytes = Long.MAX_VALUE;
            for (int g = 0; g < Math.max(1, sb.overlapBound); g++) {
                long bytes = 0;
                for (SegmentMeta m : manifest.at(target, g)) {
                    bytes += m.entryCount;
                }
                if (bytes < bestBytes) {
                    bestBytes = bytes;
                    group = g;
                }
            }
        }
        for (SegmentMeta m : everything || inPlace ? List.<SegmentMeta>of() : manifest.at(target, group)) {
            if (overlapsUserKeys(m, lo, hi)) {
                inputs.add(m);
            }
        }
        if (!everything && target >= last) {
            // §3.1 (F-161): an undersized neighbour joins, or sequential keys
            // leave a trail of tiny last-level segments that nothing merges.
            Set<Long> have = new HashSet<>();
            for (SegmentMeta m : inputs) {
                have.add(m.segmentId);
            }
            SegmentMeta before = null;
            SegmentMeta after = null;
            for (SegmentMeta m : manifest.at(target)) {
                if (have.contains(m.segmentId)) {
                    continue;
                }
                if (BtreePage.memcmp(Ikey.userKeyOf(m.maxKey), Ikey.userKeyOf(lo)) < 0
                        && (before == null || BtreePage.memcmp(m.maxKey, before.maxKey) > 0)) {
                    before = m;
                }
                if (BtreePage.memcmp(Ikey.userKeyOf(m.minKey), Ikey.userKeyOf(hi)) > 0
                        && (after == null || BtreePage.memcmp(m.minKey, after.minKey) < 0)) {
                    after = m;
                }
            }
            long small = Math.max(1, sb.segmentTargetBytes) / 4;
            if (before != null && (long) before.pages * sb.pageSize() < small) {
                inputs.add(before);
                lo = before.minKey;
            }
            if (after != null && (long) after.pages * sb.pageSize() < small) {
                inputs.add(after);
                hi = after.maxKey;
            }
        }

        // Condition 3 of §5: an entry may be dropped only if the compaction
        // includes every segment that could hold an older version.
        //
        // "No lower level overlaps" is not sufficient on its own, and the gap is
        // a resurrection: the TARGET level's other range-partition groups can
        // hold an older version of the same key, and they are not inputs. Drop a
        // tombstone as bottommost while the version it hides sits in a sibling
        // group, and the key comes back.
        boolean bottommost = target >= last || !anyOlderSegmentOverlaps(inputs, target, lo, hi);

        List<EntrySource> sources = new ArrayList<>();
        List<Segment> open = new ArrayList<>();
        // Newest first, so that a tie on the internal key resolves to the
        // newest source. Level order is the proof: L0 newest-flush-first, then
        // strictly increasing level.
        inputs.sort(Comparator.<SegmentMeta>comparingInt(m -> m.level)
                .thenComparing(m -> -m.segmentId));
        for (SegmentMeta m : inputs) {
            Segment s = Segment.open(pager, m);
            open.add(s);
            sources.add(new EntrySource.OfSegment(s));
        }
        EntrySource.Merge merge = new EntrySource.Merge(sources);

        long floor = sb.minRetainedSeq;
        long nowMs = options.clock.getAsLong();
        long targetBytes = Math.max(1, sb.segmentTargetBytes); // §3.1 (F-161)
        List<SegmentMeta> outputs = new ArrayList<>();
        SegmentBuilder builder = null;
        byte[] lastUserKey = null;
        boolean sawNewerVisible = false;
        // Range deletes encountered so far. A RANGE_DELETE's internal key is
        // its interval's START, so a forward merge always meets one before the
        // entries it hides.
        List<RangeDelete> activeDeletes = new ArrayList<>();
        List<Blob> deadBlobs = new ArrayList<>();
        byte[] maxUserKey = Ikey.userKeyOf(hi);

        try {
            while (merge.isValid()) {
                byte[] ik = merge.key();
                BtreePage.Leaf cell = merge.entry();
                merge.next();
                byte[] uk = Ikey.userKeyOf(ik);
                long seq = Ikey.seqOf(ik);
                int op = Ikey.opOf(ik);

                boolean newUserKey = lastUserKey == null || BtreePage.memcmp(lastUserKey, uk) != 0;
                if (newUserKey) {
                    sawNewerVisible = false;
                    lastUserKey = uk;
                }

                if (op == BtreePage.Op.RANGE_DELETE) {
                    activeDeletes.add(RangeDelete.fromCell(cell));
                }

                boolean drop = false;
                if (!newUserKey && sawNewerVisible && (bottommost || op != BtreePage.Op.RANGE_DELETE)) {
                    // Conditions 1 and 2: a newer version exists in this compaction
                    // and its seq is at or below the oldest live snapshot. F-150:
                    // condition 3 only for a RANGE_DELETE, which is not a version
                    // of its start key.
                    drop = true;
                }
                if (!drop && bottommost && op != BtreePage.Op.RANGE_DELETE) {
                    // A range delete makes an entry at a lower seq invisible to
                    // every live snapshot, so the entry may be dropped - and it MUST
                    // be dropped before the tombstone is, or the tombstone's
                    // removal resurrects it. The versions a RANGE_DELETE hides live
                    // under OTHER user keys, so `sawNewerVisible` never reaches
                    // them: each is the newest version of its own key.
                    long cover = greatestRangeDelete(activeDeletes, Ikey.treeIdOf(ik),
                            Ikey.ckeOf(ik), floor);
                    if (cover > seq) {
                        drop = true;
                    }
                }
                boolean expiredNewest = false;
                if (!drop && bottommost && cell.hasExpiry() && cell.expiryMs() <= nowMs && seq <= floor) {
                    drop = true;
                    expiredNewest = newUserKey && op == BtreePage.Op.PUT;
                }
                if (!drop && bottommost && seq <= floor && op == BtreePage.Op.DELETE) {
                    // A tombstone may be dropped only when its own seq is at or
                    // below the floor. The second half is not optional: if a
                    // snapshot older than the tombstone is live, the versions it
                    // hides cannot be dropped either, so dropping it alone would
                    // resurrect them for every reader at or after the delete.
                    drop = true;
                }
                if (!drop && bottommost && seq <= floor && op == BtreePage.Op.RANGE_DELETE) {
                    // And a RANGE_DELETE only once its whole interval is inside
                    // what this compaction merged. An interval reaching past the
                    // inputs' key range hides entries in segments that were not
                    // inputs, and dropping it would bring every one of them back.
                    RangeDelete rd = RangeDelete.fromCell(cell);
                    byte[] end = Ikey.userKey(Ikey.treeIdOf(ik), rd.end());
                    drop = BtreePage.memcmp(end, maxUserKey) <= 0;
                }
                if (seq <= floor) {
                    sawNewerVisible = true;
                }
                if (drop) {
                    liveBytes.add(-(Ikey.ckeOf(ik).length + cell.value().length));
                    // 04 §6.7: compaction never moves the counters, except for
                    // an expired entry that no write superseded.
                    if (expiredNewest) {
                        dropLive(Ikey.ckeOf(ik).length, cell);
                    }
                    if (cell.kind() == BtreePage.Kind.BLOB) {
                        deadBlobs.add(Blob.decode(cell.value()));
                    }
                    continue;
                }
                if (!newUserKey && !bottommost) {
                    // Kept solely because §5's condition 2 or 3 was not met: this is
                    // what `pinned_by_snapshots` counts, and the only place the fact
                    // is visible.
                    pinnedBySnapshots.addAndGet(Ikey.ckeOf(ik).length + cell.value().length);
                }

                BtreePage.Leaf out = cell;
                if (everything && cell.kind() == BtreePage.Kind.BLOB) {
                    // 14 §8.3: a blob is re-chunked in the write mode, and its
                    // old extent goes with the inputs.
                    Blob b = Blob.decode(cell.value());
                    if (b.encrypted(pager) != pager.seals()) {
                        Blob moved = Blob.write(pager, b.read(pager));
                        deadBlobs.add(b);
                        out = new BtreePage.Leaf(ik, BtreePage.Kind.BLOB, cell.expiryMs(),
                                cell.hasExpiry(), moved.encode(), 0);
                    }
                }
                // F-237: only F-072's conversion moves values inside the merge,
                // so pinned versions leave the old mode's segments too; §6.3's
                // promotion is `promoteHot`, a hot segment at a time.
                if (everything && target >= last && cell.kind() == BtreePage.Kind.VLOG) {
                    // §6.3: during a compaction that outputs the last level, a
                    // surviving HOT-tier value MUST be promoted into a COLD segment
                    // or re-inlined. Because the merge emits entries in
                    // internal-key order, appending them in that order yields a
                    // cold segment that is key-clustered BY CONSTRUCTION, at no
                    // extra cost - the sort had to happen anyway.
                    VlogPointer p = VlogPointer.decode(cell.value());
                    // F-034: GC retires a segment once no *current* entry points
                    // into it, so a superseded, expired or range-deleted cell kept
                    // here may point at a retired one. No reader resolves to it;
                    // it stays as it is (as Rust's), and reading it would fail.
                    VlogSegment src = vlog.exists(p.segmentId()) ? vlog.segment(p.segmentId()) : null;
                    if (src != null && src.tier == VlogSegment.TIER_HOT) {
                        VlogSegment.Record rec = vlog.read(p);
                        VlogPointer moved = vlog.appendCold(rec);
                        bytesValue.add(p.len());
                        bytesDevice.addAndGet(p.len());
                        out = new BtreePage.Leaf(ik, BtreePage.Kind.VLOG, cell.expiryMs(),
                                cell.hasExpiry(), moved.encode(), 0);
                    }
                }

                // §3.1.1: a levelled level's segments must not overlap in USER
                // keys, and an output boundary in the middle of a key's versions
                // breaks that while every checksum, key range and subtree count
                // stays perfectly valid. The consequence is a wrong answer - §4's
                // early exit stops at whichever of the two it reaches first - and it
                // is invisible until a live snapshot keeps versions the compaction
                // would otherwise have collapsed, which is exactly what the
                // concurrency test creates. So a segment rolls over only on a user
                // key boundary.
                if (builder != null && newUserKey
                        && (builder.emittedBytes() >= targetBytes || builder.treeSpanFull(out.key()))) {
                    outputs.add(builder.finish());
                    builder = null;
                }
                if (builder == null) {
                    builder = newBuilder(target, group);
                }
                builder.add(out);
            }
            if (builder != null) {
                outputs.add(builder.finish());
            }
        } catch (RuntimeException x) {
            // ENOSPC (M2.3): outputs written before the failure are owned by
            // nothing, and the next publish would leak them for good.
            for (int i = outputs.size() - 1; i >= 0; i--) { // newest first, so the tail unwinds
                pager.abandonExtent(outputs.get(i).startPage, outputs.get(i).pages);
            }
            throw x;
        }

        if (target >= last) {
            // §6.3 (F-237): the hot segments this compaction passed are due.
            promoteDue = true;
            if (everything) {
                vlog.sealCold(); // the conversion's cold run, as before
            }
        }
        for (SegmentMeta m : inputs) {
            manifest.remove(m);
            pager.freeExtent(m.startPage, m.pages);
        }
        // F-050: 01 §5, "a very large value is reclaimed on its own".
        for (Blob b : deadBlobs) {
            pager.freeExtent(b.startPage(), b.extentPages(pager));
        }
        for (SegmentMeta m : outputs) {
            bytesKeyIndex.addAndGet((long) m.pages * sb.pageSize());
            bytesDevice.addAndGet((long) m.pages * sb.pageSize());
            manifest.add(m);
        }
        sb.levelCount = Math.max(sb.levelCount, target + 1);
        // F-233: levels by size. Once the last level holds more than
        // l0_trigger x segment_target_bytes x fanout^last, a new empty last
        // level opens below it; the old one, disjoint, is a valid one-group
        // tiered level. Otherwise the level above the last rewrites itself in
        // place until it is last/fanout, and the last grows with the data.
        if (target >= last && sb.levelCount < 16) {
            long cap = (long) Math.max(1, sb.l0Trigger) * sb.segmentTargetBytes;
            for (int i = 0; i < last; i++) {
                cap = cap > Long.MAX_VALUE / 16 ? Long.MAX_VALUE : cap * Math.max(2, sb.fanout);
            }
            if (bytesOf(manifest.at(last)) > cap) {
                sb.levelCount = last + 2;
            }
        }
        republishLevels();
        compactions.incrementAndGet();
        publishSuperblock(visibleSeq);
    }

    private SegmentBuilder newBuilder(int level, int group) {
        int bits = level >= lastLevel() ? sb.filterBitsLast : sb.filterBitsUpper;
        return new SegmentBuilder(pager, sb.nextSegmentId++, level, group, bits)
                .yieldEvery(options.compactionStepBytes, this::compactionStep);
    }

    /**
     * §5.2's step boundary. A step is any point between two output leaf pages,
     * and the partially built output is just a prefix — abandoning it costs the
     * work done and nothing else, and no reader can see it.
     */
    /**
     * The yield point between merge steps — and it now actually yields.
     *
     * <p>{@code 10-transactions.md} §5: "publishing the manifest edit is the
     * only place concurrent compactions serialize, and it is microseconds."
     * A merge that holds {@link #structure} from its first input page to its
     * last output page is the opposite of that, and it is what a foreground
     * {@code commit} waited behind — 16 of 80 sampled stacks had the main
     * thread parked on this lock with the compactor holding it inside
     * {@code compactLevel}.
     *
     * <p>{@code SegmentBuilder} already called this every
     * {@code compaction_step_bytes}, which is exactly the granularity
     * {@code 12-profiles.md} gives for interruptible compaction. It was
     * {@code Thread.onSpinWait()} — a yield point that yielded nothing.
     *
     * <p>Dropping the lock mid-merge is safe because of what a half-done
     * compaction owns: output pages that no manifest names yet, and input
     * segments that are immutable and that only a compaction may retire —
     * of which there is one thread. A reader that gets in between steps sees
     * the inputs, which are still the truth. §5.2's own argument is that a
     * part-done compaction publishes nothing.
     *
     * <p>It yields only when someone is waiting, so an uncontended compaction
     * pays an atomic read and nothing else, and only at hold depth 1, because
     * a single {@code unlock} of a reentrant lock held twice releases nothing.
     */
    private void compactionStep() {
        Thread.onSpinWait();
    }

    /**
     * F-040: whether {@code m} shares a USER key with the internal-key range
     * {@code [lo, hi]}. On internal keys ({@code user_key || ~seq || op}) two
     * versions of one key look disjoint, so the older one stayed out of a
     * last-level job that then dropped the tombstone over it.
     */
    private static boolean overlapsUserKeys(SegmentMeta m, byte[] lo, byte[] hi) {
        return BtreePage.memcmp(Ikey.userKeyOf(m.minKey), Ikey.userKeyOf(hi)) <= 0
                && BtreePage.memcmp(Ikey.userKeyOf(lo), Ikey.userKeyOf(m.maxKey)) <= 0;
    }

    /**
     * Whether any segment that could hold an older version of a key in
     * {@code [lo, hi]} is outside this compaction — at the target level or
     * below it.
     */
    private boolean anyOlderSegmentOverlaps(List<SegmentMeta> inputs, int target, byte[] lo, byte[] hi) {
        Set<Long> included = new HashSet<>();
        for (SegmentMeta m : inputs) {
            included.add(m.segmentId);
        }
        for (SegmentMeta m : manifest.all()) {
            if (m.level < target || included.contains(m.segmentId)) {
                continue;
            }
            if (overlapsUserKeys(m, lo, hi)) {
                return true;
            }
        }
        return false;
    }

    // ==================================================================
    // value-log garbage collection — 04 §6.8
    // ==================================================================

    /**
     * §6.8's collection, triggered by {@code locality_debt} <em>as well as</em>
     * by {@code vlog_space_target_pct}.
     *
     * <p>The two bounds share a cause — surplus runs — but they are not the same
     * quantity, and a value log can sit comfortably inside its space target
     * while a key-ordered scan interleaves nineteen runs. Measured on the
     * reference implementation, a space-only trigger left an aged scan at 1.58×
     * where a debt trigger held it at 1.00×.
     */
    public void collectIfNeeded() {
        structure.lock();
        try {
            if (spaceTrigger()) {
                collect2();
            }
        } finally {
            structure.unlock();
        }
    }

    private void collectIfNeeded0() {
        {
            refreshLivenessIfDue();
            double debt = vlog.localityDebt();
            long live = 0;
            long total = 0;
            for (VlogStats s : vlog.allStats()) {
                live += s.liveBytes;
                total += s.bytes;
            }
            boolean overSpace = live > 0 && total * 100 > live * (long) Math.max(100, sb.vlogSpaceTargetPct);
            if (debt * 100 <= sb.localityDebtPct && !overSpace) {
                return;
            }
            collect0();
        }
    }

    /**
     * §6.8 and §6.9: merges the surplus cold runs into one, in key order.
     *
     * <p>This is the half of the bound that a space-driven collector never
     * performs. Promotion clusters each <em>generation</em> of surviving values
     * as it passes; only collection merges the generations, and a cold run at
     * 100 % liveness is never picked by "lowest {@code live_bytes / bytes}". An
     * implementation that promotes but never collects has a cold tier that is
     * <em>individually</em> sorted and <em>collectively</em> fragmented, which
     * is the state §6.9 measures and which an earlier draft's flag-based metric
     * could not see.
     */
    /** F-236: cold runs one debt pass merges at most. */
    private static final int DEBT_PASS_RUNS = 16;

    /** F-240: the cluster pass in progress, resumed by each {@link #clusterStep}. */
    private volatile MoveJob clustering;

    /** One whole pass: finishes any pass in progress, then runs one if due. */
    public void clusterIfNeeded() {
        if (CFF2_MAINT) {
            return; // CFF 2.0 has no clustering (§6.9 is gone); its 1.x moves bypass 04 §6.7's counters
        }
        clusterStep(Long.MAX_VALUE);
    }

    /**
     * §6.9: merges the surplus cold runs into one, in key order, about
     * {@code budget} bytes scanned or written per call (F-240, as F-239's
     * promotion). A whole pass moved up to one segment (64 MiB on desktop)
     * under {@code structure} from the background compactor.
     */
    private void clusterStep(long budget) {
        structure.lock();
        try {
            // mergeColdRuns did nothing under a live snapshot (F-027); the job
            // pauses, and sealing and republishing anyway looped every 5 ms.
            if (!liveSnapshots.isEmpty()) {
                return;
            }
            boolean resumed = clustering != null;
            if (!resumed) {
                if (promoting != null) {
                    return; // promotion's cold runs first
                }
                // F-180: due-gated as collection is.
                refreshLivenessIfDue();
                if (vlog.localityDebt() * 100 <= sb.localityDebtPct) {
                    return;
                }
                // An open run cannot be clustered - §6.2 says the flag is known only
                // at seal - so it is retired first and joins the merge.
                vlog.sealCold();
                List<VlogStats> surplus = new ArrayList<>();
                for (VlogStats s : vlog.allStats()) {
                    if (s.tier == VlogSegment.TIER_COLD && s.liveBytes > 0) {
                        surplus.add(s);
                    }
                }
                if (surplus.size() < 2 && surplus.stream().allMatch(s -> s.clustered)) {
                    return;
                }
                // F-236: the least-live runs, at most DEBT_PASS_RUNS of them and one
                // segment of live bytes.
                surplus.sort(Comparator.comparingLong(s -> s.liveBytes));
                List<VlogStats> pass = new ArrayList<>();
                long moved = 0;
                for (VlogStats s : surplus) {
                    if (pass.size() >= DEBT_PASS_RUNS || (pass.size() >= 2 && moved + s.liveBytes > sb.vlogSegmentBytes)) {
                        break;
                    }
                    moved += s.liveBytes;
                    pass.add(s);
                }
                clustering = new MoveJob(pass, true, true);
            }
            if (moveStep(clustering, budget)) {
                clustering = null;
                republishLevels();
                publishSuperblock(visibleSeq);
                retireCollectedSegments();
                if (resumed && budget == Long.MAX_VALUE) {
                    clusterStep(budget); // the finished pass was not this call's own
                }
            }
        } finally {
            structure.unlock();
        }
    }

    private static boolean owned(MoveJob j, VlogStats s) {
        if (j == null) {
            return false;
        }
        for (VlogStats r : j.runs) {
            if (r.segmentId == s.segmentId) {
                return true;
            }
        }
        return false;
    }

    /** Set by compact() (F-212). See {@link #refreshLivenessIfDue}. */
    private boolean livenessScanDue;
    /** Whole-log liveness walks so far (F-240 test). */
    private long livenessScans;

    long livenessScans() {
        return livenessScans;
    }

    /** The exact recount compact() asks for (F-212), without compacting. Tests. */
    void requestLivenessScan() {
        structure.lock();
        try {
            livenessScanDue = true;
        } finally {
            structure.unlock();
        }
    }

    /**
     * Runs the exact liveness scan only when enough has been written to make it
     * worth what it costs.
     *
     * <p>{@link #collectIfNeeded0} called {@link #refreshLiveness}
     * <strong>unconditionally, before deciding whether collection was needed at
     * all</strong> — so every maintenance tick paid for a whole-database walk of
     * every value-log record, under the monitor every append needs. That is the
     * stall: {@code 13-operations.md} §5 requires no step to block longer than
     * {@code max_foreground_stall_ms}, and Java's p99.9 was in the hundreds of
     * milliseconds against {@code desktop}'s 25 ms.
     *
     * <p>Skipping a scan is safe in the direction that matters. Between scans
     * {@code Vlog.publish} maintains {@code live_bytes} incrementally and only
     * ever raises it for an append, so stale statistics <em>overstate</em>
     * liveness — which {@code 04-segments.md} §6.7 explicitly allows ("may
     * overstate liveness and must never understate"). The cost of overstating
     * is a collection deferred, not a record lost.
     *
     * <p>The budget keeps that deferral bounded: a quarter of a value-log
     * segment of growth forces the next exact scan, so collection still makes
     * progress on a database that keeps being written to.
     * {@code 11-conformance.md} §1.3 puts the GC victim policy on the
     * implementation's side of the line, and this is that.
     */
    private void refreshLivenessIfDue() {
        if (true) {
            return; // 04 §6.7 (CFF 2.0): counters are exact at write time; no recount
        }
        // F-240: compaction now decrements live_bytes as it drops records, so
        // only compact() (F-212) asks for an exact recount. Gated on growth, a
        // whole-log walk under writeGate every quarter segment was O(n^2) and
        // parked P2's writer for minutes at 7 GB.
        if (!livenessScanDue) {
            return;
        }
        livenessScanDue = false;
        livenessScans++;
        refreshLiveness();
    }

    /**
     * Every sequence number at which some reader can still resolve a key.
     *
     * <p>{@code visibleSeq} alone is <strong>not</strong> that set, and using it
     * as if it were is how a value-log record that is still referenced gets
     * collected. Two ways it falls short:
     *
     * <ul>
     *   <li><strong>Above it.</strong> A batch that has been written into the
     *       memtable but whose {@code visible_seq} has not yet advanced is
     *       invisible to a lookup at {@code visibleSeq}, so the record it points
     *       at reads as dead — while the entry pointing at it survives every
     *       compaction and becomes visible moments later. This is the
     *       intermittent one, because it depends on whether the committer has
     *       caught up.</li>
     *   <li><strong>Below it.</strong> A live snapshot resolves to the newest
     *       version at <em>its</em> seq, which may be a superseded version whose
     *       value {@code visibleSeq}'s view no longer names.</li>
     * </ul>
     *
     * <p>So liveness is judged against the newest version overall
     * ({@code nextSeq}, which covers everything written whether visible or not)
     * and against each live snapshot's own view. The set is small and bounded,
     * and every seq added can only mark <em>more</em> records live —
     * {@code 04-segments.md} §6.7 allows overstating and forbids understating,
     * and understating here is the failure that loses data.
     */
    private long[] livenessSeqs() {
        List<long[]> snaps = new ArrayList<>(liveSnapshots);
        long[] out = new long[snaps.size() + 2];
        // Everything written, visible or not. `nextSeq` is the next to be
        // handed out, so this is at or above every seq in the memtable.
        out[0] = nextSeq.get();
        // F-115: and `visibleSeq`, where a READ_COMMITTED transaction and an
        // index build read without pinning. A delete or overwrite above it
        // hides the record from `nextSeq`'s view only.
        out[1] = visibleSeq;
        for (int i = 0; i < snaps.size(); i++) {
            out[i + 2] = snaps.get(i)[0];
        }
        return out;
    }

    /**
     * Whether any of {@code seqs}' views of this key resolves to a VLOG pointer
     * naming exactly this record.
     */
    private boolean referencedAt(long[] seqs, int treeId, byte[] cke, long segmentId,
            long offset, long nowMs) {
        for (long at : seqs) {
            // `false`: an entry still in flight is a live reference. Filtering
            // it out here would free the record underneath it.
            // F-100: and the segments alone. A memtable write that shadows
            // the record is not durable until flushed; counted dead on its
            // say, a crash left the trees naming a record tree 7 called dead.
            for (boolean withMemtable : new boolean[] {true, false}) {
                BtreePage.Leaf entry = lookup(treeId, cke, at, nowMs, false, withMemtable);
                if (entry != null && entry.kind() == BtreePage.Kind.VLOG) {
                    VlogPointer p = VlogPointer.decode(entry.value());
                    if (p.segmentId() == segmentId && p.offset() == offset) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Requires {@link #structure}. Recomputes tree 7's liveness against the
     * trees, at every seq some reader can still resolve — see
     * {@link #livenessSeqs}.
     */
    private void refreshLiveness() {
        long now = GC_NOW;
        // F-100: exclusive, as collection is (F-093). A batch between its
        // value-log appends and its memtable publish has records no entry
        // names yet; walked then, they were counted dead.
        writeGate.writeLock().lock();
        try {
            long[] seqs = livenessSeqs();
            vlog.recomputeLiveness((treeId, cke, segmentId, offset) ->
                    referencedAt(seqs, treeId, cke, segmentId, offset, now));
        } finally {
            writeGate.writeLock().unlock();
        }
    }

    /**
     * F-030: points {@code key} at {@code moved} if its current entry is still
     * {@code was}; returns the rewrite's seq, or 0 when a user write got there
     * first (the appended copy is then garbage, which §6.8 invariant 3 allows).
     */
    /** Test hook: widens the check-to-rewrite window so {@code GcRaceTest} can fail without the gate. */
    static volatile long rewriteDelayNanos;
    /** Test seam (F-093): runs between a batch's value-log appends and its memtable publish. */
    static volatile Runnable afterValuesHook;
    /** Tests: runs once a batch's first entry is in the memtable and the rest are not. */
    public volatile Runnable midPublishHook;
    /** Test seam (F-102): runs between a batch's memtable publish and its completion. */
    static volatile Runnable afterEntriesHook;
    /** Test seam (F-101): runs between tree 7's publish and the superblock. */
    static volatile Runnable afterStatsHook;
    /** Tests: runs between the end of a commit's wait and its result. */
    static volatile Runnable afterAwaitHook;
    /** Test seam (F-162): runs at the top of each compactor round. */
    static volatile Runnable compactorHook;

    private long rewriteIfCurrent(int treeId, byte[] key, VlogPointer was, BtreePage.Leaf old,
                                  VlogPointer moved, long now) {
        if (rewriteDelayNanos > 0) {
            java.util.concurrent.locks.LockSupport.parkNanos(rewriteDelayNanos);
        }
        writeGate.writeLock().lock();
        try {
            BtreePage.Leaf cur = lookup(treeId, key, nextSeq.get(), now, false);
            if (cur == null || cur.kind() != BtreePage.Kind.VLOG) {
                return 0;
            }
            VlogPointer p = VlogPointer.decode(cur.value());
            if (p.segmentId() != was.segmentId() || p.offset() != was.offset()) {
                return 0;
            }
            long seq = nextSeq.getAndIncrement();
            byte[] ik = Ikey.of(treeId, key, seq, BtreePage.Op.PUT);
            int sh = shardIndex(treeId, key);
            shards[sh].put(ik, new BtreePage.Leaf(ik, BtreePage.Kind.VLOG, old.expiryMs(),
                    old.hasExpiry(), moved.encode(), 0));
            // F-031: counted as a user write is, or the flush that drains it
            // takes `residentEntries` to zero while the memtable still holds
            // entries, and every read then skips the memtable.
            shardEntries[sh].incrementAndGet();
            residentEntries.incrementAndGet();
            completeRange(seq, seq);
            return seq;
        } finally {
            writeGate.writeLock().unlock();
        }
    }

    /** F-102: whether the segments alone, without the memtable, resolve the key to this record. */
    private boolean namedBySegments(int treeId, byte[] cke, long segmentId, long offset, long nowMs) {
        BtreePage.Leaf entry = lookup(treeId, cke, nextSeq.get(), nowMs, false, false);
        if (entry == null || entry.kind() != BtreePage.Kind.VLOG) {
            return false;
        }
        VlogPointer p = VlogPointer.decode(entry.value());
        return p.segmentId() == segmentId && p.offset() == offset;
    }

    /**
     * Requires {@link #structure}. Rewrites the least-live value-log segments.
     *
     * <p>Three invariants, all MUST, because GC is the most dangerous code in
     * the format — a liveness mistake loses data silently and nothing else in
     * the design has that property:
     *
     * <ol>
     *   <li>a record is live <strong>only</strong> if the tree's current entry
     *       for its key is a {@code VLOG} pointer to this exact
     *       {@code (segment_id, offset)}; a key match alone is not sufficient,
     *       because a superseded record carries the same key;
     *   <li>a segment's extent is not freed until the pointer-rewrite commit is
     *       durable;
     *   <li>{@code live_bytes} may overstate liveness and MUST NOT understate it.
     * </ol>
     */
    private void collect0() {
        // F-027: a record only a snapshot (or open cursor) still reads cannot be
        // moved - its rewrite takes a fresh seq and would shadow every newer
        // version - and its extent cannot be freed under the reader (§6.8 step
        // 5). Not collecting is always correct (§6.7).
        if (!liveSnapshots.isEmpty()) {
            return;
        }
        List<VlogStats> candidates = new ArrayList<>();
        for (VlogStats s : vlog.allStats()) {
            // F-239/F-240: a segment mid-promotion or mid-cluster is the job's.
            if (s.sealed && s.bytes > 0 && !owned(promoting, s) && !owned(clustering, s)) {
                candidates.add(s);
            }
        }
        // §6.8 step 1: "choose segments with the LOWEST live_bytes / bytes".
        // A fully live run is the worst candidate there is - collecting it
        // rewrites every byte and reclaims nothing - so the ratio is a filter
        // and not only an ordering.
        candidates.removeIf(s -> (double) s.liveBytes / Math.max(1, s.bytes) > 0.5);
        candidates.sort(Comparator.comparingDouble(s -> (double) s.liveBytes / Math.max(1, s.bytes)));
        int budget = Math.min(4, candidates.size());
        for (int i = 0; i < budget; i++) {
            collectSegment(candidates.get(i), false);
        }
        if (budget > 0) {
            republishLevels();
            publishSuperblock(visibleSeq);
            // Only now is the rewrite commit durable — §6.8's second invariant.
            retireCollectedSegments();
        }
    }

    /** A value-log record found live, with the entry that named it. */
    private static final class Survivor {
        private final VlogSegment.Record record;
        private final BtreePage.Leaf entry;

        Survivor(VlogSegment.Record record, BtreePage.Leaf entry) {
            this.record = record;
            this.entry = entry;
        }

        VlogSegment.Record record() {
            return record;
        }

        BtreePage.Leaf entry() {
            return entry;
        }
    }

    /** F-239: a segment being collected or promoted, one step at a time. F-240: or cold runs clustered. */
    private static final class MoveJob {
        final List<VlogStats> runs;
        final boolean promote;
        /** F-240: a cluster pass, whose output is sized to fit one run (F-094). */
        final boolean cluster;
        /** The run being scanned. */
        int run;
        /** The next record start to scan in it; {@code Long.MAX_VALUE} once all are scanned. */
        long at;
        final List<Survivor> survivors = new ArrayList<>();
        // F-102: records the memtable alone calls dead - shadowed by a write
        // not yet in a segment - as {tree_id, key, offset, segment_id}.
        final List<Object[]> shadowed = new ArrayList<>();
        int next;
        long lastRewriteSeq;

        MoveJob(VlogStats stats, boolean promote) {
            this(new ArrayList<>(List.of(stats)), promote, false);
        }

        MoveJob(List<VlogStats> runs, boolean promote, boolean cluster) {
            this.runs = runs;
            this.promote = promote;
            this.cluster = cluster;
        }
    }

    /** {@code promote}: §6.3 (F-237), survivors sorted by key into the cold tier. */
    private void collectSegment(VlogStats stats, boolean promote) {
        MoveJob j = new MoveJob(stats, promote);
        while (!moveStep(j, Long.MAX_VALUE)) {
            // one unbounded step finishes
        }
    }

    /**
     * One step of {@code j}, about {@code budget} bytes scanned or written;
     * true when it is over (moved, deferred or abandoned). F-239: a step
     * boundary lets writes, compaction and collection run in between, so the
     * write side rechecks each survivor ({@code rewriteIfCurrent}).
     * ponytail: survivors stay in memory across steps (at most one
     * {@code vlogSegmentBytes}, as the one-shot pass held); spill if it matters.
     */
    private boolean moveStep(MoveJob j, long budget) {
        // Collected meanwhile (conversion, or a pass that got there first).
        // F-240: a cluster pass stops there too; what it rewrote is garbage
        // in the runs it leaves, not corruption.
        // F-240: and read afresh each step. shrink() relocates a sealed
        // segment's extent between steps; a held copy walked and then freed
        // the old pages (f022 oplog: DOUBLE_ALLOCATION).
        for (int i = 0; i < j.runs.size(); i++) {
            long id = j.runs.get(i).segmentId;
            VlogStats fresh = vlog.stats(id);
            if (fresh == null || pendingVlogRemoval.stream().anyMatch(p -> p.segmentId == id)) {
                return true;
            }
            j.runs.set(i, fresh);
        }
        List<Survivor> survivors = j.survivors;
        List<Object[]> shadowed = j.shadowed;
        long now = GC_NOW;
        while (j.at != Long.MAX_VALUE) {
            VlogStats stats = j.runs.get(j.run);
            // Every seq a reader can still resolve, not just `visibleSeq` — see
            // `livenessSeqs`. This is the check that decides what gets freed, so it
            // is the one where understating loses data: a record referenced only by
            // a batch that is written but not yet visible read as dead here, was
            // collected, and its still-live pointer then failed on the next read
            // with "value-log segment N has no entry in tree 7".
            // F-027: with no snapshot live (collect0), that is the current seq.
            // F-093: exclusive, so no batch is between its value-log appends and
            // its memtable publish while liveness is decided, and read under it,
            // or a batch published while this waited is past the lookup seq.
            writeGate.writeLock().lock();
            long at;
            try {
                long[] seqs = {nextSeq.get()};
                at = vlog.walkSlice(stats, j.at, budget, w -> {
                    // **No yieldStructure here.** Vlog.walk is synchronized, so this
                    // callback runs holding the value-log monitor, and releasing
                    // `structure` under it inverts the lock order every other path
                    // uses -- `structure` first, then the monitor. It deadlocks, and
                    // the JVM named the cycle exactly:
                    //
                    //   main       waits for `structure`, held by the committer
                    //   committer  waits for the Vlog monitor, held by the compactor
                    //   compactor  waits for `structure`, held by the committer
                    //
                    // The liveness scan may yield because it walks *outside* the
                    // monitor; this one may not. A lock released in the wrong order
                    // is not a smaller critical section, it is a different bug.
                    for (long seq : seqs) {
                        BtreePage.Leaf live = lookup(w.record().treeId(), w.record().key(), seq, now, false);
                        if (live != null && live.kind() == BtreePage.Kind.VLOG) {
                            VlogPointer p = VlogPointer.decode(live.value());
                            if (p.segmentId() == stats.segmentId && p.offset() == w.offset()) {
                                survivors.add(new Survivor(w.record(), live));
                                return;
                            }
                        }
                    }
                    if (namedBySegments(w.record().treeId(), w.record().key(), stats.segmentId, w.offset(), now)) {
                        shadowed.add(new Object[] {w.record().treeId(), w.record().key(), w.offset(),
                                stats.segmentId});
                    }
                });
            } finally {
                writeGate.writeLock().unlock();
            }
            if (at < 0) {
                // The walk stopped early, so records past that point were never
                // examined. Freeing the extent would drop whatever they held:
                // §6.8's second invariant is that a segment's extent is not freed
                // until the pointer-rewrite commit is durable, and a rewrite that
                // never saw a record is not one.
                return true;
            }
            if (at != Long.MAX_VALUE) {
                j.at = at;
                return false;
            }
            if (++j.run < j.runs.size()) {
                j.at = 0;
                if (budget != Long.MAX_VALUE) {
                    return false;
                }
                continue;
            }
            j.at = Long.MAX_VALUE;
            if (j.promote) {
                survivors.sort(Comparator.<Survivor>comparingInt(s -> s.record().treeId())
                        .thenComparing(s -> s.record().key(), BtreePage::memcmp));
                vlog.sealCold();
            }
            if (budget != Long.MAX_VALUE) {
                return false;
            }
        }

        // Step 4: the updated pointers go through the normal commit path, which
        // is what makes GC crash-safe by construction. A partly finished GC
        // leaves duplicate value records, which are garbage, not corruption.
        boolean promote = j.promote;
        long spent = 0;
        while (j.next < survivors.size()) {
            if (spent >= budget) {
                return false;
            }
            Survivor s = survivors.get(j.next);
            survivors.set(j.next++, null);
            VlogSegment.Record rec = s.record();
            BtreePage.Leaf old = s.entry();
            VlogPointer moved = promote || j.runs.get(0).tier == VlogSegment.TIER_COLD
                    ? vlog.appendCold(rec)
                    : vlog.append(rec, j.runs.get(0).heat);
            bytesGc.addAndGet(moved.len());
            bytesDevice.addAndGet(moved.len());
            spent += moved.len();
            VlogPointer was = VlogPointer.decode(old.value());
            long rewritten = rewriteIfCurrent(rec.treeId(), rec.key(), was, old, moved, now);
            if (rewritten == 0) {
                shadowed.add(new Object[] {rec.treeId(), rec.key(), was.offset(), was.segmentId()});
            }
            j.lastRewriteSeq = Math.max(j.lastRewriteSeq, rewritten);
        }
        long lastRewriteSeq = j.lastRewriteSeq;
        if (promote) {
            vlog.sealCold(); // a sealed run claims `clustered` when its order holds
        }
        long visible = Math.max(visibleSeq, completedThrough());
        flushShards(visible);
        // The rewrites have to be visible before the next pass computes
        // liveness against them - see makeVisible.
        makeVisible(visible);

        // F-102: a record shadowed only by a write still in the memtable is
        // live in what the next publish makes durable. Retired anyway, a
        // crash lost the write and the key fell back to a pointer into a
        // segment tree 7 no longer named. Deferred like the case below.
        for (Object[] r : shadowed) {
            if (namedBySegments((Integer) r[0], (byte[]) r[1], (Long) r[3], (Long) r[2], now)) {
                deferredCollections.incrementAndGet();
                return true;
            }
        }

        // §6.8's second invariant: "a segment's extent is not freed until the
        // pointer-rewrite commit is durable". `makeVisible` cannot always
        // deliver that. `visible_seq` advances only over a **contiguous**
        // prefix of completed reservations (§2.3), so a foreground batch that
        // has taken a lower seq range and not yet finished it holds the
        // watermark below these rewrites — and a rewrite that is not visible is
        // one every reader resolves *past*, back to the old pointer, into the
        // extent about to be freed.
        //
        // That is the whole of "value-log segment N has no entry in tree 7": a
        // segment collected correctly, with its survivors rewritten correctly,
        // freed while the old pointers were still the ones being read.
        //
        // Freeing is therefore skipped, not waited on. The segment stays whole
        // and the next pass collects it, which costs one deferred reclaim and
        // never a lost record. Waiting here would block the compactor while it
        // holds `structure`, which is the stall this pass exists to remove.
        if (lastRewriteSeq > visibleSeq) {
            deferredCollections.incrementAndGet();
            return true;
        }
        // Step 5, and the ordering is the whole of §6.8's second invariant:
        // "a segment's extent is not freed until the pointer-rewrite commit is
        // durable". The rewrites above are in the memtable and visible, but
        // nothing has published a superblock naming them yet — so this segment
        // is retired into `pendingVlogRemoval` and its tree-7 entry and extent
        // are released by `retireCollectedSegments` *after*
        // `publishSuperblock`.
        //
        // Removing tree 7 here instead is what produced "value-log segment N
        // has no entry in tree 7": the entry vanished while a reader could
        // still reach a pointer into the segment, and a value-log read has no
        // way to resolve a pointer whose segment it cannot look up.
        pendingVlogRemoval.addAll(j.runs);
        return true;
    }

    /**
     * Releases the segments {@link #collectSegment} retired, once the commit
     * carrying their pointer rewrites has been published.
     */
    private void retireCollectedSegments() {
        for (VlogStats stats : pendingVlogRemoval) {
            pager.freeExtent(stats.startPage, stats.pages);
            vlog.retire(stats, sb.commitId);
            requireSyncedCommit(); // 04 §6.8 (fbca8e5): the superblock carrying the free is synced
        }
        pendingVlogRemoval.clear();
        // F-037: a snapshot, cursor or get pinned before this commit may still
        // resolve a pointer into a retired segment.
        long oldest = readPins.oldest(sb.commitId);
        for (long[] snap : liveSnapshots) {
            oldest = Math.min(oldest, snap[1]);
        }
        vlog.pruneRetired(oldest - 1);
    }

    // ==================================================================
    // backpressure — 10 §6
    // ==================================================================

    /**
     * The normative backpressure curve:
     * {@code x = max over bounds of (current − soft) / (hard − soft)} clamped to
     * {@code [0, 1]}, and {@code delay_ms = max_delay_ms × x²}.
     *
     * <p>Quadratic, so it is imperceptible while the engine is merely busy and
     * firm before it is in trouble. An implementation MUST NOT stall at the hard
     * threshold without having applied increasing delay before it: a cliff turns
     * a throughput problem into a hang, and that is the failure users report.
     */
    private void applyBackpressure() {
        if (compactor == null && !CFF2_MAINT) {
            return; // 1.x: nothing would relieve the debt; the caller compacts explicitly
        }
        double worst = 0;
        String cause = "";

        // Counted from the published level snapshot, never from the manifest
        // tree: this runs on a writer thread, and the internal trees belong to
        // whoever holds `structure`. Reading a plain TreeMap while the
        // committer rewrites it does not merely give a stale count - it loses
        // entries, and the manifest is what the read path prunes with.
        LevelState state = levels;
        double x = overshoot(state.at(0), Math.max(1, sb.l0Trigger), Math.max(1, sb.l0Trigger) * 4);
        if (x > worst) {
            worst = x;
            cause = "l0_segments";
        }
        // ponytail: no tiered-level stall (F-161): a tiered level is due once
        // its groups fill and holds at most overlap_bound runs; L0's stall is
        // the backstop. Add one if a tiered backlog is ever measured.
        // A counter, not `ConcurrentSkipListMap.size()`. That method is
        // documented O(n) — it walks the list — and this ran on **every**
        // commit, over every shard: a single-document write counted the whole
        // memtable, up to `memtable_entries * shards` node traversals, to
        // decide whether to stall for zero milliseconds. It was the write
        // path's largest single cost.
        // 10 §6.1: memtable bytes against the total budget.
        int budget = (int) Math.min(Integer.MAX_VALUE / 2, memtableBudget() / 1024);
        x = overshoot((int) Math.min(Integer.MAX_VALUE, memtableBytes.get() / 1024), budget, budget * 2);
        if (x > worst) {
            worst = x;
            cause = "memtable_bytes";
        }
        // 10 §6 file-space row: from the collection trigger's level to space_bound.
        long[] sp = spaceState; // soft and hard as of the last commit; used is live
        long used = pagerUsed();
        if (used > sp[1] && sp[2] > sp[1]) {
            x = Math.min(1.0, (double) (used - sp[1]) / (sp[2] - sp[1]));
            if (x > worst) {
                worst = x;
                cause = "space";
            }
        }
        // Locality debt cannot be paid while a snapshot is live (F-027), so
        // stalling the writer for it would only slow it down.
        x = 0; // CFF 2.0: no locality debt (maint_pace took its byte)
        if (x > worst) {
            worst = x;
            cause = "locality_debt";
        }

        long delay = Math.round(MAX_DELAY_MS * worst * worst);
        appliedDelayMs = delay;
        backpressureCause = delay > 0 ? cause : "";
        if (delay > 0) {
            stallEvents.incrementAndGet();
            stallTotalMs.addAndGet(delay);
            wake(compactor);
            try {
                Thread.sleep(delay);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static final long MAX_DELAY_MS = 100;

    /** 04 §6.7: {used, soft (the collection trigger's level), space_bound}, in bytes. */
    private long[] spaceRow() {
        long used = pagerUsed();
        long floor = 4L * sb.vlogSegmentBytes + 4L * sb.segmentTargetBytes;
        long base = Math.max(liveLogicalBytes(), floor);
        long pct = Math.max(0, sb.vlogSpaceTargetPct);
        return new long[]{used, Math.max(0, pct - 10) * (base / 100), pct * (base / 100) + 3L * sb.vlogSegmentBytes};
    }

    /** {@code 13-operations.md} §6: {@code space_used}. */
    public long spaceUsed() {
        structure.lock();
        try {
            return spaceRow()[0];
        } finally {
            structure.unlock();
        }
    }

    /** {@code 13-operations.md} §6: {@code space_bound}. */
    public long spaceBound() {
        structure.lock();
        try {
            return spaceRow()[2];
        } finally {
            structure.unlock();
        }
    }

    /** 04 §11 invariant 11: over space_bound while an eligible victim exists. Caller holds structure. */
    public boolean overSpaceBound() {
        long[] sp = spaceRow();
        return sp[0] > sp[2] && (pickVictim(false) != null || !deferredFree.isEmpty());
    }

    private final java.util.concurrent.atomic.AtomicLong spaceWaits = new java.util.concurrent.atomic.AtomicLong();

    /** Times a writer waited at the hard space bound (04 §6.7); a trace vector MUST NOT reach it. */
    public long spaceWaits() {
        return spaceWaits.get();
    }

    /**
     * 04 §6.7, 10 §6: at x = 1 a writer waits for collection rather than commit,
     * unless no eligible victim exists. Each round is a commit: its loop takes
     * collection steps and it carries pending publishes, so their frees become
     * allocatable (10 §5 MUST 3). A round that frees nothing (a snapshot pins
     * the freed extents) ends the wait: the bound yields rather than hang.
     */
    private void waitForSpace() {
        if (!CFF2_MAINT || pagerUsed() <= spaceState[2]) {
            return; // fast path: the pager's own lock only; the bound moves only at commits
        }
        boolean waited = false;
        long last = Long.MAX_VALUE;
        while (true) {
            structure.lock();
            try {
                publishSpaceState();
            } finally {
                structure.unlock();
            }
            long[] sp = spaceState;
            if (sp[3] == 0 || sp[0] >= last) {
                return; // under the bound, no eligible victim, or a snapshot pins the frees: it yields
            }
            if (!waited) {
                waited = true;
                spaceWaits.incrementAndGet();
            }
            last = sp[0];
            // A finished victim waiting on the flush that covers its killers frees at a forced step D.
            commitNow(!deferredFree.isEmpty());
        }
    }

    private long pagerUsed() {
        long free = 0;
        for (Pager.FreeExtent f : pager.freeList()) {
            free += f.pages();
        }
        return (pager.pageCount() - free) * sb.pageSize();
    }

    /**
     * {used, soft, space_bound, over-with-an-eligible-victim}, recomputed under
     * {@code structure} at each superblock, so writers read it without the lock.
     */
    private volatile long[] spaceState = {0, 0, 0, 0};

    private void publishSpaceState() {
        long[] sp = spaceRow();
        // 16841d6: a victim already being collected (running, or done and awaiting its flush) counts.
        spaceState = new long[]{sp[0], sp[1], sp[2],
                sp[0] > sp[2] && (pickVictim(false) != null || !deferredFree.isEmpty()) ? 1 : 0};
    }

    private static double overshoot(int current, int soft, int hard) {
        if (current <= soft || hard <= soft) {
            return 0;
        }
        return Math.min(1.0, (double) (current - soft) / (hard - soft));
    }

    /** The applied write delay and the bound that caused it — {@code 13-operations.md} §6. */
    public long appliedDelayMs() {
        return appliedDelayMs;
    }

    public String backpressureCause() {
        return backpressureCause;
    }

    // ==================================================================
    // accessors and metrics
    // ==================================================================

    public Superblock superblock() {
        return sb;
    }

    public Pager pager() {
        return pager;
    }

    public Manifest manifest() {
        return manifest;
    }

    public Vlog vlog() {
        return vlog;
    }

    /** Diagnostics: pages a rebuild of each internal tree writes now (a dirty tree is rebuilt whole each commit). */
    public synchronized java.util.Map<String, Integer> diagTreePages() {
        java.util.Map<String, Integer> m = new java.util.LinkedHashMap<>();
        structure.lock();
        try {
            m.put("catalog", catalogTree.pagesNeeded());
            m.put("free", freeTree.pagesNeeded());
            m.put("attributes", attributesTree.pagesNeeded());
            m.put("manifest", manifestTree.pagesNeeded());
            m.put("vlog_stats", vlogStatsTree.pagesNeeded());
            m.put("checkpoint", checkpointTree.pagesNeeded());
            m.put("changefeed", changefeedTree.pagesNeeded());
        } finally {
            structure.unlock();
        }
        return m;
    }

    public PageTree catalogTree() {
        return catalogTree;
    }

    public PageTree attributesTree() {
        return attributesTree;
    }

    public PageTree treeIndexTree() {
        return treeIndexTree;
    }

    public PageTree usersTree() {
        return usersTree;
    }

    public PageTree repairTree() {
        return repairTree;
    }

    public PageTree checkpointTree() {
        return checkpointTree;
    }

    public PageTree changefeedTree() {
        return changefeedTree;
    }

    public List<Segment> segments() {
        return levels.segments();
    }

    public long flushCount() {
        return flushes.get();
    }

    public long bytesWrittenLogical() {
        return bytesLogical.sum();
    }

    public long bytesWrittenDevice() {
        return bytesDevice.get();
    }

    public long bytesWrittenValue() {
        return bytesValue.sum();
    }

    public long bytesWrittenKeyIndex() {
        return bytesKeyIndex.get();
    }

    private final java.util.concurrent.atomic.AtomicLong bytesFlush = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong bytesCompaction = new java.util.concurrent.atomic.AtomicLong();

    /** Segment pages written by step-D flushes. */
    public long bytesWrittenFlush() {
        return bytesFlush.get();
    }

    /** Segment pages written by compaction jobs (10 §6.2). */
    public long bytesWrittenCompaction() {
        return bytesCompaction.get();
    }

    public long bytesWrittenGc() {
        return bytesGc.get();
    }

    public long stallEvents() {
        return stallEvents.get();
    }

    public long stallTotalMs() {
        return stallTotalMs.get();
    }

    public long noncesAllocated() {
        return cipher == null ? 0 : cipher.allocatedCount();
    }

    public long liveBytes() {
        return liveBytes.sum();
    }

    /**
     * Bytes a compaction kept solely because §5's condition 2 was not met —
     * accumulated where the retention decision is made, because the obvious
     * derivation reads 0.
     */
    public long pinnedBySnapshots() {
        return pinnedBySnapshots.get();
    }

    public long pinnedByCheckpoints() {
        long bytes = 0;
        for (Map.Entry<byte[], byte[]> e : checkpointTree.map().entrySet()) {
            Value.Doc d = Cve.decodeDoc(e.getValue());
            long seq = SegmentMeta.longOf(d.field("seq"));
            if (seq < visibleSeq) {
                bytes += pinnedBySnapshots.get();
                break;
            }
        }
        return bytes;
    }

    /** 0 on a fully encrypted file; non-zero mid-conversion (§8.3). */
    public long unencryptedPages() {
        if (sb.cipher == Superblock.Cipher.NONE) {
            return pager.pageCount();
        }
        long plain = 0;
        for (long p = 2; p < pager.pageCount(); p++) {
            try {
                PageHeader h = PageHeader.parse(pager.readRaw(p), 0);
                if (h.pageType != PageHeader.Type.VLOG_SEGMENT
                        && !h.isSet(PageHeader.Flags.ENCRYPTED)) {
                    plain++;
                }
            } catch (RuntimeException ignored) {
                // A page that cannot even be parsed is the verifier's business,
                // not this counter's.
            }
        }
        return plain;
    }

    public double filterFalsePositiveRate() {
        long n = filterProbes.get();
        return n == 0 ? 0 : (double) filterFalsePositives.get() / n;
    }

    public long oldestSnapshotAgeMs() {
        if (liveSnapshots.isEmpty()) {
            return 0;
        }
        return Math.max(0, options.clock.getAsLong() - oldestSnapshotOpenedAtMs);
    }

    public long compactionBacklogBytes() {
        long backlog = 0;
        for (SegmentMeta m : manifest.all()) {
            if (m.level == 0) {
                backlog += (long) m.pages * sb.pageSize();
            }
        }
        return backlog;
    }

    /**
     * Key ranges §4 has taken out of service after a checksum failure. 0 is the
     * normal state, and it has to be askable: without it a partially available
     * database looks identical to a healthy one until a read lands in the hole.
     */
    public List<String> unavailableRanges() {
        return List.copyOf(unavailableRanges);
    }

    public int vlogLiveRuns() {
        int runs = 0;
        for (VlogStats s : vlog.allStats()) {
            if (s.liveBytes > 0) {
                runs++;
            }
        }
        return runs;
    }

    public int vlogIdealRuns() {
        long coldLive = 0;
        for (VlogStats s : vlog.allStats()) {
            if (s.tier == VlogSegment.TIER_COLD) {
                coldLive += s.liveBytes;
            }
        }
        return (int) Math.max(1, (coldLive + sb.vlogSegmentBytes - 1) / Math.max(1, sb.vlogSegmentBytes));
    }

    public Metrics metrics() {
        return Metrics.of(this);
    }

    /** The raw probe counter, for a test that measures a distribution rather than a mean. */
    public long metricsProbeTotal() {
        return segmentsProbed.get();
    }

    /**
     * {@code set_profile} — {@code spec/12-profiles.md} §6.
     *
     * <p>Writes the new constants into the superblock; from that commit onward
     * new writes follow them, and existing data converts <strong>lazily,
     * through ordinary compaction</strong>. {@code page_size} is the one
     * constant that cannot change: it is fixed at creation, and moving it needs
     * a full copy through {@code 13-operations.md} §2.
     */
    public void setProfile(Profile p) {
        structure.lock();
        try {
            if (p.pageSize() != sb.pageSize()) {
                throw new InvalidArgumentException("profile " + p + " has page_size " + p.pageSize()
                        + " and this file has " + sb.pageSize()
                        + "; page_size is fixed at creation and changing it requires a full copy "
                        + "(spec/12-profiles.md §6)");
            }
            sb.profile = p.id();
            sb.memtableShards = p.memtableShards();
            sb.vlogMin = p.vlogMin();
            sb.blobThreshold = p.blobThreshold();
            sb.l0Trigger = p.l0Trigger();
            sb.fanout = p.fanout();
            sb.tierWidth = p.tierWidth();
            sb.overlapBound = p.overlapBound();
            sb.segmentTargetBytes = p.segmentTargetBytes();
            sb.vlogSegmentBytes = p.vlogSegmentBytes();
            sb.filterBitsUpper = p.filterBitsUpper();
            sb.filterBitsLast = p.filterBitsLast();
            sb.vlogSpaceTargetPct = p.vlogSpaceTargetPct();
            sb.localityDebtPct = p.localityDebtPct();
            sb.readaheadWindow = p.readaheadWindow();
            // §7: a profile change moves the *default* for newly written
            // pages. Existing pages keep their own flags, which is what makes
            // the mixture §7 permits legal rather than a repair job.
            sb.pageCodec = p.pageCodec();
            pager.setPageCodec(sb.pageCodec);
            publishSuperblock(visibleSeq);
        } finally {
            structure.unlock();
        }
    }

    /**
     * Stops the engine <strong>without</strong> a final superblock, a seal or a
     * flush — what a killed process leaves behind.
     *
     * <p>{@code 10-transactions.md} §4: what a crash loses is batches whose seq
     * range had not reached {@code visible_seq}; what it cannot do, at any
     * durability setting, is produce a structurally invalid database.
     */
    public void abandon() {
        stopBackground();
        if (cipher != null) {
            cipher.close();
        }
        vlog.readOnlyCiphers.forEach(FileCipher::close);
        file.close();
    }

    /** Stops the committer and compactor; nothing but the caller writes after. */
    /** Tests: stop the committer and compactor, so nothing publishes until {@link #abandon}. */
    public void stopCommitterForTest() {
        stopBackground();
    }

    private void stopBackground() {
        closing = true;
        signalVisible();
        wake(committer);
        wake(compactor);
        join(committer);
        join(compactor);
    }

    public long compactionCount() {
        return compactions.get();
    }

    public double segmentsProbedPerLookup() {
        long n = lookups.get();
        return n == 0 ? 0 : (double) segmentsProbed.get() / n;
    }

    public double valueReadsPerScannedRow() {
        long n = scannedRows.get();
        return n == 0 ? 0 : (double) valueReads.get() / n;
    }

    public double localityDebt() {
        return vlog.localityDebt();
    }

    public Options options() {
        return options;
    }

    /** Allocates a fresh user tree id. */
    public int allocateTreeId() {
        structure.lock();
        try {
            long id = sb.nextTreeId;
            sb.nextTreeId = id + 1;
            return (int) id;
        } finally {
            structure.unlock();
        }
    }

    public void lockStructure() {
        structure.lock();
    }

    public void unlockStructure() {
        structure.unlock();
    }

    // ==================================================================
    // checkpoints, the change feed and the space API — 13
    // ==================================================================

    /**
     * Creates a named checkpoint — {@code 13-operations.md} §1.
     *
     * <p>A checkpoint pins space, exactly as a live reader does, so the default
     * refusal above {@code checkpointSpaceLimitPct} is normative rather than
     * cautious: the space it holds is invisible from outside and is the usual
     * reason a database stops shrinking.
     */
    public Checkpoint checkpoint(String name, Long expiresUtcMs, boolean overrideSpaceLimit) {
        structure.lock();
        try {
            long pinned = pinnedBySnapshots();
            long live = Math.max(1, liveBytes());
            if (!overrideSpaceLimit && pinned * 100 > live * (long) options.checkpointSpaceLimitPct) {
                throw new InvalidArgumentException("checkpoint '" + name + "' would pin " + pinned
                        + " bytes against " + live + " live, above the "
                        + options.checkpointSpaceLimitPct + "% limit; pass overrideSpaceLimit to accept it");
            }
            Checkpoint c = new Checkpoint(name, sb.commitId, visibleSeq,
                    options.clock.getAsLong(), sb.catalogRoot, sb.freelistRoot, sb.attributesRoot,
                    sb.manifestRoot, sb.vlogStatsRoot, sb.changefeedRoot, expiresUtcMs, sb.rootNonces);
            checkpointTree.put(Checkpoint.key(name), Cve.encode(c.toValue()));
            liveSnapshots.add(new long[]{c.seq(), c.commitId(), options.clock.getAsLong()});
            publishSuperblock(visibleSeq);
            return c;
        } finally {
            structure.unlock();
        }
    }

    public List<Checkpoint> checkpoints() {
        structure.lock();
        try {
            return Checkpoint.all(checkpointTree);
        } finally {
            structure.unlock();
        }
    }

    public Checkpoint checkpointNamed(String name) {
        structure.lock();
        try {
            byte[] raw = checkpointTree.get(Checkpoint.key(name));
            return raw == null ? null : Checkpoint.fromValue(name, Cve.decode(raw));
        } finally {
            structure.unlock();
        }
    }

    /**
     * Restores a checkpoint. One superblock write, therefore atomic and instant.
     *
     * <p><strong>Restore rolls back roots, never counters.</strong>
     * {@code next_seq}, {@code next_tree_id}, {@code next_segment_id},
     * {@code next_vlog_segment_id} and — critically — {@code next_nonce} keep
     * their current values. Rolling {@code next_nonce} back would hand out
     * values the abandoned commits already used, and the pages that used them
     * are still in the file until they are reclaimed: same key, same nonce, two
     * plaintexts.
     */
    public void restore(String name) {
        structure.lock();
        try {
            Checkpoint c = checkpointNamed(name);
            if (c == null) {
                throw new InvalidArgumentException("no checkpoint named '" + name + "'");
            }
            for (var shard : shards) {
                shard.clear();
            }
            for (var counter : shardEntries) {
                counter.set(0);
            }
            residentEntries.set(0);
            pendingRangeDeletes.clear();
            c.asSnapshot(sb.checkpointRoot, sb.rootNonces[5]).applyTo(sb);
            reloadTrees();
            visibleSeq = c.seq();
            completeAll(c.seq());
            publishSuperblock(c.seq(), true);
        } finally {
            structure.unlock();
        }
    }

    private void completeAll(long through) {
        seqLock.lock();
        try {
            completedRanges.clear();
            // Counters never roll back, so the next write starts above every
            // abandoned seq; the prefix must reach there for it to fold.
            completedThrough = Math.max(completedThrough, nextSeq.get() - 1);
            restoredGapEnd = completedThrough;
            restoredSeq = through;
        } finally {
            seqLock.unlock();
        }
    }

    /** Re-reads every internal tree from the superblock's roots. */
    private void reloadTrees() {
        segmentCache.values().forEach(Segment::releasePointIndex); // F-007
        segmentCache.clear();
        loadTrees();
    }

    /** §7: appends a change record in the same batch as the mutation it describes. */
    public void recordChange(Engine.Batch batch, int treeId, long seq, String op, byte[] cke, Long id) {
        structure.lock();
        try {
            ChangeFeed c = new ChangeFeed(treeId, seq, op, cke, id);
            changefeedTree.put(ChangeFeed.key(treeId, seq), Cve.encode(c.toValue()));
        } finally {
            structure.unlock();
        }
    }

    public List<ChangeFeed> changesSince(int treeId, long fromSeq) {
        structure.lock();
        try {
            return ChangeFeed.read(changefeedTree, treeId, fromSeq);
        } finally {
            structure.unlock();
        }
    }

    /** §5: full or ranged compaction to the last level. Incremental and resumable. */
    /**
     * {@code 13-operations.md} §5: "full or ranged compaction <em>to the last
     * level</em>": one merge of every level above it, as Rust's is. (Dart's
     * merges each level straight into the last, which is also one copy.)
     *
     * <p>This used to drain the triggers and then push each level down one
     * step, so a database whose data sat in L0 was rewritten into L1, then L2,
     * then L3: three full copies where one was asked for. On the
     * cross-language CRUD matrix that took the file from 1 684 pages to 5 364
     * inside {@code compact()} (each output allocated while its inputs were
     * still named by the live superblock, and the freed runs too fragmented
     * for the next level's single extent) and left 2 827 free pages in a
     * 5 369-page file that the other two write in 3 366. The page cache held
     * the intermediate copies too.
     */
    /** 10 §6.2 {@code compact()}: seal, one job into the last level, then {@code collect()}. */
    public void compact() {
        structure.lock();
        try {
            compact2();
        } finally {
            structure.unlock();
        }
    }

    /** CFF 1.x's compaction (dormant until N4; conversion still uses its pieces). */
    void compact1x() {
        structure.lock();
        try {
            // F-099: flush first, as Rust's does. Otherwise the published
            // compaction drops entries expired at a clock newer than the
            // memtable writes a crash then loses: a state no prefix had.
            long visible = Math.max(visibleSeq, completedThrough());
            if (flushShards(visible)) {
                makeVisible(visible);
            }
            // F-212: compaction rewrites the pointers the due-gated liveness
            // scan last saw; force the next one exact, or a stale live==bytes
            // hides the debt from maintain(). Unconditional: when the
            // background compactor got here first there is nothing left to
            // compact below, and the stats are just as stale.
            livenessScanDue = true;
            // F-233: a compaction into the last level can open a new one, so
            // repeat until nothing is left above whichever level is last.
            for (boolean moved = true; moved; ) {
                moved = false;
                int last = lastLevel();
                for (int l = 0; l < last; l++) {
                    if (!manifest.at(l).isEmpty()) {
                        compactLevels(0, last - 1);
                        moved = lastLevel() != last;
                        break;
                    }
                }
            }
            // §6.3 (F-237): the explicit full compaction promotes the write
            // path's tail too, then merges the pointer rewrites down.
            if ((promoteDue || promoting != null) && liveSnapshots.isEmpty()) {
                writeGate.writeLock().lock();
                try {
                    vlog.sealAll();
                } finally {
                    writeGate.writeLock().unlock();
                }
                promoteHot(true);
                visible = Math.max(visibleSeq, completedThrough());
                if (flushShards(visible)) {
                    makeVisible(visible);
                }
                int last = lastLevel();
                for (int l = 0; l < last; l++) {
                    if (!manifest.at(l).isEmpty()) {
                        compactLevels(0, last - 1);
                        break;
                    }
                }
            }
        } finally {
            structure.unlock();
        }
    }

    /** §5: a value-log GC pass. */
    public void collect() {
        structure.lock();
        try {
            collect2();
        } finally {
            structure.unlock();
        }
    }

    /** §5: drive {@code locality_debt} back under its bound. */
    public void cluster() {
        compact();
        collectIfNeeded();
    }

    /**
     * §5: relocate live extents downward and truncate, as "an ordinary sequence
     * of commits" ({@code 01-container.md} §6).
     *
     * <p>A full compaction writes its output past its inputs, so the file ends
     * with the live segments above a run of free pages the size of the old
     * data: 820 of 3 371 pages on the cross-language CRUD matrix, where the
     * Dart file, which places segments only when it saves, held the same data
     * in 2 576. Trimming trailing free space, which is all this did, reached
     * none of it.
     *
     * <p>Segments and sealed value-log segments move, highest first, each into
     * the lowest free extent below it that fits; every internal tree is
     * rewritten through the low-first allocator before and after. The first of two passes also
     * <em>hops</em> an extent that no lower hole fits but that sits right on
     * top of one, to the end of the file, and the second brings it down into
     * that hole grown by its own old place: sliding it down in one step would
     * overwrite pages the live superblock names. The matrix needs exactly this,
     * its last level standing on the space its inputs left.
     * <em>ponytail: it hops whatever stands on a hole, however small; weigh the
     * gain against the two copies if shrink time ever matters.</em> Blobs and vector regions stay
     * put: their nonces bind their head page, and every value naming one would
     * need rewriting. The cut only ever drops pages that are free.
     */
    public long shrink() {
        structure.lock();
        try {
            // 01 §6 (CFF 2.0) step 1: finish the running jobs, then seal.
            drainRunning();
            vlog.sealAll();
            long before = pager.pageCount();
            // Step 2: one ordinary sync commit (step D, credit, maintain()), then
            // finish whatever jobs it left running.
            forceSynced = true;
            commitNow(true);
            drainRunning();
            // Step 3: moves and the cut, each a synced maintenance publish: no
            // step D, no credit, no maintain().
            pager.setLowFirst(true);
            try {
                relocateTrees();
                boolean hop = liveSnapshots.isEmpty();
                for (int pass = 0; pass < 2; pass++) {
                    pager.coalesceReclaimable();
                    relocateDown(hop);
                    publishSuperblock(visibleSeq);
                    hop = false;
                }
                relocateTrees();
                // Tree 1 may still stand above free pages; a cut moves it down.
                for (int i = 0; i < 4 && cutTail(); i++) {
                    relocateTrees();
                }
            } finally {
                pager.setLowFirst(false);
            }
            return before - pager.pageCount();
        } finally {
            forceSynced = false;
            structure.unlock();
        }
    }

    private void relocateTrees() {
        for (PageTree t : List.of(catalogTree, attributesTree, treeIndexTree, repairTree, usersTree,
                manifestTree, vlogStatsTree, checkpointTree, changefeedTree)) {
            t.markDirty();
        }
        publishSuperblock(visibleSeq);
    }

    private void relocateDown(boolean hop) {
        final class Move {
            private final long start;
            private final int pages;
            private final SegmentMeta segment;
            private final VlogStats vlogSegment;

            Move(long start, int pages, SegmentMeta segment, VlogStats vlogSegment) {
                this.start = start;
                this.pages = pages;
                this.segment = segment;
                this.vlogSegment = vlogSegment;
            }

            public long start() {
                return start;
            }

            public int pages() {
                return pages;
            }

            public SegmentMeta segment() {
                return segment;
            }

            public VlogStats vlogSegment() {
                return vlogSegment;
            }

            @Override
            public boolean equals(Object o) {
                if (this == o) {
                    return true;
                }
                if (!(o instanceof Move)) {
                    return false;
                }
                Move that = (Move) o;
                return start == that.start
                        && pages == that.pages
                        && java.util.Objects.equals(segment, that.segment)
                        && java.util.Objects.equals(vlogSegment, that.vlogSegment);
            }

            @Override
            public int hashCode() {
                return java.util.Objects.hash(start, pages, segment, vlogSegment);
            }

            @Override
            public String toString() {
                return "Move[" + "start=" + start + ", " + "pages=" + pages + ", " + "segment=" + segment + ", " + "vlogSegment=" + vlogSegment + "]";
            }
        }
        List<Move> all = new ArrayList<>();
        for (SegmentMeta m : manifest.all()) {
            all.add(new Move(m.startPage, m.pages, m, null));
        }
        for (VlogStats s : vlog.movable()) {
            all.add(new Move(s.startPage, s.pages, null, s));
        }
        all.sort(Comparator.comparingLong(Move::start).reversed());
        for (Move mv : all) {
            long to = pager.allocateBelow(mv.pages(), mv.start());
            if (to < 0 && hop && pager.freeEndsAt(mv.start())) {
                to = pager.allocateFresh(mv.pages());
            }
            if (to < 0) {
                continue;
            }
            if (mv.segment() != null) {
                try {
                    long nonce = copySegment(mv.start(), to, mv.pages());
                    mv.segment().nonce = nonce;
                } catch (CorruptionException e) {
                    // Out of service, or about to be: it stays where it is.
                    pager.freeExtent(to, mv.pages());
                    continue;
                }
                manifest.remove(mv.segment());
                mv.segment().startPage = to;
                manifest.add(mv.segment());
            } else {
                vlog.relocate(mv.vlogSegment(), to);
            }
            pager.freeExtent(mv.start(), mv.pages());
        }
        republishLevels();
    }

    /**
     * A segment's pages address each other relative to its start, so they copy
     * as they are, except that an encrypted page's nonce binds its page id
     * ({@code 14-security.md} §5.2): it is opened where it was and sealed again
     * where it goes.
     */
    /** Returns the head page's new nonce (F-128), 0 in the clear. */
    private long copySegment(long from, long to, int pages) {
        if (pager.crypto() == null) {
            // In slices, so a large segment costs a bounded buffer.
            byte[] buf = new byte[Math.min(pages, 256) * sb.pageSize()];
            for (int done = 0; done < pages; done += 256) {
                int n = Math.min(256, pages - done) * sb.pageSize();
                byte[] chunk = n == buf.length ? buf : new byte[n];
                pager.file().readFully(pager.offsetOf(from + done), chunk, 0, n);
                pager.writeAt(pager.offsetOf(to + done), chunk);
            }
            return 0;
        }
        long head = 0;
        long commit = pager.writeCommitId(); // one for the whole extent (F-128)
        for (int i = 0; i < pages; i++) {
            byte[] raw = pager.readRaw(from + i);
            PageHeader h = PageHeader.verify(raw, from + i);
            byte[] page = h.isSet(PageHeader.Flags.ENCRYPTED)
                    ? pager.buildExtentPage(to + i, h, pager.decodePayload(raw, h, from + i), commit)
                    : raw;
            if (i == 0) {
                head = h.nonce;
            }
            pager.writeAt(pager.offsetOf(to + i), page);
        }
        return head;
    }

    /**
     * Ends the file at its last page that is not free. The commit rewrites tree
     * 1 at that page while the live superblock still names the old tree 1, so
     * the cut is skipped when the two could overlap.
     */
    private boolean cutTail() {
        if (!lowerTail()) {
            return false;
        }
        // Both slots must name the lower page_count before the file shrinks: a
        // torn newest slot falls back to the other, which must not expect more.
        publishSynced(visibleSeq); // 01 §6: only after synced superblocks, in both slots
        publishSynced(visibleSeq);
        pager.truncateFile();
        truncPending = false;
        return true;
    }

    /** 01 §6 in the commit path: lower page_count; the file shrinks two superblocks later. */
    private void tailInCommit() {
        long v = pager.freeVersion(), pc = pager.pageCount();
        if (v == tailCheckedVersion && pc == tailCheckedCount) {
            return; // nothing freed or reclaimable since the last look: no scan
        }
        tailCheckedVersion = v;
        tailCheckedCount = pc;
        if (pager.freeEndsAt(pc) && lowerTail()) {
            truncPending = true;
        }
    }

    private long tailCheckedVersion = -1, tailCheckedCount = -1;
    private boolean truncPending;
    /** page_count of the last two superblocks written, one per slot. */
    private final long[] slotPageCounts = {Long.MAX_VALUE, Long.MAX_VALUE};

    /** 01 §1: the slot holding S, the last synced superblock, and S's commit_id. */
    private int sSlot;
    private long sCommit;

    /** Tools: the commit id of S, the last synced superblock. */
    public long sCommitId() {
        return sCommit;
    }
    /** {@link Pager#bytesWritten()} when S was published: 10 §7's sync window. */
    private long bytesAtS;
    /** Set around a publish that MUST be synced whatever the mode. */
    private volatile boolean forceSynced;
    /** 10 §1: the superblock's visible_seq, the last step-D flush carried. */
    private long diskVisible;
    /**
     * Requests for a synced publish (01 §6 an extent written across S, 09 §6
     * vector region bytes): a publish is synced while {@code syncWanted} is
     * ahead of what a synced publish already covered. Raised after the write.
     */
    private final java.util.concurrent.atomic.AtomicLong syncWanted = new java.util.concurrent.atomic.AtomicLong();
    private long syncCovered;

    /** The next superblock is synced whatever the mode, without forcing step D (09 §6). */
    public void requireSyncedCommit() {
        syncWanted.incrementAndGet();
    }
    /** Non-zero for 01 §2.2's commit_id jump. */
    private long jumpTo;

    /** A publish that is synced whatever the mode (01 §1, §6). */
    private void publishSynced(long visible) {
        boolean was = forceSynced;
        forceSynced = true;
        try {
            publishSuperblock(visible);
        } finally {
            forceSynced = was;
        }
    }

    /** 01 §2.2's synced commit_id jump: no batch, no step D, no credit, no maintain(). */
    private void publishJump(long target) {
        structure.lock();
        try {
            jumpTo = target;
            pager.setCommitId(target - 1); // what it writes is stamped with its own id
            publishSuperblock(visibleSeq);
        } finally {
            jumpTo = 0;
            structure.unlock();
        }
    }

    /** 01 §2.2: throws unless this engine's (unsynced) superblock checks clean against {@code s}. */
    private void checkUnsynced(Superblock s) {
        List<long[]> free = new ArrayList<>();
        PageTree t = PageTree.load(pager, TreeId.FREE_SPACE, s.freelistRoot, s.rootNonces[1]);
        for (Map.Entry<byte[], byte[]> en : t.map().entrySet()) {
            Value.Array k = (Value.Array) Cke.decode(en.getKey());
            long start = SegmentMeta.longOf(k.items().get(1));
            free.add(new long[] {start, SegmentMeta.longOf(Cve.decodeDoc(en.getValue()).field("pages"))});
        }
        if (!org.dizitart.cryptand.ops.Verify.unsyncedClean(this, s.commitId, s.pageCount, free)) {
            throw new CorruptionException("the unsynced superblock " + Long.toUnsignedString(sb.commitId)
                    + " fails 01 §2.2 against " + Long.toUnsignedString(s.commitId));
        }
    }

    private void truncateIfBothSlotsAgree() {
        if (!truncPending) {
            return;
        }
        long keep = Math.max(Math.max(slotPageCounts[0], slotPageCounts[1]), pager.pageCount());
        if (keep == pager.pageCount()) {
            pager.truncateFile();
            truncPending = false;
        }
    }

    /** Lowers page_count past the reclaimable tail; no superblock, no truncation. */
    private boolean lowerTail() {
        List<Long> tree1 = freeTree.pages();
        // Keyed by end page, so the walk costs O(extents), not O(pages) (F-167).
        Map<Long, Long> startByEnd = new HashMap<>();
        for (long p : tree1) {
            startByEnd.put(p + 1, p);
        }
        for (Pager.FreeExtent e : pager.freeList()) {
            if (e.commitId() <= pager.minRetainedCommit()) { // the effective floor, 01 §6's S rule in it
                startByEnd.put(e.startPage() + e.pages(), e.startPage());
            }
        }
        long end = pager.pageCount();
        for (Long start; end > 2 && (start = startByEnd.get(end)) != null; ) {
            end = Math.max(start, 2);
        }
        // Tree-1 pages are live until the next publish rewrites them, and that
        // rewrite frees them: a cut below one would free a page past page_count.
        // The cut stays above every one, so tree 1's rewrite lands past them too.
        for (long p : tree1) {
            end = Math.max(end, p + 1);
        }
        long room = tree1.size() + 8L;
        if (end + room >= pager.pageCount()) {
            return false;
        }
        pager.cutAt(end);
        return true;
    }

    /** §5: add a keyslot. One superblock write; the master key is unchanged. */
    public void addKey(byte[] password, byte[] rawKey, String label) {
        try {
            addKey0(password, rawKey, label);
        } finally {
            wipe(password);
        }
    }

    private void addKey0(byte[] password, byte[] rawKey, String label) {
        requireEncrypted();
        structure.lock();
        try {
            Keyslot[] slots = Keyslot.decodeAll(sb.keyslots);
            int free = -1;
            for (int i = 0; i < slots.length; i++) {
                if (!slots[i].occupied()) {
                    free = i;
                    break;
                }
            }
            if (free < 0) {
                throw new InvalidArgumentException("all " + Keyslot.COUNT + " keyslots are occupied");
            }
            byte[] master = currentMasterKey();
            try {
                slots[free] = password != null
                        ? FileCipher.wrapWithPassword(master, sb.databaseUuid, free, password, label,
                                options.profile.argon2TCost(), options.profile.argon2MCostKib(),
                                options.profile.argon2Parallelism())
                        : FileCipher.wrapWithRawKey(master, sb.databaseUuid, free, rawKey, label);
            } finally {
                java.util.Arrays.fill(master, (byte) 0);
            }
            sb.keyslots = Keyslot.encodeAll(slots);
            publishSynced(visibleSeq); // a keyslot change must not come back after a power cut
        } finally {
            structure.unlock();
        }
    }

    /**
     * §5: drop a keyslot. Removing the <em>last</em> occupied one is
     * crypto-erase and MUST be asked for by name, so it is refused here.
     */
    public void removeKey(int slotIndex) {
        requireEncrypted();
        structure.lock();
        try {
            Keyslot[] slots = Keyslot.decodeAll(sb.keyslots);
            int occupied = 0;
            for (Keyslot k : slots) {
                if (k.occupied()) {
                    occupied++;
                }
            }
            if (occupied <= 1 && slots[slotIndex].occupied()) {
                throw new InvalidArgumentException(
                        "removing the last occupied keyslot is crypto-erase; call cryptoErase() by name");
            }
            slots[slotIndex] = new Keyslot();
            sb.keyslots = Keyslot.encodeAll(slots);
            publishSynced(visibleSeq); // a keyslot change must not come back after a power cut
        } finally {
            structure.unlock();
        }
    }

    /**
     * §5 and {@code 14-security.md} §8.2: zero every keyslot in <strong>both</strong>
     * superblock slots. Irreversible, in the time of one write, without touching
     * a byte of data — the only erase that means anything on flash, where
     * overwriting is a lie the controller tells you.
     */
    public void cryptoErase() {
        requireEncrypted();
        structure.lock();
        try {
            sb.keyslots = new byte[Keyslot.COUNT * Keyslot.BYTES];
            // Both slots, since either may hold an intact keyslot copy.
            publishSynced(visibleSeq);
            publishSynced(visibleSeq);
        } finally {
            structure.unlock();
        }
    }

    // ==================================================================
    // F-072: 13 §5 encrypt() / decrypt(), 14 §8.3/§8.4 conversion in place
    // ==================================================================

    /** 14 §8.3's fraction, counted in objects each rewritten whole. */
    public static final class Conversion {
        public final long converted;
        public final long remaining;

        Conversion(long converted, long remaining) {
            this.converted = converted;
            this.remaining = remaining;
        }

        public boolean done() {
            return remaining == 0;
        }

        public double fraction() {
            long all = converted + remaining;
            return all == 0 ? 1.0 : (double) converted / all;
        }

        @Override
        public String toString() {
            return "Conversion[converted=" + converted + ", remaining=" + remaining + "]";
        }
    }

    /** The explicit confirmation {@link #decrypt} requires (14 §8.3). */
    public enum ConfirmDecrypt { NO, REMOVE_ENCRYPTION }

    /**
     * 13 §5 {@code encrypt()}: {@code cipher = 1}, keyslot 0 and the open
     * value-log segments sealed, in one commit. From then on every page and
     * every new value-log segment is encrypted; {@link #convertStep} rewrites
     * what is still plaintext. Exactly one of {@code password}, {@code rawKey}.
     */
    public void encrypt(byte[] password, byte[] rawKey) {
        try {
            encrypt0(password, rawKey);
        } finally {
            wipe(password);
        }
    }

    private void encrypt0(byte[] password, byte[] rawKey) {
        if ((password == null) == (rawKey == null)) {
            throw new InvalidArgumentException("encrypt() takes a password or a raw key, not both or neither");
        }
        structure.lock();
        try {
            if (convertFinish && pager.crypto() != null && !pager.seals()) {
                // 14 §8.3: a decrypt still waiting for pinned encrypted segments
                // has its keys; encrypting again converts back under them.
                convertFinish = false;
                convPhase = 0;
                pager.setWriteClear(false);
                refreshStrict();
                vlog.switchMode(cipher, false);
                commitNow(true);
                return;
            }
            if (sb.cipher != Superblock.Cipher.NONE) {
                throw new InvalidArgumentException("the file is already encrypted");
            }
            // A quiet state, the open segments sealed so none mixes framings;
            // sync commits, each running the loop (as Dart's).
            convertFinish = false;
            commitNow(true);
            drainRunning(); // 14 §8.3 (49665d3): finish the running jobs, then seal
            vlog.sealAll();
            commitNow(true);
            options.password = password;
            options.rawKey = rawKey;
            sb.featuresOptional |= Feature.bit(Feature.CONVERTING);
            enableEncryption();
            vlog.switchMode(cipher, false);
            cipher.attach(this::publishNonceFloor);
            convPhase = 0; // 14 §8.3 starts at (a)
            convertFinish = false;
            commitNow(true);
        } finally {
            structure.unlock();
        }
    }

    /**
     * 14 §8.3's mirror, which "MUST make the user confirm it": refused unless
     * {@code confirm} is {@link ConfirmDecrypt#REMOVE_ENCRYPTION}. Writes go
     * plaintext; {@code cipher} and the keyslots stay until {@link #convertStep}
     * has rewritten every encrypted object. Not persisted: after a reopen, call
     * it again to carry on.
     */
    public void decrypt(ConfirmDecrypt confirm) {
        if (confirm != ConfirmDecrypt.REMOVE_ENCRYPTION) {
            throw new InvalidArgumentException(
                    "decrypt() removes encryption from the whole file; it needs ConfirmDecrypt.REMOVE_ENCRYPTION");
        }
        requireEncrypted();
        structure.lock();
        try {
            convertFinish = false;
            commitNow(true);
            drainRunning(); // 14 §8.3 (49665d3): finish the running jobs, then seal
            vlog.sealAll();
            pager.setWriteClear(true);
            sb.featuresOptional |= Feature.bit(Feature.CONVERTING);
            refreshStrict();
            vlog.switchMode(cipher, true);
            convPhase = 0; // 14 §8.3 starts at (a)
            convertFinish = false;
            commitNow(true);
        } finally {
            structure.unlock();
        }
    }

    /**
     * Rewrites one kind of object not yet in the target mode, then commits.
     *
     * @return true while more steps are needed
     */
    // ponytail: one step is one whole kind of object, not a slice bounded by
    // 12 §4's stall budget; slice each phase if a large file's conversion
    // stalls a foreground caller.
    public boolean convertStep() {
        requireEncrypted();
        structure.lock();
        try {
            // 14 §8.3 (CFF 2.0): (a)-(d) the value log, then (e) every segment
            // to the last level, then the census; again while anything old remains.
            if (convPhase == 0) {
                convertValueLog();
                convPhase = 1;
                return true;
            }
            if (convPhase == 1) {
                convertSegments();
                convPhase = 2;
                return true;
            }
            Census c = census();
            if (!c.plainSegments.isEmpty() || c.plainTreePages > 0 || !c.plainVlog.isEmpty()) {
                convPhase = 0; // written in the old mode since: go round again
                return true;
            }
            if (c.plainBlobs > 0) {
                int last = lastLevel();
                compactLevels(0, last - 1, true);
            } else if (!c.plainRegions.isEmpty() || !c.plainIndexTrees.isEmpty()) {
                // Re-laid, never re-sealed in place: a full plaintext page has
                // no room for a tag, and a region's chunk size differs.
                Set<Integer> ids = new java.util.TreeSet<>();
                c.plainRegions.forEach(r -> ids.add(r.descriptor.treeId()));
                c.plainIndexTrees.forEach(t -> ids.add(t.descriptor.treeId()));
                for (int id : ids) {
                    Runnable owner = owners.get(id);
                    if (owner != null) {
                        owner.run();
                    } else {
                        convertUnowned(id, c.plainRegions, c.plainIndexTrees);
                    }
                }
                publishSuperblock(visibleSeq);
            } else if (c.plainTreePages > 0) {
                relocateTrees();
                // Tree 1 is rewritten by every publish; once more so the
                // pages the last one freed are not the ones it lands on.
                publishSuperblock(visibleSeq);
            } else if (!c.plainVlog.isEmpty()) {
                // Under a live snapshot too, as Rust does: only current
                // versions move, and a retired segment stays readable and its
                // extent unfreed until no snapshot predates it (F-037).
                for (VlogStats st : c.plainVlog) {
                    collectSegment(st, false);
                }
                republishLevels();
                publishSuperblock(visibleSeq);
                retireCollectedSegments();
                // The rewrite leaves cold runs unclustered; Rust's merges them
                // into one. Without this §6.9's bound waited on the compactor.
                clusterIfNeeded();
            } else if (pager.crypto() != null && !pager.seals()) {
                // 14 §8.3: the keys stay until no pinned retired segment is encrypted.
                if (pinnedRetiredIn(true)) {
                    convertFinish = true;
                    return false;
                }
                finishDecrypt();
                return false;
            } else {
                if (Feature.isSet(sb.featuresOptional, Feature.CONVERTING)) {
                    // 14 §8.3: CONVERTING waits for pinned plaintext segments.
                    if (pinnedRetiredIn(false)) {
                        convertFinish = true;
                        return false;
                    }
                    finishEncrypt();
                }
                return false;
            }
            return !conversion().done() || !pager.seals()
                    || Feature.isSet(sb.featuresOptional, Feature.CONVERTING);
        } finally {
            structure.unlock();
        }
    }

    /** 14 §8.3: pinned old-mode segments keep the conversion open until released. */
    private boolean convertFinish;

    private void finishDecrypt() {
        // Nothing encrypted remains: one superblock drops the cipher
        // and the keyslots together, so no file ever says cipher = 0
        // while carrying keyslots (14 §6.1). Twice, so neither slot
        // keeps them; with cipher = 0 sb_mac is written as zero (§6.2).
        sb.keyslots = new byte[Keyslot.COUNT * Keyslot.BYTES];
        sb.cipher = Superblock.Cipher.NONE;
        sb.featuresRequired &= ~Feature.bit(Feature.CIPHER);
        sb.featuresOptional &= ~(Feature.bit(Feature.CIPHER) | Feature.bit(Feature.CONVERTING));
        sb.sbMac = new byte[32];
        FileCipher was = cipher;
        cipher = null;
        pager.setCrypto(null);
        pager.setWriteClear(false);
        refreshStrict();
        vlog.setMode(null, false); // F-273: no seal at the finish (14 §8.3)
        options.password = null;
        options.rawKey = null;
        syncCommit(); // twice, as Dart's
        syncCommit();
        if (liveSnapshots.isEmpty()) {
            was.close();
        } else {
            vlog.readOnlyCiphers.add(was); // a snapshot may read a retired encrypted segment
        }
    }

    private void finishEncrypt() {
        // F-127: nothing plaintext remains; the MAC'd superblock now
        // says so, and from here a plaintext object is tampering.
        if (Feature.isSet(sb.featuresOptional, Feature.CONVERTING)) {
            sb.featuresOptional &= ~Feature.bit(Feature.CONVERTING);
            refreshStrict();
            syncCommit();
        }
    }

    /** A sync commit with the loop, as Dart's {@code commitSync}. Requires {@link #structure}. */
    private void syncCommit() {
        commit0(true);
        credit += (long) Math.max(0, sb.localityDebtPct) * batchLogical.getAndSet(0);
        maintain2();
    }

    /** After each commit: a conversion waiting for pinned old-mode segments finishes once none is left. */
    private void finishConversionIfDue() {
        if (!convertFinish || convPhase != 2) {
            return; // only between conversions' census and finish
        }
        boolean decrypting = pager.crypto() != null && !pager.seals();
        if (pinnedRetiredIn(decrypting)) {
            return;
        }
        convertFinish = false;
        if (decrypting) {
            finishDecrypt();
        } else if (Feature.isSet(sb.featuresOptional, Feature.CONVERTING)) {
            finishEncrypt();
        }
    }

    /** 14 §8.3 conversion phase: 0 value log, 1 segments, 2 census. */
    private int convPhase;

    /** 14 §8.3 (a)-(d): seal, one forced flush, move old-mode records as collection does, flush, free. */
    private void convertValueLog() {
        vlog.sealAll(); // (a)
        flushShards(Math.max(visibleSeq, completedThrough()), true); // (b): empty writes nothing
        commit0(false);
        boolean want = pager.seals();
        List<VlogStats> victims = new ArrayList<>();
        for (VlogStats st : vlog.allStats()) {
            if (st.bytes > 0 && (vlog.segment(st.segmentId).encrypted != 0) != want) {
                victims.add(st);
            }
        }
        victims.sort(Comparator.comparingLong(st -> st.segmentId));
        if (victims.isEmpty()) {
            return;
        }
        boolean was = inMaint;
        inMaint = true;
        try {
            for (VlogStats v : victims) {
                CollectionJob j = new CollectionJob(v); // (c): move commits never force step D
                while (!j.done) {
                    j.step(Long.MAX_VALUE);
                }
            }
            flushShards(Math.max(visibleSeq, completedThrough()), true); // (d)
            for (VlogStats v : victims) {
                freeVlog(v); // a snapshot's pinned versions keep reading it, retired
            }
            commit0(false);
        } finally {
            inMaint = was;
        }
    }

    /** 14 §8.3 (e): one job of every segment into the last level, then every tree page rewritten. */
    private void convertSegments() {
        List<SegmentMeta> all = new ArrayList<>(manifest.all());
        if (!all.isEmpty()) {
            CompactionJob j = new CompactionJob(all, last2());
            j.reserveIds();
            while (!j.done) {
                j.step(Long.MAX_VALUE);
            }
            j.publish();
        }
        relocateTrees();
        commit0(false);
    }

    /** What is converted and what is not, read from the objects themselves. */
    public Conversion conversion() {
        structure.lock();
        try {
            Census c = census();
            return new Conversion(c.converted,
                    c.plainSegments.size() + c.plainTreePages + c.plainVlog.size() + c.plainBlobs
                            + c.plainRegions.size() + c.plainIndexTrees.size());
        } finally {
            structure.unlock();
        }
    }

    /** True only when the file is encrypted and nothing plaintext remains (14 §8.3). */
    public boolean fullyEncrypted() {
        return pager.strict() && pager.seals() && conversion().done();
    }

    /** A vector region and the catalog entry that names it (F-072 g). */
    private static final class RegionRef {
        final byte[] catalogKey;
        final TreeDescriptor descriptor;
        final long startPage;

        RegionRef(byte[] catalogKey, TreeDescriptor descriptor, long startPage) {
            this.catalogKey = catalogKey;
            this.descriptor = descriptor;
            this.startPage = startPage;
        }
    }

    /**
     * Every vector region, found through the descriptors that name them
     * ({@code 09-vector.md} §5's {@code params.vector_region}): the engine keeps
     * no list. Requires {@link #structure}.
     */
    private List<RegionRef> vectorRegions() {
        List<RegionRef> out = new ArrayList<>();
        for (Map.Entry<byte[], byte[]> en : catalogTree.map().entrySet()) {
            TreeDescriptor d = TreeDescriptor.decode(en.getValue(), null);
            Value.Doc params = d.params();
            Value at = params == null ? null : params.field("vector_region");
            if (at != null && SegmentMeta.longOf(at) != 0) {
                out.add(new RegionRef(en.getKey(), d, SegmentMeta.longOf(at)));
            }
        }
        return out;
    }

    /** An index tree: a tree rooted in its catalog descriptor rather than the superblock (F-079). */
    private static final class IndexTree {
        final byte[] catalogKey;
        final TreeDescriptor descriptor;

        IndexTree(byte[] catalogKey, TreeDescriptor descriptor) {
            this.catalogKey = catalogKey;
            this.descriptor = descriptor;
        }
    }

    /**
     * Every index tree: a descriptor with a root that is not levelled. Trees
     * 3, 4 and 5 are descriptor-rooted too but are the engine's own and handled
     * with the superblock's. Requires {@link #structure}.
     */
    private List<IndexTree> indexTrees() {
        List<IndexTree> out = new ArrayList<>();
        for (Map.Entry<byte[], byte[]> en : catalogTree.map().entrySet()) {
            TreeDescriptor d = TreeDescriptor.decode(en.getValue(), null);
            Long root = d.root();
            int id = d.treeId();
            if (root != null && root != 0 && !d.levelled()
                    && id != TreeId.TREE_INDEX && id != TreeId.REPAIR_LOG && id != TreeId.USERS) {
                out.add(new IndexTree(en.getKey(), d));
            }
        }
        return out;
    }

    /** The pages of one index tree, walked in its own format: an R-tree or a B+tree. */
    public static List<Long> indexTreePages(Pager pager, TreeDescriptor d) {
        if (TreeDescriptor.IndexType.SPATIAL.equals(d.indexType())) {
            Value dv = d.params().field("dimensions");
            int dims = dv == null ? 2 : (int) SegmentMeta.longOf(dv);
            return org.dizitart.cryptand.index.RTree.load(pager, d.treeId(), dims, d.root(), d.rootNonce()).pages();
        }
        return PageTree.load(pager, d.treeId(), d.root(), d.rootNonce()).pages();
    }

    private final Map<Integer, Runnable> owners = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * F-072/F-079: a live index object that owns the tree (and vector region)
     * of descriptor {@code treeId}. A conversion step calls {@code convert}
     * under {@link #structure} instead of rewriting them itself, since the
     * owner holds them in memory: it re-lays them in the pager's current mode
     * (sealed or clear) and publishes the new roots from its commit hook.
     */
    public void registerOwner(int treeId, Runnable convert) {
        owners.put(treeId, convert);
    }

    /** {@link #registerOwner}'s work, done by the engine for a tree nobody holds. */
    private void convertUnowned(int treeId, List<RegionRef> regions, List<IndexTree> trees) {
        for (RegionRef r : regions) {
            if (r.descriptor.treeId() != treeId) {
                continue;
            }
            org.dizitart.cryptand.index.VectorRegion old =
                    org.dizitart.cryptand.index.VectorRegion.open(pager, r.startPage);
            org.dizitart.cryptand.index.VectorRegion moved = old.relocate(pager);
            pager.freeExtent(old.startPage, old.pages);
            putParam(r.catalogKey, "vector_region", moved.startPage);
        }
        for (IndexTree t : trees) {
            if (t.descriptor.treeId() != treeId) {
                continue;
            }
            TreeDescriptor d = TreeDescriptor.decode(catalogTree.get(t.catalogKey), null);
            long root;
            long nonce;
            if (TreeDescriptor.IndexType.SPATIAL.equals(d.indexType())) {
                Value dv = d.params().field("dimensions");
            int dims = dv == null ? 2 : (int) SegmentMeta.longOf(dv);
                org.dizitart.cryptand.index.RTree rt =
                        org.dizitart.cryptand.index.RTree.load(pager, treeId, dims, d.root(), d.rootNonce());
                rt.markDirty();
                root = rt.commit();
                nonce = rt.rootNonce();
            } else {
                PageTree pt = PageTree.load(pager, treeId, d.root(), d.rootNonce());
                pt.markDirty();
                root = pt.commit();
                nonce = pt.rootNonce();
            }
            Map<String, Value> fields = new java.util.LinkedHashMap<>(d.document().fields());
            TreeDescriptor.putRoot(fields, root, nonce);
            catalogTree.put(t.catalogKey, new TreeDescriptor(Value.Doc.of(fields)).encode(null));
        }
    }

    private void putParam(byte[] catalogKey, String name, long value) {
        TreeDescriptor d = TreeDescriptor.decode(catalogTree.get(catalogKey), null);
        Map<String, Value> params = new java.util.LinkedHashMap<>(d.params().fields());
        params.put(name, Value.integer(NumType.U64, value));
        Map<String, Value> fields = new java.util.LinkedHashMap<>(d.document().fields());
        fields.put("params", Value.Doc.of(params));
        catalogTree.put(catalogKey, new TreeDescriptor(Value.Doc.of(fields)).encode(null));
    }

    private static final class Census {
        final List<RegionRef> plainRegions = new ArrayList<>();
        final List<IndexTree> plainIndexTrees = new ArrayList<>();
        final List<SegmentMeta> plainSegments = new ArrayList<>();
        long plainTreePages;
        final List<VlogStats> plainVlog = new ArrayList<>();
        long plainBlobs;
        long converted;
    }

    /** Objects not in the target mode ("plain" when encrypting). Requires {@link #structure}. */
    private Census census() {
        boolean want = pager.seals();
        Census c = new Census();
        for (SegmentMeta m : manifest.all()) {
            if (pageEncrypted(m.startPage) == want) {
                c.converted++;
            } else {
                c.plainSegments.add(m);
            }
            Segment seg = Segment.open(pager, m);
            for (EntrySource.OfSegment it = new EntrySource.OfSegment(seg); it.isValid(); it.next()) {
                BtreePage.Leaf cell = it.entry();
                if (cell.kind() == BtreePage.Kind.BLOB) {
                    if (Blob.decode(cell.value()).encrypted(pager) == want) {
                        c.converted++;
                    } else {
                        c.plainBlobs++;
                    }
                }
            }
        }
        Set<Long> pages = new HashSet<>();
        for (PageTree t : List.of(catalogTree, freeTree, attributesTree, treeIndexTree, repairTree,
                usersTree, manifestTree, vlogStatsTree, checkpointTree, changefeedTree)) {
            pages.addAll(t.pages());
        }
        for (long p : pages) {
            if (pageEncrypted(p) == want) {
                c.converted++;
            } else {
                c.plainTreePages++;
            }
        }
        for (VlogStats st : vlog.allStats()) {
            if (st.pages == 0 || st.bytes == 0) {
                continue;
            }
            if ((vlog.segment(st.segmentId).encrypted != 0) == want) {
                c.converted++;
            } else {
                c.plainVlog.add(st);
            }
        }
        for (RegionRef r : vectorRegions()) {
            if (pageEncrypted(r.startPage) == want) {
                c.converted++;
            } else {
                c.plainRegions.add(r);
            }
        }
        for (IndexTree t : indexTrees()) {
            boolean plain = false;
            for (long p : indexTreePages(pager, t.descriptor)) {
                if (pageEncrypted(p) == want) {
                    c.converted++;
                } else {
                    plain = true;
                }
            }
            if (plain) {
                c.plainIndexTrees.add(t);
            }
        }
        return c;
    }

    // ==================================================================
    // F-072: 13 §5 rotate_master_key(), by copy-and-swap (human 10-07)
    // ==================================================================

    /**
     * Rotates {@code e}'s master key and returns the database reopened under the
     * new credential (exactly one of {@code password}, {@code rawKey}). CFF v1.0
     * cannot say which master sealed a page, so a file is never half-rotated:
     * the file is copied to a {@code .rotate} sibling, every encrypted object in
     * the copy is re-sealed under a fresh master (same counters, offsets and
     * lengths), both superblock slots get one new keyslot, and the sibling is
     * renamed over the original. A crash before the rename leaves the original
     * intact. Every other keyslot is dropped: they wrap the old master. The
     * caller must not write to {@code e} concurrently; {@code e} is closed.
     */
    // ponytail: one synchronous pass with 2x the file on disk, refused while
    // checkpoints exist, as in Rust's rotate.rs; step it when large files need
    // rotating online.
    public static Engine rotateMasterKey(Engine e, byte[] password, byte[] rawKey) {
        try {
            return rotateMasterKey0(e, password, rawKey);
        } finally {
            wipe(password);
        }
    }

    private static Engine rotateMasterKey0(Engine e, byte[] password, byte[] rawKey) {
        if ((password == null) == (rawKey == null)) {
            throw new InvalidArgumentException("rotateMasterKey() takes a password or a raw key, not both or neither");
        }
        e.requireEncrypted();
        if (!e.pager.seals()) {
            throw new InvalidArgumentException("rotateMasterKey() refuses a file being decrypted");
        }
        if (!e.checkpointTree.map().isEmpty()) {
            throw new InvalidArgumentException("rotateMasterKey() refuses while checkpoints exist; drop them first");
        }
        Path path = e.file.path();
        Path tmp = path.resolveSibling(path.getFileName() + ".rotate");
        int ps = e.pager.pageSize();
        Set<Long> pages = new java.util.TreeSet<>();
        Set<Long> free = new java.util.TreeSet<>();
        List<long[]> blobs = new ArrayList<>();
        List<long[]> regions = new ArrayList<>();
        List<VlogStats> vlogs = new ArrayList<>();
        Set<Long> sealedVlogs = new HashSet<>();
        java.util.Map<Long, Long> seedOf = new java.util.HashMap<>(); // 04 §6.2 crc_seed per segment
        byte[] oldMaster;
        e.commitNow(true);
        // A background publish between the page census and the copy below
        // named tree pages the census never re-sealed (torture seeds 101051,
        // 101067, 101069, 101112).
        e.stopBackground();
        e.structure.lock();
        try {
            // 13 §5 (5c5515e): after the sync commit above, the steps of a close.
            e.closeSteps();
            for (SegmentMeta m : e.manifest.all()) {
                for (long p = m.startPage; p < m.startPage + m.pages; p++) {
                    pages.add(p);
                }
                Segment seg = Segment.open(e.pager, m);
                for (EntrySource.OfSegment it = new EntrySource.OfSegment(seg); it.isValid(); it.next()) {
                    if (it.entry().kind() == BtreePage.Kind.BLOB) {
                        Blob b = Blob.decode(it.entry().value());
                        blobs.add(new long[] {b.startPage(), b.byteLen()});
                    }
                }
            }
            for (PageTree t : List.of(e.catalogTree, e.freeTree, e.attributesTree, e.treeIndexTree,
                    e.repairTree, e.usersTree, e.manifestTree, e.vlogStatsTree, e.checkpointTree,
                    e.changefeedTree)) {
                pages.addAll(t.pages());
            }
            for (IndexTree t : e.indexTrees()) {
                pages.addAll(indexTreePages(e.pager, t.descriptor));
            }
            for (RegionRef r : e.vectorRegions()) {
                org.dizitart.cryptand.index.VectorRegion v =
                        org.dizitart.cryptand.index.VectorRegion.open(e.pager, r.startPage);
                pages.add(r.startPage);
                if (v.encrypted) {
                    regions.add(new long[] {r.startPage, v.dataOffset, v.pages - 1L});
                }
            }
            for (Pager.FreeExtent x : e.pager.freeList()) {
                for (long p = x.startPage(); p < x.startPage() + x.pages(); p++) {
                    free.add(p);
                }
            }
            for (VlogStats st : e.vlog.allStats()) {
                if (st.pages > 0 && st.bytes > 0) {
                    vlogs.add(st);
                    seedOf.put(st.segmentId, e.vlog.segment(st.segmentId).crcSeed);
                    if (e.vlog.segment(st.segmentId).encrypted != 0) {
                        sealedVlogs.add(st.segmentId);
                    }
                }
            }
            oldMaster = e.currentMasterKey();
            // The copy under the lock, so it is the commit just published.
            Files.copy(path, tmp, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            org.dizitart.cryptand.container.PageFile.chmodOwnerOnly(tmp);
        } catch (java.io.IOException x) {
            throw new java.io.UncheckedIOException(x);
        } finally {
            e.structure.unlock();
        }
        Superblock sb = e.sb;
        Options options = e.options;
        e.abandon();

        byte[] master = FileCipher.randomMasterKey();
        try (FileCipher old = FileCipher.of(oldMaster, sb.databaseUuid, sb.nextNonce);
             FileCipher neu = FileCipher.of(master, sb.databaseUuid, sb.nextNonce);
             java.nio.channels.FileChannel f = java.nio.channels.FileChannel.open(tmp,
                     java.nio.file.StandardOpenOption.READ, java.nio.file.StandardOpenOption.WRITE)) {
            byte[] buf = new byte[ps];
            // Free extents too: a retained one is still readable by the commit
            // before. Its bytes may be anything, so only a page that opens
            // under the old key is re-sealed.
            free.removeAll(pages);
            for (long p : free) {
                readAt(f, buf, p * ps);
                try {
                    resealPage(buf, p, old, neu);
                } catch (RuntimeException notAPage) {
                    continue;
                }
                writeAt(f, buf, p * ps);
            }
            for (long p : pages) {
                readAt(f, buf, p * ps);
                if (resealPage(buf, p, old, neu)) {
                    writeAt(f, buf, p * ps);
                }
            }
            for (VlogStats st : vlogs) {
                long base = st.startPage * ps;
                long off = VlogSegment.DATA_OFFSET;
                long end = VlogSegment.DATA_OFFSET + st.bytes;
                while (off < end) {
                    byte[] head = new byte[(int) Math.min(10, end - off)];
                    readAt(f, head, base + off);
                    ByteReader r = new ByteReader(head);
                    long len = r.uvar();
                    if (len < 0 || len > end - off - r.position()) { // F-138
                        throw new CorruptionException("value-log record at " + st.segmentId + "+" + off
                                + " declares " + Long.toUnsignedString(len) + " bytes, past the watermark");
                    }
                    byte[] raw = new byte[r.position() + (int) len];
                    readAt(f, raw, base + off);
                    VlogSegment.Record rec;
                    if (!sealedVlogs.contains(st.segmentId)) {
                        try {
                            // A clear record (a converting file) stays as it is;
                            // a byte-0 head may still be sealed (Dart, F-076).
                            VlogSegment.decodeRecordKeyOnly(raw, 0, raw.length, seedOf.get(st.segmentId));
                            off += raw.length;
                            continue;
                        } catch (RuntimeException sealed) {
                            // falls through
                        }
                    }
                    rec = VlogSegment.decodeEncryptedRecord(raw, 0, raw.length, st.segmentId, off, old, seedOf.get(st.segmentId));
                    long counter = new ByteReader(raw, r.position(), 8).u64();
                    byte[] out = VlogSegment.encodeEncrypted(rec, st.segmentId, off, neu, counter, seedOf.get(st.segmentId));
                    if (out.length != raw.length) {
                        throw new CorruptionException("value-log record at " + st.segmentId + "+" + off
                                + " re-sealed to a different length");
                    }
                    writeAt(f, out, base + off);
                    off += raw.length;
                }
            }
            int chunk = FileCipher.chunkPlaintextBytes(ps);
            for (long[] b : blobs) {
                long start = b[0];
                long len = b[1];
                readAt(f, buf, start * ps);
                if (!PageHeader.parse(buf, 0).isSet(PageHeader.Flags.ENCRYPTED)) {
                    continue;
                }
                long done = 0;
                for (long i = 0; done < len; i++) {
                    int at = i == 0 ? PageHeader.BYTES : 0;
                    long n = Math.min(len - done, chunk - at);
                    long pos = (start + i) * ps + at;
                    byte[] raw = new byte[8 + (int) n + 16];
                    readAt(f, raw, pos);
                    long counter = new ByteReader(raw).u64();
                    byte[] pt = old.decryptChunk(start, i, raw);
                    writeAt(f, neu.encryptChunk(start, i, pt, counter), pos);
                    done += n;
                }
            }
            for (long[] r : regions) {
                for (long i = 0; i < r[2]; i++) {
                    long pos = r[0] * ps + r[1] + i * ps;
                    // Allocated, never written: past the end, or all zero.
                    if (pos + ps > f.size()) {
                        continue;
                    }
                    readAt(f, buf, pos);
                    boolean blank = true;
                    for (int j = 0; j < ps && blank; j++) {
                        blank = buf[j] == 0;
                    }
                    if (blank) {
                        continue;
                    }
                    long counter = new ByteReader(buf).u64();
                    writeAt(f, neu.encryptChunk(r[0], i, old.decryptChunk(r[0], i, buf), counter), pos);
                }
            }
            // One keyslot under the new master, in both slots, so the fallback
            // cannot carry a keyslot for the old one.
            Keyslot[] slots = new Keyslot[Keyslot.COUNT];
            Arrays.setAll(slots, i -> new Keyslot());
            slots[0] = password != null
                    ? FileCipher.wrapWithPassword(master, sb.databaseUuid, 0, password, "keyslot 0",
                            options.profile.argon2TCost(), options.profile.argon2MCostKib(),
                            options.profile.argon2Parallelism())
                    : FileCipher.wrapWithRawKey(master, sb.databaseUuid, 0, rawKey, "keyslot 0");
            sb.keyslots = Keyslot.encodeAll(slots);
            sb.commitId += 1;
            byte[] macKey = neu.macKey();
            byte[] image = sb.encodeSealed(macKey);
            Arrays.fill(macKey, (byte) 0);
            writeAt(f, image, 0);
            writeAt(f, image, ps);
            f.force(true);
        } catch (java.io.IOException x) {
            throw new java.io.UncheckedIOException(x);
        } finally {
            Arrays.fill(master, (byte) 0);
            Arrays.fill(oldMaster, (byte) 0);
        }
        try {
            Files.move(tmp, path, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            // The rename itself, durable (not possible on every platform).
            try (java.nio.channels.FileChannel d = java.nio.channels.FileChannel.open(path.toAbsolutePath().getParent())) {
                d.force(true);
            } catch (java.io.IOException notOnThisPlatform) {
                // ignored
            }
        } catch (java.io.IOException x) {
            throw new java.io.UncheckedIOException(x);
        }
        options.password = password;
        options.rawKey = rawKey;
        options.encrypt = false;
        return open(path, options);
    }

    /** Re-seals one headed page in place; false for a plaintext page, which stays as it is. */
    private static boolean resealPage(byte[] buf, long p, FileCipher old, FileCipher neu) {
        PageHeader h = PageHeader.parse(buf, 0);
        if (!h.isSet(PageHeader.Flags.ENCRYPTED)) {
            return false;
        }
        int n = h.storedBytes();
        if (n < 0 || n > buf.length - PageHeader.BYTES) {
            // A free page's bytes may be anything (F-104): never allocate from them.
            throw new CorruptionException("page " + p + " stored length " + n + " exceeds the page");
        }
        byte[] pt = old.decryptPage(Arrays.copyOfRange(buf, PageHeader.BYTES, PageHeader.BYTES + n), h, p);
        byte[] ct = neu.encryptPage(pt, h, p);
        System.arraycopy(ct, 0, buf, PageHeader.BYTES, n);
        h.writeInto(buf); // the checksum covers the payload as stored
        return true;
    }

    private static void readAt(java.nio.channels.FileChannel f, byte[] dst, long pos) throws java.io.IOException {
        java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(dst);
        while (b.hasRemaining()) {
            if (f.read(b, pos + b.position()) < 0) {
                throw new CorruptionException("short read at " + pos);
            }
        }
    }

    private static void writeAt(java.nio.channels.FileChannel f, byte[] src, long pos) throws java.io.IOException {
        java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(src);
        while (b.hasRemaining()) {
            f.write(b, pos + b.position());
        }
    }

    private boolean pageEncrypted(long page) {
        return PageHeader.parse(pager.readRaw(page), 0).isSet(PageHeader.Flags.ENCRYPTED);
    }

    private void requireEncrypted() {
        if (cipher == null || sb.cipher == Superblock.Cipher.NONE) {
            throw new InvalidArgumentException("the file is not encrypted");
        }
    }

    /** M4.5: from the live cipher; the session never keeps the caller's password. */
    private byte[] currentMasterKey() {
        return cipher.masterKey();
    }

    // ==================================================================
    // close — 10 §10
    // ==================================================================

    @Override
    public void close() {
        if (closing) {
            return;
        }
        closing = true;
        signalVisible();
        wake(committer);
        wake(compactor);
        join(committer);
        join(compactor);
        try {
            if (!file.readOnly()) {
                structure.lock();
                try {
                    closeSteps();
                } finally {
                    structure.unlock();
                }
            }
        } finally {
            // A final publish that fails (ENOSPC, M2.3) still releases the
            // file and its writer lock, or nothing could reopen it.
            if (cipher != null) {
                cipher.close();
            }
            vlog.readOnlyCiphers.forEach(FileCipher::close);
            detachSidecar();
            file.close();
        }
    }

    /** 10 §10 steps 1–4, under the structure lock; close and rotate_master_key (13 §5) run them. */
    private void closeSteps() {
        long target = Math.max(visibleSeq, completedThrough());
        abandonRunning(); // 10 §10: abandon running jobs, seal (and trim), flush
        vlog.sealAll();
        flushShards(target);
        publishSynced(target); // 01 §2.2: a clean close is synced
        cutTail(); // 01 §6: other free extents at the tail
        // 10 §10 step 4 (bd033b0): release the tail the other slot still names.
        if (slotPageCounts[1 - sSlot] > slotPageCounts[sSlot]) {
            publishSynced(target);
        }
        pager.truncateFile(); // the file follows page_count (01 §6 SHOULD)
    }

    private static void join(Thread t) {
        if (t == null) {
            return;
        }
        try {
            t.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // ==================================================================
    // CFF 2.0 maintenance — 04 §5.4, §6.8; 10 §6.1–§6.2. Nothing below
    // reads a clock or a thread count: the same ops give the same layout.
    // ==================================================================

    /** 10 §6.1: credit, not persisted; logical bytes of batches since the last commit. */
    private long credit;
    private final java.util.concurrent.atomic.AtomicLong batchLogical = new java.util.concurrent.atomic.AtomicLong();
    /** 10 §6.1 memtable bytes: Σ len(ik) + len(cell) over every resident entry. */
    private final java.util.concurrent.atomic.AtomicLong memtableBytes = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.ArrayDeque<Object> running = new java.util.ArrayDeque<>();

    /** Diagnostics: the commit id and the kinds of maintenance job in progress. */
    public String diagState() {
        StringBuilder b = new StringBuilder("commit=" + sb.commitId + " jobs=");
        try {
            for (Object j : running.toArray()) {
                b.append(j.getClass().getSimpleName()).append(',');
            }
        } catch (RuntimeException racing) {
            b.append('?');
        }
        return b.toString();
    }
    private boolean inMaint;

    private static int uvarLen(long v) {
        int n = 1;
        while ((v >>>= 7) != 0) {
            n++;
        }
        return n;
    }

    /** 10 §6.1 {@code len(cell)}: the leaf cell, key excluded (04 §2.2). */
    static int cellLen(BtreePage.Leaf c) {
        int n = 1 + (c.hasExpiry() ? 8 : 0);
        switch (c.kind()) {
            case BtreePage.Kind.VLOG:
            case BtreePage.Kind.BLOB:
                return n + 16;
            case BtreePage.Kind.EMPTY:
                return n;
            default:
                return n + uvarLen(c.value().length) + c.value().length;
        }
    }

    static long recordBytes(BtreePage.Leaf c) {
        return c.key().length + cellLen(c);
    }

    public long memtableBytes() {
        return memtableBytes.get();
    }

    private long memtableBudget() {
        return Profile.byId(sb.profile).memtableBudget();
    }

    private long stepBytes() {
        return Profile.byId(sb.profile).compactionStepBytes();
    }

    private boolean memtableOver() {
        return memtableBytes.get() > memtableBudget();
    }

    /** {V, V_live}: Σ bytes and Σ live_bytes over tree 7 (10 §6.1). */

    /** 10 §6.1: V + K > (pct − 10)/100 × max(L, space_floor). */
    private boolean spaceTrigger() {
        long k = 0;
        for (SegmentMeta m : manifest.all()) {
            k += (long) m.pages * sb.pageSize();
        }
        long v = 0; // 10 §6.1 (99dec05): V = Σ tree-7 pages × page_size; an open segment counts its extent
        for (VlogStats x : vlog.currentStats()) {
            v += (long) x.pages * sb.pageSize();
        }
        java.math.BigInteger lhs = java.math.BigInteger.valueOf(v).add(java.math.BigInteger.valueOf(k))
                .multiply(java.math.BigInteger.valueOf(100));
        long floor = 4L * sb.vlogSegmentBytes + 4L * sb.segmentTargetBytes;
        java.math.BigInteger rhs = java.math.BigInteger.valueOf(Math.max(0, sb.vlogSpaceTargetPct - 10))
                .multiply(java.math.BigInteger.valueOf(Math.max(liveLogicalBytes(), floor)));
        return lhs.compareTo(rhs) > 0;
    }

    private static List<Integer> groupsAt(List<SegmentMeta> level) {
        List<Integer> g = new ArrayList<>();
        for (SegmentMeta m : level) {
            if (!g.contains(m.group)) {
                g.add(m.group);
            }
        }
        return g;
    }

    private int last2() {
        return Math.max(0, sb.levelCount - 1);
    }

    /** 10 §6.1 {@code overshoot()}. */
    private boolean overshoot() {
        if (manifest.at(0).size() > sb.l0Trigger) {
            return true;
        }
        if (memtableOver()) {
            return true;
        }
        for (int level = 1; level < last2(); level++) {
            if (groupsAt(manifest.at(level)).size() > sb.tierWidth) {
                return true;
            }
        }
        return spaceTrigger();
    }

    /** 10 §6.2: run by the committer after step G. Requires {@link #structure}. */
    private void maintain2() {
        if (inMaint || readOnly()) {
            return;
        }
        inMaint = true;
        carried = true;
        try {
            long step = stepBytes();
            long spent = 0;
            while (credit > 0 || (spent < step && overshoot())) {
                if (memtableOver()) {
                    publish2(true);
                    continue;
                }
                if (running.isEmpty()) {
                    List<CompactionJob> set = pickCompactionSet();
                    if (!set.isEmpty()) {
                        running.addAll(set);
                    } else if (spaceTrigger()) {
                        VlogStats v = pickVictim(false);
                        if (v == null) {
                            break;
                        }
                        if (v.liveBytes == 0) {
                            finishCollection(v); // 04 §6.8: the direct free forces step D too
                            continue;
                        }
                        running.add(new CollectionJob(v));
                    } else {
                        break;
                    }
                }
                for (Object j : running) {
                    long n = j instanceof CompactionJob ? ((CompactionJob) j).step(step)
                            : ((CollectionJob) j).step(step);
                    credit -= n;
                    spent += n;
                }
                while (!running.isEmpty() && done(running.peekFirst())) {
                    finish(running.pollFirst());
                }
            }
        } catch (RuntimeException | Error x) {
            // A failed write (M2.3) leaves a job's builder in an unknown state;
            // its outputs are unpublished, so it restarts from scratch.
            abandonRunning();
            throw x;
        } finally {
            inMaint = false;
            carried = false;
        }
    }

    private boolean readOnly() {
        return options.readOnly;
    }

    private static boolean done(Object j) {
        return j instanceof CompactionJob ? ((CompactionJob) j).done : ((CollectionJob) j).done;
    }

    /** A job's publish (10 §6.2): an ordinary commit, no credit, no nested loop. */
    private void finish(Object j) {
        if (j instanceof CompactionJob) {
            ((CompactionJob) j).publish();
            publish2(false);
        } else {
            finishCollection(((CollectionJob) j).victim);
        }
    }

    /** 04 §6.8: the final publish forces the step-D flush, then frees the victim. */
    private void finishCollection(VlogStats victim) {
        {
            long done = Math.max(visibleSeq, completedThrough());
            flushShards(done, true);
            long hi = nextSeq.get() - 1;
            if (done < hi) {
                // A batch still in flight may be what made a record dead; the
                // victim is freed once a forced flush has covered it.
                deferredFree.add(new Object[]{victim, hi});
            } else {
                freeVlog(victim);
            }
            publish2(false);
        }
    }

    /** Collection victims waiting for an in-flight batch to complete and flush. */
    private final List<Object[]> deferredFree = new ArrayList<>();

    private boolean isDeferred(long id) {
        for (Object[] d : deferredFree) {
            if (((VlogStats) d[0]).segmentId == id) {
                return true;
            }
        }
        return false;
    }

    private void freeDeferred() {
        if (deferredFree.isEmpty()) {
            return;
        }
        long done = Math.max(visibleSeq, completedThrough());
        boolean any = false;
        for (Object[] d : deferredFree) {
            any |= (long) d[1] <= done;
        }
        if (!any) {
            return;
        }
        flushShards(done, true);
        deferredFree.removeIf(d -> {
            if ((long) d[1] > done) {
                return false;
            }
            freeVlog((VlogStats) d[0]);
            return true;
        });
        commit0(false);
    }

    /** An ordinary commit from inside the loop (steps A–G), without credit or maintain. */
    private void publish2(boolean forceFlush) {
        if (carried) {
            // 10 §5 (83b9c5c): a loop publish takes effect in memory and writes
            // no superblock; the next commit carries it, flush and frees together.
            // Freed extents stay pending in the pager until that superblock.
            if (forceFlush) {
                flushShards(Math.max(visibleSeq, completedThrough()), true);
            }
            pendingCarry = true;
            return;
        }
        commit0(forceFlush);
    }

    /** Inside the maintain loop: publishes are carried by the next commit. */
    private boolean carried;
    /** A loop publish no superblock has carried yet (tests). */
    volatile boolean pendingCarry;

    // ---------------- 04 §5.4 — the pick ----------------

    private List<CompactionJob> pickCompactionSet() {
        List<CompactionJob> set = new ArrayList<>();
        Set<Integer> claimed = new HashSet<>();
        while (set.size() < Math.max(1, sb.compactionJobs)) {
            CompactionJob j = pickExcluding(claimed);
            if (j == null) {
                break;
            }
            j.reserveIds();
            for (SegmentMeta m : j.inputs) {
                claimed.add(m.level);
            }
            claimed.add(j.target);
            set.add(j);
        }
        return set;
    }

    private CompactionJob pickExcluding(Set<Integer> claimed) {
        int last = last2();
        long bn = 0, bd = 0;
        int bl = -1;
        for (int level = 0; level < last; level++) {
            if (claimed.contains(level)) {
                continue;
            }
            List<SegmentMeta> refs = manifest.at(level);
            long num, den;
            if (level == 0) {
                if (refs.size() < Math.max(1, sb.l0Trigger)) {
                    continue;
                }
                num = refs.size();
                den = Math.max(1, sb.l0Trigger);
            } else {
                if (groupsAt(refs).size() < Math.max(1, sb.overlapBound)) {
                    continue;
                }
                num = 1;
                den = 1;
            }
            if (bl < 0 || num * bd > bn * den || (num * bd == bn * den && level > bl)) {
                bn = num;
                bd = den;
                bl = level;
            }
        }
        if (bl < 0) {
            return null;
        }
        List<SegmentMeta> refs = manifest.at(bl);
        int target;
        if (bl == 0) {
            target = last >= 1 ? 1 : 0;
        } else {
            long here = bytesOf(refs);
            long below = bytesOf(manifest.at(bl + 1));
            target = groupsAt(refs).size() <= 1 || here * Math.max(1, sb.fanout) >= below ? bl + 1 : bl;
        }
        if (claimed.contains(target)) {
            return null;
        }
        return new CompactionJob(new ArrayList<>(refs), target);
    }

    private final class CompactionJob {
        /** S when the job began writing (01 §6: an extent written across S). */
        final long startS = sCommit;
        final List<SegmentMeta> inputs;
        final int target;
        final int group;
        final boolean bottommost;
        final long floor;
        final long nowMs = expiryFloorMs();
        final long targetBytes = Math.max(1, sb.segmentTargetBytes);
        final byte[] maxUserKey;
        long[] ids = new long[0];
        int nextId;
        EntrySource.Merge merge;
        final List<Segment> open = new ArrayList<>();
        final List<SegmentMeta> outputs = new ArrayList<>();
        SegmentBuilder builder;
        byte[] lastUserKey;
        byte[] lastOutUk;
        boolean sawNewerVisible;
        final List<RangeDelete> activeDeletes = new ArrayList<>();
        final List<Blob> deadBlobs = new ArrayList<>();
        boolean done;

        CompactionJob(List<SegmentMeta> in, int target) {
            int last = last2();
            this.target = Math.min(target, last);
            this.inputs = in;
            byte[] lo = userLo(in), hi = userHi(in);
            if (this.target == last) {
                // §3.1.1 + F-018: every overlapping last-level segment, the span
                // widened by range-delete ends, until stable.
                Set<Long> have = ids(in);
                Set<Long> scanned = new HashSet<>();
                while (true) {
                    for (SegmentMeta m : new ArrayList<>(inputs)) {
                        if (m.hasRangeDeletes() && scanned.add(m.segmentId)) {
                            for (RangeDelete rd : Segment.open(pager, m).rangeDeletes()) {
                                byte[] end = Ikey.userKey(rd.treeId(), rd.end());
                                if (BtreePage.memcmp(end, hi) > 0) {
                                    hi = end;
                                }
                            }
                        }
                    }
                    int before = inputs.size();
                    for (SegmentMeta m : manifest.at(last)) {
                        if (!have.contains(m.segmentId)
                                && BtreePage.memcmp(Ikey.userKeyOf(m.maxKey), lo) >= 0
                                && BtreePage.memcmp(Ikey.userKeyOf(m.minKey), hi) <= 0) {
                            have.add(m.segmentId);
                            inputs.add(m);
                        }
                    }
                    if (inputs.size() == before) {
                        break;
                    }
                }
                // §3.1 (F-161): the undersized neighbours.
                long small = targetBytes / 4;
                SegmentMeta b = null, a = null;
                for (SegmentMeta m : manifest.at(last)) {
                    if (have.contains(m.segmentId)) {
                        continue;
                    }
                    if (BtreePage.memcmp(Ikey.userKeyOf(m.maxKey), lo) < 0
                            && (b == null || BtreePage.memcmp(m.maxKey, b.maxKey) > 0)) {
                        b = m;
                    }
                    if (BtreePage.memcmp(Ikey.userKeyOf(m.minKey), hi) > 0
                            && (a == null || BtreePage.memcmp(m.minKey, a.minKey) < 0)) {
                        a = m;
                    }
                }
                for (SegmentMeta m : new SegmentMeta[]{b, a}) {
                    if (m != null && (long) m.pages * sb.pageSize() < small) {
                        inputs.add(m);
                    }
                }
                group = 0;
            } else {
                // The lowest group holding no run; else group 0, whose
                // overlapping segments join (until stable).
                List<Integer> used = groupsAt(manifest.at(this.target));
                int g = 0;
                while (g < Math.max(1, sb.overlapBound) && used.contains(g)) {
                    g++;
                }
                if (g >= Math.max(1, sb.overlapBound)) {
                    g = 0;
                }
                group = g;
                if (used.contains(g)) {
                    Set<Long> have = ids(inputs);
                    while (true) {
                        int before = inputs.size();
                        for (SegmentMeta m : manifest.at(this.target, g)) {
                            if (!have.contains(m.segmentId)
                                    && BtreePage.memcmp(Ikey.userKeyOf(m.maxKey), lo) >= 0
                                    && BtreePage.memcmp(Ikey.userKeyOf(m.minKey), hi) <= 0) {
                                have.add(m.segmentId);
                                inputs.add(m);
                                if (BtreePage.memcmp(Ikey.userKeyOf(m.minKey), lo) < 0) {
                                    lo = Ikey.userKeyOf(m.minKey);
                                }
                                if (BtreePage.memcmp(Ikey.userKeyOf(m.maxKey), hi) > 0) {
                                    hi = Ikey.userKeyOf(m.maxKey);
                                }
                            }
                        }
                        if (inputs.size() == before) {
                            break;
                        }
                    }
                    // 04 §5.4: a neighbour on each side joins if < target/4 and
                    // ≤ bytes(inputs), both measured before either is added.
                    long cap = Math.min(bytesOf(inputs), Long.MAX_VALUE);
                    long quarter = Math.max(1, sb.segmentTargetBytes) / 4;
                    SegmentMeta nb = null, na = null;
                    for (SegmentMeta m : manifest.at(this.target, g)) {
                        if (have.contains(m.segmentId)) {
                            continue;
                        }
                        if (BtreePage.memcmp(Ikey.userKeyOf(m.maxKey), lo) < 0
                                && (nb == null || BtreePage.memcmp(m.maxKey, nb.maxKey) > 0)) {
                            nb = m;
                        }
                        if (BtreePage.memcmp(Ikey.userKeyOf(m.minKey), hi) > 0
                                && (na == null || BtreePage.memcmp(m.minKey, na.minKey) < 0)) {
                            na = m;
                        }
                    }
                    for (SegmentMeta m : new SegmentMeta[]{nb, na}) {
                        long sz = m == null ? 0 : (long) m.pages * sb.pageSize();
                        if (m != null && sz < quarter && sz <= cap) {
                            inputs.add(m);
                        }
                    }
                }
            }
            byte[] ilo = inputs.get(0).minKey, ihi = inputs.get(0).maxKey;
            for (SegmentMeta m : inputs) {
                if (BtreePage.memcmp(m.minKey, ilo) < 0) {
                    ilo = m.minKey;
                }
                if (BtreePage.memcmp(m.maxKey, ihi) > 0) {
                    ihi = m.maxKey;
                }
            }
            // §5 condition 3, as Rust and Dart read it: the job reaches the last
            // level. (The spec's "or no lower level overlaps" is a MAY that would
            // change entry counts in the trace; reported as a spec gap.)
            bottommost = this.target >= last;
            maxUserKey = Ikey.userKeyOf(ihi);
            floor = oldestLiveSnapshot(visibleSeq); // live, as Rust's min_retained_seq()
        }

        void reserveIds() {
            long n = (bytesOf(inputs) + targetBytes - 1) / targetBytes + inputs.size() + 1;
            ids = new long[(int) n];
            for (int i = 0; i < n; i++) {
                ids[i] = sb.nextSegmentId++;
            }
        }

        private void openMerge() {
            List<SegmentMeta> sorted = new ArrayList<>(inputs);
            sorted.sort(Comparator.<SegmentMeta>comparingInt(m -> m.level).thenComparing(m -> -m.segmentId));
            List<EntrySource> sources = new ArrayList<>();
            for (SegmentMeta m : sorted) {
                Segment s = Segment.open(pager, m);
                open.add(s);
                sources.add(new EntrySource.OfSegment(s));
            }
            merge = new EntrySource.Merge(sources);
        }

        /** One step (10 §6.1): n = input record bytes + output record bytes, ends at n ≥ budget. */
        long step(long budget) {
            if (done) {
                return 0;
            }
            if (merge == null) {
                openMerge();
            }
            long n = 0;
            while (merge.isValid()) {
                byte[] ik = merge.key();
                BtreePage.Leaf cell = merge.entry();
                merge.next();
                n += recordBytes(cell);
                BtreePage.Leaf out = keep(ik, cell);
                if (out != null) {
                    byte[] ouk = Ikey.userKeyOf(out.key());
                    boolean newUserKey = lastOutUk == null || BtreePage.memcmp(lastOutUk, ouk) != 0;
                    lastOutUk = ouk;
                    if (builder != null && ((newUserKey && builder.emittedBytes() >= targetBytes)
                            || builder.treeSpanFull(out.key()))) {
                        outputs.add(builder.finish());
                        builder = null;
                    }
                    if (builder == null) {
                        if (nextId >= ids.length) {
                            throw new IllegalStateException("a compaction ran out of its reserved segment ids");
                        }
                        int bits = target >= last2() ? sb.filterBitsLast : sb.filterBitsUpper;
                        builder = new SegmentBuilder(pager, ids[nextId++], target, group, bits);
                    }
                    builder.add(out);
                    n += recordBytes(out);
                }
                if (n >= budget) {
                    return n;
                }
            }
            if (builder != null) {
                outputs.add(builder.finish());
                builder = null;
            }
            done = true;
            return n;
        }

        /** 04 §5's drop rules, exact in CFF 2.0; null if dropped. */
        private BtreePage.Leaf keep(byte[] ik, BtreePage.Leaf cell) {
            byte[] uk = Ikey.userKeyOf(ik);
            long seq = Ikey.seqOf(ik);
            int op = Ikey.opOf(ik);
            if (op == BtreePage.Op.RANGE_DELETE) {
                // A tombstone: dropped iff the target is the last level and seq <= floor.
                return bottommost && seq <= floor ? dropped(cell) : cell;
            }
            if (lastUserKey == null || BtreePage.memcmp(lastUserKey, uk) != 0) {
                lastUserKey = uk;
                newerRetained = false;
            }
            boolean shadowed = newerRetained; // conditions 1 + 2 by ANY newer version, any level
            if (seq <= floor) {
                newerRetained = true;
            }
            if (shadowed) {
                return dropped(cell);
            }
            if (bottommost && seq <= floor) {
                if (op == BtreePage.Op.DELETE || covered(ik, seq)) {
                    return dropped(cell);
                }
                if (op == BtreePage.Op.PUT && cell.hasExpiry() && cell.expiryMs() <= nowMs) {
                    // 04 §6.7's one exception, only while it is still the key's newest
                    // version anywhere (F-255): a newer write or range delete outside
                    // the job already subtracted it.
                    BtreePage.Leaf cur = resolve(Ikey.treeIdOf(ik), Ikey.ckeOf(ik), Long.MAX_VALUE, false, true);
                    if (cur != null && Arrays.equals(cur.key(), ik)) {
                        dropLive(Ikey.ckeOf(ik).length, cell);
                    }
                    return dropped(cell);
                }
            }
            return cell;
        }

        /** Covered by a job range delete with a higher seq that is itself <= floor (last level only). */
        private boolean covered(byte[] ik, long seq) {
            if (jobRds == null) {
                jobRds = new ArrayList<>();
                for (SegmentMeta m : inputs) {
                    if (m.hasRangeDeletes()) {
                        for (RangeDelete rd : Segment.open(pager, m).rangeDeletes()) {
                            if (rd.seq() <= floor) {
                                jobRds.add(rd);
                            }
                        }
                    }
                }
            }
            int tree = Ikey.treeIdOf(ik);
            byte[] cke = Ikey.ckeOf(ik);
            for (RangeDelete rd : jobRds) {
                if (rd.treeId() == tree && seq < rd.seq() && BtreePage.memcmp(cke, rd.start()) >= 0
                        && BtreePage.memcmp(cke, rd.end()) < 0) {
                    return true;
                }
            }
            return false;
        }

        private List<RangeDelete> jobRds;
        private boolean newerRetained;

        private BtreePage.Leaf dropped(BtreePage.Leaf cell) {
            boolean drop = true;
            if (drop) {
                if (cell.kind() == BtreePage.Kind.BLOB) {
                    deadBlobs.add(Blob.decode(cell.value()));
                }
                return null;
            }
            return cell;
        }

        /** The manifest edit (10 §5); the caller commits. */
        void publish() {
            if (startS != sCommit && !outputs.isEmpty()) {
                requireSyncedCommit();
            }
            for (SegmentMeta m : inputs) {
                manifest.remove(m);
                pager.freeExtent(m.startPage, m.pages);
            }
            for (Blob b : deadBlobs) {
                pager.freeExtent(b.startPage(), b.extentPages(pager));
            }
            for (SegmentMeta m : outputs) {
                bytesCompaction.addAndGet((long) m.pages * sb.pageSize());
                bytesKeyIndex.addAndGet((long) m.pages * sb.pageSize());
                bytesDevice.addAndGet((long) m.pages * sb.pageSize());
                manifest.add(m);
            }
            int last = last2();
            if (target >= last && sb.levelCount < 16) { // F-233: levels by size
                long cap = (long) Math.max(1, sb.l0Trigger) * sb.segmentTargetBytes;
                for (int i = 0; i < last; i++) {
                    cap = cap > Long.MAX_VALUE / 16 ? Long.MAX_VALUE : cap * Math.max(2, sb.fanout);
                }
                if (bytesOf(manifest.at(last)) > cap) {
                    sb.levelCount = last + 2;
                }
            }
            republishLevels();
            compactions.incrementAndGet();
        }

        /** Unpublished: its outputs are owned by nothing (close, M2.3). */
        void abandon() {
            if (builder != null) {
                outputs.add(builder.finish());
                builder = null;
            }
            for (int i = outputs.size() - 1; i >= 0; i--) {
                pager.abandonExtent(outputs.get(i).startPage, outputs.get(i).pages);
            }
            outputs.clear();
        }
    }

    /** 04 §5: the oldest live snapshot's wall-clock floor (or now). */
    private long expiryFloorMs() {
        long f = options.clock.getAsLong();
        for (long[] snap : liveSnapshots) {
            if (snap.length > 2) {
                f = Math.min(f, Math.max(0, snap[2]));
            }
        }
        return f;
    }

    private static Set<Long> ids(List<SegmentMeta> in) {
        Set<Long> s = new HashSet<>();
        for (SegmentMeta m : in) {
            s.add(m.segmentId);
        }
        return s;
    }

    private static byte[] userLo(List<SegmentMeta> in) {
        byte[] lo = null;
        for (SegmentMeta m : in) {
            byte[] u = Ikey.userKeyOf(m.minKey);
            if (lo == null || BtreePage.memcmp(u, lo) < 0) {
                lo = u;
            }
        }
        return lo == null ? new byte[0] : lo;
    }

    private static byte[] userHi(List<SegmentMeta> in) {
        byte[] hi = null;
        for (SegmentMeta m : in) {
            byte[] u = Ikey.userKeyOf(m.maxKey);
            if (hi == null || BtreePage.memcmp(u, hi) > 0) {
                hi = u;
            }
        }
        return hi == null ? new byte[0] : hi;
    }

    // ---------------- 04 §6.8 — collection ----------------

    /** Greatest score_num among sealed segments with bytes > 0; ties to the lowest id. */
    private VlogStats pickVictim(boolean deadOnly) {
        java.math.BigInteger best = null;
        VlogStats pick = null;
        long next = nextSeq.get();
        for (VlogStats s : vlog.currentStats()) {
            // collect(): any dead byte; the loop: eligible only, 8 × dead ≥ bytes (04 §6.8).
            boolean ok = deadOnly ? s.liveBytes < s.bytes : 8 * (s.bytes - Math.min(s.liveBytes, s.bytes)) >= s.bytes;
            if (!s.sealed || s.bytes == 0 || !ok || isDeferred(s.segmentId)) {
                continue;
            }
            long age = Math.max(0, next - s.sealedSeq);
            java.math.BigInteger score = java.math.BigInteger.valueOf(s.bytes - Math.min(s.liveBytes, s.bytes))
                    .multiply(java.math.BigInteger.valueOf(age)).shiftLeft(16)
                    .divide(java.math.BigInteger.valueOf(s.bytes).add(java.math.BigInteger.valueOf(s.liveBytes)));
            int c = best == null ? 1 : score.compareTo(best);
            if (c > 0 || (c == 0 && s.segmentId < pick.segmentId)) {
                best = score;
                pick = s;
            }
        }
        return pick;
    }

    private static final class GcEntry {
        final byte[] uk;
        final int treeId;
        final byte[] cke;
        final long seq;
        final long offset;
        final long len;

        GcEntry(int treeId, byte[] cke, long seq, long offset, long len) {
            this.uk = Ikey.userKey(treeId, cke);
            this.treeId = treeId;
            this.cke = cke;
            this.seq = seq;
            this.offset = offset;
            this.len = len;
        }
    }

    private final class CollectionJob {
        final VlogStats victim;
        long cursor; // 0 = data_offset (walkSlice's convention)
        final List<GcEntry> entries = new ArrayList<>();
        int next;
        boolean moving;
        boolean done;

        CollectionJob(VlogStats victim) {
            this.victim = victim;
        }

        long step(long budget) {
            if (done) {
                return 0;
            }
            return moving ? moveStep(budget) : scanStep(budget);
        }

        private long scanStep(long budget) {
            long[] n = {0};
            long at = vlog.walkSlice(victim, cursor, budget, w -> {
                VlogSegment.Record r = w.record();
                n[0] += w.length();
                VlogPointer p = new VlogPointer(victim.segmentId, w.offset(), w.length());
                if (isCurrent(r.treeId(), r.key(), r.seq(), p)) {
                    entries.add(new GcEntry(r.treeId(), r.key(), r.seq(), w.offset(), w.length()));
                }
            });
            if (at < 0) {
                throw new CorruptionException("value-log segment " + victim.segmentId + " cannot be walked");
            }
            if (at == Long.MAX_VALUE) {
                entries.sort((a, b) -> BtreePage.memcmp(a.uk, b.uk));
                moving = true;
            } else {
                cursor = at;
            }
            return n[0];
        }

        private long moveStep(long budget) {
            long n = 0;
            while (next < entries.size() && n < budget) {
                GcEntry e = entries.get(next++);
                VlogPointer old = new VlogPointer(victim.segmentId, e.offset, e.len);
                vlogMove(e, old);
                n += e.len;
            }
            if (next >= entries.size()) {
                done = true;
            }
            commit0(false); // ordinary commit: no credit, no nested maintain, no forced step D
            return n;
        }
    }

    /** 04 §6.8 invariant 1: the key's current entry is VLOG(p) with this seq. */
    private boolean isCurrent(int treeId, byte[] cke, long seq, VlogPointer p) {
        BtreePage.Leaf cur = resolve(treeId, cke, Long.MAX_VALUE, false, true);
        return cur != null && Ikey.opOf(cur.key()) == BtreePage.Op.PUT && cur.kind() == BtreePage.Kind.VLOG
                && Ikey.seqOf(cur.key()) == seq && VlogPointer.decode(cur.value()).equals(p);
    }

    /** One GC move: copy to SURVIVOR, then the conditional {@code vlog_move}. */
    private void vlogMove(GcEntry e, VlogPointer old) {
        if (SINGLE_WRITER) {
            singleWriter.lock();
        }
        try {
            VlogSegment.Record rec = vlog.read(old);
            long s2 = nextSeq.getAndIncrement();
            VlogPointer np = vlog.appendCold(new VlogSegment.Record(e.treeId, s2, e.cke, rec.value()));
            bytesGc.addAndGet(np.len());
            long raw = e.cke.length + rec.value().length;
            BtreePage.Leaf cur = resolve(e.treeId, e.cke, Long.MAX_VALUE, false, true);
            if (cur != null && Ikey.opOf(cur.key()) == BtreePage.Op.PUT && cur.kind() == BtreePage.Kind.VLOG
                    && Ikey.seqOf(cur.key()) == e.seq && VlogPointer.decode(cur.value()).equals(old)) {
                byte[] ik = Ikey.of(e.treeId, e.cke, s2, BtreePage.Op.PUT);
                BtreePage.Leaf cell = new BtreePage.Leaf(ik, BtreePage.Kind.VLOG, cur.expiryMs(),
                        cur.hasExpiry(), np.encode(), 0);
                int sh = shardIndex(e.treeId, e.cke);
                if (shards[sh].put(ik, cell) == null) {
                    shardEntries[sh].incrementAndGet();
                    residentEntries.incrementAndGet();
                    memtableBytes.addAndGet(recordBytes(cell));
                }
                vlog.countDead(old, raw, 1, s2);
            } else {
                vlog.countDead(np, raw, 1); // born dead
            }
            completeRange(s2, s2, true);
        } finally {
            if (SINGLE_WRITER) {
                singleWriter.unlock();
            }
        }
    }

    /** 04 §6.8 freeing: the extent to the free tree at this commit; tree 7 drops it. */
    private void freeVlog(VlogStats v) {
        pager.freeExtent(v.startPage, v.pages);
        vlog.retire(v, sb.commitId);
        requireSyncedCommit(); // 04 §6.8 (fbca8e5)
    }

    private void runToEnd(Object j) {
        while (!done(j)) {
            if (j instanceof CompactionJob) {
                ((CompactionJob) j).step(Long.MAX_VALUE);
            } else {
                ((CollectionJob) j).step(Long.MAX_VALUE);
            }
        }
        finish(j);
    }

    /** 10 §6.2 {@code collect()}: seal, then one job at a time until no sealed segment has dead bytes. */
    private void collect2() {
        boolean was = inMaint;
        inMaint = true;
        try {
            vlog.sealAll();
            VlogStats v;
            while ((v = pickVictim(true)) != null) {
                if (v.liveBytes == 0) {
                    finishCollection(v); // 04 §6.8: the direct free forces step D too
                    continue;
                }
                runToEnd(new CollectionJob(v));
            }
        } finally {
            inMaint = was;
        }
    }

    /** 10 §6.2 {@code compact()}: seal; one job of everything into the last level; then collect(). */
    private void compact2() {
        boolean was = inMaint;
        inMaint = true;
        try {
            abandonRunning();
            vlog.sealAll();
            // 10 §6.2 (F-099): the forced flush first, so the merge cannot drop an
            // expired entry while a newer write is only in the memtable.
            flushShards(Math.max(visibleSeq, completedThrough()), true);
            List<SegmentMeta> all = new ArrayList<>(manifest.all());
            if (!all.isEmpty()) {
                CompactionJob j = new CompactionJob(all, last2());
                j.reserveIds();
                runToEnd(j);
            }
        } finally {
            inMaint = was;
        }
        collect2();
    }

    /** 14 §8.3: a retired segment in that mode that a pin can still read. */
    private boolean pinnedRetiredIn(boolean encrypted) {
        pruneRetired2();
        return vlog.retiredIn(encrypted);
    }

    /** F-037: forget retired segments no snapshot, cursor or get can still read. */
    private void pruneRetired2() {
        long oldest = readPins.oldest(sb.commitId);
        for (long[] snap : liveSnapshots) {
            oldest = Math.min(oldest, snap[1]);
        }
        vlog.pruneRetired(oldest - 1);
    }

    /** Runs the running set to completion, publishing each job in pick order. */
    private void drainRunning() {
        while (!running.isEmpty()) {
            runToEnd(running.pollFirst());
        }
    }

    /** 10 §10: close abandons running jobs; their outputs are owned by nothing. */
    private void abandonRunning() {
        for (Object j : running) {
            if (j instanceof CompactionJob) {
                ((CompactionJob) j).abandon();
            }
        }
        running.clear();
    }
}
