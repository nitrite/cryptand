package org.dizitart.cryptand.ops;

import org.dizitart.cryptand.CorruptionException;
import org.dizitart.cryptand.InvalidArgumentException;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.lsm.Engine;
import org.dizitart.cryptand.util.ByteWriter;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

/**
 * Backup — {@code spec/13-operations.md} §2.
 *
 * <p>The source stays open and writable throughout; nothing is locked and
 * nothing is quiesced. That falls out of immutability: every extent the backup
 * reads is one nothing will ever modify.
 *
 * <p>Because {@code segment_id} and {@code vlog_segment_id} are globally unique
 * and never reused, an incremental backup is a set difference rather than a
 * content diff — <strong>its size is proportional to what changed, not to what
 * the changes touched</strong>, which is the property an LSM's immutable
 * segments give and an in-place B-tree cannot.
 */
public final class Backup {

    /** How an encrypted source is copied. §2.1 makes the caller choose. */
    public enum Mode {
        /**
         * Byte-for-byte. The copy is the <em>same</em> cryptographic object, so
         * it keeps the source's {@code database_uuid} and keyslots — the one
         * exception to the new-uuid rule, and for exactly the reason the rule
         * exists. Its nonce space is the source's, so it is a restore source,
         * never a second live database.
         */
        CIPHERTEXT_COPY,
        /** Plaintext source, or an explicitly requested downgrade. */
        PLAINTEXT
    }

    public static final class Result {
        private final Path destination;
        private final int segmentsCopied;
        private final int vlogSegmentsCopied;
        private final long bytesCopied;
        private final boolean downgraded;

        public Result(Path destination, int segmentsCopied, int vlogSegmentsCopied, long bytesCopied, boolean downgraded) {
            this.destination = destination;
            this.segmentsCopied = segmentsCopied;
            this.vlogSegmentsCopied = vlogSegmentsCopied;
            this.bytesCopied = bytesCopied;
            this.downgraded = downgraded;
        }

        public Path destination() {
            return destination;
        }

        public int segmentsCopied() {
            return segmentsCopied;
        }

        public int vlogSegmentsCopied() {
            return vlogSegmentsCopied;
        }

        public long bytesCopied() {
            return bytesCopied;
        }

        public boolean downgraded() {
            return downgraded;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Result)) {
                return false;
            }
            Result that = (Result) o;
            return java.util.Objects.equals(destination, that.destination)
                    && segmentsCopied == that.segmentsCopied
                    && vlogSegmentsCopied == that.vlogSegmentsCopied
                    && bytesCopied == that.bytesCopied
                    && downgraded == that.downgraded;
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(destination, segmentsCopied, vlogSegmentsCopied, bytesCopied, downgraded);
        }

        @Override
        public String toString() {
            return "Result[" + "destination=" + destination + ", " + "segmentsCopied=" + segmentsCopied + ", " + "vlogSegmentsCopied=" + vlogSegmentsCopied + ", " + "bytesCopied=" + bytesCopied + ", " + "downgraded=" + downgraded + "]";
        }
    }

    private Backup() {
    }

    /**
     * A full online backup of the last commit. {@code destination} is replaced
     * only when the copy is complete.
     *
     * <p>Rows no commit has published yet (writes under {@code os} or
     * {@code none}) are not in it: call {@link Engine#commitNow()} first to
     * include them. The backup does not, because it MUST NOT change the
     * source's layout (13 §2.1).
     *
     * <p>The destination gets a <strong>new {@code database_uuid}</strong>
     * unless this is a ciphertext copy: two files with the same uuid break
     * incremental backup, confuse tooling, and — on an encrypted file — share a
     * content key, because §3.4 derives subkeys with the uuid as HKDF salt.
     */
    public static Result full(Engine source, Path destination, Mode mode, boolean allowDowngrade) {
        boolean encrypted = source.superblock().cipher != Superblock.Cipher.NONE;
        boolean downgrade = encrypted && mode == Mode.PLAINTEXT;
        if (downgrade && !allowDowngrade) {
            throw new InvalidArgumentException("an unencrypted backup of an encrypted database "
                    + "is a silent downgrade; ask for it by name with allowDowngrade");
        }
        if (downgrade) {
            return replace(source, destination, true, tmp -> convert(source, tmp, e -> {
                e.decrypt(Engine.ConfirmDecrypt.REMOVE_ENCRYPTION);
                while (e.convertStep()) {
                    // one kind of object at a time
                }
                if (e.superblock().cipher != Superblock.Cipher.NONE) {
                    throw new InvalidArgumentException("the copy still holds encrypted data and was discarded");
                }
                e.superblock().databaseUuid = newUuid();
                e.commitNow();
                e.commitNow(); // so neither slot keeps the source's uuid
                return e;
            }));
        }
        return replace(source, destination, false,
                tmp -> source.copyLastCommit(tmp, encrypted ? null : newUuid(), null));
    }

    /** A backup under a fresh master key and a new {@code database_uuid}, opened by {@code password} (zeroed). */
    public static Result reEncrypted(Engine source, Path destination, byte[] password) {
        if (source.superblock().cipher == Superblock.Cipher.NONE) {
            throw new InvalidArgumentException("this database is not encrypted; use Mode.PLAINTEXT");
        }
        return replace(source, destination, false,
                tmp -> convert(source, tmp, e -> Engine.reEncrypt(e, newUuid(), password)));
    }

    /**
     * Brings an earlier backup up to the last commit, writing only the pages
     * that differ (§2.2). Interrupted, {@code destination} is no database.
     */
    public static Result incremental(Engine source, Path destination, Mode mode) {
        boolean encrypted = source.superblock().cipher != Superblock.Cipher.NONE;
        if (encrypted && mode == Mode.PLAINTEXT) {
            throw new InvalidArgumentException("an incremental backup of an encrypted database is a CIPHERTEXT_COPY");
        }
        if (!Files.exists(destination)) {
            return full(source, destination, mode, false);
        }
        refuseOwnPath(source, destination);
        return result(destination, false,
                source.copyLastCommit(destination, encrypted ? null : keptUuid(source, destination), null));
    }

    /** A ciphertext copy under a throwaway key, then the engine's own decrypt or key rotation on that copy. */
    private static long[] convert(Engine source, Path tmp, java.util.function.UnaryOperator<Engine> conversion) {
        byte[] key = org.dizitart.cryptand.crypto.FileCipher.randomMasterKey();
        long[] copied = source.copyLastCommit(tmp, null, key);
        Engine.Options o = new Engine.Options();
        o.rawKey = key;
        Engine e = Engine.open(tmp, o);
        try {
            e = conversion.apply(e);
        } finally {
            e.close();
        }
        return copied;
    }

    private static Result replace(Engine source, Path destination, boolean downgraded,
                                  java.util.function.Function<Path, long[]> copy) {
        refuseOwnPath(source, destination);
        Path tmp = destination.resolveSibling(destination.getFileName() + ".backup");
        try {
            try {
                Files.deleteIfExists(tmp);
                Files.createFile(tmp, org.dizitart.cryptand.container.PageFile.ownerOnly(tmp));
                long[] copied = copy.apply(tmp);
                Files.move(tmp, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                return result(destination, downgraded, copied);
            } finally {
                Files.deleteIfExists(tmp);
                Files.deleteIfExists(tmp.resolveSibling(tmp.getFileName() + "-lock"));
            }
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static Result result(Path destination, boolean downgraded, long[] copied) {
        return new Result(destination, (int) copied[0], (int) copied[1], copied[2], downgraded);
    }

    private static void refuseOwnPath(Engine source, Path destination) {
        try {
            if (Files.exists(destination) && Files.isSameFile(source.path(), destination)) {
                throw new InvalidArgumentException("a backup cannot overwrite its own source");
            }
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static byte[] newUuid() {
        UUID fresh = UUID.randomUUID();
        return new ByteWriter(16).u64be(fresh.getMostSignificantBits())
                .u64be(fresh.getLeastSignificantBits()).toBytes();
    }

    /** The uuid the backup was given when it was made; never the source's (§2.1). */
    private static byte[] keptUuid(Engine source, Path destination) {
        try (java.io.InputStream in = Files.newInputStream(destination)) {
            Superblock had = Superblock.decode(in.readNBytes(Superblock.BYTES));
            if (had.cipher == Superblock.Cipher.NONE
                    && !java.util.Arrays.equals(had.databaseUuid, source.superblock().databaseUuid)) {
                return had.databaseUuid;
            }
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        } catch (RuntimeException notADatabase) {
            // an interrupted copy
        }
        return newUuid();
    }

    /**
     * §2.3: a restore is a file copy plus an open, and an implementation MUST
     * run the verification pass over the result before reporting success — a
     * partial restore is a failure, not a truncated file to open hopefully.
     */
    public static Verify.Report restore(Path backup, Path destination, Engine.Options options) {
        try {
            Files.copy(backup, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            org.dizitart.cryptand.container.PageFile.chmodOwnerOnly(destination);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException("restore could not copy " + backup, e);
        }
        try (Engine e = Engine.open(destination, options)) {
            Verify.Report r = Verify.run(e);
            if (!r.of(Verify.Kind.CORRUPTION).isEmpty() || !r.of(Verify.Kind.DOUBLE_ALLOCATION).isEmpty()) {
                throw new CorruptionException("the restored database does not verify: " + r);
            }
            return r;
        }
    }
}
