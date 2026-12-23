/// Backup — `spec/13-operations.md` §2.
///
/// The property the whole chapter rests on is immutability: "The source
/// database stays open and writable throughout. Nothing is locked; nothing is
/// quiesced. That falls out of immutability — every extent the backup reads is
/// one nothing will ever modify."
///
/// Three rules here are normative and two of them are security rules:
///
///   * a backup MUST NOT copy the source's `database_uuid` — two files sharing
///     one break incremental backup **and, on an encrypted file, share a
///     content key**, because `14-security.md` §3.4 derives subkeys with the
///     uuid as HKDF salt;
///   * the **ciphertext copy is the exception**, and for exactly that reason:
///     it is the *same* cryptographic object, so it must keep the same key
///     binding — and therefore MUST NOT be opened for writing while the source
///     is being written, since two writers allocating from one `next_nonce`
///     lineage collide;
///   * an unencrypted backup of an encrypted database is a **silent
///     downgrade**, and MUST be refused unless the caller asks for it by name.
library;

import 'dart:io';
import 'dart:typed_data';

import 'container.dart';
import 'database.dart';
import 'errors.dart';
import 'file.dart';
import 'multiproc.dart';
import 'security.dart';

/// §2.1's two modes for an encrypted source, plus the plain case.
enum BackupMode {
  /// The source is not encrypted.
  plaintext,

  /// Copy extents byte for byte. The backup needs the source's
  /// `database_uuid` and keyslots, so its uuid **cannot** change. For an
  /// untrusted destination — the backup tool never needs the key.
  ciphertextCopy,

  /// Decrypt and re-encrypt under a fresh master key and a new
  /// `database_uuid`. For a rotation, a compacting backup, or handing a copy
  /// to someone who should have a different credential.
  reEncrypted,

  /// An unencrypted copy of an encrypted database. §2.1: "a silent
  /// downgrade. An implementation MUST refuse it unless the caller asks for it
  /// by name, and MUST report it in the result."
  decryptedDowngrade,
}

final class BackupResult {
  const BackupResult({
    required this.mode,
    required this.segmentsCopied,
    required this.vlogSegmentsCopied,
    required this.bytesCopied,
    required this.warnings,
  });

  final BackupMode mode;

  /// Segments and value-log segments with at least one page written.
  final int segmentsCopied;
  final int vlogSegmentsCopied;
  final int bytesCopied;
  final List<String> warnings;

  @override
  String toString() => '${mode.name}: $segmentsCopied segments, '
      '$vlogSegmentsCopied value-log segments, $bytesCopied B'
      '${warnings.isEmpty ? "" : "\n  !! ${warnings.join("\n  !! ")}"}';
}

/// §2.1 and §2.2: the pages of the last commit under a new superblock.
final class Backup {
  Backup._();

  /// An online full backup of [source]'s last commit. The file at [path] is
  /// replaced only when the copy is complete. [password] opens a
  /// [BackupMode.reEncrypted] copy, and is zeroed.
  static Future<BackupResult> full(Database source, String path,
      {BackupMode mode = BackupMode.plaintext, List<int>? password}) async {
    final encrypted = source.engine.keys != null;
    if (encrypted && mode == BackupMode.plaintext) {
      throw const InvalidArgumentException(
          'an unencrypted backup of an encrypted database is a silent '
          'downgrade and MUST be asked for by name: '
          'BackupMode.decryptedDowngrade (spec/13-operations.md section 2.1)');
    }
    if (!encrypted && mode != BackupMode.plaintext) {
      throw const InvalidArgumentException(
          'this database is not encrypted; use BackupMode.plaintext');
    }
    if ((mode == BackupMode.reEncrypted) != (password != null)) {
      throw const InvalidArgumentException(
          'a password goes with BackupMode.reEncrypted, and only with it');
    }
    _refuseOwnPath(source, path);
    final converts = mode == BackupMode.reEncrypted ||
        mode == BackupMode.decryptedDowngrade;
    if (converts && source.engine.checkpoints.all.isNotEmpty) {
      throw const InvalidArgumentException(
          'a backup that changes the encryption refuses while checkpoints '
          'exist; drop them first');
    }
    final tmp = '$path.backup';
    if (File(tmp).existsSync()) File(tmp).deleteSync();
    try {
      final key = converts ? randomBytes(32) : null;
      final f = DatabaseFile.createOwnerOnly(tmp);
      final (int, int, int) copied;
      try {
        copied = DatabaseFile.copyLastCommit(source, f,
            uuid: encrypted ? null : _newUuid(), throwawayKey: key);
      } finally {
        f.closeSync();
      }
      if (key != null) await _convert(tmp, key, password);
      File(tmp).renameSync(path);
      return _result(mode, copied);
    } finally {
      for (final left in [tmp, sidecarPath(tmp)]) {
        if (File(left).existsSync()) File(left).deleteSync();
      }
    }
  }

  /// Brings an earlier backup at [path] up to [source]'s last commit, writing
  /// only the pages that differ, §2.2. Interrupted, [path] is no database.
  static Future<BackupResult> incremental(Database source, String path) async {
    final encrypted = source.engine.keys != null;
    final mode = encrypted ? BackupMode.ciphertextCopy : BackupMode.plaintext;
    if (!File(path).existsSync()) return full(source, path, mode: mode);
    _refuseOwnPath(source, path);
    final f = File(path).openSync(mode: FileMode.append);
    try {
      Uint8List? uuid;
      if (!encrypted) {
        // The backup keeps the uuid it was given; never the source's (§2.1).
        f.setPositionSync(0);
        final head = f.readSync(Sb.size);
        final had = head.length == Sb.size ? Superblock.tryDecode(head) : null;
        uuid = had != null &&
                had.cipher == 0 &&
                !_sameBytes(had.databaseUuid, source.engine.databaseUuid)
            ? had.databaseUuid
            : _newUuid();
      }
      return _result(
          mode, DatabaseFile.copyLastCommit(source, f, uuid: uuid));
    } finally {
      f.closeSync();
    }
  }

  /// The engine's own decrypt or key rotation, on a ciphertext copy.
  static Future<void> _convert(
      String path, Uint8List key, List<int>? password) async {
    var db = await DatabaseFile.open(path, key: key);
    try {
      if (password != null) {
        db = DatabaseFile.reEncrypt(db, _newUuid(), password);
        return;
      }
      await db.decrypt(confirmRemoveEncryption: true);
      while (await db.convertStep()) {}
      final e = db.engine;
      if (e.keys != null) {
        throw const InvalidArgumentException(
            'the copy still holds encrypted data and was discarded');
      }
      e.databaseUuid = _newUuid();
      await e.commit();
      await e.commit(); // so neither slot keeps the source's uuid
    } finally {
      await db.engine.close();
    }
  }

  static BackupResult _result(BackupMode mode, (int, int, int) copied) =>
      BackupResult(
        mode: mode,
        segmentsCopied: copied.$1,
        vlogSegmentsCopied: copied.$2,
        bytesCopied: copied.$3,
        warnings: [
          if (mode == BackupMode.decryptedDowngrade)
            'the backup is UNENCRYPTED while the source is encrypted',
          if (mode == BackupMode.ciphertextCopy)
            'ciphertext copy keeps the source database_uuid: it is the same '
                'cryptographic object. It MUST NOT be opened for writing while '
                'the source is being written — two writers allocating from one '
                'next_nonce lineage collide (spec/14-security.md section 4.1)',
        ],
      );

  static void _refuseOwnPath(Database source, String path) {
    final own = source.engine.store.file?.path;
    if (own != null &&
        File(path).existsSync() &&
        FileSystemEntity.identicalSync(own, path)) {
      throw const InvalidArgumentException(
          'a backup cannot overwrite its own source');
    }
  }

  static Uint8List _newUuid() {
    final u = randomBytes(16);
    u[6] = u[6] & 0x0F | 0x40; // version 4
    u[8] = u[8] & 0x3F | 0x80;
    return u;
  }

  static bool _sameBytes(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}
