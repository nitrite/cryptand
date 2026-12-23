/// The value log, `spec/04-segments.md` section 6.
///
/// Two tiers, and the whole point of the second one:
///
///   > "Promotion happens during last-level compaction, which already walks
///   >  keys in sorted order. Appending each surviving value to the cold log as
///   >  it passes therefore produces a key-clustered cold log *by
///   >  construction* -- the ordering is free, because the sort had to happen
///   >  anyway."
///
/// Records are laid out over real pages and read through a bounded page cache,
/// because that is the only way `value_reads_per_scanned_row` -- the metric
/// `spec/13-operations.md` section 6 says "predicts scan decay" -- means
/// anything. A value log held in a flat map would make every locality claim
/// vacuously true.
library;

import 'dart:math' show max;
import 'dart:typed_data';

import 'bytes.dart';
import 'cke.dart';
import 'container.dart';
import 'cow.dart';
import 'crc32c.dart';
import 'errors.dart';
import 'lz4.dart';
import 'security.dart';

/// `spec/14-security.md` section 5.3 — the ring and the nonce source a
/// value-log record needs. Separate from the page cipher's window only in the
/// sense that it draws from the same allocator: one counter, because two would
/// be two chances to hand the same value out twice.
final class VlogCrypto {
  VlogCrypto(this.ring, this._allocate, {this.strict = false});

  final KeyRing ring;

  /// F-127, `14-security.md` §8.3: `cipher = 1` and `CONVERTING` clear, so
  /// every record is decrypted whatever it looks like.
  final bool strict;
  final int Function() _allocate;

  int allocate() => _allocate();
}

/// Value-log append streams, section 6.1 (CFF 2.0): head byte 36.
/// `hot`/`cold` are the 1.x names, kept until N4 deletes the tiers.
class VlogTier {
  static const int write = 0;
  static const int survivor = 1;
  static const int hot = write;
  static const int cold = survivor;
}

/// Section 6.2 `rflags` bit 0.
const int rflagCompressed = 1;

/// Heat classes, section 6.6. The format records the class; the classifier is
/// the implementation's.
class HeatClass {
  /// First write of this key that this writer has seen. Correct, and merely
  /// slower, for a writer with no heat information.
  static const int first = 0;
  static const int warm = 1;
  static const int hot = 2;
}

/// One decoded value-log record (section 6.2); [value] is decompressed.
typedef VlogRecord = ({int treeId, int seq, Uint8List key, Uint8List value});

/// A 16-byte value-log pointer, section 6.4.
final class VlogPointer {
  const VlogPointer(this.segmentId, this.offset, this.len);
  final int segmentId;
  final int offset;
  final int len;

  Uint8List encode() {
    final w = ByteWriter(16)
      ..u64(segmentId)
      ..u32(offset)
      ..u32(len);
    return w.takeBytes();
  }

  static VlogPointer decode(Uint8List b) {
    if (b.length != 16) {
      throw CorruptionException('VLOG pointer is 16 bytes, got ${b.length}');
    }
    final r = ByteReader(b);
    return VlogPointer(r.u64(), r.u32(), r.u32());
  }

  @override
  String toString() => 'vlog($segmentId+$offset, $len B)';
}

const List<int> _vlogMagic = [0x43, 0x52, 0x59, 0x5F, 0x56, 0x4C, 0x47, 0x1A];

/// One value-log segment: a page-aligned extent plus the mutable state that
/// section 6.2 puts in tree 7 rather than in the head page.
final class VlogSegment {
  /// A new segment: M5 step 3 allocates its extent in [store] now and writes
  /// the head page, so every append is one positioned write into the file.
  VlogSegment({
    required this.id,
    required this.tier,
    required this.heatClass,
    required this.pageSize,
    required this.capacity,
    this.createdSeq = 0,
    this.encrypted = false,
    this.codec = 0,
    PageStore? store,
  }) : store = store ?? PageStore(pageSize: pageSize) {
    // 04 §6.2 (CFF 2.0): the commit_id the segment is created under.
    crcSeed = this.store.commitId;
    startPage = this.store.allocExtent(pageCount);
    this.store.exemptFromSync(startPage); // 01 §6
    _writeHeadPage();
  }

  /// A segment a file holds, for `DatabaseFile.open`: reads the head page
  /// only. The mutable state comes from tree 7, which section 6.7 makes the
  /// authority for it.
  factory VlogSegment.fromExtent(PageStore store, int startPage, int pages,
      {required int bytes,
      required int records,
      required bool sealed,
      required int sealedSeq,
      required int liveBytes,
      required int liveRaw,
      required int liveRecords}) {
    if (startPage < 2 || pages < 1 || startPage + pages > store.pageCount) {
      throw CorruptionException(
          'value-log extent $startPage+$pages is outside the store');
    }
    final page = store.readClear(startPage);
    final head = PageHeader.read(page);
    if (head.pageType != PageType.vlogSegment) {
      throw const CorruptionException('not a value-log head page');
    }
    final r = ByteReader(page, PageHeader.size, page.length);
    final magic = r.bytesView(8);
    for (var i = 0; i < 8; i++) {
      if (magic[i] != _vlogMagic[i]) {
        throw const CorruptionException('value-log head page magic mismatch');
      }
    }
    final id = r.u64();
    final createdSeq = r.u64();
    final capacity = r.u64();
    final off = r.u32();
    final tier = r.u8(); // stream
    r.u8(); // reserved (1.x heat_class)
    final codec = r.u8();
    final encrypted = r.u8() == 1; // byte 39
    r.u64(); // nonce_base
    final crcSeed = r.u64(); // offset 48
    if (off != dataOffset) {
      throw CorruptionException('data_offset $off is not $dataOffset');
    }
    final s = VlogSegment._raw(
        id: id,
        tier: tier,
        heatClass: 0,
        pageSize: store.pageSize,
        capacity: capacity,
        createdSeq: createdSeq,
        codec: codec,
        store: store)
      ..startPage = startPage
      ..encrypted = encrypted
      ..crcSeed = crcSeed;
    if (sealed && pages < s.pageCount) s._pages = pages; // trimmed at seal
    if (capacity < 0 || s.pageCount != pages) {
      throw CorruptionException(
          'value-log segment $id: capacity $capacity does not fit $pages pages');
    }
    if (bytes < 0 || bytes > capacity) {
      throw CorruptionException(
          'value-log segment $id: watermark $bytes past capacity $capacity');
    }
    if (pages * store.pageSize < dataOffset + bytes) {
      throw CorruptionException(
          'value-log segment $id: watermark $bytes past its $pages pages');
    }
    s.bytes = bytes;
    s.records = records;
    s.sealed = sealed;
    s.sealedSeq = sealedSeq;
    s.liveBytes = liveBytes;
    s.liveRaw = liveRaw;
    s.liveRecords = liveRecords;
    return s;
  }

  VlogSegment._raw({
    required this.id,
    required this.tier,
    required this.heatClass,
    required this.pageSize,
    required this.capacity,
    required this.createdSeq,
    required this.store,
    this.codec = 0,
  });

  /// Head page header (40) + the 64-byte segment header, rounded up to 8.
  static const int dataOffset = 104;

  final int id;
  final int tier;
  final int heatClass;
  final int pageSize;
  final int capacity;
  final int createdSeq;

  /// Head offset 48 (CFF 2.0): `crc_seed`, which every record's crc32c covers
  /// first, so a record left by a lost commit fails in a later life of the
  /// extent (01 §2.2). Kept when the extent is relocated.
  int crcSeed = 0;

  /// Head byte 38: the codec a COMPRESSED record here uses; 0 when encrypted.
  final int codec;

  /// Where the records live. Owned by the engine (or a private in-memory
  /// store for a bare segment).
  final PageStore store;

  /// The extent as the store holds it, head page first. Reads it whole: for
  /// tests and tools, not the read path.
  Uint8List get extent => store.readExtentClear(startPage, pageCount);

  int get _base => startPage * pageSize;

  /// Tree-7 state, section 6.7. `bytes` is the durable contiguous watermark.
  int bytes = 0;
  int records = 0;
  bool sealed = false;
  bool clustered = false;
  Uint8List? minKey;
  Uint8List? maxKey;
  int liveBytes = 0;
  int liveRecords = 0;

  /// CFF 2.0 tree-7 fields: `next_seq` when sealed (0 while open), and the
  /// uncompressed key + value bytes of the live records (04 §6.7).
  int sealedSeq = 0;
  int liveRaw = 0;

  /// First page of the extent in [store]; set at construction.
  int startPage = 0;

  Uint8List? _lastKey;
  bool _orderHolds = true;

  /// Head byte 39 (F-076): fixed at creation; every mode switch seals the
  /// open segments first, so a segment never mixes framings.
  bool encrypted = false;

  /// Pages of the extent: the whole capacity, until sealing frees the tail.
  int get pageCount =>
      _pages ?? (dataOffset + capacity + pageSize - 1) ~/ pageSize;
  int? _pages;
  int get remaining => capacity - bytes;

  void _writeHeadPage() {
    // Section 6.2: the head page is written once and never rewritten, so it
    // carries only immutable identity.
    final w = ByteWriter(64)
      ..bytes(_vlogMagic)
      ..u64(id)
      ..u64(createdSeq)
      ..u64(capacity)
      ..u32(dataOffset)
      ..u8(tier) // stream
      ..u8(0) // reserved
      ..u8(encrypted ? 0 : codec)
      ..u8(encrypted ? 1 : 0)
      ..u64(0) // nonce_base
      ..u64(crcSeed)
      ..bytes(Uint8List(8));
    final page = Uint8List(pageSize)
      ..setRange(PageHeader.size, PageHeader.size + w.length, w.view);
    // The head page is a page, so it carries the 40-byte header of
    // `spec/01-container.md` section 3 like every other page. Without it a
    // repair pass that scans the file for `VLOG_SEGMENT` pages
    // (`spec/13-operations.md` section 3) cannot find the segment at all, and
    // section 11's invariant 8b — head page and tree 7 agree on immutable
    // identity — has nothing to check.
    PageHeader(
      pageType: PageType.vlogSegment,
      flags: PageFlags.extentHead,
      treeId: TreeId.noTree,
      extentPages: pageCount,
      commitId: crcSeed, // 01 §3: the commit that wrote it (§2.2 checks it)
      payloadLen: 64,
    ).writeInto(page);
    store.writeClear(startPage, page);
  }

  /// The exact bytes a record takes: `uvar(record_len) || body || crc32c`
  /// (04 §6.2, 14 §5.3), so a stream rolls over exactly when it no longer
  /// fits, as Rust and Java do.
  static int framedLen(int keyLen, int storedLen, bool encrypted) {
    final pt = _uvarLen(keyLen) + keyLen + _uvarLen(storedLen) + storedLen;
    final body = encrypted ? 21 + pt + 16 : 13 + pt;
    return _uvarLen(body + 4) + body + 4;
  }

  static int _uvarLen(int v) {
    var n = 1;
    while (v >= 0x80) {
      v >>= 7;
      n++;
    }
    return n;
  }

  /// 01 §7 / 04 §6.2: the stored form a plain lz4 segment keeps, and its
  /// rflags: compressed iff `uvar(raw_len) + block` is shorter than raw.
  static (Uint8List, int) storedForm(Uint8List value) {
    final block = lz4EncodeVlog(value);
    final w = ByteWriter(block.length + 10)
      ..uvar(value.length)
      ..bytes(block);
    return w.length < value.length
        ? (w.takeBytes(), rflagCompressed)
        : (value, 0);
  }

  /// Appends one record, returning its pointer, or null when full.
  ///
  /// Record framing, section 6.2:
  /// `uvar record_len | u32 tree_id | uvar key_len | key | uvar value_len |
  ///  value | u32 crc32c`.
  /// [crypto] encrypts the record per `spec/14-security.md` section 5.3:
  /// `record_len`, the `counter` and the trailing `crc32c` stay in the clear so
  /// a segment can be walked, and its damage bounded, without the key, while
  /// `key_len || key || value_len || value` is one AEAD message. The counter is
  /// stored per record — "that is the price of being able to decrypt one record
  /// without reading the segment, which is exactly what a point read does".
  VlogPointer? append(int treeId, Uint8List ckeKey, Uint8List value,
      {required int seq, VlogCrypto? crypto, int rflags = -1, int? rawLen}) {
    if (sealed) {
      throw StateError('cannot append to a sealed value-log segment');
    }
    final raw = ckeKey.length + (rawLen ?? value.length);
    // Section 6.2 (CFF 2.0): compress every value, keep it raw unless the
    // stored block (uvar raw_len + codec block) is shorter. Never encrypted.
    // [rflags] >= 0 is a GC move: the stored bytes are copied unchanged.
    if (rflags < 0) {
      rflags = 0;
      if (crypto == null && codec == Codec.lz4) {
        // 01 §7: the normative encoder; stored iff uvar(raw_len) + block < raw.
        (value, rflags) = storedForm(value);
      }
    }
    final ByteWriter body;
    if (crypto == null) {
      body = ByteWriter(value.length + ckeKey.length + 26)
        ..u32(treeId)
        ..u64(seq)
        ..u8(rflags)
        ..uvar(ckeKey.length)
        ..bytes(ckeKey)
        ..uvar(value.length)
        ..bytes(value);
    } else {
      final pt = ByteWriter(value.length + ckeKey.length + 12)
        ..uvar(ckeKey.length)
        ..bytes(ckeKey)
        ..uvar(value.length)
        ..bytes(value);
      final counter = crypto.allocate();
      final r = encryptVlogRecord(
        keys: crypto.ring,
        segmentId: id,
        recordOffset: dataOffset + bytes,
        treeId: treeId,
        seq: seq,
        rflags: 0,
        nonceCounter: counter,
        body: pt.view,
      );
      body = ByteWriter(r.ciphertext.length + 41)
        ..u64(counter)
        ..u32(treeId)
        ..u64(seq)
        ..u8(0)
        ..bytes(r.ciphertext)
        ..bytes(r.tag);
    }
    // Section 5.3: the CRC covers the stored (ciphertext) bytes, and on an
    // encrypted record it starts after the clear counter, so a walker that has
    // no key still bounds the damage.
    final crc = crypto == null
        ? crc32cSeeded(crcSeed, body.view)
        : crc32cSeeded(crcSeed, body.view, 8, body.length);
    final recordLen = body.length + 4;
    final head = ByteWriter(10)..uvar(recordLen);
    final total = head.length + recordLen;
    if (total > remaining) return null;

    final offset = dataOffset + bytes;
    final rec = Uint8List(total)
      ..setRange(0, head.length, head.view)
      ..setRange(head.length, head.length + body.length, body.view);
    ByteData.view(rec.buffer).setUint32(total - 4, crc, Endian.little);
    final k = writeKind;
    writeKind = tier == VlogTier.survivor ? 'vlog-gc' : 'vlog-write';
    store.writeAt(_base + offset, rec);
    writeKind = k;

    bytes += total;
    records++;
    liveBytes += total;
    liveRaw += raw;
    liveRecords++;

    // Section 6.2: KEY_CLUSTERED asserts non-decreasing (tree_id, CKE(key)).
    if (_lastKey != null && compareKeys(_lastKey!, ckeKey) > 0) {
      _orderHolds = false;
    }
    _lastKey = Uint8List.fromList(ckeKey);
    minKey ??= Uint8List.fromList(ckeKey);
    maxKey = Uint8List.fromList(ckeKey);

    return VlogPointer(id, offset, total);
  }

  /// Seals the segment. Sets `clustered` **only when the ordering actually
  /// holds** (section 6.3).
  void seal({required bool claimClustered, required int seq}) {
    sealed = true;
    sealedSeq = seq; // 04 §6.7: next_seq when sealed
    // 04 §6.2 (CFF 2.0): the whole pages past data_offset + bytes are freed
    // and tree 7's `pages` lowered; the head's capacity stays (identity).
    final keep = (dataOffset + bytes + pageSize - 1) ~/ pageSize;
    final have = pageCount;
    if (keep < have) {
      if (startPage >= 2) store.freeTrimmed(startPage + keep, have - keep, startPage);
      _pages = keep;
    }
    clustered = claimClustered && _orderHolds;
  }

  /// Reads a record body. [pageOf] is called for every page the read touches,
  /// so a caller can account for I/O.
  VlogRecord read(
      VlogPointer ptr, void Function(int pageIndex) pageOf,
      {VlogCrypto? crypto}) {
    if (ptr.segmentId != id) {
      throw CorruptionException('pointer names segment ${ptr.segmentId}, '
          'this is $id');
    }
    if (ptr.offset < dataOffset || ptr.offset + ptr.len > dataOffset + bytes) {
      // Section 6.4: a pointer past the durable watermark is corruption.
      throw CorruptionException(
          'VLOG pointer $ptr resolves past the durable watermark');
    }
    for (var p = ptr.offset ~/ pageSize;
        p <= (ptr.offset + ptr.len - 1) ~/ pageSize;
        p++) {
      pageOf(p);
    }
    return _decode(ptr, store.readAt(_base + ptr.offset, ptr.len), crypto);
  }

  /// Nonce counter, tree_id, seq, rflags, tag and crc32c around no plaintext.
  static const minEncryptedRecordLen = 8 + 4 + 8 + 1 + 16 + 4;

  /// The record at [ptr], whose [buf] holds exactly its bytes.
  VlogRecord _decode(
      VlogPointer ptr, Uint8List buf, VlogCrypto? crypto) {
    final r = ByteReader(buf, 0, buf.length);
    final recordLen = r.uvar();
    if (recordLen < 5 || recordLen > r.remaining) {
      // F-138: a file value, checked before it places the CRC.
      throw CorruptionException(
          'value-log record at $ptr declares $recordLen bytes');
    }
    final bodyStart = r.position;
    final crcAt = bodyStart + recordLen - 4;
    final stored = ByteData.sublistView(buf).getUint32(crcAt, Endian.little);
    // F-132: a converting file mixes plaintext and encrypted segments, and
    // byte 39 cannot tell them apart (F-076: Dart writes 0). A record whose
    // clear CRC holds without the counter is plaintext; the tag stays the
    // authority on the rest. ponytail: per-record probe, per-segment once M5
    // writes byte 39.
    final plain = crypto == null ||
        (!crypto.strict &&
            crc32cSeeded(crcSeed, buf, bodyStart, crcAt) == stored);
    if (!plain && recordLen < minEncryptedRecordLen) {
      // F-278: a hole a power cut left reads as any length.
      throw CorruptionException(
          'encrypted value-log record at $ptr declares $recordLen bytes');
    }
    final crcFrom = plain ? bodyStart : bodyStart + 8;
    if (crc32cSeeded(crcSeed, buf, crcFrom, crcAt) != stored) {
      throw CorruptionException('value-log record CRC mismatch at $ptr');
    }
    if (plain) {
      final treeId = r.u32();
      final seq = r.u64();
      final rflags = r.u8();
      final key = r.bytesCopy(r.uvar());
      final vlen = r.uvar();
      if (vlen < 0 || vlen > crcAt - r.position) {
        throw CorruptionException('value-log record at $ptr: value_len $vlen');
      }
      var value = r.bytesCopy(vlen);
      if (rflags & ~rflagCompressed != 0) {
        throw CorruptionException('value-log record at $ptr: rflags $rflags');
      }
      if (rflags == rflagCompressed) {
        if (codec == 0) {
          throw CorruptionException(
              'value-log record at $ptr is compressed in a codec-0 segment');
        }
        final vr = ByteReader(value, 0, value.length);
        final raw = vr.uvar();
        if (raw < 0 || raw > 1 << 32) { // F-138
          throw CorruptionException('value-log record at $ptr: raw_len $raw');
        }
        value = decompressPayload(
            codec, Uint8List.sublistView(value, vr.position), raw);
      }
      return (treeId: treeId, seq: seq, key: key, value: value);
    }
    final counter = r.u64();
    final treeId = r.u32();
    final seq = r.u64();
    if (r.u8() != 0) {
      // 04 §6.2: an encrypted segment MUST NOT hold a compressed record.
      throw CorruptionException('encrypted value-log record at $ptr has rflags');
    }
    final sealed = Uint8List.sublistView(buf, r.position, crcAt);
    final pt = decryptVlogRecord(
      keys: crypto.ring,
      segmentId: id,
      recordOffset: ptr.offset,
      treeId: treeId,
      seq: seq,
      rflags: 0,
      nonceCounter: counter,
      ciphertext: Uint8List.sublistView(sealed, 0, sealed.length - 16),
      tag: Uint8List.sublistView(sealed, sealed.length - 16),
    );
    if (pt == null) {
      throw CorruptionException(
          'value-log record authentication failed at $ptr: this record has '
          'been modified by someone without the key '
          '(spec/14-security.md section 6.2)');
    }
    final pr = ByteReader(pt, 0, pt.length);
    final key = pr.bytesCopy(pr.uvar());
    final value = pr.bytesCopy(pr.uvar());
    return (treeId: treeId, seq: seq, key: key, value: value);
  }

  /// The record at [off] (04 §6.8 scan_step): its pointer and decoded body.
  (VlogPointer, VlogRecord) recordAt(int off, {VlogCrypto? crypto}) {
    final end = dataOffset + bytes;
    final hdr = store.readAt(_base + off, end - off < 10 ? end - off : 10);
    final r = ByteReader(hdr, 0, hdr.length);
    final len = r.uvar();
    if (len < 5 || off + r.position + len > end) { // F-138
      throw CorruptionException('value-log segment $id: record at $off past '
          'its watermark');
    }
    final ptr = VlogPointer(id, off, r.position + len);
    return (ptr, _decode(ptr, store.readAt(_base + off, ptr.len), crypto));
  }

  /// The stored value bytes and rflags at [ptr], for a GC move (04 §6.8:
  /// "stored value and rflags unchanged"). Encrypted records come back as
  /// plaintext with rflags 0 (they are never compressed) and are re-encrypted.
  ({int rflags, Uint8List stored, int rawLen}) readStored(VlogPointer ptr,
      {VlogCrypto? crypto}) {
    final buf = store.readAt(_base + ptr.offset, ptr.len);
    final r = ByteReader(buf, 0, buf.length);
    final len = r.uvar();
    if (len < 5 || len > r.remaining) {
      throw CorruptionException('value-log record at $ptr declares $len bytes');
    }
    final body = r.position;
    final crcAt = body + len - 4;
    final plain = crypto == null ||
        (!crypto.strict &&
            crc32cSeeded(crcSeed, buf, body, crcAt) ==
                ByteData.sublistView(buf).getUint32(crcAt, Endian.little));
    if (!plain) {
      final rec = _decode(ptr, buf, crypto);
      return (rflags: 0, stored: rec.value, rawLen: rec.value.length);
    }
    r.u32();
    r.u64();
    final rflags = r.u8();
    r.bytesView(r.uvar());
    final stored = r.bytesCopy(r.uvar());
    var raw = stored.length;
    if (rflags == rflagCompressed) raw = ByteReader(stored, 0, stored.length).uvar();
    return (rflags: rflags, stored: stored, rawLen: raw);
  }

  /// Iterates every record in order, for garbage collection, promotion and
  /// verification. F-237: reads the extent in [scanChunk] pieces, not two
  /// reads per record.
  Iterable<(VlogPointer, int, Uint8List, Uint8List)> scan(
      {VlogCrypto? crypto}) sync* {
    var off = dataOffset;
    final end = dataOffset + bytes;
    var buf = Uint8List(0);
    var bufAt = off;
    while (off < end) {
      var rel = off - bufAt;
      int? total;
      if (buf.length - rel >= 1) {
        final r = ByteReader(buf, rel, buf.length);
        try {
          final recordLen = r.uvar();
          if (r.position - rel + recordLen <= buf.length - rel) {
            total = r.position - rel + recordLen;
          }
        } on Object {
          total = null; // header cut by the chunk end
        }
      }
      if (total == null) {
        // A record longer than one chunk is read whole (the header first).
        final hdr = store.readAt(_base + off, end - off < 10 ? end - off : 10);
        final r = ByteReader(hdr, 0, hdr.length);
        final want = r.uvar() + r.position;
        if (want > end - off) {
          throw CorruptionException('value-log segment $id has a record past '
              'its watermark at $off');
        }
        final n = want > scanChunk ? want : scanChunk;
        buf = store.readAt(_base + off, n < end - off ? n : end - off);
        bufAt = off;
        rel = 0;
        total = want;
      }
      final ptr = VlogPointer(id, off, total);
      // The framing walks without the key either way (section 5.3 keeps
      // `record_len`, the counter and the CRC in the clear); only the payload
      // needs one.
      final rec =
          _decode(ptr, Uint8List.sublistView(buf, rel, rel + total), crypto);
      yield (ptr, rec.treeId, rec.key, rec.value);
      off += total;
    }
  }

  /// F-237: what [scan] reads at a time.
  static const scanChunk = 256 << 10;
}

/// The value log: every segment, plus the page cache reads go through.
final class ValueLog {
  ValueLog({
    required this.pageSize,
    required this.segmentBytes,
    this.cachePages = 256,
    PageStore? store,
  }) : store = store ?? PageStore(pageSize: pageSize);

  final int pageSize;

  /// The page space every segment's extent is allocated in.
  final PageStore store;

  /// `spec/14-security.md` section 5.3's record cipher. `null` on an
  /// unencrypted database; set by the engine when the ring is installed.
  VlogCrypto? crypto;

  /// F-072 `decrypt()`: records are appended in the clear while [crypto]
  /// still reads the encrypted ones.
  bool writePlain = false;

  int segmentBytes;

  /// The engine's `next_seq`, for `sealed_seq` (04 §6.7).
  int Function() nextSeq = () => 0;

  /// Superblock `value_codec` (01 §2); new segments record it unless encrypted.
  int valueCodec = 0;

  /// Pages the reader may hold. Bounded, because an unbounded cache would make
  /// every locality measurement meaningless.
  final int cachePages;

  final Map<int, VlogSegment> segments = {};
  int _nextId = 1;

  int get nextId => _nextId;

  /// Registers a segment rebuilt from a file, for `DatabaseFile.open`.
  /// Everything a file holds is sealed: section 4.3 of `spec/14-security.md`
  /// forbids appending to a segment this session did not open, and a reopen is
  /// by definition a new session.
  void adopt(VlogSegment s) {
    segments[s.id] = s;
    if (s.id >= _nextId) _nextId = s.id + 1;
  }

  /// The superblock's `next_vlog_segment_id`: no id below it is handed out.
  void reserveIdsBelow(int next) {
    if (next > _nextId) _nextId = next;
  }

  /// One open segment per (tier, heat class). Section 6.2: "the number of open
  /// value-log segments is bounded by the number of **heat classes**, *not* by
  /// the number of writer threads".
  final Map<int, VlogSegment> _open = {};

  // --- instrumentation -----------------------------------------------------
  int valuePageReads = 0;
  int valueReads = 0;

  /// Every byte ever appended, including bytes since reclaimed. This is the
  /// value-side write amplification of `design/performance-model.md` §3.1,
  /// and the price a cold-tier collection charges.
  int totalBytesAppended = 0;
  int totalRecordsAppended = 0;

  /// Bytes appended by a promotion or a collection, rather than by the write
  /// path. §6.3 says a value is written "at most twice"; this counts the
  /// times that is not true.
  int promotedBytes = 0;
  final _Lru _cache = _Lru();

  void resetCounters() {
    valuePageReads = 0;
    valueReads = 0;
  }

  void clearCache() => _cache.clear();


  /// F-094: bytes the next fresh cold segment is sized for; 0 is a full one.
  int nextColdBytes = 0;

  VlogSegment _segmentFor(int tier, int heat, int need) {
    // 04 §6.2 (CFF 2.0): one open segment per stream; a full one is sealed and
    // a new one opened at vlog_segment_bytes in whole pages, or the record's
    // own size if larger. ponytail: extent = ceil(vlog_segment_bytes /
    // page_size) pages (Rust provisional F, shared notes).
    final k = tier;
    var seg = _open[k];
    // A segment never mixes framings (04 §6.2): a mode switch while it is
    // open seals it, whoever appends next.
    final enc = crypto != null && !writePlain;
    if (seg != null && seg.remaining >= need && seg.encrypted == enc) {
      return seg;
    }
    if (seg != null) seg.seal(claimClustered: false, seq: nextSeq());
    var pages = (segmentBytes + pageSize - 1) ~/ pageSize;
    if (pages * pageSize - VlogSegment.dataOffset < need) {
      pages = (need + VlogSegment.dataOffset + pageSize - 1) ~/ pageSize;
    }
    seg = VlogSegment(
      id: _nextId++,
      tier: tier,
      heatClass: 0,
      pageSize: pageSize,
      capacity: pages * pageSize - VlogSegment.dataOffset,
      createdSeq: nextSeq(),
      encrypted: crypto != null && !writePlain,
      codec: crypto != null && !writePlain ? 0 : valueCodec,
      store: store,
    );
    segments[seg.id] = seg;
    _open[k] = seg;
    return seg;
  }

  /// 04 §6.8 move: appends stored bytes unchanged to the SURVIVOR stream.
  VlogPointer appendStored({
    required int treeId,
    required Uint8List ckeKey,
    required Uint8List stored,
    required int rflags,
    required int rawLen,
    required int seq,
  }) {
    final enc = crypto != null && !writePlain;
    if (enc && rflags == rflagCompressed) {
      // An encrypted segment is codec 0 (14 §5.3): a conversion move into it
      // carries the raw value.
      final r = ByteReader(stored, 0, stored.length);
      final raw = r.uvar();
      stored = lz4Decompress(Uint8List.sublistView(stored, r.position), raw);
      rflags = 0;
    }
    final need = VlogSegment.framedLen(ckeKey.length, stored.length, enc);
    final seg = _segmentFor(VlogTier.survivor, 0, need);
    final ptr = seg.append(treeId, ckeKey, stored,
        seq: seq, crypto: enc ? crypto : null, rflags: enc ? 0 : rflags,
        rawLen: rawLen);
    if (ptr == null) {
      throw StateError('value-log segment ${seg.id} rejected a sized append');
    }
    totalBytesAppended += ptr.len;
    totalRecordsAppended++;
    promotedBytes += ptr.len;
    return ptr;
  }

  /// Appends a value and returns its pointer.
  VlogPointer append({
    required int treeId,
    required Uint8List ckeKey,
    required Uint8List value,
    required int seq,
    int tier = VlogTier.hot,
    int heat = HeatClass.first,
  }) {
    // An encrypted record carries a clear counter and a Poly1305 tag on top
            // of the framing (section 5.3).
    // The record's exact size decides the rollover, so compress first.
    final enc = crypto != null && !writePlain;
    var stored = value;
    var rflags = 0;
    if (!enc && valueCodec == Codec.lz4) (stored, rflags) = VlogSegment.storedForm(value);
    final need = VlogSegment.framedLen(ckeKey.length, stored.length, enc);
    final seg = _segmentFor(tier, heat, need);
    final ptr = enc || seg.codec == valueCodec
        ? seg.append(treeId, ckeKey, enc ? value : stored,
            seq: seq,
            crypto: enc ? crypto : null,
            rflags: enc ? -1 : rflags,
            rawLen: value.length)
        : seg.append(treeId, ckeKey, value, seq: seq);
    if (ptr == null) {
      throw StateError('value-log segment ${seg.id} rejected a sized append');
    }
    totalBytesAppended += ptr.len;
    totalRecordsAppended++;
    if (tier == VlogTier.cold) promotedBytes += ptr.len;
    return ptr;
  }

  /// `spec/10-transactions.md` section 2 step B — a durability barrier over the
  /// bytes appended so far, which for an in-memory buffer is a no-op that
  /// exists so the commit path names the step it is performing.
  ///
  /// It deliberately does **not** seal: see [sealOpen].
  void flushTails() {}

  /// Seals the open **cold** run only.
  ///
  /// Section 6.3 clusters a *generation*: a last-level compaction promotes one
  /// generation into one key-ordered run, so the run has to close when that
  /// compaction ends or the next generation appends into it and the run loses
  /// its ordering. The hot run is untouched — sealing it here retires the
  /// write path's tail on every compaction and manufactures the surplus runs
  /// section 6.9 bounds.
  void sealCold() {
    for (final k in _open.keys.toList()) {
      final seg = _open[k]!;
      if (seg.tier != VlogTier.cold) continue;
      seg.seal(claimClustered: true, seq: nextSeq());
      _open.remove(k);
    }
  }

  /// Seals every open segment. `spec/14-security.md` section 4.3 makes this
  /// mandatory on open; here it is what a close does. **Not** the commit path:
  /// sealing per commit yields one value-log run per commit, which is the
  /// surplus `spec/04-segments.md` section 6.9 bounds.
  void sealOpen() {
    for (final e in _open.entries) {
      e.value.seal(claimClustered: e.value.tier == VlogTier.cold, seq: nextSeq());
    }
    _open.clear();
  }

  /// [coalesce] is the second half of `spec/04-segments.md` section 8.1's MUST
  /// — "MUST coalesce reads of records that fall in the same page". It is
  /// separable from the first half (issuing reads in `(segment, offset)` order)
  /// because the two are worth different things, and only by separating them
  /// can P8's control actually fail.
  ///
  /// It could not before. Over a clustered cold run the entries already arrive
  /// in value order, so sorting a window is a no-op and disabling it changed
  /// nothing: `no readahead` measured exactly the same 0.100 v/row as
  /// `all three on`. A control that cannot fail measures nothing.
  Uint8List readValue(VlogPointer ptr, {bool coalesce = true}) {
    valueReads++;
    final seg = segments[ptr.segmentId] ?? retired[ptr.segmentId]?.$1;
    if (seg == null) {
      throw CorruptionException('no value-log segment ${ptr.segmentId}');
    }
    final (treeId: _, seq: _, key: _, :value) = seg.read(ptr, (page) {
      if (!coalesce) {
        valuePageReads++;
        return;
      }
      final key = ptr.segmentId * 1000000 + page;
      if (!_cache.touch(key, cachePages)) valuePageReads++;
    }, crypto: crypto);
    return value;
  }

  /// Section 6.9's `locality_debt` **as it was originally defined**: live bytes
  /// in segments without the clustered flag, over total live value bytes.
  ///
  /// The reference implementation found this measures the wrong thing. After
  /// ageing, a database can hold nineteen cold segments each of which is
  /// perfectly sorted internally — so this reads **0 %** — while a key-ordered
  /// scan interleaves all nineteen and costs 2.1x a fresh scan. Individually
  /// sorted runs are not the same property as *one* sorted run.
  /// [scanFragmentation] is what actually predicts scan decay, and
  /// `spec/04-segments.md` §6.9 now defines the bound in terms of it.
  double get clusteredFlagDebt {
    var live = 0, unclustered = 0;
    for (final s in segments.values) {
      live += s.liveBytes;
      if (!s.clustered) unclustered += s.liveBytes;
    }
    return live == 0 ? 0 : unclustered / live;
  }

  /// `locality_debt` as `spec/04-segments.md` §6.9 now defines it: **the
  /// fraction of live value bytes sitting in surplus runs**.
  ///
  /// A key-ordered scan over separated values costs one sequential pass per
  /// run it has to interleave. The minimum number of runs is set by how much
  /// live data there is and how large a segment may be; anything beyond that
  /// minimum is surplus, and the bytes in it are what a scan pays extra for.
  ///
  /// So: sort the live segments by live bytes, descending; the first
  /// `ceil(liveBytes / segmentBytes)` of them are the runs the data genuinely
  /// needs; every byte in the rest is debt.
  ///
  /// This replaces the original definition, which counted only segments
  /// *lacking the clustered flag* and therefore read 0 % on a database whose
  /// scans had already degraded 2.1x — see [clusteredFlagDebt].
  double get localityDebt {
    final total =
        segments.values.fold<int>(0, (a, s) => a + (s.liveRecords > 0 ? s.liveBytes : 0));
    if (total == 0) return 0;
    // **Cold-tier runs only.** A hot run is the write path's tail: it holds
    // everything written since the last last-level compaction, it is
    // unclustered by construction (section 6.3 clusters a generation when it
    // is *promoted*), and neither remedy section 6.9 names can act on it.
    // Counting it made a healthy database with one clustered cold run and a
    // live tail read 40 %, which collecting could not move — a bound whose
    // remedies cannot reach the bytes it counts is not a bound.
    final live = segments.values
        .where((s) => s.liveRecords > 0 && s.tier == VlogTier.cold)
        .toList()
      ..sort((a, b) => b.liveBytes.compareTo(a.liveBytes));
    if (live.isEmpty) return 0;
    final cold = live.fold<int>(0, (a, s) => a + s.liveBytes);
    // F-209: a run holds whole records, so count runs at what they can pack.
    var recordMax = 1;
    for (final s in live) {
      final r = s.records < 1 ? 1 : s.records;
      recordMax = max(recordMax, (s.bytes + r - 1) ~/ r);
    }
    final runCapacity = max(recordMax, segmentBytes ~/ recordMax * recordMax);
    final ideal =
        ((cold + runCapacity - 1) ~/ runCapacity).clamp(1, live.length);
    var surplus = 0;
    for (var i = ideal; i < live.length; i++) {
      surplus += live[i].liveBytes;
    }
    // Bytes in a cold run that is not key-clustered are surplus whatever the
    // count, since a scan cannot read them sequentially at all.
    for (var i = 0; i < ideal; i++) {
      if (!live[i].clustered) surplus += live[i].liveBytes;
    }
    final debt = surplus / total;
    return debt > 1 ? 1 : debt;
  }

  /// The minimum number of runs this much live data needs.
  int get idealSegments {
    final total = liveBytes;
    if (total == 0) return 0;
    return (total + segmentBytes - 1) ~/ segmentBytes;
  }

  /// Live cold segments, the number a key-ordered scan interleaves.
  int get liveSegments =>
      segments.values.where((s) => s.liveRecords > 0).length;

  /// Allocated over live: the value-log side of space amplification, bounded
  /// by `vlog_space_target_pct` (§6.9, and the backpressure table of
  /// `spec/10-transactions.md` §6).
  double get spaceAmplification =>
      liveBytes == 0 ? 1 : allocatedBytes / liveBytes;

  int get liveBytes =>
      segments.values.fold(0, (a, s) => a + s.liveBytes);
  int get allocatedBytes =>
      segments.values.fold(0, (a, s) => a + s.bytes);

  /// Marks a record dead. Section 6.7: `live_bytes` may overstate liveness and
  /// MUST NOT understate it, so this is only ever called when a compaction has
  /// *observed* the record superseded.
  /// 04 §6.8: collected segments a snapshot may still read, with the commit
  /// that freed them; dropped once no live snapshot predates it.
  final Map<int, (VlogSegment, int)> retired = {};

  void markDead(VlogPointer ptr) {
    final s = segments[ptr.segmentId];
    if (s == null) return;
    s.liveBytes -= ptr.len;
    s.liveRecords--;
    // 04 §6.7 live_raw: the record's uncompressed key + value bytes. ponytail:
    // decodes the record (one read); a raw_len cache if overwrites measure it.
    final rec = s.read(ptr, (_) {}, crypto: crypto);
    s.liveRaw -= rec.key.length + rec.value.length;
    if (s.liveRaw < 0) s.liveRaw = 0;
    if (s.liveBytes < 0) s.liveBytes = 0;
    if (s.liveRecords < 0) s.liveRecords = 0;
  }

  /// [markDead] for [records] records of [bytes] in all, in segment [id].
  void markDeadBytes(int id, int bytes, int records) {
    final s = segments[id];
    if (s == null) return;
    s.liveBytes = s.liveBytes - bytes < 0 ? 0 : s.liveBytes - bytes;
    s.liveRecords = s.liveRecords - records < 0 ? 0 : s.liveRecords - records;
  }

  /// Returns a dropped segment's file extent to the page space. Set by the
  /// engine, which owns the store; a log with no file under it has no extents.
  void Function(int startPage, int pages)? freeExtent;

  /// Drops segments with no live bytes. The cheap half of section 6.8.
  ///
  /// F-055: a counter at zero is not proof. Counters a file brings from
  /// another writer may already exclude superseded records that this engine
  /// then decrements again when compaction drops them, so a segment some cell
  /// still points into reads as empty. [referenced] (the segment ids any cell
  /// names) is asked only when a segment looks empty.
  int reclaimEmpty({Set<int> Function()? referenced}) {
    var dead = segments.values
        .where((s) => s.sealed && s.liveRecords <= 0)
        .map((s) => s.id)
        .toList();
    if (dead.isNotEmpty && referenced != null) {
      final keep = referenced();
      dead = dead.where((id) => !keep.contains(id)).toList();
    }
    for (final id in dead) {
      final s = segments.remove(id)!;
      // A segment a file placed keeps its extent there, and nothing else
      // frees it: without this the file leaked the whole preallocated extent
      // of every segment collected after a reopen.
      freeExtent?.call(s.startPage, s.pageCount);
    }
    return dead.length;
  }
}

/// A tiny LRU used only to make page-read counting realistic.
class _Lru {
  final Map<int, bool> _m = {};

  /// Returns true on a hit.
  bool touch(int key, int capacity) {
    if (_m.remove(key) != null) {
      _m[key] = true;
      return true;
    }
    _m[key] = true;
    if (_m.length > capacity) {
      _m.remove(_m.keys.first);
    }
    return false;
  }

  void clear() => _m.clear();
}

/// F-236: what a compaction observed dead, summed per segment, so memory is
/// O(segments touched) rather than O(records dropped).
class DeadTally {
  final Map<int, List<int>> _bySegment = {};

  /// Value bytes promoted since the last [takeMoved] (F-235: step cost).
  int moved = 0;

  void add(VlogPointer p) {
    final t = _bySegment.putIfAbsent(p.segmentId, () => [0, 0]);
    t[0] += p.len;
    t[1]++;
  }

  int takeMoved() {
    final m = moved;
    moved = 0;
    return m;
  }

  void applyTo(ValueLog vlog) {
    _bySegment.forEach((id, t) => vlog.markDeadBytes(id, t[0], t[1]));
  }
}
