/// Copy-on-write B+trees: the reserved trees of `spec/05-catalog.md` §2.
///
/// `spec/04-segments.md` §3.3 is the whole rationale: trees 0–15 are **not**
/// levelled segment sets. They are small, hot and almost entirely cached, and
/// levelling them would mean the manifest needed a manifest. They use the page
/// format of §2.2 — the same encoder, [encodeNodePage] — written
/// copy-on-write: a write copies the path from leaf to root, appends the
/// copied pages, and publishes a new root.
///
/// **What this file simplifies, stated rather than hidden.** An underfull page
/// is never merged with a sibling — only an empty one is unlinked, and a root
/// with one child is collapsed. That is a space effect, not a correctness one.
/// Freed pages *are* reclaimed: [PageStore] keeps §6's free tree, best-fits
/// from it among extents at or below `min_retained_commit`, and extends the
/// file only when nothing fits.
library;

import 'dart:collection';
import 'dart:convert' show utf8;
import 'dart:ffi';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'bytes.dart';
import 'container.dart';
import 'security.dart';
import 'cke.dart';
import 'limits.dart';
import 'lz4.dart';
import 'errors.dart';
import 'segment.dart';

/// PLAN M2.1's fault-injection seam: null outside `test/fault_test.dart`, so
/// it is not API. Every positioned write and fsync on a database file goes
/// through [fileWrite] and [fileSync].
abstract interface class FileHook {
  void beforeWrite(RandomAccessFile f, int pos, List<int> bytes);

  /// Whether the device must really be synced; a hook that models the power
  /// cut itself says no.
  bool beforeSync(RandomAccessFile f);
}

FileHook? fileHook;

/// Bytes written per kind (bench diagnostics, tool/p2.dart); [writeKind]
/// is set around the writer's own call sites.
final Map<String, int> writeTally = {};
String writeKind = 'cow';

/// 10 §7 `sync_window`: bytes written to each file, superblocks excluded.
final Expando<int> _written = Expando();
int bytesWrittenTo(RandomAccessFile f) => _written[f] ?? 0;

void fileWrite(RandomAccessFile f, int pos, List<int> bytes) {
  _tally(f, bytes);
  _put(f, pos, bytes);
}

void _tally(RandomAccessFile f, List<int> bytes) {
  writeTally[writeKind] = (writeTally[writeKind] ?? 0) + bytes.length;
  if (writeKind != 'superblock') {
    _written[f] = bytesWrittenTo(f) + bytes.length;
  }
}

/// The first [len] of [bytes]; not a view, which dart:io copies on the heap.
void _put(RandomAccessFile f, int pos, List<int> bytes, [int? len]) {
  fileHook?.beforeWrite(f, pos, len == null ? bytes : bytes.sublist(0, len));
  f
    ..setPositionSync(pos)
    ..writeFromSync(bytes, 0, len);
}

/// Every fsync this process issued (tool/p2.dart reports it).
int fileSyncs = 0;

void fileSync(RandomAccessFile f) {
  fileSyncs++;
  if (fileHook?.beforeSync(f) ?? true) f.flushSync();
}

/// The file's page space: allocate, read, write.
///
/// In memory, like the segment extents of phase 2 — `REPORT.md` §5 states the
/// limit that follows and it is unchanged here. Page *identity* and page
/// *granularity* are real, which is what the counters measure.
/// `spec/14-security.md` §5.2 — what a page write needs in order to encrypt:
/// the ring, and the half-open window of nonce values §4.1 rule 1 has already
/// published. It lives on the store, not on the engine, because the
/// copy-on-write trees write pages with only a [PageStore] in hand; a second
/// cursor elsewhere would be a second thing to keep true.
final class PageCrypto {
  PageCrypto(this.ring, this.nonces);

  final KeyRing ring;
  final NonceAllocator nonces;
}

/// `spec/01-container.md` §6 — one entry of the free tree (tree 1), keyed
/// `(commit_id, start_page)` so a scan from the beginning yields the oldest,
/// most reclaimable extents first.
final class FreeExtent {
  const FreeExtent(this.commitId, this.startPage, this.pages);

  final int commitId;
  final int startPage;
  final int pages;
}

final class PageStore {
  PageStore({this.pageSize = 4096}) {
    checkPageSize(pageSize);
    // `spec/01-container.md` §1: page 0 is superblock slot A and page 1 is
    // slot B. Both are reserved before anything else is allocated, so a page
    // id means the same thing in memory as it does in a file.
    _pages
      ..add(Uint8List(pageSize))
      ..add(Uint8List(pageSize));
    _pageCount = 2;
  }

  /// Rebuilds a store from the bytes of a file, for `DatabaseFile.open`.
  factory PageStore.fromBytes(Uint8List bytes, {required int pageSize}) {
    checkPageSize(pageSize);
    final s = PageStore(pageSize: pageSize);
    s._pages.clear();
    for (var at = 0; at + pageSize <= bytes.length; at += pageSize) {
      s._pages.add(Uint8List.fromList(
          Uint8List.sublistView(bytes, at, at + pageSize)));
    }
    s._pageCount = s._pages.length;
    return s;
  }

  /// A store backed by an open file. [file] is positioned by page id; the
  /// store never holds the whole page space in memory, which is the difference
  /// between a database and a buffer that happens to be saved.
  PageStore.onFile(RandomAccessFile file, {required this.pageSize, required int pageCount})
      : _file = file,
        _pageCount = pageCount {
    checkPageSize(pageSize);
  }

  final int pageSize;

  /// `null` in memory mode. Not owned: whoever opened it closes it, and on a
  /// writing store that close is what releases `spec/01-container.md` §10's
  /// exclusive advisory lock.
  RandomAccessFile? get file => _file;
  set file(RandomAccessFile? f) {
    if (!identical(f, _file)) {
      _closeFd();
      _tailLen = 0;
    }
    _file = f;
  }

  RandomAccessFile? _file;

  /// F-204: a second, read-only descriptor for `pread`, one syscall per read
  /// where `setPosition` + `readInto` pay two. Opened on the first read,
  /// closed when [file] changes; -1 where libc has no `pread` (Windows).
  /// Closing it drops the process's fcntl locks on the file, as closing [file]
  /// does; it closes only alongside [file], and `file.dart` re-takes §10's
  /// lock for writers still open on the path.
  int _fd = -1;
  Pointer<Uint8> _buf = nullptr;
  int _bufLen = 0;

  void _closeFd() {
    if (_fd >= 0) _posix!.close(_fd);
    if (_buf != nullptr) _posix!.free(_buf);
    _fd = -1;
    _buf = nullptr;
    _bufLen = 0;
  }

  /// [out].length bytes at [pos]; the file must be open.
  void _fileRead(int pos, Uint8List out) {
    if (pos < _tailAt + _tailLen && _tailAt < pos + out.length) flushTail();
    final px = _posix;
    if (px != null && _fd < 0) _fd = px.open(_file!.path);
    if (px == null || _fd < 0) {
      _file!
        ..setPositionSync(pos)
        ..readIntoSync(out);
      return;
    }
    if (_bufLen < out.length) {
      if (_buf != nullptr) px.free(_buf);
      _buf = px.malloc(out.length);
      _bufLen = out.length;
    }
    var got = 0;
    while (got < out.length) {
      final n = px.pread(_fd, _buf + got, out.length - got, pos + got);
      if (n < 0) throw FileSystemException('pread failed', _file!.path);
      if (n == 0) break; // past the end: the rest stays zero, as readInto
      got += n;
    }
    out.setRange(0, got, _buf.asTypedList(got));
  }

  final List<Uint8List> _pages = [];
  int _pageCount = 0;

  /// §6's free tree, in memory. Keyed `(commit_id, start_page)`.
  final _FreeMap _free = _FreeMap();

  /// §6's reclamation rule: "an extent freed at `commit_id = N` may be
  /// reallocated once `N <= min_retained_commit`". Until a caller sets this,
  /// nothing is reclaimable, which is the safe direction.
  int minRetainedCommit = 0;

  /// The commit a `free()` is attributed to. Starts at 1 for the same reason
  /// [Engine.commitId] does: commit 0 is the empty database nothing wrote.
  int commitId = 1;

  /// 01 §6 (CFF 2.0): S, the last synced superblock's commit_id. Nothing S
  /// references — an extent tagged at or above it — is reused until a later
  /// synced superblock, so a power cut can always fall back to S. In sync
  /// mode it equals the published id, which the `commitId - 1` guard already
  /// covers. Unbounded in memory, where nothing survives a cut.
  int syncedCommit = 1 << 62;

  /// The next commit is synced: a vector-region byte was written since the
  /// last synced superblock (09 §6), or a nonce raise ran mid-commit (F-266).
  bool syncNext = false;

  /// §5.2's page cipher. `null` on an unencrypted database.
  PageCrypto? crypto;

  /// F-127, `14-security.md` §8.3: `cipher = 1` and `CONVERTING` clear, so a
  /// plaintext page is not a converting file's mixture but a forgery.
  bool strict = false;

  /// F-220, 13 §8: a read-only handle's snapshot `commit_id`. A page whose
  /// header says a later commit wrote it was reused under this reader, so
  /// reading it is corruption, never data. `null` for a writer.
  int? readCeiling;

  /// F-072, 14 §8.3 `decrypt()`: the cipher stays installed so encrypted pages
  /// still read, but new pages are written in the clear.
  bool writePlain = false;

  bool get _seals => crypto != null && !writePlain;

  /// F-128, `14-security.md` §5.5: the header `nonce` of the page [write]
  /// (or the head of the extent [writeExtent]) last wrote, which its parent
  /// records, and of the page [read] last read, which [checkNonce] compares.
  int writtenNonce = 0;
  int readNonce = 0;

  /// The page just read is the write its parent recorded. Checked whenever a
  /// key is in hand; with `cipher = 0` both are 0.
  void checkNonce(int pageId, int want) {
    if (crypto != null && readNonce != want) {
      throw TamperException(
          'page $pageId has nonce $readNonce, its parent recorded $want: an '
          'older write replayed',
          pageId: pageId);
    }
  }

  /// [read], then [checkNonce]. A page its parent links to MUST carry a valid
  /// header (01 §3), as Rust `read_bound` and Java `PageTree`: F-220, a zeroed
  /// or foreign page here decoded as an empty node, so a reader of pages
  /// reclaimed under it saw an empty tree instead of an error.
  /// [treeId], when given, is the tree whose link this is: a page of another
  /// tree (F-220) is one reused under a reader.
  Uint8List readBound(int pageId, int nonce, {int? treeId}) {
    final raw = readClear(pageId);
    final PageHeader h;
    try {
      h = PageHeader.read(raw, pageId: pageId);
    } on CorruptionException {
      // A linked page now zero, under a reader's snapshot: freed, cut off the
      // file and regrown since (F-220), not damage.
      if (readCeiling != null && raw.every((b) => b == 0)) {
        throw CorruptionException(
            'page $pageId is zero: reclaimed under this reader (13 §8): reopen',
            pageId: pageId);
      }
      rethrow;
    }
    readNonce = h.nonce;
    // Tampering (a replayed write) is reported as such before anything else.
    checkNonce(pageId, nonce);
    if (treeId != null && h.treeId != treeId) {
      throw CorruptionException(
          'page $pageId belongs to tree ${h.treeId}, not tree $treeId: '
          'reclaimed under this reader (13 §8) or misdirected',
          pageId: pageId);
    }
    return _open(pageId, raw, h);
  }

  /// Plaintext bytes per chunk of an extent that is (or is not) encrypted,
  /// `spec/14-security.md` §5.4.
  int chunkBytes(bool encrypted) => encrypted ? pageSize - 24 : pageSize;

  /// Reads [len] plaintext bytes at [plainOff] within an extent's data area.
  /// [encrypted] is the extent's own head-page flag, never the key in hand.
  Uint8List readExtentData(
      int headPage, int dataOffset, int plainOff, int len, bool encrypted) {
    final base = headPage * pageSize + dataOffset;
    if (!encrypted) return readAt(base + plainOff, len);
    final c = crypto;
    if (c == null) {
      throw const CannotUnlockException();
    }
    final cps = chunkBytes(true);
    final out = BytesBuilder(copy: false);
    var off = plainOff;
    while (out.length < len) {
      final idx = off ~/ cps, within = off % cps;
      final pt = decryptExtentChunk(
          keys: c.ring,
          headPageId: headPage,
          chunkIndex: idx,
          stored: readAt(base + idx * pageSize, pageSize));
      final take = math.min(len - out.length, pt.length - within);
      if (take <= 0) {
        throw CorruptionException('extent chunk $idx is short of the requested bytes',
            pageId: headPage);
      }
      out.add(Uint8List.sublistView(pt, within, within + take));
      off += take;
    }
    return out.takeBytes();
  }

  /// Writes plaintext bytes into an extent's data area. A partial chunk is a
  /// read-modify-write under a **fresh** counter: a chunk is one AEAD message
  /// and patching it in place would reuse its nonce.
  void writeExtentData(int headPage, int dataOffset, int plainOff,
      Uint8List buf, bool encrypted) {
    final base = headPage * pageSize + dataOffset;
    if (!encrypted) {
      writeAt(base + plainOff, buf);
      return;
    }
    final c = crypto;
    if (c == null) {
      throw const CannotUnlockException();
    }
    final cps = chunkBytes(true);
    var written = 0;
    while (written < buf.length) {
      final off = plainOff + written;
      final idx = off ~/ cps, within = off % cps;
      final take = math.min(buf.length - written, cps - within);
      final at = base + idx * pageSize;
      final chunk = Uint8List(cps);
      if (within != 0 || take != cps) {
        final raw = readAt(at, pageSize);
        final old = ByteData.sublistView(raw).getUint64(0, Endian.little);
        if (old != 0) {
          final pt = decryptExtentChunk(
              keys: c.ring, headPageId: headPage, chunkIndex: idx, stored: raw);
          chunk.setRange(0, math.min(pt.length, cps), pt);
        }
      }
      chunk.setRange(within, within + take, buf, written);
      final sealed = encryptExtentChunk(
          keys: c.ring,
          headPageId: headPage,
          chunkIndex: idx,
          counter: c.nonces.allocate(),
          plaintext: chunk);
      final page = Uint8List(pageSize)..setRange(0, sealed.length, sealed);
      writeAt(at, page);
      written += take;
    }
  }

  /// `spec/01-container.md` §7's `page_codec`: the **default** for newly
  /// written pages, never a property of the file. A page's own state is in its
  /// `flags.COMPRESSED` and `codec_or_reserved`, so a file may hold a mixture
  /// and the default may change without a rewrite.
  int pageCodec = Codec.none;

  int pageReads = 0;
  int pageWrites = 0;

  /// §8.3 of `spec/14-security.md` — a converting file holds a mixture, and
  /// "that is the one place where a reassuring answer is a dangerous one", so
  /// both are counted where a page's own flag says which it is.
  int encryptedPages = 0;
  int unencryptedPages = 0;

  int get pageCount => _pageCount;

  /// Extents the free tree holds, whether or not they are reclaimable yet.
  Iterable<FreeExtent> get freeExtents =>
      _free.entries.map((e) => FreeExtent(e.key.$1, e.key.$2, e.value));

  int get freedPages =>
      _free.values.fold(0, (a, b) => a + b);

  /// Bytes the store has allocated, live and orphaned alike.
  int get allocatedBytes => _pageCount * pageSize;

  void resetCounters() {
    pageReads = 0;
    pageWrites = 0;
  }

  /// §5.2 — the payload a page builder may fill. The AEAD tag has to be
  /// reserved *before* the cells are laid out: a page filled to
  /// `page_size - 40` has nowhere to put 16 more bytes, and discovering that
  /// at write time means a page that cannot be written at all.
  int get tagReserve => _seals ? 16 : 0;

  int get payloadCap => pageSize - PageHeader.size - tagReserve;

  int alloc() => allocExtent(1);

  /// `spec/01-container.md` §6: allocation unit is the **extent** — one or more
  /// contiguous pages. Returns the first page id.
  ///
  /// Allocation order is §6's: "best-fit from the free tree among extents with
  /// `commit_id <= min_retained_commit`; failing that, extend the file at
  /// `page_count`."
  /// Allocation log for the cross-engine order check (Rust alloc_trace).
  List<(int, int)>? allocTrace;

  int allocExtent(int pages) {
    final at = _allocExtent(pages);
    allocTrace?.add((at, pages));
    _unpublished[at] = pages;
    _allocS[at] = syncedCommit;
    return at;
  }

  /// F-203: extents allocated since the last published superblock, start to
  /// pages. No superblock names them, so one freed whole is reusable at once
  /// (commit 0); copy-on-write trees otherwise rewrote the same hot pages into
  /// fresh ones all window.
  final Map<int, int> _unpublished = {};

  /// A superblock naming everything allocated so far is durable.
  void published() {
    _unpublished.clear();
    _allocS.removeWhere((k, _) => !held.containsKey(k));
  }

  /// 01 §6 (ceff981d): unpublished extents, start -> S when allocated.
  final Map<int, int> _allocS = {};

  /// Whether the next superblock is the first to name an extent whose writing
  /// began before S: it MUST then be synced (01 §6). Value-log segments are
  /// exempt (S's watermark separates their bytes): see [exemptFromSync].
  bool get namesAcrossSync => _allocS.entries
      .any((e) => e.value < syncedCommit && !held.containsKey(e.key));

  /// 01 §6: a value-log segment's appends are exempt from the spanning rule.
  void exemptFromSync(int start) => _allocS.remove(start);

  int _allocExtent(int pages) {
    if (lowFirst) {
      final low = allocBelow(pages, 1 << 62);
      if (low != null) return low;
      final start = _pageCount;
      _grow(pages);
      return start;
    }
    (int, int)? bestKey;
    var bestPages = 1 << 62;
    for (final e in _free.entries) {
      // §6's reclamation rule, and the invariant under it stated where it is
      // enforced rather than left to the caller: an extent freed by a commit
      // that is still the newest one is still named by the live superblock,
      // and "no page that a live superblock references is ever overwritten".
      //
      // F-199: keyed by commit id first, so the reclaimable extents are a
      // prefix and the first one past it ends the search. `continue` walked
      // every unreclaimable extent on each allocation: quadratic in a
      // session's frees (4000 vector puts with early write-backs, 206 s).
      if (e.key.$1 > minRetainedCommit ||
          e.key.$1 >= commitId - 1 ||
          e.key.$1 >= syncedCommit) {
        break;
      }
      if (e.value >= pages && e.value < bestPages) {
        bestKey = e.key;
        bestPages = e.value;
        if (e.value == pages) break;
      }
    }
    if (bestKey != null) {
      _free.remove(bestKey);
      final start = bestKey.$2;
      if (bestPages > pages) {
        // The remainder goes straight back, at the same commit id.
        _free[(bestKey.$1, start + pages)] = bestPages - pages;
      }
      for (var i = 0; i < pages; i++) {
        _zero(start + i);
      }
      return start;
    }
    final start = _pageCount;
    _grow(pages);
    return start;
  }

  /// `shrink()` (01 §6): allocate the lowest reclaimable extent that fits,
  /// so relocated extents pack toward the start of the file.
  bool lowFirst = false;

  /// The lowest reclaimable free extent that fits [pages] and starts below
  /// [limit], as Rust `alloc_below`; null when none does.
  int? allocBelow(int pages, int limit) {
    (int, int)? best;
    for (final e in _free.entries) {
      if (e.key.$1 > minRetainedCommit ||
          e.key.$1 >= commitId - 1 ||
          e.key.$1 >= syncedCommit) {
        continue;
      }
      if (e.value >= pages &&
          e.key.$2 < limit &&
          (best == null || e.key.$2 < best.$2)) {
        best = e.key;
      }
    }
    if (best == null) return null;
    final n = _free.remove(best)!;
    if (n > pages) _free[(best.$1, best.$2 + pages)] = n - pages;
    for (var i = 0; i < pages; i++) {
      _zero(best.$2 + i);
    }
    return best.$2;
  }

  /// Ends the page space at [top]: free extents at or past it are dropped,
  /// one straddling it is trimmed. The file is truncated by [truncateFile],
  /// once a superblock naming the new `page_count` is durable.
  void cutAt(int top) {
    for (final k in _free.keys.toList()) {
      final n = _free[k]!;
      if (k.$2 >= top) {
        _free.remove(k);
      } else if (k.$2 + n > top) {
        _free[k] = top - k.$2;
      }
    }
    _pageCount = top;
  }

  /// 01 §6 tail truncation (CFF 2.0, F-261): while the extent ending at
  /// `page_count` is free and reclaimable, lower `page_count` past it.
  /// Whether [page] lies in a free extent (01 §2.2's "free in S's tree 1").
  bool isFreePage(int page) {
    final start = _free.byStart.lastKeyBefore(page + 1);
    if (start == null) return false;
    final k = _free.byStart[start]!;
    return page < start + _free[k]!;
  }

  void cutFreeTail() {
    while (true) {
      // F-199: the extent ending at page_count is the one with the highest
      // start, found through [_FreeMap.byStart] rather than a scan.
      final last = _free.byStart.lastKey();
      if (last == null) return;
      final k = _free.byStart[last]!;
      if (k.$2 + _free[k]! != _pageCount ||
          k.$1 > minRetainedCommit ||
          k.$1 >= commitId - 1 ||
          k.$1 >= syncedCommit) {
        return;
      }
      _free.remove(k);
      _pageCount = k.$2;
      if (file == null) _pages.length = _pageCount;
    }
  }

  void truncateFile() {
    flushTail();
    file?.truncateSync(_pageCount * pageSize);
  }

  /// F-163 (F-080's Rust `take_for_free_tree`): the lowest reclaimable
  /// extent longer than [pages], its first [pages] taken off the list for
  /// tree 1. Null when none is. Undone by [giveBack].
  (int, int, int)? takeForFreeTree(int pages) {
    (int, int)? best;
    for (final e in _free.entries) {
      if (e.key.$1 > minRetainedCommit ||
          e.key.$1 >= commitId - 1 ||
          e.key.$1 >= syncedCommit) {
        continue;
      }
      if (e.value > pages && (best == null || e.key.$2 < best.$2)) {
        best = e.key;
      }
    }
    if (best == null) return null;
    final n = _free.remove(best)!;
    _free[(best.$1, best.$2 + pages)] = n - pages;
    return (best.$1, best.$2, n);
  }

  void giveBack((int, int, int) taken, int pages) {
    _free.remove((taken.$1, taken.$2 + pages));
    _free[(taken.$1, taken.$2)] = taken.$3;
  }

  /// One page at the end of the file, never out of the free list. For the
  /// tree that records the free list: see [CowTree.rebuildFresh].
  int allocFresh() {
    final start = _pageCount;
    _grow(1);
    _unpublished[start] = 1;
    _allocS[start] = syncedCommit;
    return start;
  }

  void _grow(int pages) {
    if (file == null) {
      for (var i = 0; i < pages; i++) {
        _pages.add(Uint8List(pageSize));
      }
      _pageCount = _pages.length;
      return;
    }
    final want = (_pageCount + pages) * pageSize;
    if (file!.lengthSync() < want) file!.truncateSync(want); // F-324: first, it can fail
    _pageCount += pages;
  }

  /// A reused page starts blank in memory. On a file it is left as it was:
  /// every reader is bounded by what was written since (a segment's `bytes`,
  /// a node's link), and zeroing doubled every value-log byte (F-254).
  void _zero(int pageId) {
    if (file == null) _pages[pageId] = Uint8List(pageSize);
  }

  /// §6 — records a freed extent under the last *published* `commit_id`
  /// ([commitId] - 1), as Rust and Java do. It becomes reallocatable only once
  /// that id is at or below [minRetainedCommit], and never while it is still
  /// the published id (the allocators' `>= commitId - 1` guard).
  void freeExtent(int startPage, int pages) {
    if (startPage < 2 || pages <= 0) return;
    final fresh = _unpublished.remove(startPage) == pages;
    _allocS.remove(startPage);
    // 01 §6 (ceff981d): on a file, an extent allocated and freed between two
    // superblocks was written, so it too waits for the next synced one (§2.2
    // needs every place written at most once between syncs).
    _free[(fresh && file == null ? 0 : commitId - 1, startPage)] = pages;
  }

  /// 01 §6 (CFF 2.0): placed but unpublished job outputs, start page ->
  /// (commit tag, pages). Written into tree 1 as free; never allocated here.
  final Map<int, (int, int)> held = {};

  /// 04 §6.2 / 01 §6 exception: pages a value-log seal trims are reclaimable
  /// in the same commit (no snapshot reads past `bytes`); at the file end they
  /// are cut off at once, so the next allocation reuses them.
  void freeTrimmed(int startPage, int pages, int segStart) {
    if (pages <= 0) return;
    final u = _unpublished[segStart];
    if (u != null) _unpublished[segStart] = startPage - segStart;
    if (startPage + pages == _pageCount) {
      _pageCount = startPage;
      if (file == null) _pages.length = startPage;
      return;
    }
    _free[(0, startPage)] = pages;
  }

  void free(int pageId) {
    if (pageId != 0) freeExtent(pageId, 1);
  }

  /// Merges adjacent reclaimable extents, as Rust's `coalesce_reclaimable`.
  /// The merged run keeps the newest `commit_id`, still reclaimable.
  ///
  /// F-150: without it every one-page CoW free stayed its own extent; 300
  /// sessions left 247 853 of them, no multi-page extent fit, every
  /// allocation grew the file, and tree 1 (rebuilt at the end of the file
  /// each commit) grew with the list.
  void coalesceReclaimable() {
    bool ok((int, int) k) =>
        k.$1 <= minRetainedCommit && k.$1 < commitId - 1 && k.$1 < syncedCommit;
    final runs = [
      for (final e in _free.entries)
        if (ok(e.key)) (e.key.$2, e.key.$2 + e.value, e.key.$1)
    ]..sort((a, b) => a.$1.compareTo(b.$1));
    if (runs.length < 2) return;
    _free.removeWhere((k, _) => ok(k));
    final merged = <(int, int, int)>[];
    for (final r in runs) {
      final m = merged.isEmpty ? null : merged.last;
      if (m != null && m.$2 == r.$1 && r.$2 - m.$1 <= 0xFFFFFFFF) {
        merged.last = (m.$1, r.$2, m.$3 > r.$3 ? m.$3 : r.$3);
      } else {
        merged.add(r);
      }
    }
    for (final r in merged) {
      _free[(r.$3, r.$1)] = r.$2 - r.$1;
    }
  }

  /// Replaces the free tree, for a reopen that reads tree 1 back.
  void loadFree(Iterable<FreeExtent> extents) {
    _free.clear();
    for (final e in extents) {
      _free[(e.commitId, e.startPage)] = e.pages;
    }
  }

  /// Used after a reopen: the file may be longer than `page_count`, and
  /// everything at or beyond it is debris from an interrupted commit
  /// (`spec/01-container.md` §2.1 step 7).
  void setPageCount(int pageCount) {
    _pageCount = pageCount;
  }

  /// Writes a whole extent, head page first. The bytes MUST be a whole number
  /// of pages.
  void writeExtent(int startPage, Uint8List extent) {
    if (extent.length % pageSize != 0) {
      throw const InvalidArgumentException(
          'an extent must be a whole number of pages');
    }
    var head = 0;
    for (var i = 0; i * pageSize < extent.length; i++) {
      writeInExtent(startPage + i,
          Uint8List.sublistView(extent, i * pageSize, (i + 1) * pageSize));
      if (i == 0) head = writtenNonce;
    }
    // F-128: what the manifest records is the head's nonce.
    writtenNonce = head;
  }

  /// A whole extent with no page cipher: `spec/14-security.md` section 5.1
  /// leaves a value-log segment's head page in the clear, and its interior
  /// pages hold raw records with no page header at all
  /// (`spec/01-container.md` section 3), so neither can go through the page
  /// seam. Their confidentiality comes from section 5.3, per record.
  void writeExtentClear(int startPage, Uint8List extent) {
    if (extent.length % pageSize != 0) {
      throw const InvalidArgumentException(
          'an extent must be a whole number of pages');
    }
    for (var i = 0; i * pageSize < extent.length; i++) {
      writeClear(startPage + i,
          Uint8List.sublistView(extent, i * pageSize, (i + 1) * pageSize));
    }
  }

  /// 14 §9.1 (F-107): an extent named by the file never sizes an allocation
  /// past the page space.
  void _checkExtent(int startPage, int pages) {
    if (startPage < 0 || pages < 0 || startPage + pages > _pageCount) {
      throw CorruptionException(
          'extent $startPage+$pages is past the $_pageCount-page file');
    }
  }

  Uint8List readExtentClear(int startPage, int pages) {
    _checkExtent(startPage, pages);
    final out = Uint8List(pages * pageSize);
    for (var i = 0; i < pages; i++) {
      out.setRange(i * pageSize, (i + 1) * pageSize, readClear(startPage + i));
    }
    return out;
  }

  /// F-128, `14-security.md` §5.5: [readExtent] for a segment its manifest
  /// entry names. The head is the write the entry recorded, and every headed
  /// page carries the head's `commit_id` (04 §2.1), so none is an older
  /// extent's.
  Uint8List readSegment(int startPage, int pages, int nonce) {
    final out = readExtent(startPage, pages);
    if (crypto == null) return out;
    final raw = readExtentClear(startPage, pages);
    final head = PageHeader.read(Uint8List.sublistView(raw, 0, pageSize),
        pageId: startPage);
    if (head.nonce != nonce) {
      throw TamperException(
          'segment at page $startPage has nonce ${head.nonce}, the manifest '
          'recorded $nonce: an older write replayed',
          pageId: startPage);
    }
    for (var i = 1; i < pages; i++) {
      final PageHeader h;
      try {
        h = PageHeader.read(
            Uint8List.sublistView(raw, i * pageSize, (i + 1) * pageSize),
            pageId: startPage + i);
      } on CorruptionException {
        continue;
      }
      if (h.isEncrypted && h.commitId != head.commitId) {
        throw TamperException(
            'page ${startPage + i} of the segment at $startPage has commit '
            '${h.commitId}, its head ${head.commitId}: an older write replayed',
            pageId: startPage + i);
      }
    }
    return out;
  }

  /// F-151: [readSegment] page by page. The head now, and a reader for the
  /// rest that a [Segment] calls as a lookup touches them, each carrying
  /// [readSegment]'s replay check for that page.
  ({Uint8List head, Uint8List Function(int) page}) segmentPages(
      int startPage, int pages, int nonce) {
    _checkExtent(startPage, pages);
    final rawHead = readClear(startPage);
    if (crypto == null) {
      final head = _open(startPage, rawHead);
      if (readCeiling == null) {
        // 01 §3: checked here, as [_open] leaves a bad checksum to its caller.
        return (
          head: head,
          page: (i) {
            final id = startPage + i;
            final raw = readClear(id);
            return _open(id, raw, PageHeader.read(raw, pageId: id));
          }
        );
      }
      // F-220, 04 §2.1: every headed page of a segment carries its head's
      // commit id, encrypted or not; for a reader another is reuse.
      final want = PageHeader.read(rawHead, pageId: startPage).commitId;
      return (
        head: head,
        page: (i) {
          final id = startPage + i;
          final raw = readClear(id);
          final p = PageHeader.read(raw, pageId: id);
          if (p.commitId != want) {
            throw CorruptionException(
                'page $id of the segment at $startPage has commit '
                '${p.commitId}, its head $want: reclaimed under this reader '
                '(13 §8): reopen',
                pageId: id);
          }
          return _open(id, raw, p);
        }
      );
    }
    final h = PageHeader.read(rawHead, pageId: startPage);
    final head = _open(startPage, rawHead, h);
    if (h.nonce != nonce) {
      throw TamperException(
          'segment at page $startPage has nonce ${h.nonce}, the manifest '
          'recorded $nonce: an older write replayed',
          pageId: startPage);
    }
    Uint8List page(int i) {
      final id = startPage + i;
      final raw = readClear(id);
      final p = PageHeader.read(raw, pageId: id);
      if (p.isEncrypted && p.commitId != h.commitId) {
        throw TamperException(
            'page $id of the segment at $startPage has commit '
            '${p.commitId}, its head ${h.commitId}: an older write replayed',
            pageId: id);
      }
      return _open(id, raw, p);
    }

    return (head: head, page: page);
  }

  Uint8List readExtent(int startPage, int pages) {
    _checkExtent(startPage, pages);
    final out = Uint8List(pages * pageSize);
    for (var i = 0; i < pages; i++) {
      out.setRange(i * pageSize, (i + 1) * pageSize, read(startPage + i));
    }
    return out;
  }

  /// The whole page space, for a file written in one go.
  Uint8List toBytes() {
    final out = Uint8List(_pageCount * pageSize);
    if (file == null) {
      for (var i = 0; i < _pages.length; i++) {
        out.setRange(i * pageSize, (i + 1) * pageSize, _pages[i]);
      }
      return out;
    }
    for (var i = 0; i < _pageCount; i++) {
      out.setRange(i * pageSize, (i + 1) * pageSize, _rawRead(i));
    }
    return out;
  }

  /// Reads [readAt] has issued (F-237's control).
  int readCalls = 0;

  /// M5 step 3: [len] raw bytes at file offset [pos], no cipher, for the
  /// value log's records (Rust `read_vlog`). Spans pages in memory mode.
  Uint8List readAt(int pos, int len) {
    readCalls++;
    if (pos < pageSize * 2 || len < 0 || pos + len > _pageCount * pageSize) {
      throw CorruptionException('bytes $pos+$len are outside the store');
    }
    final out = Uint8List(len);
    if (file != null) {
      _fileRead(pos, out);
      return out;
    }
    for (var o = 0; o < len;) {
      final p = (pos + o) ~/ pageSize, in_ = (pos + o) % pageSize;
      final n = (pageSize - in_) < (len - o) ? pageSize - in_ : len - o;
      out.setRange(o, o + n, _pages[p], in_);
      o += n;
    }
    return out;
  }

  /// One positioned write of raw bytes (Rust `append_into`).
  /// F-307: value-log appends not handed to the file yet: [_tailLen] bytes of
  /// [_tail], for [_tailAt].
  final _tail = Uint8List(256 << 10);
  int _tailAt = 0, _tailLen = 0;

  /// [writeAt] for bytes that mostly follow the last ones: one write per
  /// 256 KB, not one per record. Every other write, sync, cut and overlapping
  /// read hands them over first, so nothing is reordered.
  void appendAt(int pos, Uint8List bytes) {
    if (file == null || bytes.length >= _tail.length) {
      return writeAt(pos, bytes);
    }
    if (_tailAt + _tailLen != pos || _tailLen + bytes.length > _tail.length) {
      flushTail();
      _tailAt = pos;
    }
    _tally(file!, bytes);
    _tail.setRange(_tailLen, _tailLen += bytes.length, bytes);
  }

  /// On an error the bytes stay, so no later commit can name them unwritten.
  void flushTail() {
    if (_tailLen == 0) return;
    _put(file!, _tailAt, _tail, _tailLen);
    _tailLen = 0;
  }

  void writeAt(int pos, Uint8List bytes) {
    if (file != null) {
      flushTail();
      fileWrite(file!, pos, bytes);
      return;
    }
    for (var o = 0; o < bytes.length;) {
      final p = (pos + o) ~/ pageSize, in_ = (pos + o) % pageSize;
      final n = (pageSize - in_) < (bytes.length - o)
          ? pageSize - in_
          : bytes.length - o;
      // Copy, not in place: [readClear] hands out the stored page itself.
      _pages[p] = Uint8List.fromList(_pages[p])..setRange(in_, in_ + n, bytes, o);
      o += n;
    }
  }

  Uint8List _rawRead(int pageId) {
    if (file == null) return _pages[pageId];
    final buf = Uint8List(pageSize);
    _fileRead(pageId * pageSize, buf);
    return buf;
  }

  void _rawWrite(int pageId, Uint8List page) {
    if (file == null) {
      _pages[pageId] = page;
      return;
    }
    flushTail();
    fileWrite(file!, pageId * pageSize, page);
  }

  Uint8List read(int pageId) => _open(pageId, readClear(pageId));

  /// [h] is [raw]'s header when the caller has already verified it: F-176,
  /// the checksum is computed once per page read, not once per stage.
  Uint8List _open(int pageId, Uint8List raw, [PageHeader? h]) {
    readNonce = ByteData.sublistView(raw).getUint64(32, Endian.little);
    if (h == null) {
      try {
        h = PageHeader.read(raw, pageId: pageId);
      } on CorruptionException {
        // Left to whoever reads the page next, as both stages always did.
        return raw;
      }
    }
    final ceiling = readCeiling;
    if (ceiling != null && _gtU64(h.commitId, ceiling)) {
      throw CorruptionException(
          'page $pageId was written by commit ${h.commitId.toUnsigned(64)}, '
          "after this reader's snapshot $ceiling: reclaimed under it (13 §8): reopen",
          pageId: pageId);
    }
    // §5.2's read order: verify checksum, decrypt, then decompress.
    final (plain, ph) = crypto == null ? (raw, h) : _openPage(pageId, raw, h);
    return _inflatePage(pageId, plain, ph);
  }

  /// The page exactly as it is stored. `spec/01-container.md` §9 step 8 —
  /// "without a key, steps 1–7 still run: that is the point of leaving headers
  /// in the clear" — is what this exists for, along with the value-log head
  /// page, which §5.1 leaves in the clear.
  Uint8List readClear(int pageId) {
    if (pageId < 1 || pageId >= _pageCount) {
      throw CorruptionException('page $pageId is outside the store');
    }
    pageReads++;
    return _rawRead(pageId);
  }

  void write(int pageId, Uint8List page) {
    if (page.length != pageSize) {
      throw InvalidArgumentException(
          'page $pageId is ${page.length} B, expected $pageSize');
    }
    pageWrites++;
    writtenNonce = 0;
    // §7's order, and §5.2 restates it: compress, then encrypt. The other
    // order compresses ciphertext, which does not compress.
    final deflated = _deflatePage(page) ?? page;
    _rawWrite(pageId, _seals ? _sealPage(pageId, deflated) : deflated);
  }

  /// A page that belongs to a multi-page extent: encrypted like any other, and
  /// **never compressed**.
  ///
  /// An extent is a contiguous byte range. `spec/01-container.md` §3 gives its
  /// interior pages no header at all, and a reader may hold the whole extent
  /// and parse pages at fixed offsets rather than fetching them one at a time
  /// — which one of the three implementations does. Compressing a page inside
  /// one moves every byte after its header without telling that reader, and
  /// the failure is "segment header magic mismatch" in the *other* language,
  /// several steps later.
  void writeInExtent(int pageId, Uint8List page) {
    if (page.length != pageSize) {
      throw InvalidArgumentException(
          'page $pageId is ${page.length} B, expected $pageSize');
    }
    pageWrites++;
    writtenNonce = 0;
    _rawWrite(pageId, _seals ? _sealPage(pageId, page) : page);
  }

  /// §7 — compress a header-bearing page's payload, if the default codec is
  /// set and it is worth it. `null` means "store it as it is", which is the
  /// answer for an incompressible page as well as for `page_codec = 0`.
  ///
  /// `payload_len` keeps the meaning §3 gives it — the uncompressed length —
  /// and `stored_len` becomes what the page actually holds.
  Uint8List? _deflatePage(Uint8List page) {
    if (pageCodec == Codec.none) return null;
    final PageHeader h;
    try {
      h = PageHeader.read(page);
    } on CorruptionException {
      return null;
    }
    // A value-log segment's head page is appended into after it is written
    // (§6.2), so its bytes are not a payload that can be rewritten; an
    // already-compressed or already-encrypted page is not ours to touch.
    //
    // And **a page belonging to a multi-page extent is never independently
    // compressed**: an extent is a contiguous byte range (§3 gives its interior
    // pages no header at all), and its reader addresses it by offset rather
    // than through the page seam, so compressing its head page moves every
    // byte after the header without telling anyone. This is a header check
    // rather than a call-path rule on purpose -- `writeExtent` routing through
    // `write` is exactly how it was got wrong, and a check the caller cannot
    // bypass is the only kind that survives that.
    if (h.isCompressed ||
        h.isEncrypted ||
        h.extentPages > 1 ||
        h.pageType == PageType.vlogSegment) {
      return null;
    }
    final stored = h.stored;
    if (stored == 0 || PageHeader.size + stored > page.length) return null;
    final raw = Uint8List.sublistView(page, PageHeader.size,
        PageHeader.size + stored);
    final compressed = compressPayload(pageCodec, raw);
    if (compressed == null) return null;
    // Compressing then encrypting still has to leave room for the tag, which
    // is defect 59's rule. Compression only ever helps there, but the check is
    // cheap and the alternative is a page that cannot be written.
    if (compressed.length > pageSize - PageHeader.size - tagReserve) {
      return null;
    }
    final out = Uint8List(pageSize);
    out.setRange(PageHeader.size, PageHeader.size + compressed.length,
        compressed);
    PageHeader(
      pageType: h.pageType,
      flags: h.flags | PageFlags.compressed,
      codecOrReserved: pageCodec,
      treeId: h.treeId,
      commitId: h.commitId,
      extentPages: h.extentPages,
      payloadLen: h.payloadLen,
      storedLen: compressed.length,
      nonce: h.nonce,
    ).writeInto(out);
    return out;
  }

  /// The read half of §7. The header a caller sees describes the plaintext it
  /// was handed, exactly as [_openPage] does for the cipher.
  Uint8List _inflatePage(int pageId, Uint8List page, PageHeader h) {
    if (!h.isCompressed) return page;
    // §5.2's read order is decrypt *then* decompress, so a page still holding
    // ciphertext is not a codec's business. Reachable without a bug: §5.1
    // keeps headers in the clear precisely so a keyless reader can verify
    // structure and checksums, and such a reader sees COMPRESSED set over
    // bytes it cannot decrypt. Feeding those to LZ4 is at best an error and at
    // worst a decompression bomb from a file someone else wrote.
    if (h.isEncrypted) return page;
    final stored = h.stored;
    if (PageHeader.size + stored > page.length) {
      throw CorruptionException('page $pageId declares $stored stored bytes',
          pageId: pageId);
    }
    final raw = decompressPayload(
        h.codecOrReserved,
        Uint8List.sublistView(
            page, PageHeader.size, PageHeader.size + stored),
        h.payloadLen);
    if (PageHeader.size + raw.length > pageSize) {
      throw CorruptionException(
          'page $pageId decompresses to ${raw.length} bytes, past the page',
          pageId: pageId);
    }
    final out = Uint8List(pageSize);
    out.setRange(PageHeader.size, PageHeader.size + raw.length, raw);
    PageHeader(
      pageType: h.pageType,
      flags: h.flags & ~PageFlags.compressed,
      codecOrReserved: 0,
      treeId: h.treeId,
      commitId: h.commitId,
      extentPages: h.extentPages,
      payloadLen: h.payloadLen,
      nonce: h.nonce,
    ).writeInto(out);
    return out;
  }

  /// §5.1's two clear page kinds: a superblock, which never comes through
  /// here, and a value-log segment's head page, whose records are appended
  /// into its tail and encrypted one by one (§5.3).
  void writeClear(int pageId, Uint8List page) {
    if (page.length != pageSize) {
      throw InvalidArgumentException(
          'page $pageId is ${page.length} B, expected $pageSize');
    }
    pageWrites++;
    _rawWrite(pageId, page);
  }

  /// §5.2: compress, then encrypt; the tag is appended to the ciphertext and
  /// the header — checksum zeroed — is the AAD. The checksum is recomputed
  /// last, over the stored bytes (`spec/00-conventions.md` §6).
  Uint8List _sealPage(int pageId, Uint8List page) {
    final h = PageHeader.read(page, pageId: pageId);
    if (h.isEncrypted || h.pageType == PageType.vlogSegment) return page;
    final stored = h.stored;
    if (stored == 0 || PageHeader.size + stored + 16 > pageSize) {
      throw InvalidArgumentException(
          'page $pageId holds $stored payload bytes, which leaves no room for '
          'the 16-byte AEAD tag in a $pageSize B page');
    }
    final counter = crypto!.nonces.allocate();
    writtenNonce = counter;
    final out = Uint8List(pageSize);
    final sealedHeader = PageHeader(
      pageType: h.pageType,
      flags: h.flags | PageFlags.encrypted,
      codecOrReserved: h.codecOrReserved,
      treeId: h.treeId,
      commitId: h.commitId,
      extentPages: h.extentPages,
      payloadLen: h.payloadLen,
      storedLen: stored + 16,
      nonce: counter,
    )..writeInto(out);
    final ct = encryptPagePayload(
      keys: crypto!.ring,
      pageId: pageId,
      nonceCounter: counter,
      pageHeader40: Uint8List.sublistView(out, 0, PageHeader.size),
      payload: Uint8List.sublistView(page, PageHeader.size,
          PageHeader.size + stored),
    );
    out.setRange(PageHeader.size, PageHeader.size + ct.length, ct);
    // Again, because the CRC covers the payload as stored.
    sealedHeader.writeInto(out);
    return out;
  }

  /// The read half of §5.2. §8.3's mixture: an unencrypted page in an
  /// encrypted file is returned as it is and counted, never guessed at.
  /// Returns the plaintext page and the header written into it.
  (Uint8List, PageHeader) _openPage(int pageId, Uint8List page, PageHeader h) {
    if (!h.isEncrypted) {
      if (strict && h.pageType != PageType.vlogSegment) {
        throw TamperException(
            'page $pageId is plaintext in a fully encrypted file',
            pageId: pageId);
      }
      unencryptedPages++;
      return (page, h);
    }
    encryptedPages++;
    final stored = h.stored;
    if (stored < 16 || PageHeader.size + stored > page.length) {
      throw CorruptionException('page $pageId declares $stored stored bytes',
          pageId: pageId);
    }
    final pt = decryptPagePayload(
      keys: crypto!.ring,
      pageId: pageId,
      nonceCounter: h.nonce,
      pageHeader40: Uint8List.sublistView(page, 0, PageHeader.size),
      sealed: Uint8List.sublistView(
          page, PageHeader.size, PageHeader.size + stored),
    );
    final out = Uint8List(page.length);
    out.setRange(PageHeader.size, PageHeader.size + pt.length, pt);
    // The header a caller sees describes the plaintext it was handed. A
    // *compressed* page is still compressed after it is decrypted, and
    // `_inflatePage` needs its block length: leaving `storedLen` at 0 -- which
    // is what "same as payload_len" means -- would hand the decompressor the
    // uncompressed length as the block length.
    final ph = PageHeader(
      pageType: h.pageType,
      flags: h.flags & ~PageFlags.encrypted,
      codecOrReserved: h.codecOrReserved,
      treeId: h.treeId,
      commitId: h.commitId,
      extentPages: h.extentPages,
      payloadLen: h.payloadLen,
      storedLen: h.isCompressed ? pt.length : 0,
    )..writeInto(out);
    return (out, ph);
  }

  /// `spec/10-transactions.md` §7 — the strongest primitive the platform
  /// provides. Reported, never assumed.
  void sync() {
    flushTail();
    if (file != null) fileSync(file!);
  }
}

/// One node held for editing: the decoded form of a §2.2 page.
final class _Node {
  _Node(this.isLeaf, this.keys, this.payloads);

  final bool isLeaf;
  final List<Uint8List> keys;
  final List<Uint8List> payloads;

  int get count => keys.length;

  /// `subtree_entries`, which is what makes `skip(n)` cost O(height) (§2.2).
  int get subtreeEntries {
    if (isLeaf) return keys.length;
    var n = 0;
    for (final p in payloads) {
      n += childOf(p).$2;
    }
    return n;
  }

  static _Node decode(Uint8List page, int pageId) {
    final n = Node(page, pageId);
    final keys = <Uint8List>[];
    final payloads = <Uint8List>[];
    for (var i = 0; i < n.cellCount; i++) {
      keys.add(n.keyAt(i));
      final r = n.payloadAt(i);
      if (n.isLeaf) {
        final kindFlags = r.u8();
        if (kindFlags & 0x0F != ValueKind.inline) {
          throw CorruptionException(
              'copy-on-write leaf cell $i has value_kind ${kindFlags & 0x0F}; '
              'reserved trees hold inline values only');
        }
        payloads.add(leafPayload(r.bytesCopy(r.uvar())));
      } else {
        // F-128: a copy-on-write cell adds `child_nonce` (04 §2.2).
        final child = r.u64();
        final entries = r.u64();
        payloads.add(childPayload(child, entries, r.u64()));
      }
    }
    return _Node(n.isLeaf, keys, payloads);
  }

  /// A leaf cell payload: `u8 kind_flags = INLINE || uvar len || value`.
  static Uint8List leafPayload(Uint8List value) => (ByteWriter(value.length + 6)
        ..u8(ValueKind.inline)
        ..uvar(value.length)
        ..bytes(value))
      .takeBytes();

  static Uint8List childPayload(int page, int entries, int nonce) =>
      (ByteWriter(24)..u64(page)..u64(entries)..u64(nonce)).takeBytes();

  static Uint8List valueOf(Uint8List payload) {
    final r = ByteReader(payload)..u8();
    return r.bytesCopy(r.uvar());
  }

  /// `(child_page, child_subtree_entries, child_nonce)`.
  static (int, int, int) childOf(Uint8List payload) {
    final r = ByteReader(payload);
    return (r.u64(), r.u64(), r.u64());
  }

  /// A child to descend into: its page and the nonce its parent recorded.
  static (int, int) link(Uint8List payload) {
    final c = childOf(payload);
    return (c.$1, c.$3);
  }
}

/// A reserved tree: a copy-on-write B+tree over [store].
///
/// [root] is the published root page id; 0 means the tree is empty, which is
/// what an unset superblock root field says.
final class CowTree {
  CowTree(this.store,
      {required this.treeId, int root = 0, int rootNonce = 0})
      : _root = root,
        _rootNonce = rootNonce;

  final PageStore store;
  final int treeId;
  int _root;
  int _rootNonce;

  /// Bumped on every root change, so a reader can cache what it derived from
  /// the tree (F-175: the catalog, as Java's `PageTree.version()`).
  int version = 0;

  int get root => _root;
  set root(int v) {
    _root = v;
    version++;
  }

  /// F-128: the root page's header nonce, recorded by whoever holds [root].
  int get rootNonce => _rootNonce;
  set rootNonce(int v) {
    _rootNonce = v;
    version++;
  }

  (int, int) get _rootLink => (root, rootNonce);

  void _setRoot((int, int) link) {
    root = link.$1;
    rootNonce = link.$2;
  }

  /// Pages written since the last [resetCounters], i.e. the copy-on-write
  /// cost of the edits made. A path copy is `height` pages, not one.
  int pagesCopied = 0;

  void resetCounters() {
    pagesCopied = 0;
    store.resetCounters();
  }

  bool get isEmpty => deferred ? _mem.isEmpty : root == 0;

  int get entryCount => deferred
      ? _mem.length
      : root == 0
          ? 0
          : _load(_rootLink).subtreeEntries;

  /// F-211, as Java's `PageTree` and Rust's `CowTree::deferred`: the tree's
  /// entries are read into memory once and served from there, and edits are
  /// held in [_pending] (null a removal) until [flush], which runs before
  /// anything reads this tree's pages or root ([Engine.flushOuter]).
  /// Path-copying every collection create wrote ~10 pages and read ~5.
  bool deferred = false;
  final SplayTreeMap<Uint8List, Uint8List?> _pending =
      SplayTreeMap(compareKeys);
  SplayTreeMap<Uint8List, Uint8List>? _memMap;

  SplayTreeMap<Uint8List, Uint8List> get _mem {
    var m = _memMap;
    if (m != null) return m;
    m = SplayTreeMap(compareKeys);
    for (final (k, v) in _scanPages()) {
      m[k] = v;
    }
    return _memMap = m;
  }

  bool get isDirty => _pending.isNotEmpty;

  /// Drops held edits: the root is being replaced.
  void discardPending() {
    _pending.clear();
    _memMap = null;
  }

  void _published() {
    assert(_pending.isEmpty, 'tree $treeId: flush() before reading its pages');
  }

  /// F-211: writes the held edits. Many against the tree's size: one
  /// rebuild through the allocator, as [relocate]; few: a path copy each.
  void flush() {
    if (_pending.isEmpty) return;
    // F-223: the edits are dropped only once written. A failed flush (ENOSPC,
    // EIO) is retried whole by the next one: a put twice is the same put, a
    // removal of an absent key a no-op. Dropped up front, the retried commit
    // published a tree without them.
    final pending = Map.of(_pending);
    _pending.clear();
    try {
      _writeHeld(pending);
    } catch (_) {
      _pending.addAll(pending);
      rethrow;
    }
  }

  void _writeHeld(Map<Uint8List, Uint8List?> pending) {
    // ponytail: a path copy is ~height pages, a rebuild ~entries/50; rebuild
    // once a 64th of the tree changed. Tune if commits get slow.
    final total = root == 0 ? 0 : _load(_rootLink).subtreeEntries;
    if (pending.length * 64 < total) {
      pending.forEach(
          (k, v) => _edit(k, v == null ? null : _Node.leafPayload(v)));
      return;
    }
    final old = reachablePages().toList();
    rebuildFresh([for (final e in _mem.entries) (e.key, e.value)], low: true);
    for (final p in old) {
      store.free(p);
    }
  }

  /// F-211: nodes this tree wrote in [_publish], by `(page_id, nonce)`, taken
  /// back out by the next edit of their path (every node on an edited path is
  /// replaced, so none is copied). 10^5 collection creates spent most of 112 s
  /// re-reading, verifying and re-decoding pages they had just written.
  /// ponytail: cleared when full, as Rust's `NODE_CACHE`; an LRU if a hot
  /// path outgrows it.
  final Map<(int, int), _Node> _nodes = {};
  static const _nodeCache = 1024;

  /// Pages read and decoded from the store (F-211's test).
  int nodeReads = 0;

  _Node _load((int, int) link) {
    final kept = _nodes[link];
    if (kept != null) return kept;
    nodeReads++;
    return _Node.decode(store.readBound(link.$1, link.$2, treeId: treeId), link.$1);
  }

  /// [_load] for a node about to be replaced: the kept copy, moved out.
  _Node _take((int, int) link) => _nodes.remove(link) ?? _load(link);

  /// [_write], keeping the node for the next edit of its path.
  (int, int) _writeKept(_Node n) {
    final at = _write(n);
    if (_nodes.length >= _nodeCache) _nodes.clear();
    _nodes[at] = n;
    return at;
  }

  /// The page id and the nonce it was sealed under.
  (int, int) _write(_Node n) => _writeAt(store.alloc(), n);

  (int, int) _writeAt(int id, _Node n) {
    final k = writeKind;
    if (k == 'cow') writeKind = 'cow-tree$treeId';
    try {
      return _writeAt2(id, n);
    } finally {
      writeKind = k;
    }
  }

  (int, int) _writeAt2(int id, _Node n) {
    store.write(
        id,
        encodeNodePage(
          pageSize: store.pageSize,
          payloadSize: store.payloadCap,
          isLeaf: n.isLeaf,
          keys: n.keys,
          payloads: n.payloads,
          subtreeEntries: n.subtreeEntries,
          treeId: treeId,
          commitId: store.commitId, // F-221: 01 §3
        ));
    pagesCopied++;
    // F-214: unencrypted every nonce is 0, so a page freed and written again
    // has the key of the node it held before.
    _nodes.remove((id, store.writtenNonce));
    return (id, store.writtenNonce);
  }

  // -------------------------------------------------------------------------
  // Reading
  // -------------------------------------------------------------------------

  Uint8List? get(Uint8List key) {
    if (deferred) return _mem[key];
    if (root == 0) return null;
    var at = _rootLink;
    for (var depth = 0;; depth++) {
      _checkDepth(depth, at.$1);
      final n = _load(at);
      if (n.isLeaf) {
        final i = _find(n.keys, key);
        return i < 0 ? null : _Node.valueOf(n.payloads[i]);
      }
      if (n.count == 0) return null; // as Rust: an empty internal node holds nothing
      at = _Node.link(n.payloads[_descend(n.keys, key)]);
    }
  }

  /// Every entry in `[lower, upper)`, in key order.
  ///
  /// A generator rather than a cursor: §8 makes cursors the only iteration
  /// mechanism over *segments*, where an O(1) `next` is what fixes the paged
  /// scan of `research/nitrite-survey.md` §7. A reserved tree is bounded and
  /// cached, and a recursive walk over it is the same asymptotics with a
  /// tenth of the code.
  Iterable<(Uint8List, Uint8List)> scan(
      {Uint8List? lower, Uint8List? upper}) sync* {
    if (!deferred) {
      yield* _scanPages(lower: lower, upper: upper);
      return;
    }
    final m = _mem;
    var k = lower == null
        ? m.firstKey()
        : (m.containsKey(lower) ? lower : m.firstKeyAfter(lower));
    while (k != null && (upper == null || compareKeys(k, upper) < 0)) {
      yield (k, m[k]!);
      k = m.firstKeyAfter(k);
    }
  }

  Iterable<(Uint8List, Uint8List)> _scanPages(
      {Uint8List? lower, Uint8List? upper}) sync* {
    if (root == 0) return;
    yield* _walk(_rootLink, lower, upper, 0, <int>{});
  }

  /// F-113: child pointers come from the file, so every descent is bounded;
  /// a pointer back up would otherwise loop or recurse forever.
  void _checkDepth(int depth, int pageId) {
    if (depth > 100) {
      throw CorruptionException(
          'tree $treeId is deeper than 100 pages at page $pageId; a copy-on-'
          'write tree that deep is a cycle');
    }
  }

  /// F-113: a tree reaches each page once; shared children would make a walk
  /// exponential in the height.
  void _visit(Set<int> seen, int pageId) {
    if (!seen.add(pageId)) {
      throw CorruptionException('tree $treeId reaches page $pageId twice');
    }
  }

  /// Every page this tree occupies, internal and leaf.
  ///
  /// `spec/01-container.md` section 9 step 7 — "reconcile reachable pages
  /// against the free tree and report leaks (neither reachable nor free) and
  /// double-allocations". A verifier cannot do that without asking each tree
  /// which pages it holds, and there was no way to ask.
  /// 01 §2.2: the pages reachable from the root, descending only into pages
  /// [descend] accepts (the "new" ones); each is loaded, so checked.
  Iterable<int> pagesWhere(bool Function(int) descend) sync* {
    _published();
    if (root == 0 || !descend(root)) return;
    final todo = [_rootLink];
    final seen = <int>{};
    while (todo.isNotEmpty) {
      final link = todo.removeLast();
      _visit(seen, link.$1); // a cycle is corruption
      yield link.$1;
      final n = _load(link);
      if (n.isLeaf) continue;
      for (var i = 0; i < n.count; i++) {
        final c = _Node.link(n.payloads[i]);
        if (descend(c.$1)) todo.add(c);
      }
    }
  }

  Iterable<int> reachablePages() sync* {
    _published();
    if (root == 0) return;
    yield* _reachable(_rootLink, 0, <int>{});
  }

  Iterable<int> _reachable((int, int) link, int depth, Set<int> seen) sync* {
    final pageId = link.$1;
    // A cyclic or wildly deep tree is a hostile file's cheapest denial of
    // service, and this walk is reachable from `verify` on a file the caller
    // did not write. The bound is the same one section 8 of
    // `00-conventions.md` puts on nesting.
    if (depth > 100) {
      throw CorruptionException(
          'tree $treeId is deeper than 100 pages at page $pageId; a copy-on-'
          'write tree that deep is a cycle');
    }
    _visit(seen, pageId);
    yield pageId;
    final n = _load(link);
    if (n.isLeaf) return;
    for (var i = 0; i < n.count; i++) {
      yield* _reachable(_Node.link(n.payloads[i]), depth + 1, seen);
    }
  }

  Iterable<(Uint8List, Uint8List)> _walk((int, int) link, Uint8List? lower,
      Uint8List? upper, int depth, Set<int> seen) sync* {
    final pageId = link.$1;
    _checkDepth(depth, pageId);
    _visit(seen, pageId);
    final n = _load(link);
    if (n.isLeaf) {
      for (var i = 0; i < n.count; i++) {
        final k = n.keys[i];
        if (lower != null && compareKeys(k, lower) < 0) continue;
        if (upper != null && compareKeys(k, upper) >= 0) return;
        yield (k, _Node.valueOf(n.payloads[i]));
      }
      return;
    }
    final start = lower == null ? 0 : _descend(n.keys, lower);
    for (var i = start; i < n.count; i++) {
      // Separators are lower bounds on their subtree, so a child whose
      // separator is already at or past `upper` holds nothing in range.
      if (upper != null && i > start && compareKeys(n.keys[i], upper) >= 0) {
        return;
      }
      yield* _walk(_Node.link(n.payloads[i]), lower, upper, depth + 1, seen);
    }
  }

  /// Index of [key], or `-1`.
  static int _find(List<Uint8List> keys, Uint8List key) {
    var lo = 0, hi = keys.length - 1;
    while (lo <= hi) {
      final mid = (lo + hi) >> 1;
      final c = compareKeys(keys[mid], key);
      if (c == 0) return mid;
      if (c < 0) {
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return -1;
  }

  /// Insertion point: the first index whose key is >= [key].
  static int _lowerBound(List<Uint8List> keys, Uint8List key) {
    var lo = 0, hi = keys.length;
    while (lo < hi) {
      final mid = (lo + hi) >> 1;
      if (compareKeys(keys[mid], key) < 0) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return lo;
  }

  /// The child to descend into: the last separator <= [key], clamped to 0.
  ///
  /// The clamp is what lets a separator be a child's exact minimum key rather
  /// than an artificial `UNBOUNDED_BELOW`: a key below every separator still
  /// belongs in the leftmost subtree, and after it is inserted there that
  /// subtree's minimum is simply lower than its separator. The invariant the
  /// descent needs is only that a separator never *exceeds* its subtree's
  /// minimum.
  static int _descend(List<Uint8List> keys, Uint8List key) {
    var lo = 0, hi = keys.length - 1, ans = -1;
    while (lo <= hi) {
      final mid = (lo + hi) >> 1;
      if (compareKeys(keys[mid], key) <= 0) {
        ans = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return ans < 0 ? 0 : ans;
  }

  // -------------------------------------------------------------------------
  // Writing
  // -------------------------------------------------------------------------

  void put(Uint8List key, Uint8List value) {
    if (deferred) {
      final k = Uint8List.fromList(key);
      _mem[k] = value;
      _pending[k] = value;
      version++;
      return;
    }
    _edit(key, _Node.leafPayload(value));
  }

  bool remove(Uint8List key) {
    if (deferred) {
      if (_mem.remove(key) == null) return false;
      _pending[Uint8List.fromList(key)] = null;
      version++;
      return true;
    }
    if (root == 0) return false;
    if (get(key) == null) return false;
    _edit(key, null);
    return true;
  }

  /// Inserts, replaces or removes one key and republishes the root.
  void _edit(Uint8List key, Uint8List? payload) {
    if (root == 0) {
      if (payload == null) return;
      // Through _publish, not straight to _write: a first entry too large for
      // a page must be refused by the same check every later one meets.
      _publish([(0, _Node(true, [Uint8List.fromList(key)], [payload]), -1)]);
      return;
    }

    // Descend, remembering the pages to copy on the way back up.
    final path = <(int, _Node, int)>[]; // (pageId, node, childIndex)
    var link = _rootLink;
    while (true) {
      _checkDepth(path.length, link.$1);
      final n = _take(link);
      if (n.isLeaf) {
        path.add((link.$1, n, -1));
        break;
      }
      if (n.count == 0) {
        throw CorruptionException('copy-on-write page ${link.$1} is an internal node with no cells');
      }
      final i = _descend(n.keys, key);
      path.add((link.$1, n, i));
      link = _Node.link(n.payloads[i]);
    }

    final leaf = path.last.$2;
    final at = _lowerBound(leaf.keys, key);
    final hit = at < leaf.count && compareKeys(leaf.keys[at], key) == 0;
    if (payload == null) {
      if (!hit) return;
      leaf.keys.removeAt(at);
      leaf.payloads.removeAt(at);
    } else if (hit) {
      leaf.payloads[at] = payload;
    } else {
      leaf.keys.insert(at, Uint8List.fromList(key));
      leaf.payloads.insert(at, payload);
    }

    _publish(path);
  }

  /// Writes the copied path back up, splitting where a page no longer fits.
  void _publish(List<(int, _Node, int)> path) {
    var level = path.length - 1;
    var replacements = _split(path[level].$2);
    store.free(path[level].$1);

    while (level > 0) {
      // An emptied page is unlinked, not written: writing it first allocated
      // a page nothing referenced or freed (F-065).
      final children = [
        for (final n in replacements)
          if (n.count > 0) (_writeKept(n), n)
      ];
      final (parentId, parent, childIndex) = path[level - 1];
      store.free(parentId);

      parent.keys.removeAt(childIndex);
      parent.payloads.removeAt(childIndex);
      for (var i = 0; i < children.length; i++) {
        final ((id, nonce), n) = children[i];
        parent.keys.insert(childIndex + i, Uint8List.fromList(n.keys.first));
        parent.payloads.insert(
            childIndex + i, _Node.childPayload(id, n.subtreeEntries, nonce));
      }
      replacements = _split(parent);
      level--;
    }

    if (replacements.length == 1) {
      final only = replacements.first;
      if (only.count == 0) {
        _setRoot((0, 0));
      } else if (!only.isLeaf && only.count == 1) {
        // A root with one child is a chain of one; its child is already a
        // valid root, so the level is dropped rather than written.
        _setRoot(_Node.link(only.payloads[0]));
      } else {
        _setRoot(_writeKept(only));
      }
      return;
    }
    // The root split: a new level above it.
    final keys = <Uint8List>[];
    final payloads = <Uint8List>[];
    for (final n in replacements) {
      if (n.count == 0) continue;
      keys.add(Uint8List.fromList(n.keys.first));
      final (id, nonce) = _writeKept(n);
      payloads.add(_Node.childPayload(id, n.subtreeEntries, nonce));
    }
    _setRoot(_writeKept(_Node(false, keys, payloads)));
  }

  /// Replaces the whole tree with [entries] (sorted, distinct keys), built
  /// bottom-up with **file-extending allocations only**, and without reading
  /// or freeing the old pages; the caller owns those.
  ///
  /// This is tree 1's save path, and the Rust and Java engines' commit path
  /// (`CowTree::rebuild_fresh`). Editing the free tree one `put` at a time
  /// copies a path per entry, and each copy frees pages after the list being
  /// recorded was taken: every save of this implementation leaked them, 14
  /// pages on the cross-language CRUD matrix. Allocating out of that list
  /// would be worse: a page both free and in use, which
  /// `spec/01-container.md` §9 calls a double allocation.
  /// F-072, 14 §8.3: every page rewritten in the store's current write mode,
  /// the old ones freed. Rebuilt from the rows, never re-sealed in place: a
  /// full plaintext page has no room for the tag.
  /// [low]: `shrink()` places the copy in the lowest free pages instead of
  /// at the end of the file.
  void relocate({bool low = false}) {
    _published();
    if (root == 0) return;
    final old = reachablePages().toList();
    final rows = scan().toList();
    rebuildFresh(rows, low: low);
    for (final p in old) {
      store.free(p);
    }
  }

  /// Drops the root without freeing its pages, for a `shrink()` that cuts
  /// them off the end of the file.
  void dropRoot() => _setRoot((0, 0));

  /// Pages [rebuildFresh] writes for [entries], counted without writing
  /// (a child payload is fixed-width, so the count does not depend on ids).
  int pagesNeeded(List<(Uint8List, Uint8List)> entries) {
    if (entries.isEmpty) return 0;
    var level = _split(_Node(true, [for (final e in entries) e.$1],
        [for (final e in entries) _Node.leafPayload(e.$2)]));
    var n = 0;
    while (true) {
      n += level.length;
      if (level.length == 1) return n;
      level = _split(_Node(false, [for (final x in level) x.keys.first],
          [for (final _ in level) _Node.childPayload(0, 0, 0)]));
    }
  }

  /// [at]: F-163, the pages from [at] on, which the caller took off the free
  /// list before snapshotting it.
  void rebuildFresh(List<(Uint8List, Uint8List)> entries,
      {bool low = false, int? at}) {
    if (entries.isEmpty) {
      _setRoot((0, 0));
      return;
    }
    var level = _split(_Node(true, [for (final e in entries) e.$1],
        [for (final e in entries) _Node.leafPayload(e.$2)]));
    while (true) {
      final keys = <Uint8List>[];
      final payloads = <Uint8List>[];
      for (final n in level) {
        final (id, nonce) = _writeAt(
            at != null
                ? at++
                : low
                    ? store.alloc()
                    : store.allocFresh(),
            n);
        keys.add(n.keys.first);
        payloads.add(_Node.childPayload(id, n.subtreeEntries, nonce));
      }
      if (level.length == 1) {
        _setRoot(_Node.link(payloads.first));
        return;
      }
      level = _split(_Node(false, keys, payloads));
    }
  }

  /// Splits [n] until every part fits one page.
  List<_Node> _split(_Node n) {
    if (n.count == 0 ||
        nodePageBytes(n.keys, n.payloads) <=
            store.payloadCap + PageHeader.size) {
      return [n];
    }
    if (n.count == 1) {
      throw LimitException(
          'a single cell of ${nodePageBytes(n.keys, n.payloads)} B does not '
          'fit a ${store.pageSize} B page');
    }
    final mid = n.count >> 1;
    final left = _Node(n.isLeaf, n.keys.sublist(0, mid), n.payloads.sublist(0, mid));
    final right = _Node(n.isLeaf, n.keys.sublist(mid), n.payloads.sublist(mid));
    return [..._split(left), ..._split(right)];
  }

  /// Height in pages from the root to a leaf, root included. 0 when empty.
  int get height {
    if (root == 0) return 0;
    var h = 1;
    var n = _load(_rootLink);
    while (!n.isLeaf) {
      h++;
      n = _load(_Node.link(n.payloads[0]));
    }
    return h;
  }
}

/// Copied adjacency nodes held before an early write-back (F-196, as Java).
int adjacencyDirtyBudget = 2048;

final class _ANode {
  _ANode(this.leaf);
  final bool leaf;

  /// Leaf: keys. Internal: separators, each the first key under its child.
  List<Uint8List> key = [];
  List<Uint8List> val = [];
  List<int> child = [];
  List<int> cnt = [];
  List<int> nonce = [];
  List<_ANode?> kid = [];

  int get total {
    if (leaf) return key.length;
    var t = 0;
    for (final c in cnt) {
      t += c;
    }
    return t;
  }

  void insertChild(int at, Uint8List sep, _ANode n) {
    key.insert(at, sep);
    cnt.insert(at, n.total);
    child.insert(at, 0);
    nonce.insert(at, 0);
    kid.insert(at, n);
  }

  /// Leaf: the last key <= k (-1 if none). Internal: the child to descend.
  int find(Uint8List k) {
    var lo = 0, hi = key.length - 1, at = -1;
    while (lo <= hi) {
      final mid = (lo + hi) >> 1;
      if (compareKeys(key[mid], k) <= 0) {
        at = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return leaf ? at : (at < 0 ? 0 : at);
  }
}

/// A vector index's adjacency tree (`09-vector.md` §3) as a copy-on-write
/// B+tree that copies only the paths a write touches — F-196, as Java's
/// `AdjacencyTree` and Rust's.
///
/// The pages are §2.2 copy-on-write pages, the bytes [CowTree] writes, so a
/// reader cannot tell the two apart. [CowTree] writes a path per put; a graph
/// insert touches ~m records, so this one keeps copied nodes in memory, writes
/// them back at [commit] or past [adjacencyDirtyBudget], and frees each old
/// page when it is copied (reusable after the next commit).
/// ponytail: put and a whole-tree clear only; §6 keeps a deleted slot's
/// record, so nothing removes one key.
final class AdjacencyTree {
  AdjacencyTree(this.store,
      {required this.treeId, int root = 0, int rootNonce = 0})
      : _rootPage = root,
        _rootNonce = rootNonce {
    if (root != 0) size = _read(root, rootNonce).total;
  }

  final PageStore store;
  final int treeId;
  _ANode? _root;
  int _rootPage;
  int _rootNonce;
  int size = 0;
  int _dirty = 0;
  bool _rewriteAll = false;

  int get root => _rootPage;
  int get rootNonce => _rootNonce;

  void markDirty() => _rewriteAll = true;

  /// Decoded clean pages for reads. A written page never changes (it is
  /// copied, not edited), so an entry is valid until the page is freed.
  /// ponytail: cleared whole at the cap; an LRU if the hit rate matters.
  final Map<int, _ANode> _clean = {};
  static const int _cleanCap = 8192;

  _ANode _view(int page, int nonce) {
    final hit = _clean[page];
    if (hit != null) return hit;
    if (_clean.length >= _cleanCap) _clean.clear();
    return _clean[page] = _read(page, nonce);
  }

  void _free(int page) {
    _clean.remove(page);
    store.free(page);
  }

  _ANode _read(int page, int nonce) {
    final c = _Node.decode(store.readBound(page, nonce, treeId: treeId), page);
    final n = _ANode(c.isLeaf);
    for (var i = 0; i < c.count; i++) {
      n.key.add(c.keys[i]);
      if (n.leaf) {
        n.val.add(_Node.valueOf(c.payloads[i]));
      } else {
        final (p, e, nc) = _Node.childOf(c.payloads[i]);
        n.child.add(p);
        n.cnt.add(e);
        n.nonce.add(nc);
        n.kid.add(null);
      }
    }
    return n;
  }

  _ANode _child(_ANode node, int i) {
    var k = node.kid[i];
    if (k == null) {
      k = node.kid[i] = _read(node.child[i], node.nonce[i]);
      _free(node.child[i]);
      node.child[i] = 0;
      _dirty++;
    }
    return k;
  }

  Uint8List? get(Uint8List k) {
    var node = _root ?? (_rootPage == 0 ? null : _view(_rootPage, _rootNonce));
    for (var depth = 0; node != null; depth++) {
      if (depth > 64) {
        // F-113: child pointers come from the file; a cycle must not spin.
        throw CorruptionException('adjacency tree $treeId is deeper than 64 levels');
      }
      final i = node.find(k);
      if (node.leaf) {
        return i >= 0 && compareKeys(node.key[i], k) == 0 ? node.val[i] : null;
      }
      node = node.kid[i] ?? _view(node.child[i], node.nonce[i]);
    }
    return null;
  }

  void put(Uint8List k, Uint8List v) {
    if (_root == null && _rootPage != 0) {
      _root = _read(_rootPage, _rootNonce);
      _free(_rootPage);
      _rootPage = 0;
      _dirty++;
    }
    var r = _root;
    if (r == null) {
      r = _root = _ANode(true);
      _dirty++;
    }
    final split = _put(r, k, v);
    if (split != null) {
      _root = _ANode(false)
        ..insertChild(0, r.key[0], r)
        ..insertChild(1, split.key[0], split);
      _dirty++;
    }
    if (_dirty > adjacencyDirtyBudget) _writeOut();
  }

  _ANode? _put(_ANode node, Uint8List k, Uint8List v) {
    final i = node.find(k);
    if (node.leaf) {
      if (i >= 0 && compareKeys(node.key[i], k) == 0) {
        node.val[i] = v;
      } else {
        node.key.insert(i + 1, k);
        node.val.insert(i + 1, v);
        size++;
      }
    } else {
      final c = _child(node, i);
      final s = _put(c, k, v);
      node.key[i] = c.key[0];
      node.cnt[i] = c.total;
      if (s != null) node.insertChild(i + 1, s.key[0], s);
    }
    return _fits(node) ? null : _split(node);
  }

  List<Uint8List> _payloads(_ANode n) => n.leaf
      ? [for (final v in n.val) _Node.leafPayload(v)]
      : [
          for (var i = 0; i < n.key.length; i++)
            _Node.childPayload(n.child[i], n.cnt[i], n.nonce[i])
        ];

  bool _fits(_ANode n) =>
      nodePageBytes(n.key, _payloads(n)) <= store.payloadCap + PageHeader.size;

  _ANode _split(_ANode n) {
    if (n.key.length < 2) {
      throw LimitException('adjacency tree $treeId: one record does not fit a '
          '${store.pageSize}-byte page');
    }
    final at = n.key.length ~/ 2;
    final right = _ANode(n.leaf)..key = n.key.sublist(at);
    n.key = n.key.sublist(0, at);
    if (n.leaf) {
      right.val = n.val.sublist(at);
      n.val = n.val.sublist(0, at);
    } else {
      right
        ..child = n.child.sublist(at)
        ..cnt = n.cnt.sublist(at)
        ..nonce = n.nonce.sublist(at)
        ..kid = n.kid.sublist(at);
      n
        ..child = n.child.sublist(0, at)
        ..cnt = n.cnt.sublist(0, at)
        ..nonce = n.nonce.sublist(0, at)
        ..kid = n.kid.sublist(0, at);
    }
    _dirty++;
    return right;
  }

  /// Frees every page: the tree is empty after the next commit.
  void clear() {
    void freeUnder(_ANode n, int depth) {
      if (depth > 64) {
        throw CorruptionException('adjacency tree $treeId is deeper than 64 levels');
      }
      for (var i = 0; i < n.child.length; i++) {
        final k = n.kid[i];
        if (k != null) {
          freeUnder(k, depth + 1);
        } else {
          final c = _read(n.child[i], n.nonce[i]);
          _free(n.child[i]);
          freeUnder(c, depth + 1);
        }
      }
    }

    final r = _root;
    if (r != null) {
      freeUnder(r, 0);
    } else if (_rootPage != 0) {
      final n = _read(_rootPage, _rootNonce);
      _free(_rootPage);
      freeUnder(n, 0);
    }
    _root = null;
    _rootPage = _rootNonce = size = _dirty = 0;
  }

  void _writeOut() {
    final r = _root;
    if (r != null) {
      final at = _write(r);
      _rootPage = at.$1;
      _rootNonce = at.$2;
      _root = null;
    }
    _dirty = 0;
  }

  /// Writes the copied nodes back; returns the root page and nonce.
  (int, int) commit() {
    _writeOut();
    if (_rewriteAll) {
      _rewriteAll = false;
      if (_rootPage != 0) {
        final at = _rewrite(_rootPage, _rootNonce, 0);
        _rootPage = at.$1;
        _rootNonce = at.$2;
      }
    }
    if (_rootPage == 0) _rootNonce = 0;
    return (_rootPage, _rootNonce);
  }

  (int, int) _rewrite(int page, int nonce, int depth) {
    if (depth > 64) {
      throw CorruptionException('adjacency tree $treeId is deeper than 64 levels');
    }
    final n = _read(page, nonce);
    _free(page);
    for (var i = 0; i < n.child.length; i++) {
      final at = _rewrite(n.child[i], n.nonce[i], depth + 1);
      n.child[i] = at.$1;
      n.nonce[i] = at.$2;
    }
    return _writePage(n);
  }

  (int, int) _write(_ANode n) {
    for (var i = 0; i < n.kid.length; i++) {
      final k = n.kid[i];
      if (k != null) {
        final at = _write(k);
        n.child[i] = at.$1;
        n.nonce[i] = at.$2;
        n.kid[i] = null;
      }
    }
    return _writePage(n);
  }

  (int, int) _writePage(_ANode n) {
    final page = encodeNodePage(
      pageSize: store.pageSize,
      payloadSize: store.payloadCap,
      isLeaf: n.leaf,
      keys: n.key,
      payloads: _payloads(n),
      subtreeEntries: n.total,
      treeId: treeId,
      commitId: store.commitId, // F-221: 01 §3
    );
    final id = store.alloc();
    store.write(id, page);
    return (id, store.writtenNonce);
  }
}

/// libc's `open`/`pread`/`close`, or null where there is no POSIX libc.
final _Posix? _posix = Platform.isWindows ? null : _Posix();

final class _Posix {
  final _lib = DynamicLibrary.process();
  late final _open = _lib.lookupFunction<Int32 Function(Pointer<Uint8>, Int32),
      int Function(Pointer<Uint8>, int)>('open');
  late final pread = _lib.lookupFunction<
      IntPtr Function(Int32, Pointer<Uint8>, IntPtr, Int64),
      int Function(int, Pointer<Uint8>, int, int)>('pread');
  late final close =
      _lib.lookupFunction<Int32 Function(Int32), int Function(int)>('close');
  late final malloc = _lib.lookupFunction<Pointer<Uint8> Function(IntPtr),
      Pointer<Uint8> Function(int)>('malloc');
  late final free = _lib.lookupFunction<Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)>('free');

  /// O_RDONLY (0 on Darwin and Linux); -1 on failure.
  int open(String path) {
    final units = utf8.encode(path);
    final p = malloc(units.length + 1);
    try {
      p.asTypedList(units.length + 1)
        ..setAll(0, units)
        ..[units.length] = 0;
      return _open(p, 0);
    } finally {
      free(p);
    }
  }
}

/// Unsigned 64-bit `a > b` (commit ids are `u64`, Dart `int` is signed).
bool _gtU64(int a, int b) => (a ^ _signBit) > (b ^ _signBit);
const int _signBit = -0x8000000000000000;

/// The free list keyed `(commit_id, start_page)`, with an index by start page
/// so [PageStore.cutFreeTail] finds the tail extent without a scan (F-199).
final class _FreeMap extends MapBase<(int, int), int> {
  final SplayTreeMap<(int, int), int> _m = SplayTreeMap((a, b) =>
      a.$1 != b.$1 ? a.$1.compareTo(b.$1) : a.$2.compareTo(b.$2));

  final SplayTreeMap<int, (int, int)> byStart = SplayTreeMap();

  @override
  int? operator [](Object? key) => _m[key];

  @override
  void operator []=((int, int) key, int value) {
    _m[key] = value;
    byStart[key.$2] = key;
  }

  @override
  int? remove(Object? key) {
    final v = _m.remove(key);
    if (v != null && key is (int, int)) byStart.remove(key.$2);
    return v;
  }

  @override
  void clear() {
    _m.clear();
    byStart.clear();
  }

  @override
  Iterable<(int, int)> get keys => _m.keys;

  @override
  Iterable<MapEntry<(int, int), int>> get entries => _m.entries;

  @override
  Iterable<int> get values => _m.values;

  @override
  void removeWhere(bool Function((int, int) key, int value) test) {
    _m.removeWhere(test);
    byStart.removeWhere((_, k) => !_m.containsKey(k));
  }
}
