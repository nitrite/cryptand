/// The memtable (`spec/10-transactions.md` §2): entries in internal-key order,
/// their bytes packed in chunks under a skip list of 32-bit links.
///
/// F-307: a `SplayTreeMap<Uint8List, _>` cost four heap objects, about 200 B,
/// for a 37 B entry, so a 32 MiB budget held 180 MB. Here an entry costs its
/// bytes, 3 B and about 2.3 links.
library;

import 'dart:math' show Random;
import 'dart:typed_data';

/// One buffered write, before it reaches a segment.
final class MemEntry {
  MemEntry(this.internalKey, this.valueKind, this.value, {this.expiryMs});
  final Uint8List internalKey;
  final int valueKind;
  final Uint8List value;

  /// `spec/04-segments.md` §9 — Unix milliseconds, UTC.
  final int? expiryMs;
}

/// Node n is links `[record address, next at height 0, next at height 1, ...]`;
/// 0 is the head, or the end.
final class Memtable {
  static const _dataBits = 18; // 256 KiB
  static const _linkBits = 14; // 64 KiB of links
  static const _maxHeight = 12;
  static const _hasExpiry = 0x80;

  final List<Uint8List> _data = [];
  int _dataAt = 1 << _dataBits;
  final List<Uint32List> _links = [];
  int _linkAt = 1 << _linkBits;
  final Uint32List _head = Uint32List(_maxHeight);
  final Uint32List _before = Uint32List(_maxHeight);
  final Random _random = Random(1);
  int _length = 0;

  int get length => _length;
  bool get isEmpty => _length == 0;
  bool get isNotEmpty => _length != 0;

  void clear() {
    _data.clear();
    _dataAt = 1 << _dataBits;
    _links.clear();
    _linkAt = 1 << _linkBits;
    _head.fillRange(0, _maxHeight, 0);
    _length = 0;
  }

  int _next(int node, int h) => node == 0
      ? _head[h]
      : _links[node >>> _linkBits][(node & (1 << _linkBits) - 1) + 1 + h];

  void _setNext(int node, int h, int to) {
    if (node == 0) {
      _head[h] = to;
    } else {
      _links[node >>> _linkBits][(node & (1 << _linkBits) - 1) + 1 + h] = to;
    }
  }

  int _address(int node) =>
      _links[node >>> _linkBits][node & (1 << _linkBits) - 1];

  /// The first node at or above [key], or 0; its predecessors in [_before].
  int _ceiling(Uint8List key) {
    var at = 0;
    var known = 0; // the node last found to be above the key: not compared again
    for (var h = _maxHeight - 1; h >= 0; h--) {
      int n;
      while ((n = _next(at, h)) != 0 && n != known && _compare(n, key) < 0) {
        at = n;
      }
      known = n;
      _before[h] = at;
    }
    return known;
  }

  int _compare(int node, Uint8List key) {
    final a = _address(node);
    final d = _data[a >>> _dataBits];
    var p = a & (1 << _dataBits) - 1;
    final expires = d[p++] & _hasExpiry != 0;
    var klen = 0;
    for (var shift = 0;; shift += 7) {
      final b = d[p++];
      klen |= (b & 0x7F) << shift;
      if (b < 0x80) break;
    }
    while (d[p++] >= 0x80) {} // the value's length
    if (expires) p += 8;
    final n = klen < key.length ? klen : key.length;
    for (var i = 0; i < n; i++) {
      final c = d[p + i] - key[i];
      if (c != 0) return c;
    }
    return klen - key.length;
  }

  MemEntry _entry(int node) {
    final a = _address(node);
    final d = _data[a >>> _dataBits];
    var p = a & (1 << _dataBits) - 1;
    final kind = d[p++];
    int uvar() {
      var v = 0;
      for (var shift = 0;; shift += 7) {
        final b = d[p++];
        v |= (b & 0x7F) << shift;
        if (b < 0x80) return v;
      }
    }

    final klen = uvar(), vlen = uvar();
    int? expiry;
    if (kind & _hasExpiry != 0) {
      expiry = ByteData.sublistView(d, p, p + 8).getInt64(0, Endian.little);
      p += 8;
    }
    return MemEntry(d.sublist(p, p + klen), kind & ~_hasExpiry,
        d.sublist(p + klen, p + klen + vlen),
        expiryMs: expiry);
  }

  /// Appends `u8 kind (| _hasExpiry) || uvar key_len || uvar value_len ||
  /// [u64 expiry] || key || value` and returns its address.
  int _write(MemEntry e) {
    final key = e.internalKey, value = e.value;
    final need = 1 + 5 + 5 + 8 + key.length + value.length;
    if (_dataAt + need > 1 << _dataBits) {
      // A large record gets a chunk of its own.
      _data.add(Uint8List(need > 1 << _dataBits ? need : 1 << _dataBits));
      _dataAt = 0;
    }
    final d = _data.last, start = _dataAt;
    var p = start;
    final expiry = e.expiryMs;
    d[p++] = e.valueKind | (expiry == null ? 0 : _hasExpiry);
    void uvar(int v) {
      for (; v >= 0x80; v >>>= 7) {
        d[p++] = v & 0x7F | 0x80;
      }
      d[p++] = v;
    }

    uvar(key.length);
    uvar(value.length);
    if (expiry != null) {
      ByteData.sublistView(d, p, p + 8).setInt64(0, expiry, Endian.little);
      p += 8;
    }
    d.setRange(p, p + key.length, key);
    p += key.length;
    d.setRange(p, p + value.length, value);
    _dataAt = p + value.length;
    return (_data.length - 1) << _dataBits | start;
  }

  /// Adds [e], in place of an entry with the same internal key.
  void put(MemEntry e) {
    final found = _ceiling(e.internalKey);
    if (found != 0 && _compare(found, e.internalKey) == 0) {
      _links[found >>> _linkBits][found & (1 << _linkBits) - 1] = _write(e);
      return;
    }
    var height = 1;
    while (height < _maxHeight && _random.nextInt(4) == 0) {
      height++;
    }
    if (_linkAt + 1 + height > 1 << _linkBits) {
      _links.add(Uint32List(1 << _linkBits));
      _linkAt = _links.length == 1 ? 1 : 0; // node 0 is the head
    }
    final links = _links.last;
    final node = (_links.length - 1) << _linkBits | _linkAt;
    links[_linkAt] = _write(e);
    for (var h = 0; h < height; h++) {
      links[_linkAt + 1 + h] = _next(_before[h], h);
      _setNext(_before[h], h, node);
    }
    _linkAt += 1 + height;
    _length++;
  }

  bool contains(Uint8List key) {
    final n = _ceiling(key);
    return n != 0 && _compare(n, key) == 0;
  }

  /// Every entry at or above [from] (null: all), in key order. Entries put
  /// behind the walk may or may not be seen; [clear] ends its use.
  Iterable<MemEntry> entries([Uint8List? from]) sync* {
    for (var n = from == null ? _next(0, 0) : _ceiling(from);
        n != 0;
        n = _next(n, 0)) {
      yield _entry(n);
    }
  }
}
