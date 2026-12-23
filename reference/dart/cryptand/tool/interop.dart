/// The Dart half of `spec/11-conformance.md` §6's mandatory round-trip gate:
///
/// > "for each golden file, open it in implementation A, mutate it, close it,
/// > open it in B, verify, mutate, close, reopen in A. **This is the actual
/// > product claim and it must be tested as such.**"
///
/// The other half is `reference/rust/cryptand/src/bin/interop.rs`, which
/// implements the same four commands over the same fixture. Neither reads the
/// other's source; both read `spec/`.
///
/// Usage: `dart run tool/interop.dart write|read|mutate <tag>|verify <file>`
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cryptand/cryptand.dart';

const String collectionName = 'orders';
const String nameDictName = 'orders\$names';
const String indexName = 'idx:orders:country:non_unique';
const int n = 400;
const List<String> countries = ['de', 'fr', 'uk', 'in', 'us'];

/// A document is `{_id, seq, country, note}`. Every tenth `note` is 900 bytes,
/// which is above the `inlineMax` of 256 `write` sets, so the fixture exercises both
/// the inline and the separated value path.
CDoc document(int i, {Uint8List? note}) {
  note ??= Uint8List(i % 10 == 0 ? 900 : 40)..fillRange(0, i % 10 == 0 ? 900 : 40, i % 251);
  return CDoc({
    '_id': CNitriteId(i),
    'seq': CInt.of(NumType.i32, i),
    'country': CStr(countries[i % 5]),
    'note': CBytes(note),
  });
}

/// The canonical digest both implementations compute over the visible state.
/// CRC-32C because `spec/00-conventions.md` §6 already makes it mandatory
/// everywhere, so neither side needs a primitive the other lacks.
int digest(List<(int, String, Uint8List)> rows) {
  final w = ByteWriter(rows.length * 32);
  for (final (id, country, note) in rows) {
    w.u64(id);
    final c = encodeUtf8Strict(country);
    w
      ..u32(c.length)
      ..bytes(c)
      ..u32(note.length)
      ..bytes(Uint8List.sublistView(note, 0, note.length < 8 ? note.length : 8));
  }
  return crc32c(w.view);
}

class Interop {
  Interop(this.db, this.data, this.dict, this.index, this.idx, this.names);

  final Database db;
  final int data;
  final int dict;
  final int index;
  final IndexDescriptor? idx;
  final NameDict names;

  Engine get e => db.engine;

  static Future<Interop> open(String path) async {
    final db = await DatabaseFile.open(path, key: keyArg);
    final data = db.catalog.get(collectionName)?.treeId;
    final dictTree = db.catalog.get(nameDictName)?.treeId;
    if (data == null || dictTree == null) {
      throw StateError('the file does not hold $collectionName');
    }
    final indexDesc = db.catalog.get(indexName);
    final index = indexDesc?.treeId ?? 0;
    final idx = indexDesc == null
        ? null
        : IndexDescriptor.fromDescriptor(indexDesc);
    // §5.3 — the per-tree field-name dictionary, read back from its own tree.
    final names = NameDict();
    final rows = <int, String>{};
    for (final entry in db.engine.scanTree(dictTree)) {
      final id = ((decodeKey(entry.cke) as CInt).magnitude).lo;
      rows[id] = (decodeValue(entry.value) as CStr).value;
    }
    final ids = rows.keys.toList()..sort();
    for (final id in ids) {
      final assigned = names.intern(rows[id]!);
      if (assigned != id) {
        throw CorruptionException(
            'name_id $id does not reconstruct in order (got $assigned)');
      }
    }
    return Interop(db, data, dictTree, index, idx, names);
  }

  Future<int> intern(String name) async {
    final existing = names.idOf(name);
    if (existing != null) return existing;
    final id = names.intern(name);
    // §5.3: a writer MUST write new dictionary entries in the **same commit**
    // as the document that first uses them.
    await e.put(dict, CInt.of(NumType.u32, id), encodeValue(CStr(name)));
    return id;
  }

  CDoc? read(int id) {
    final v = e.get(data, CNitriteId(id));
    return v == null ? null : decodeValue(v, dict: names) as CDoc;
  }

  Future<void> put(CDoc doc) async {
    final id = (doc['_id']! as CNitriteId).id;
    for (final name in doc.fields.keys) {
      await intern(name);
    }
    if (index != 0) {
      final prev = read(id);
      if (prev != null) {
        for (final k in indexKeysFor(idx!, prev, CNitriteId(id))) {
          await e.remove(index, decodeKey(k));
        }
      }
      for (final k in indexKeysFor(idx!, doc, CNitriteId(id))) {
        await e.putEmpty(index, decodeKey(k));
      }
    }
    await e.put(data, CNitriteId(id), encodeValue(doc, dict: names));
  }

  List<(int, String, Uint8List)> rows() {
    final out = <(int, String, Uint8List)>[];
    for (final entry in e.scanTree(data)) {
      final id = (decodeKey(entry.cke) as CNitriteId).id;
      final doc = decodeValue(entry.value, dict: names) as CDoc;
      // §5.4: `_id` MUST equal the tree key of the entry.
      final declared = (doc['_id']! as CNitriteId).id;
      if (declared != id) {
        throw CorruptionException('document at key $id carries _id $declared');
      }
      out.add((
        id,
        (doc['country']! as CStr).value,
        (doc['note']! as CBytes).value,
      ));
    }
    out.sort((a, b) => a.$1.compareTo(b.$1));
    return out;
  }
}

Future<void> cmdWrite(String path) async {
  final f = File(path);
  if (f.existsSync()) f.deleteSync();
  final db = keyArg == null
      ? Database(engine: Engine(memtableEntries: 120, inlineMax: 256))
      : await DatabaseFile.create(path,
          credential: keyArg!,
          kdf: passwordArg ? Keyslot.kdfArgon2id : Keyslot.kdfRaw,
          tCost: 2,
          mCostKib: 16384,
          parallelism: 2,
          memtableEntries: 120,
          inlineMax: 256);
  final dictDesc = db.catalog.create(nameDictName,
      kind: TreeKind.nameDict, owner: collectionName, keyKind: 'u32');
  final dataDesc = db.catalog.create(collectionName,
      kind: TreeKind.data,
      nameDict: dictDesc.treeId,
      keyKind: 'nitrite_id',
      params: {'type': const CStr(DataTreeType.collection)});
  final idxDesc = db.catalog.create(indexName,
      kind: TreeKind.index,
      owner: collectionName,
      keyKind: 'array',
      params: {
        'index_type': const CStr(IndexType.nonUnique),
        'data_tree': CInt.of(NumType.u32, dataDesc.treeId),
        'fields': CArray([const CStr('country')]),
        'sparse': const CBool(false),
      });
  final io = Interop(db, dataDesc.treeId, dictDesc.treeId, idxDesc.treeId,
      IndexDescriptor.fromDescriptor(idxDesc), NameDict());
  // §5.4: the reserved names SHOULD occupy `name_id` 1..5 in every data tree.
  for (final r in ['_id', '_revision', '_modified', '_source', '_type']) {
    await io.intern(r);
  }
  for (var i = 0; i < n; i++) {
    await io.put(document(i));
    if (i % 120 == 119) await db.engine.flush();
  }
  await db.engine.flush();
  await DatabaseFile.save(db, path, writerId: 'cryptand-dart/1.0.0');
  stdout.writeln('wrote $n documents to $path');
}

Future<void> cmdRead(String path) async {
  final io = await Interop.open(path);
  final rows = io.rows();
  stdout
    ..writeln('docs=${rows.length}')
    ..writeln('digest=${digest(rows).toRadixString(16).padLeft(8, '0')}')
    ..writeln('dict=${io.names.length}')
    ..writeln('writer=${io.db.engine.writers.last}')
    ..writeln('page_size=${io.e.pageSize}')
    ..writeln('commit_id=${io.e.commitId}')
    ..writeln('segments=${io.e.manifest.all.length}')
    ..writeln('vlog_segments=${io.e.vlog.segments.length}');
  final trees = [for (final (name, _) in io.db.catalog.all) name]..sort();
  stdout.writeln('trees=${trees.join(',')}');
  if (io.index != 0) {
    // §7 — the index must answer a prefix scan over what the other side wrote.
    final range = KeyRange.prefix(Keys.prefixOfArray([const CStr('de')]));
    stdout.writeln('index_de=${io.e.scanTree(io.index, range: range).length}');
  }
}

Future<void> cmdMutate(String path, String tag) async {
  final io = await Interop.open(path);
  var updated = 0;
  var deleted = 0;
  for (var i = 0; i < n; i++) {
    if (i % 13 == 0) {
      final prev = io.read(i);
      if (prev != null) {
        if (io.index != 0) {
          for (final k in indexKeysFor(io.idx!, prev, CNitriteId(i))) {
            await io.e.remove(io.index, decodeKey(k));
          }
        }
        await io.e.remove(io.data, CNitriteId(i));
        deleted++;
      }
    } else if (i % 7 == 0) {
      final note = Uint8List(300)..fillRange(0, 300, 0x2E);
      final tagBytes = encodeUtf8Strict(tag);
      note.setRange(0, tagBytes.length, tagBytes);
      await io.put(document(i, note: note));
      updated++;
    }
  }
  for (var i = n; i < n + 50; i++) {
    await io.put(document(i));
  }
  // A field name neither the fixture nor the other side has seen, which
  // exercises §5.3's "on encountering an unknown `name_id` it MUST re-read the
  // dictionary tree before failing".
  await io.intern('touched_by_$tag');
  await io.e.flush();
  await DatabaseFile.save(io.db, path, writerId: 'cryptand-dart/1.0.0');
  stdout.writeln('mutated by $tag: $updated updated, $deleted deleted, '
      '50 inserted');
}

Future<int> cmdVerify(String path) async {
  // Any file, not only the gate's orders fixture (F-079: Java's indexed file).
  final db = await DatabaseFile.open(path, key: keyArg);
  final e = db.engine;
  final findings = e.verify();
  final structure = e.verifyStructure(claims: db.indexClaims());
  // `spec/01-container.md` §9 step 8: with a key, `sb_mac`, every page's AEAD
  // tag, and no `(key, nonce)` pair twice. Reported as its own class because
  // §9 is explicit that tampering is neither corruption nor a leak.
  final crypto = e.verifyEncryption();
  final leaks = structure.of(FindingClass.leak);
  stdout.writeln('verify: ${e.manifest.all.length} segments, '
      '${findings.length + structure.findings.length + crypto.length} '
      'findings (${leaks.length} of them leaks)');
  for (final f in findings) {
    stdout.writeln('  Corruption: quarantined segment ${f.segmentId}');
  }
  for (final f in structure.findings) {
    stdout.writeln('  ${f.kind.name}: $f');
  }
  for (final f in crypto) {
    stdout.writeln('  Tampering: $f');
  }
  // `isSound`, not `isClean`. `spec/01-container.md` §9 says "A leak is
  // repairable. A double-allocation is corruption", so a leak is wasted space
  // in a sound file and not a reason to fail the round-trip gate. Counting
  // them once failed the gate in all four directions on files that were
  // correct; `design/tradeoff-analysis.md` defect 55 blamed the format, but
  // the leaks were writers editing tree 1 in place (fixed by rebuilding it,
  // `CowTree.rebuildFresh`) and this verifier not walking every tree.
  return findings.isEmpty && structure.isSound && crypto.isEmpty ? 0 : 1;
}

/// `spec/14-security.md` section 3.3's `kdf = 0` credential, when the gate is
/// run over an encrypted file. A fixed key rather than a password because the
/// subject is the *format*, not Argon2id, which the vectors already pin.
List<int>? keyArg;

/// `--password <hex>`: the writer makes an Argon2id slot (kdf = 1), so the
/// gate also crosses the KDF (F-126). Opening takes it as [keyArg].
bool passwordArg = false;

/// `--half`: `encrypt`/`decrypt` stop part-way (gate steps 7 and 8).
bool halfArg = false;

// A1.4 / F-216 leg: `{n, body}` under a full-text index on `body` (stopword
// "the", positions on); same bodies and queries as Rust and Java.
const textDocs = 300;
const textTerms = ['common', 'w3', 'w3 x5', 'tail1 common', 'moved2', 'rust', 'java', 'dart', 'zzz'];
const textPhrases = ['x5 common', 'common tail1', 'w3 x5', 'moved2 x4', 'x5 the common', 'w3 the x5'];

String textBody(int n) => 'w${n % 7} the x${n % 11} common tail${n % 3}';

CDoc textDoc(int id, int n, String body) => CDoc({
      '_id': CNitriteId(id),
      'n': CInt.of(NumType.i64, n),
      'body': CStr(body),
    });

Future<void> cmdWriteText(String path) async {
  await DatabaseFile.save(Database(engine: Engine()), path);
  final db = await DatabaseFile.open(path);
  final c = await db.createCollection('notes');
  for (var n = 0; n < 100; n++) {
    await c.put(CNitriteId(n + 1), textDoc(n + 1, n, textBody(n)));
  }
  await c.createFullTextIndex(['body'], analyzer: Analyzer(stopwords: ['the']));
  for (var n = 100; n < textDocs; n++) {
    await c.put(CNitriteId(n + 1), textDoc(n + 1, n, textBody(n)));
  }
  await db.engine.close();
  print('wrote $textDocs text documents to $path');
}

/// `id -> (n, body)` of every document.
Map<int, (int, String)> textLive(Collection c) => {
      for (final (id, doc) in c.all)
        if (doc.fields['n'] is CInt && doc.fields['body'] is CStr)
          (id as CNitriteId).id: (
            (doc.fields['n'] as CInt).magnitude.lo * ((doc.fields['n'] as CInt).negative ? -1 : 1),
            (doc.fields['body'] as CStr).value
          )
    };

Future<void> cmdMutateText(String path, String tag) async {
  final db = await DatabaseFile.open(path, key: keyArg);
  final c = db.collection('notes')!;
  var maxId = 0, maxN = 0;
  for (final MapEntry(key: id, value: (n, _)) in textLive(c).entries) {
    if (id > maxId) maxId = id;
    if (n > maxN) maxN = n;
    if (n % 10 == 3) {
      await c.remove(CNitriteId(id));
    } else if (n % 10 == 5) {
      await c.put(CNitriteId(id), textDoc(id, n, 'moved${n % 5} x${n % 11} common $tag'));
    }
  }
  for (var k = 1; k <= 50; k++) {
    await c.put(CNitriteId(maxId + k), textDoc(maxId + k, maxN + k, textBody(maxN + k)));
  }
  await db.engine.close();
  print('mutated $path');
}

Future<int> cmdCheckText(String path) async {
  final db = await DatabaseFile.open(path, key: keyArg);
  final c = db.collection('notes')!;
  final live = textLive(c);
  final post = [for (final (_, d) in db.catalog.indexesOf('notes')) if (d.kind == TreeKind.postings) d].single;
  var bad = 0, hits = 0;
  bool same(List<int> a, List<int> b) => a.length == b.length && [for (var i = 0; i < a.length; i++) a[i] == b[i]].every((x) => x);
  for (final q in textTerms) {
    final want = [
      for (final MapEntry(key: id, value: (_, b)) in live.entries)
        if (q.split(' ').every(b.split(' ').contains)) id
    ]..sort();
    final got = [for (final v in c.fullTextSearch(post, q)) (v as CNitriteId).id]..sort();
    if (!same(got, want)) {
      stderr.writeln("search '$q': got ${got.length} ids, want ${want.length}");
      bad++;
    }
    hits += got.length;
  }
  for (final q in textPhrases) {
    final want = [
      for (final MapEntry(key: id, value: (_, b)) in live.entries)
        // 07 §3 (F-229): a stopword dropped from the query leaves no gap.
        if (' $b '.contains(' ${q.split(' ').where((w) => w != 'the').join(' ')} ')) id
    ]..sort();
    final got = [for (final v in c.phraseSearch(post, q)) (v as CNitriteId).id]..sort();
    if (!same(got, want)) {
      stderr.writeln("phrase '$q': got ${got.length} ids, want ${want.length}");
      bad++;
    }
    hits += got.length;
  }
  await db.engine.close(flushMemtable: false);
  print('documents ${live.length}, hits $hits');
  print('text: ${bad == 0 ? 'ok' : '$bad wrong answers'}');
  return bad == 0 ? 0 : 1;
}

void main(List<String> args) async {
  halfArg = args.contains('--half');
  args = [for (final a in args) if (a != '--half') a];
  final pw = args.indexOf('--password');
  if (pw >= 0) {
    passwordArg = true;
    args = [...args]..[pw] = '--key';
  }
  final at = args.indexOf('--key');
  if (at >= 0 && at + 1 < args.length) {
    final hex = args[at + 1];
    keyArg = [
      for (var i = 0; i + 1 < hex.length; i += 2)
        int.parse(hex.substring(i, i + 2), radix: 16)
    ];
    args = [...args]..removeRange(at, at + 2);
  }
  if (args.length < 2) {
    stderr.writeln('interop write|read|mutate <tag>|verify <file> | rotate <file> <new hex> [--key <hex>]');
    exit(2);
  }
  try {
    switch (args[0]) {
      case 'write':
        await cmdWrite(args[1]);
      case 'read':
        await cmdRead(args[1]);
      case 'mutate':
        if (args.length < 3) {
          stderr.writeln('mutate needs a tag');
          exit(2);
        }
        await cmdMutate(args[1], args[2]);
      case 'verify':
        exit(await cmdVerify(args[1]));
      case 'write-indexed':
        await cmdWriteIndexed(args[1]);
      case 'check-indexed':
        exit(await cmdCheckIndexed(args[1]));
      case 'mutate-indexed':
        await cmdMutateIndexed(args[1]);
      case 'write-text':
        await cmdWriteText(args[1]);
      case 'mutate-text':
        await cmdMutateText(args[1], args[2]);
      case 'check-text':
        exit(await cmdCheckText(args[1]));
      case 'encrypt':
        // F-072, gate step 7: `--key` is the new raw key; `--half` stops
        // right after the switch, nothing rewritten yet.
        final db = await DatabaseFile.open(args[1]);
        await db.encrypt(keyArg!, kdf: Keyslot.kdfRaw);
        if (!halfArg) {
          while (await db.convertStep()) {}
        }
        await db.engine.close();
      case 'decrypt':
        // Gate step 8: `--half` stops after one conversion step.
        final db = await DatabaseFile.open(args[1], key: keyArg);
        await db.decrypt(confirmRemoveEncryption: true);
        if (halfArg) {
          await db.convertStep();
        } else {
          while (await db.convertStep()) {}
        }
        await db.engine.close();
      case 'rotate':
        // F-072: copy-and-swap to the raw key args[2] (gate step 9).
        final hex = args[2];
        final rotated = await DatabaseFile.rotateMasterKey(
            await DatabaseFile.open(args[1], key: keyArg),
            [
              for (var i = 0; i + 1 < hex.length; i += 2)
                int.parse(hex.substring(i, i + 2), radix: 16)
            ],
            kdf: Keyslot.kdfRaw);
        await rotated.engine.close();
      default:
        stderr.writeln('unknown command ${args[0]}');
        exit(2);
    }
  } on Object catch (err, st) {
    stderr.writeln(err);
    if (Platform.environment['INTEROP_TRACE'] != null) stderr.writeln(st);
    exit(1);
  }
}

// ---------------------------------------------------------------------------
// F-195/F-196 leg: a point `at = (n, -n)` and a vector `[n, -n, n/2, 1]` per
// document, under a spatial and a vector index; any writer, any mutator.
// ---------------------------------------------------------------------------

const int indexedCount = 400;

CDoc indexedDoc(int id, int n) => CDoc({
      '_id': CNitriteId(id),
      'n': CInt.of(NumType.i64, n),
      'at': CGeometry(encodeWkb(Geometry(
          type: GeometryType.point,
          hasZ: false,
          hasM: false,
          coords: [Coord(n.toDouble(), -n.toDouble())]))),
      'embedding': CVector.f32([n.toDouble(), -n.toDouble(), n * 0.5, 1]),
    });

Future<void> cmdWriteIndexed(String path) async {
  await DatabaseFile.save(Database(engine: Engine()), path);
  final db = await DatabaseFile.open(path);
  final c = await db.createCollection('places');
  await c.createSpatialIndex('at');
  await c.createVectorIndex('embedding', dim: 4, initialSlots: 16);
  for (var n = 0; n < indexedCount; n++) {
    await c.put(CNitriteId(n + 1), indexedDoc(n + 1, n));
  }
  await db.engine.close();
  print('wrote $indexedCount indexed documents to $path');
}

/// `n -> nitrite id` of every document, through the collection.
Map<int, int> indexedLive(Collection c) => {
      for (final (id, doc) in c.all)
        if (doc.fields['n'] is CInt)
          (doc.fields['n'] as CInt).magnitude.lo *
              ((doc.fields['n'] as CInt).negative ? -1 : 1): (id as CNitriteId).id
    };

Future<int> cmdCheckIndexed(String path) async {
  final db = await DatabaseFile.open(path, key: keyArg);
  final c = db.collection('places')!;
  final live = indexedLive(c);
  final sp = c.spatialIndexes.single;
  final vx = c.vectorIndexes.single;
  var bad = 0;
  for (final MapEntry(key: n, value: id) in live.entries) {
    if (n % 7 != 0) continue;
    final viaVector = vx.search([n.toDouble(), -n.toDouble(), n * 0.5, 1], 1).first.$1;
    final viaSpatial = sp.nearestK(Coord(n.toDouble(), -n.toDouble()), 1).first.$1;
    if (viaVector != id || viaSpatial != id) bad++;
  }
  final inTree = sp
      .intersects(Geometry(type: GeometryType.polygon, hasZ: false, hasM: false, rings: [
        [const Coord(-1e9, -1e9), const Coord(1e9, -1e9), const Coord(1e9, 1e9),
         const Coord(-1e9, 1e9), const Coord(-1e9, -1e9)]
      ]))
      .length;
  if (inTree != live.length || vx.size != live.length) bad++;
  await db.engine.close(flushMemtable: false);
  print('documents ${live.length}, spatial $inTree, vector ${vx.size}');
  print('indexed: ${bad == 0 ? 'ok' : '$bad wrong answers'}');
  return bad == 0 ? 0 : 1;
}

Future<void> cmdMutateIndexed(String path) async {
  final db = await DatabaseFile.open(path, key: keyArg);
  final c = db.collection('places')!;
  final live = indexedLive(c);
  var maxId = 0, maxN = 0;
  for (final MapEntry(key: n, value: id) in live.entries) {
    if (id > maxId) maxId = id;
    if (n > maxN) maxN = n;
    if (n % 10 == 3) await c.remove(CNitriteId(id));
  }
  for (var k = 1; k <= 50; k++) {
    await c.put(CNitriteId(maxId + k), indexedDoc(maxId + k, maxN + k));
  }
  await db.engine.close();
  print('mutated $path');
}
