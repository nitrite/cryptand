//! One half of `11-conformance.md` §6's mandatory round-trip gate:
//!
//! > "for each golden file, open it in implementation A, mutate it, close it,
//! > open it in B, verify, mutate, close, reopen in A. **This is the actual
//! > product claim and it must be tested as such.**"
//!
//! The other half is `reference/dart/cryptand/tool/interop.dart`, which
//! implements the same four commands over the same fixture. Neither reads the
//! other's source; both read `spec/`.
//!
//! Commands: `write`, `read`, `mutate <tag>`, `verify`.

use std::path::PathBuf;
use std::process::ExitCode;

use cryptand::catalog::{data_tree_type, index_type, kind, Catalog};
use cryptand::cke;
use cryptand::container::{Durability, Profile};
use cryptand::cve;
use cryptand::engine::Engine;
use cryptand::hash::crc32c;
use cryptand::value::{NumType, Value};
use cryptand::verify::{Class, EngineVerify};

/// The fixture, defined once and reproduced independently on both sides.
pub const COLLECTION: &str = "orders";
pub const NAME_DICT: &str = "orders$names";
pub const INDEX: &str = "idx:orders:country:non_unique";
pub const N: i64 = 400;
pub const COUNTRIES: [&str; 5] = ["de", "fr", "uk", "in", "us"];

/// A document is `{_id, seq, country, note}`. Every tenth `note` is 900 bytes,
/// which is above the `inline_max` of 256 `write` sets, so the fixture exercises both
/// the inline and the separated value path.
pub fn document(i: i64, note: Option<Vec<u8>>) -> Value {
    let note = note.unwrap_or_else(|| {
        let len = if i % 10 == 0 { 900 } else { 40 };
        vec![(i % 251) as u8; len]
    });
    Value::Doc(vec![
        ("_id".into(), Value::NitriteId(i)),
        ("seq".into(), Value::Int { w: NumType::I32, neg: i < 0, mag: i.unsigned_abs() as u128 }),
        ("country".into(), Value::Str(COUNTRIES[(i % 5) as usize].to_string())),
        ("note".into(), Value::Bytes(note)),
    ])
}

/// The canonical digest both implementations compute over the visible state.
/// CRC-32C because `00-conventions.md` §6 already makes it mandatory
/// everywhere, so neither side needs a primitive the other lacks.
pub fn digest(rows: &[(i64, String, Vec<u8>)]) -> u32 {
    let mut b = Vec::new();
    for (id, country, note) in rows {
        b.extend_from_slice(&id.to_le_bytes());
        b.extend_from_slice(&(country.len() as u32).to_le_bytes());
        b.extend_from_slice(country.as_bytes());
        b.extend_from_slice(&(note.len() as u32).to_le_bytes());
        b.extend_from_slice(&note[..note.len().min(8)]);
    }
    crc32c(&b)
}

struct Db {
    e: Engine,
    data: u32,
    dict: u32,
    index: u32,
    names: std::collections::BTreeMap<String, u32>,
    by_id: std::collections::BTreeMap<u32, String>,
}

fn tree_id_of(e: &mut Engine, name: &str) -> Option<u32> {
    let cat = std::mem::replace(&mut e.catalog, Catalog::new((0, 0), 16));
    let d = cat.get(&mut e.pager, name);
    e.catalog = cat;
    d.ok().flatten().map(|d| d.tree_id())
}

/// §5.3 — the per-tree field-name dictionary, read back from its own tree.
fn load_dict(e: &mut Engine, dict: u32) -> (std::collections::BTreeMap<String, u32>, std::collections::BTreeMap<u32, String>) {
    let mut by_name = std::collections::BTreeMap::new();
    let mut by_id = std::collections::BTreeMap::new();
    for (k, v) in e.scan_tree(dict, None, None, None, true).unwrap_or_default() {
        let Ok(Value::Int { mag, .. }) = cke::decode_all(&k) else { continue };
        if let Ok(Value::Str(name)) = cve::decode_all(&v, &|_| None) {
            by_name.insert(name.clone(), mag as u32);
            by_id.insert(mag as u32, name);
        }
    }
    (by_name, by_id)
}

/// `spec/14-security.md` §3.3's `kdf = 0` credential, when the gate is run
/// over an encrypted file. A fixed key rather than a password because the
/// subject is the *format*, not Argon2id, which the vectors already pin.
fn key_arg() -> Option<Vec<u8>> {
    hex_arg("--key").or_else(|| hex_arg("--password"))
}

/// `--password <hex>`: the writer makes an Argon2id slot (kdf = 1) instead,
/// so the gate also crosses the KDF (F-126). Opening needs nothing new: the
/// credential is tried against every slot as its kdf says.
fn hex_arg(flag: &str) -> Option<Vec<u8>> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == flag)?;
    let hex = args.get(i + 1)?;
    Some((0..hex.len() / 2).map(|j| u8::from_str_radix(&hex[j * 2..j * 2 + 2], 16).unwrap()).collect())
}

fn open(path: &str) -> cryptand::Result<Db> {
    let mut e = Engine::open(&PathBuf::from(path), key_arg().as_deref())?;
    let data = tree_id_of(&mut e, COLLECTION)
        .ok_or_else(|| cryptand::Error::Corrupt(format!("no collection {COLLECTION}")))?;
    let dict = tree_id_of(&mut e, NAME_DICT)
        .ok_or_else(|| cryptand::Error::Corrupt(format!("no name dictionary {NAME_DICT}")))?;
    let index = tree_id_of(&mut e, INDEX).unwrap_or(0);
    let (names, by_id) = load_dict(&mut e, dict);
    Ok(Db { e, data, dict, index, names, by_id })
}

fn intern(db: &mut Db, name: &str) -> cryptand::Result<u32> {
    if let Some(&id) = db.names.get(name) {
        return Ok(id);
    }
    let id = db.names.values().copied().max().unwrap_or(0) + 1;
    db.names.insert(name.to_string(), id);
    db.by_id.insert(id, name.to_string());
    // §5.3: a writer MUST write new dictionary entries in the **same commit**
    // as the document that first uses them.
    let key = Value::Int { w: NumType::U32, neg: false, mag: id as u128 };
    let v = cve::encode(&Value::Str(name.to_string()));
    db.e.put(db.dict, &key, &v)?;
    Ok(id)
}

fn put(db: &mut Db, doc: &Value) -> cryptand::Result<()> {
    let Some(Value::NitriteId(id)) = doc.field("_id") else {
        return cryptand::invalid("a document needs an `_id`");
    };
    let id = *id;
    if let Value::Doc(fields) = doc {
        for (name, _) in fields {
            intern(db, name)?;
        }
    }
    // Remove the previous index entries before writing the new ones (§8).
    if db.index != 0 {
        if let Some(prev) = read_one(db, id)? {
            for k in cryptand::index::index_keys(&prev, &["country".into()], false, id)? {
                let key = cke::decode_all(&k)?;
                db.e.remove(db.index, &key)?;
            }
        }
        for k in cryptand::index::index_keys(doc, &["country".into()], false, id)? {
            let key = cke::decode_all(&k)?;
            db.e.put_empty(db.index, &key)?;
        }
    }
    let names = db.names.clone();
    let bytes = cve::encode_with_dict(doc, &|n| names.get(n).copied());
    db.e.put(db.data, &Value::NitriteId(id), &bytes)?;
    Ok(())
}

fn read_one(db: &mut Db, id: i64) -> cryptand::Result<Option<Value>> {
    let Some(bytes) = db.e.get(db.data, &Value::NitriteId(id))? else { return Ok(None) };
    let by_id = db.by_id.clone();
    Ok(Some(cve::decode_all(&bytes, &|i| by_id.get(&i).cloned())?))
}

fn rows(db: &mut Db) -> cryptand::Result<Vec<(i64, String, Vec<u8>)>> {
    let by_id = db.by_id.clone();
    let mut out = Vec::new();
    for (k, v) in db.e.scan_tree(db.data, None, None, None, true)? {
        let Value::NitriteId(id) = cke::decode_all(&k)? else { continue };
        let doc = cve::decode_all(&v, &|i| by_id.get(&i).cloned())?;
        let country = match doc.field("country") {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        };
        let note = match doc.field("note") {
            Some(Value::Bytes(b)) => b.clone(),
            _ => Vec::new(),
        };
        // §5.4: `_id` MUST equal the tree key of the entry.
        match doc.field("_id") {
            Some(Value::NitriteId(x)) if *x == id => {}
            other => {
                return cryptand::corrupt(format!("document at key {id} carries _id {other:?}"))
            }
        }
        out.push((id, country, note));
    }
    out.sort_by_key(|r| r.0);
    Ok(out)
}

fn cmd_write(path: &str) -> cryptand::Result<()> {
    let _ = std::fs::remove_file(path);
    let mut e = match key_arg() {
        Some(k) if hex_arg("--password").is_some() => {
            Engine::create_encrypted(&PathBuf::from(path), Profile::Desktop, &k, 1, 2, 16384, 2)?
        }
        Some(k) => Engine::create_encrypted(&PathBuf::from(path), Profile::Desktop, &k, 0, 0, 0, 0)?,
        None => Engine::create(&PathBuf::from(path), Profile::Desktop)?,
    };
    // Below every profile's default, so the 900-byte notes reach the value log
    // (the Dart writer sets the same).
    e.sb.inline_max = 256;
    let now = cryptand::engine::now_millis();
    let mut cat = std::mem::replace(&mut e.catalog, Catalog::new((0, 0), 16));
    let dict = cat
        .create(&mut e.pager, NAME_DICT, kind::NAME_DICT, Some(COLLECTION), None, Some("u32"), 0, vec![], now)?
        .tree_id();
    let data = cat
        .create(
            &mut e.pager,
            COLLECTION,
            kind::DATA,
            None,
            Some(dict),
            Some("nitrite_id"),
            0,
            vec![("type".into(), Value::Str(data_tree_type::COLLECTION.into()))],
            now,
        )?
        .tree_id();
    let index = cat
        .create(
            &mut e.pager,
            INDEX,
            kind::INDEX,
            Some(COLLECTION),
            None,
            Some("array"),
            0,
            vec![
                ("index_type".into(), Value::Str(index_type::NON_UNIQUE.into())),
                ("data_tree".into(), Value::Int { w: NumType::U32, neg: false, mag: data as u128 }),
                ("fields".into(), Value::Array(vec![Value::Str("country".into())])),
                ("sparse".into(), Value::Bool(false)),
            ],
            now,
        )?
        .tree_id();
    e.catalog = cat;
    e.sb.set_feature(cryptand::container::feature::DOCUMENTS, true);

    let mut db = Db { e, data, dict, index, names: Default::default(), by_id: Default::default() };
    // §5.4: the reserved names SHOULD occupy `name_id` 1..5 in every data tree.
    for n in ["_id", "_revision", "_modified", "_source", "_type"] {
        intern(&mut db, n)?;
    }
    for i in 0..N {
        put(&mut db, &document(i, None))?;
        if i % 120 == 119 {
            db.e.flush()?;
        }
    }
    db.e.flush()?;
    db.e.close(true)?;
    println!("wrote {N} documents to {path}");
    Ok(())
}

fn cmd_read(path: &str) -> cryptand::Result<()> {
    let mut db = open(path)?;
    let rows = rows(&mut db)?;
    println!("docs={}", rows.len());
    println!("digest={:08x}", digest(&rows));
    println!("dict={}", db.names.len());
    println!("writer={}", db.e.sb.writer_id);
    println!("page_size={}", db.e.page_size());
    println!("commit_id={}", db.e.sb.commit_id);
    println!("segments={}", db.e.all_refs()?.len());
    println!("vlog_segments={}", db.e.vlog_stats.len());
    let cat = std::mem::replace(&mut db.e.catalog, Catalog::new((0, 0), 16));
    let mut names: Vec<String> = cat.all(&mut db.e.pager)?.into_iter().map(|(n, _)| n).collect();
    db.e.catalog = cat;
    names.sort();
    println!("trees={}", names.join(","));
    if db.index != 0 {
        // §7 — the index must answer a prefix scan over what the other side
        // wrote, or the two SDKs disagree about the same bytes.
        let scan = cryptand::index::scan_prefix(&[Value::Str("de".into())])?;
        let hits = db
            .e
            .scan_tree(db.index, Some(&scan.lower), scan.upper.as_deref(), None, false)?
            .len();
        println!("index_de={hits}");
    }
    Ok(())
}

fn cmd_mutate(path: &str, tag: &str) -> cryptand::Result<()> {
    let mut db = open(path)?;
    let mut updated = 0;
    let mut deleted = 0;
    for i in 0..N {
        if i % 13 == 0 {
            if let Some(prev) = read_one(&mut db, i)? {
                if db.index != 0 {
                    for k in cryptand::index::index_keys(&prev, &["country".into()], false, i)? {
                        let key = cke::decode_all(&k)?;
                        db.e.remove(db.index, &key)?;
                    }
                }
                db.e.remove(db.data, &Value::NitriteId(i))?;
                deleted += 1;
            }
        } else if i % 7 == 0 {
            let mut note = tag.as_bytes().to_vec();
            note.resize(300, b'.');
            put(&mut db, &document(i, Some(note)))?;
            updated += 1;
        }
    }
    // New documents, so the other side sees ids it never wrote.
    for i in N..N + 50 {
        put(&mut db, &document(i, None))?;
    }
    // A field name neither the fixture nor the other side has seen, which
    // exercises §5.3's "a reader MAY cache the whole dictionary; on
    // encountering an unknown `name_id` it MUST re-read the dictionary tree".
    let extra = format!("touched_by_{tag}");
    intern(&mut db, &extra)?;
    db.e.flush()?;
    db.e.commit(Durability::Sync)?;
    // So the other side reads, verifies and allocates from a file whose
    // extents `shrink()` moved.
    db.e.compact()?;
    db.e.relocate_and_truncate()?;
    db.e.close(true)?;
    println!("mutated by {tag}: {updated} updated, {deleted} deleted, 50 inserted");
    Ok(())
}

/// F-072/F-073: `encrypt <plaintext file> --key K [--half]` turns encryption on
/// in place; with `--half` it stops before converting anything, leaving
/// plaintext and encrypted pages and value-log segments side by side.
fn cmd_encrypt(path: &str) -> cryptand::Result<()> {
    use cryptand::convert::ConvertApi;
    let key = key_arg().ok_or_else(|| cryptand::Error::Invalid("encrypt needs --key".into()))?;
    let half = std::env::args().any(|a| a == "--half");
    let mut e = Engine::open(&PathBuf::from(path), None)?;
    e.encrypt(&key, 0, 0, 0, 0)?;
    if !half {
        while e.convert_step()? == cryptand::spaceapi::Step::More {}
    }
    let c = e.conversion()?;
    e.close(true)?;
    println!("encrypted {path}: converted={} remaining={}", c.converted, c.remaining);
    Ok(())
}

/// `decrypt <encrypted file> --key K [--half]`: 14 §8.3's mirror; `--half`
/// stops after one conversion step, `cipher` still 1.
fn cmd_decrypt(path: &str) -> cryptand::Result<()> {
    use cryptand::convert::{ConfirmDecrypt, ConvertApi};
    let half = std::env::args().any(|a| a == "--half");
    let mut e = Engine::open(&PathBuf::from(path), key_arg().as_deref())?;
    e.decrypt(ConfirmDecrypt::RemoveEncryption)?;
    if half {
        e.convert_step()?;
    } else {
        while e.convert_step()? == cryptand::spaceapi::Step::More {}
    }
    e.close(true)?;
    println!("decrypted {path}: cipher={}", e.sb.cipher);
    Ok(())
}

/// `rotate <file> <new key hex> --key K`: copy-and-swap rotation (F-072).
fn cmd_rotate(path: &str, new_hex: &str) -> cryptand::Result<()> {
    let new: Vec<u8> = (0..new_hex.len() / 2).map(|j| u8::from_str_radix(&new_hex[j * 2..j * 2 + 2], 16).unwrap()).collect();
    let e = Engine::open(&PathBuf::from(path), key_arg().as_deref())?;
    let mut e = cryptand::rotate::rotate_master_key(e, &new, 0, 0, 0, 0)?;
    e.close(true)?;
    println!("rotated {path}");
    Ok(())
}

/// F-195/F-196 leg: documents with a point `at = (n, -n)` and a vector
/// `embedding = [n, -n, n/2, 1]`, under a spatial and a vector index.
fn indexed_doc(id: i64, n: i64) -> Value {
    let p = cryptand::wkb::Geometry::Point(Some(cryptand::wkb::Coord::xy(n as f64, -n as f64)));
    Value::Doc(vec![
        ("_id".into(), Value::NitriteId(id)),
        ("n".into(), Value::int(NumType::I64, n as i128)),
        ("at".into(), Value::Geometry(cryptand::wkb::encode(&p).expect("a point encodes"))),
        ("embedding".into(), Value::VectorF32(vec![n as f32, -n as f32, n as f32 * 0.5, 1.0])),
    ])
}

const INDEXED: i64 = 400;

fn cmd_write_indexed(path: &str) -> cryptand::Result<()> {
    let mut db = cryptand::database::Database::create(&PathBuf::from(path), Profile::Desktop)?;
    let mut c = db.collection("places")?;
    db.create_spatial_index(&c, "at", 2, None)?;
    db.create_vector_index(&c, "embedding", 4, "l2", 16)?;
    for n in 0..INDEXED {
        c.insert(&mut db.engine, &indexed_doc(n + 1, n))?;
    }
    db.commit(Durability::Sync)?;
    db.close()?;
    println!("wrote {INDEXED} indexed documents to {path}");
    Ok(())
}

/// `(nitrite id, n)` of every document, through the collection.
fn indexed_live(db: &mut cryptand::database::Database, c: &cryptand::database::Collection) -> cryptand::Result<Vec<(i64, i64)>> {
    let mut out = Vec::new();
    for d in c.scan(&mut db.engine)? {
        if let (Some(Value::NitriteId(id)), Some(Value::Int { neg, mag, .. })) = (d.field("_id"), d.field("n")) {
            out.push((*id, if *neg { -(*mag as i64) } else { *mag as i64 }));
        }
    }
    Ok(out)
}

/// Every 7th document found again through both indexes, and both indexes
/// holding exactly the live documents.
fn cmd_check_indexed(path: &str) -> cryptand::Result<ExitCode> {
    let mut db = cryptand::database::Database::open(&PathBuf::from(path), key_arg().as_deref())?;
    let c = db.collection("places")?;
    let live = indexed_live(&mut db, &c)?;
    let sp = db.engine.spatial_indexes.first().map(|i| i.name.clone()).ok_or(cryptand::Error::Invalid("no spatial index".into()))?;
    let vx = db.engine.vector_indexes.first().map(|i| i.name.clone()).ok_or(cryptand::Error::Invalid("no vector index".into()))?;
    let mut bad = 0;
    for &(id, n) in live.iter().filter(|(_, n)| n % 7 == 0) {
        let q = [n as f32, -n as f32, n as f32 * 0.5, 1.0];
        let via_vector = db.with_vector(&vx, |v, e| v.search(e, &q, 1, None))?;
        let via_spatial = db.with_spatial(&sp, |s, e| s.nearest_k(e, &c, n as f64, -(n as f64), 1))?;
        if via_vector.first().map(|h| h.0) != Some(id) || via_spatial.first() != Some(&id) {
            bad += 1;
        }
    }
    let ring = [(-1e9, -1e9), (1e9, -1e9), (1e9, 1e9), (-1e9, 1e9), (-1e9, -1e9)];
    let all = cryptand::wkb::encode(&cryptand::wkb::Geometry::Polygon(vec![ring
        .iter()
        .map(|(x, y)| cryptand::wkb::Coord::xy(*x, *y))
        .collect()]))?;
    let in_tree = db.with_spatial(&sp, |s, e| s.intersects(e, &c, &all))?.len();
    let vsize = db.with_vector(&vx, |v, _| Ok(v.len()))? as usize;
    if in_tree != live.len() || vsize != live.len() {
        bad += 1;
    }
    println!("documents {}, spatial {in_tree}, vector {vsize}", live.len());
    println!("indexed: {}", if bad == 0 { "ok".to_string() } else { format!("{bad} wrong answers") });
    Ok(if bad == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

/// Removes every document with `n % 10 == 3` and adds 50 more, through this
/// implementation's own index maintenance.
fn cmd_mutate_indexed(path: &str) -> cryptand::Result<()> {
    let mut db = cryptand::database::Database::open(&PathBuf::from(path), key_arg().as_deref())?;
    let mut c = db.collection("places")?;
    let live = indexed_live(&mut db, &c)?;
    let (max_id, max_n) = live.iter().fold((0, 0), |a, &(id, n)| (a.0.max(id), a.1.max(n)));
    for &(id, n) in &live {
        if n % 10 == 3 {
            c.remove(&mut db.engine, id)?;
        }
    }
    for k in 1..=50 {
        c.insert(&mut db.engine, &indexed_doc(max_id + k, max_n + k))?;
    }
    db.commit(Durability::Sync)?;
    db.close()?;
    println!("mutated {path}");
    Ok(())
}

/// A1.4 / F-216 leg: documents `{n, body}` under a full-text index on
/// `body` (stopword "the", positions on). Bodies are lowercase ASCII words,
/// so the checker can work out every answer from the words themselves.
fn text_body(n: i64) -> String {
    format!("w{} the x{} common tail{}", n % 7, n % 11, n % 3)
}

fn text_doc(id: i64, n: i64, body: &str) -> Value {
    Value::Doc(vec![
        ("_id".into(), Value::NitriteId(id)),
        ("n".into(), Value::int(NumType::I64, n as i128)),
        ("body".into(), Value::Str(body.into())),
    ])
}

const TEXT_DOCS: i64 = 300;
const TEXT_TERMS: [&str; 9] = ["common", "w3", "w3 x5", "tail1 common", "moved2", "rust", "java", "dart", "zzz"];
const TEXT_PHRASES: [&str; 6] = ["x5 common", "common tail1", "w3 x5", "moved2 x4", "x5 the common", "w3 the x5"];

fn cmd_write_text(path: &str) -> cryptand::Result<()> {
    let mut db = cryptand::database::Database::create(&PathBuf::from(path), Profile::Desktop)?;
    let mut c = db.collection("notes")?;
    // The first 100 are indexed by the build scan, the rest on insert.
    for n in 0..100 {
        c.insert(&mut db.engine, &text_doc(n + 1, n, &text_body(n)))?;
    }
    db.create_text_index(&c, &["body"], vec!["the".into()], "none", true)?;
    for n in 100..TEXT_DOCS {
        c.insert(&mut db.engine, &text_doc(n + 1, n, &text_body(n)))?;
    }
    db.commit(Durability::Sync)?;
    db.close()?;
    println!("wrote {TEXT_DOCS} text documents to {path}");
    Ok(())
}

/// `(id, n, body)` of every document.
fn text_live(db: &mut cryptand::database::Database, c: &cryptand::database::Collection) -> cryptand::Result<Vec<(i64, i64, String)>> {
    let mut out = Vec::new();
    for d in c.scan(&mut db.engine)? {
        if let (Some(Value::NitriteId(id)), Some(Value::Int { neg, mag, .. }), Some(Value::Str(b))) = (d.field("_id"), d.field("n"), d.field("body")) {
            out.push((*id, if *neg { -(*mag as i64) } else { *mag as i64 }, b.clone()));
        }
    }
    Ok(out)
}

/// Removes `n % 10 == 3`, rewrites `n % 10 == 5` to a body naming `tag`, adds 50.
fn cmd_mutate_text(path: &str, tag: &str) -> cryptand::Result<()> {
    let mut db = cryptand::database::Database::open(&PathBuf::from(path), key_arg().as_deref())?;
    let mut c = db.collection("notes")?;
    let live = text_live(&mut db, &c)?;
    let (max_id, max_n) = live.iter().fold((0, 0), |a, (id, n, _)| (a.0.max(*id), a.1.max(*n)));
    for (id, n, _) in &live {
        match n % 10 {
            3 => c.remove(&mut db.engine, *id)?,
            5 => {
                c.insert(&mut db.engine, &text_doc(*id, *n, &format!("moved{} x{} common {tag}", n % 5, n % 11)))?;
            }
            _ => {}
        }
    }
    for k in 1..=50 {
        c.insert(&mut db.engine, &text_doc(max_id + k, max_n + k, &text_body(max_n + k)))?;
    }
    db.commit(Durability::Sync)?;
    db.close()?;
    println!("mutated {path}");
    Ok(())
}

/// Every term and phrase query answered exactly as the live bodies say.
fn cmd_check_text(path: &str) -> cryptand::Result<ExitCode> {
    let mut db = cryptand::database::Database::open(&PathBuf::from(path), key_arg().as_deref())?;
    let c = db.collection("notes")?;
    let live = text_live(&mut db, &c)?;
    let ix = db.engine.text_indexes.first().map(|i| i.name.clone()).ok_or(cryptand::Error::Invalid("no text index".into()))?;
    let words = |b: &str| b.split(' ').map(str::to_string).collect::<Vec<_>>();
    let mut bad = 0;
    let mut hits = 0;
    for q in TEXT_TERMS {
        let mut want: Vec<i64> = live.iter().filter(|(_, _, b)| q.split(' ').all(|w| words(b).iter().any(|x| x == w))).map(|r| r.0).collect();
        want.sort_unstable();
        let got = db.with_text(&ix, |t, e| t.search(e, q))?;
        if got != want {
            eprintln!("search '{q}': got {} ids, want {}", got.len(), want.len());
            bad += 1;
        }
        hits += got.len();
    }
    for q in TEXT_PHRASES {
        // 07 §3 (F-229): a stopword dropped from the query leaves no gap.
        let qw: Vec<String> = words(q).into_iter().filter(|w| w != "the").collect();
        let mut want: Vec<i64> = live.iter().filter(|(_, _, b)| words(b).windows(qw.len()).any(|w| w == qw.as_slice())).map(|r| r.0).collect();
        want.sort_unstable();
        let got = db.with_text(&ix, |t, e| t.phrase(e, q))?;
        if got != want {
            eprintln!("phrase '{q}': got {} ids, want {}", got.len(), want.len());
            bad += 1;
        }
        hits += got.len();
    }
    let docs = c.scan(&mut db.engine)?;
    let findings = db.with_text(&ix, |t, e| t.verify(e, &docs))?;
    if !findings.is_empty() {
        eprintln!("text verify: {findings:?}");
        bad += 1;
    }
    println!("documents {}, hits {hits}", live.len());
    println!("text: {}", if bad == 0 { "ok".to_string() } else { format!("{bad} wrong answers") });
    Ok(if bad == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn cmd_verify(path: &str) -> cryptand::Result<ExitCode> {
    let mut e = Engine::open(&PathBuf::from(path), key_arg().as_deref())?;
    let r = e.verify()?;
    println!(
        "verify: {} segments, {} entries, {} findings",
        r.segments,
        r.entries,
        r.findings.len()
    );
    for f in &r.findings {
        println!("  {:?}: {}", f.class, f.what);
    }
    Ok(if r.of(Class::Corruption).is_empty() && r.of(Class::Tampering).is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// `11-conformance.md` §6 and `14-security.md` §13 — the shared conformance
/// corpus, run against **bytes this implementation did not write**.
///
/// That is the whole point of it. Every implementation already has thorough
/// negative tests, and every one of them builds its own broken file with its
/// own writer and checks that its own reader refuses it. Such a test can agree
/// with itself and disagree with everyone else; phase 15 recorded the shape —
/// "a self-generated vector set cannot contain this fix: the generator and its
/// test both knew they were writing a prefix".
///
/// Reads the manifest by hand rather than through serde: the shape is fixed,
/// this binary is not a JSON tool, and a dependency added for a test harness is
/// a dependency an SDK adopter inherits.
fn cmd_corpus(dir: &str) -> cryptand::Result<ExitCode> {
    let manifest = std::fs::read_to_string(PathBuf::from(dir).join("manifest.json"))?;
    let entries = parse_manifest(&manifest);
    if entries.is_empty() {
        return cryptand::corrupt("the manifest names no files");
    }
    let mut failed = 0usize;
    for e in &entries {
        let path = PathBuf::from(dir).join(&e.name);
        let outcome = read_corpus_file(&path, e.key.as_deref());
        let line = match (&e.expect[..], &outcome) {
            ("read", Ok((findings, docs, dig))) => {
                if *findings != 0 {
                    failed += 1;
                    format!("FAIL  a golden file must verify clean, {findings} findings")
                } else if Some(*docs) != e.documents {
                    failed += 1;
                    format!("FAIL  {docs} documents, manifest says {:?}", e.documents)
                } else if e.digest.as_deref() != Some(&format!("{dig:08x}")) {
                    failed += 1;
                    format!("FAIL  digest {dig:08x}, manifest says {:?}", e.digest)
                } else {
                    format!("ok    {docs} documents, digest {dig:08x}")
                }
            }
            ("read", Err(err)) => {
                failed += 1;
                format!("FAIL  a golden file must open: {err}")
            }
            ("error", Err(err)) => {
                let got = class_of(err);
                if Some(got) == e.error_class.as_deref() {
                    format!("ok    refused as {got}")
                } else {
                    failed += 1;
                    format!("FAIL  refused as {got}, manifest says {:?}: {err}", e.error_class)
                }
            }
            ("error", Ok((findings, _, _))) if *findings > 0 => {
                format!("ok    opened, {findings} finding(s) from verify")
            }
            ("error", Ok(_)) => {
                if e.tolerated_clean {
                    format!("ok    accepted cleanly (tolerated; the mechanism did not run)")
                } else {
                    failed += 1;
                    "FAIL  opened, read and verified with nothing reported".to_string()
                }
            }
            _ => {
                failed += 1;
                format!("FAIL  unknown expect `{}`", e.expect)
            }
        };
        println!("  {:<38} {line}", e.name);
    }
    println!("\n{} files, {failed} failed", entries.len());
    Ok(if failed == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

/// Opens, verifies and **reads every document**. All three: the manifest's
/// `at_open_or_read` exists because some breakages surface only on a read, and
/// a runner that stops at `verify()` reports those as accepted.
fn read_corpus_file(
    path: &std::path::Path,
    key: Option<&[u8]>,
) -> cryptand::Result<(usize, usize, u32)> {
    // **Read-only, and that is not a detail.** The corpus is the fixture
    // `11-conformance.md` §6 defines conformance *by* — "conformance is defined
    // as passing the vectors, not as matching the reference implementation's
    // source" — so a runner that writes to it moves the target every run.
    //
    // This one did. An encrypted database's open publishes a nonce floor with a
    // synchronous superblock write (`14-security.md` §4.1), and sealing runs
    // right after it, so merely *reading* the corpus rewrote superblock slot B
    // of four files — `v1.0-encrypted` and three `v1.0-security-*` among them,
    // which means it **wrote to files it was about to reject as tampered**.
    // §4.1 requires a floor before nonces are *allocated*; a handle that cannot
    // write allocates none.
    let mut e = Engine::open_read_only(path, key)?;
    let r = e.verify()?;
    let findings = r.of(Class::Corruption).len() + r.of(Class::Tampering).len();
    let data = tree_id_of(&mut e, COLLECTION)
        .ok_or_else(|| cryptand::Error::Corrupt(format!("no collection {COLLECTION}")))?;
    let dict = tree_id_of(&mut e, NAME_DICT)
        .ok_or_else(|| cryptand::Error::Corrupt(format!("no name dictionary {NAME_DICT}")))?;
    let (names, by_id) = load_dict(&mut e, dict);
    let index = tree_id_of(&mut e, INDEX).unwrap_or(0);
    let mut db = Db { e, data, dict, index, names, by_id };
    let rows = rows(&mut db)?;
    Ok((findings, rows.len(), digest(&rows)))
}

fn class_of(e: &cryptand::Error) -> &'static str {
    match e {
        cryptand::Error::Tamper(_) | cryptand::Error::CannotUnlock => "tampering",
        cryptand::Error::UnknownFeature { .. } | cryptand::Error::UnsupportedVersion(_) => {
            "unsupported"
        }
        _ => "corruption",
    }
}

struct CorpusEntry {
    name: String,
    expect: String,
    error_class: Option<String>,
    documents: Option<usize>,
    digest: Option<String>,
    key: Option<Vec<u8>>,
    tolerated_clean: bool,
}

/// A deliberately small JSON reader for a file this repository generates.
///
/// It is not a JSON parser and does not try to be: it pulls the six fields the
/// corpus defines out of a pretty-printed object per entry. A wrong answer here
/// shows up as a missing field, which fails loudly, rather than as a
/// misinterpreted one.
fn parse_manifest(text: &str) -> Vec<CorpusEntry> {
    let mut out = Vec::new();
    for block in text.split("\"name\": \"").skip(1) {
        let name = block[..block.find('"').unwrap_or(0)].to_string();
        let field = |k: &str| -> Option<String> {
            let at = block.find(&format!("\"{k}\": "))? + k.len() + 4;
            let rest = &block[at..];
            let end = rest.find([',', '\n'])?;
            Some(rest[..end].trim().trim_matches('"').to_string())
        };
        let expect = field("expect").unwrap_or_default();
        let key = field("key").filter(|k| k != "null").map(|k| {
            (0..k.len() / 2).map(|j| u8::from_str_radix(&k[j * 2..j * 2 + 2], 16).unwrap()).collect()
        });
        out.push(CorpusEntry {
            name,
            expect,
            error_class: field("error_class"),
            documents: field("documents").and_then(|d| d.parse().ok()),
            digest: field("digest"),
            key,
            tolerated_clean: field("tolerated_clean").as_deref() == Some("true"),
        });
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(|s| s.as_str()) {
        Some("write") if args.len() >= 2 => cmd_write(&args[1]).map(|_| ExitCode::SUCCESS),
        Some("read") if args.len() >= 2 => cmd_read(&args[1]).map(|_| ExitCode::SUCCESS),
        Some("mutate") if args.len() >= 3 => {
            cmd_mutate(&args[1], &args[2]).map(|_| ExitCode::SUCCESS)
        }
        Some("verify") if args.len() >= 2 => cmd_verify(&args[1]),
        Some("encrypt") if args.len() >= 2 => cmd_encrypt(&args[1]).map(|_| ExitCode::SUCCESS),
        Some("decrypt") if args.len() >= 2 => cmd_decrypt(&args[1]).map(|_| ExitCode::SUCCESS),
        Some("rotate") if args.len() >= 3 => cmd_rotate(&args[1], &args[2]).map(|_| ExitCode::SUCCESS),
        Some("corpus") if args.len() >= 2 => cmd_corpus(&args[1]),
        Some("write-indexed") if args.len() >= 2 => cmd_write_indexed(&args[1]).map(|_| ExitCode::SUCCESS),
        Some("check-indexed") if args.len() >= 2 => cmd_check_indexed(&args[1]),
        Some("mutate-indexed") if args.len() >= 2 => cmd_mutate_indexed(&args[1]).map(|_| ExitCode::SUCCESS),
        Some("write-text") if args.len() >= 2 => cmd_write_text(&args[1]).map(|_| ExitCode::SUCCESS),
        Some("mutate-text") if args.len() >= 3 => cmd_mutate_text(&args[1], &args[2]).map(|_| ExitCode::SUCCESS),
        Some("check-text") if args.len() >= 2 => cmd_check_text(&args[1]),
        _ => {
            eprintln!(
                "interop write|read|mutate <tag>|verify <file>|corpus <dir> [--key <hex>]"
            );
            return ExitCode::from(2);
        }
    };
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
