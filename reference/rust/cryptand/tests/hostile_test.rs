//! `14-security.md` §9.1 — a decoder fed a hostile file MUST fail with a typed
//! corruption error "rather than an allocation failure, a panic, an abort, or
//! an unbounded recursion".
//!
//! Every case here is a *file* an attacker can produce, not a synthetic call
//! into a private constructor: the bytes are built by this implementation's own
//! writer, one field is edited, and the page checksum is repaired — which §9.4
//! says is trivially done by anyone who edits the file, so a test that skipped
//! it would be testing the CRC rather than the decoder.

use cryptand::container::{page_type, PageHeader, PAGE_HEADER_BYTES};
use cryptand::cke;
use cryptand::segment::{internal_key, op, value_kind, SegEntry, Segment, SegmentBuilder};
use cryptand::value::Value;

const T: u32 = 16;
const PAGE: usize = 4096;

/// A one-page-filter segment holding `n` keys.
fn segment_with_filter(n: i64) -> Vec<u8> {
    let mut b = SegmentBuilder::new(PAGE, 1, 0, 0, 10).unwrap();
    for i in 0..n {
        let c = cke::encode(&Value::NitriteId(i)).unwrap();
        b.add(SegEntry::new(
            internal_key(T, &c, i as u64 + 1, op::PUT),
            value_kind::INLINE,
            b"v".to_vec(),
        ))
        .unwrap();
    }
    b.build().unwrap()
}

/// Rewrites the u32 at `off` inside the first `SEGMENT_FILTER` page's payload
/// and repairs that page's checksum, leaving a file that passes every check
/// except the one under test.
fn patch_filter_u32(extent: &mut [u8], off: usize, v: u32) {
    let pages = extent.len() / PAGE;
    for p in 0..pages {
        let at = p * PAGE;
        let Ok(h) = PageHeader::parse(&extent[at..at + PAGE]) else { continue };
        if h.page_type != page_type::SEGMENT_FILTER {
            continue;
        }
        let f = at + PAGE_HEADER_BYTES + off;
        extent[f..f + 4].copy_from_slice(&v.to_le_bytes());
        let (head, page) = extent.split_at_mut(at);
        let _ = head;
        h.write_into(&mut page[..PAGE]);
        return;
    }
    panic!("the fixture has no filter page");
}

// ---------------------------------------------------------------------------
// The filter header, `04-segments.md` §2.4
// ---------------------------------------------------------------------------

/// `block_count = 0` divides the filter's block index by nothing: every probe
/// addresses byte 0 of a zero-length block array. Dart and Java both refuse the
/// value at parse; this asserts Rust does too, rather than indexing out of
/// bounds inside `may_contain`.
#[test]
fn a_filter_declaring_zero_blocks_is_refused_and_does_not_panic() {
    let mut e = segment_with_filter(64);
    patch_filter_u32(&mut e, 4, 0);
    let seg = Segment::open(e, PAGE).unwrap();

    let err = match seg.filter() {
        Err(e) => e,
        Ok(_) => panic!("a filter declaring zero blocks was accepted"),
    };
    assert!(
        format!("{err}").contains("block_count"),
        "expected a named block_count error, got {err}"
    );
    // The public probe path must not panic either: it swallows the error and
    // answers "maybe", which is always a sound answer for a Bloom filter.
    let probe = cryptand::filter::user_key_prefix(T, &cke::encode(&Value::NitriteId(1)).unwrap());
    assert!(seg.may_contain(&probe));
}

/// `probes` is read from the file and a reader MUST use the stored value rather
/// than recomputing it, so it is attacker-controlled loop count. §2.4 bounds it
/// at 1..16; Dart and Java enforce that.
#[test]
fn a_filter_declaring_an_out_of_range_probe_count_is_refused() {
    for probes in [0u32, 17, 65535] {
        let mut e = segment_with_filter(64);
        // `probes` is the u16 at payload offset 10; patch the u32 at 8 to keep
        // `bits_per_key` (offset 8, u16) as it was.
        let bits = {
            let seg = Segment::open(segment_with_filter(64), PAGE).unwrap();
            seg.filter().ok().flatten().unwrap().bits_per_key
        };
        patch_filter_u32(&mut e, 8, (bits & 0xFFFF) | (probes << 16));
        let seg = Segment::open(e, PAGE).unwrap();
        let err = match seg.filter() {
            Err(e) => e,
            Ok(_) => panic!("probes={probes} was accepted"),
        };
        assert!(
            format!("{err}").contains("probes"),
            "probes={probes} expected a named probes error, got {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// The exhaustive field-boundary sweep, `14-security.md` §9.1 and §9.3
// ---------------------------------------------------------------------------
//
// §9.3 requires structure-aware fuzzing, and `cryptand fuzz` provides it. What
// random mutation cannot do is *reliably* reach one named 4-byte field: the
// filter's `block_count` is a specific u32 at a specific offset, and a run of
// 3 000 random mutations over this corpus finds it perhaps one time in six.
// That is not a fuzzer to strengthen; it is the wrong instrument for the
// question. Bugs of this class live at the *boundaries* of a named field, and
// the boundaries are enumerable.
//
// So this sweep is deterministic and exhaustive rather than random: for one
// page of every `page_type` present in the file, every u32-aligned slot in the
// 40-byte header and the first 32 bytes of payload is set to each of six
// boundary values, the page checksum is repaired, and the file is opened,
// verified, scanned and point-read.
//
// The contract asserted is exactly §9.1's: a typed error or a clean read.
// Never a panic, never an abort, never an unbounded allocation.

use cryptand::container::{Superblock, PAGE_HEADER_BYTES as PHB};
use cryptand::engine::Engine;
use cryptand::verify::EngineVerify;
use std::path::{Path, PathBuf};

const BOUNDARIES: [u32; 6] = [0, 1, 2, 0x7FFF_FFFF, 0xFFFF_FFFE, 0xFFFF_FFFF];

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/files/v1.0-core.cryptand")
}

/// Opens, verifies, scans and point-reads — the four decoders a hostile file
/// reaches. Returns `Err` for any typed refusal, which is a pass.
fn exercise(path: &Path) -> cryptand::Result<()> {
    let mut e = Engine::open(path, None)?;
    e.verify()?;
    let cat = std::mem::replace(&mut e.catalog, cryptand::catalog::Catalog::new((0, 0), 16));
    let all = cat.all(&mut e.pager);
    e.catalog = cat;
    for (_, d) in all.unwrap_or_default() {
        let rows = e.scan_tree(d.tree_id(), None, None, None, true);
        for (k, _) in rows.unwrap_or_default().iter().take(8) {
            if let Ok(v) = cryptand::cke::decode_all(k) {
                let _ = e.get(d.tree_id(), &v);
            }
        }
    }
    Ok(())
}

#[test]
fn every_u32_field_at_every_boundary_yields_a_typed_error_and_never_a_panic() {
    let original = std::fs::read(corpus()).expect("the shared conformance corpus");
    let sb = Superblock::parse(&original[..4096]).expect("slot 0 parses");
    let page_size = sb.page_size();
    let pages = original.len() / page_size;

    // One page of each `page_type` present. The decoder is per type, not per
    // page, so a second page of the same type re-tests the same code.
    let mut by_type: std::collections::BTreeMap<u8, usize> = std::collections::BTreeMap::new();
    for p in 2..pages {
        let at = p * page_size;
        let Ok(h) = PageHeader::parse(&original[at..at + page_size]) else { continue };
        if h.page_type == page_type::FREE {
            continue;
        }
        by_type.entry(h.page_type).or_insert(p);
    }
    assert!(
        by_type.len() >= 4,
        "the corpus should cover several page types, saw {:?}",
        by_type.keys().collect::<Vec<_>>()
    );

    // Every u32-aligned slot in the header, and in the first 32 bytes of
    // payload — where every count and length field of every page type lives.
    let slots: Vec<usize> = (0..PHB / 4).chain(PHB / 4..PHB / 4 + 8).map(|i| i * 4).collect();

    let tmp = std::env::temp_dir().join(format!("cryptand-sweep-{}.cryptand", std::process::id()));
    let (mut cases, mut refused, mut accepted) = (0u32, 0u32, 0u32);

    for (&ptype, &page) in &by_type {
        for &slot in &slots {
            for &value in &BOUNDARIES {
                let mut b = original.clone();
                let at = page * page_size + slot;
                if at + 4 > b.len() {
                    continue;
                }
                b[at..at + 4].copy_from_slice(&value.to_le_bytes());
                // Repair the checksum, so the decoder is what refuses the file
                // and not the CRC — §9.4: an attacker recomputes it trivially.
                let off = page * page_size;
                if let Ok(h) = PageHeader::parse(&b[off..off + page_size]) {
                    let end = PageHeader::checksum_range_end(&b[off..off + page_size], &h);
                    let crc = cryptand::hash::crc32c(&b[off + 4..off + end]);
                    b[off..off + 4].copy_from_slice(&crc.to_le_bytes());
                }
                std::fs::write(&tmp, &b).unwrap();

                cases += 1;
                let outcome = std::panic::catch_unwind(|| exercise(&tmp));
                match outcome {
                    Err(_) => panic!(
                        "page_type {ptype}: setting the u32 at offset {slot} to {value:#010x} \
                         panicked. §9.1 requires a typed corruption error."
                    ),
                    Ok(Err(_)) => refused += 1,
                    Ok(Ok(())) => accepted += 1,
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);

    println!(
        "field-boundary sweep: {cases} cases over {} page types — \
         {refused} refused with a named error, {accepted} read cleanly, 0 panics",
        by_type.len()
    );
    assert!(cases > 200, "the sweep did not run: {cases} cases");
    // A control: if nothing was ever refused, the sweep is not reaching a
    // decoder at all and would pass against a reader that validates nothing.
    assert!(refused > 0, "no mutation was refused — the sweep reaches no decoder");
}

// ---------------------------------------------------------------------------
// `04-segments.md` §2.4 — the filter is decoded once per segment, not per probe
// ---------------------------------------------------------------------------

/// A counter, not a stopwatch. `12-profiles.md` §12 costs a filter probe as
/// "exactly one 64-byte block"; decoding the whole filter payload — twice, into
/// two fresh allocations — on every probe is not that.
///
/// This is the control for that fix. It asserts the *mechanism* rather than a
/// wall time, which is `design/performance-model.md` §8's rule and this
/// project's own history with flaky timing guards: a thousand probes must
/// decode the filter exactly once.
#[test]
fn a_thousand_probes_decode_the_filter_once() {
    let seg = Segment::open(segment_with_filter(2000), PAGE).unwrap();
    assert_eq!(seg.filter_parses.load(std::sync::atomic::Ordering::Relaxed), 0);

    let mut admitted = 0;
    for i in 0..1000i64 {
        let c = cke::encode(&Value::NitriteId(i)).unwrap();
        if seg.may_contain(&cryptand::filter::user_key_prefix(T, &c)) {
            admitted += 1;
        }
    }
    // Every key probed is in the segment, so the filter must admit all of them:
    // a cache that returned the wrong answer would show up here rather than
    // only in the count below.
    assert_eq!(admitted, 1000, "the filter rejected a key it contains");
    assert_eq!(
        seg.filter_parses.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the filter payload was decoded more than once across 1000 probes"
    );
}

/// §1: an internal key is `u32be(tree_id) || CKE(key) || u64be(~seq) || u8 op`,
/// so it is never shorter than 13 bytes and never empty. `prefix_len` and
/// `suffix_len` are both read from the file, so a hostile leaf page can declare
/// a zero-length key — and reading its last byte for the `op` was
///
/// ```text
/// panicked at cryptand/src/segment.rs:380:78:
/// called `Option::unwrap()` on a `None` value
/// ```
///
/// which §9.1 forbids. Found by `cryptand fuzz` only after its oracle learned
/// to do a point read; a scan does not call `record_at`.
#[test]
fn a_leaf_cell_with_an_empty_key_is_refused_and_does_not_panic() {
    use cryptand::segment::{encode_node_page, Node};

    for key in [Vec::<u8>::new(), vec![0u8; 12]] {
        let page = encode_node_page(
            PAGE,
            PAGE - cryptand::container::PAGE_HEADER_BYTES,
            true,
            &[key.clone()],
            &[vec![value_kind::INLINE, 1, b'v']],
            1,
            T,
            1,
        )
        .unwrap();
        let node = Node::parse(&page, 0).unwrap();
        let err = match node.record_at(0) {
            Err(e) => e,
            Ok(_) => panic!("a {}-byte internal key was accepted", key.len()),
        };
        assert!(
            format!("{err}").contains("internal key shorter than 13 bytes"),
            "expected the 13-byte minimum to be named, got {err}"
        );
    }
}

/// F-041: a name id above u32 is unknown, not truncated onto a real one.
#[test]
fn a_name_id_above_u32_is_refused_not_aliased() {
    // {name_id 1: null} with the ref replaced by the even uvar 2^33 + 2
    // (id 2^32 + 1, which `as u32` truncated to 1).
    let dict = |id: u32| (id == 1).then(|| "a".to_string());
    let good = [0x22, 0x05, 0x01, 0x01, 0x02, 0x00, 0x00];
    assert!(cryptand::cve::decode_all(&good, &dict).is_ok());
    let bad = [0x22, 0x09, 0x01, 0x01, 0x82, 0x80, 0x80, 0x80, 0x20, 0x00, 0x00];
    assert!(cryptand::cve::decode_all(&bad, &dict).is_err());
}

/// F-105 (M3 fuzz `cve_decode`): a DOC whose field count is near 2^61 sized
/// an allocation from it. §9.1: a typed error, never an allocation failure.
#[test]
fn a_document_declaring_huge_field_count_is_refused_without_allocating() {
    let crash = [
        0x22, 0x0c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0xff, 0xff, 0xff, 0xfd, 0xff, 0x32, 0xff, 0xff,
    ];
    let r = cryptand::cve::decode_all(&crash, &|_| None);
    assert!(matches!(r, Err(cryptand::Error::Corrupt(_))), "{r:?}");
    let wide = Value::Doc((0..=cryptand::limits::MAX_FIELDS).map(|i| (format!("f{i}"), Value::Null)).collect());
    assert!(cryptand::cve::check_writable(&wide).is_err(), "a document over the field limit is writable");
}

/// F-106 (M3 fuzz `superblock_keyslot`): a short slice panicked.
#[test]
fn a_short_keyslot_is_refused_not_a_panic() {
    assert!(cryptand::security::Keyslot::parse(&[]).is_err());
}

/// F-108 (M3 fuzz `cve_decode`): a reserved tag's length near 2^64 wrapped
/// the bounds check and panicked on the slice.
#[test]
fn a_length_that_wraps_usize_is_refused_not_a_panic() {
    let crash = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0x80, 0x00, 0x00,
    ];
    assert!(cryptand::cve::decode_all(&crash, &|_| None).is_err());
}

/// PLAN M3.5: every minimized fuzz file (page CRCs already repaired, as an
/// attacker would) opens to a typed error or a clean read — never a panic or
/// an allocation past the file (F-107: a segment ref asked for 66 GB).
#[test]
fn every_fuzz_regress_file_is_refused_or_read() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/files/fuzz-regress");
    let mut n = 0;
    for f in std::fs::read_dir(dir).unwrap() {
        let p = f.unwrap().path();
        if p.extension().is_some_and(|x| x == "cryptand-lock") {
            continue; // a 13 §8 sidecar a reader left beside it
        }
        let tmp = std::env::temp_dir().join(format!("cryptand-regress-{}.cryptand", std::process::id()));
        std::fs::copy(&p, &tmp).unwrap();
        let r = exercise(&tmp);
        // F-284: a refusal at the version check would replay nothing.
        assert!(!matches!(r, Err(cryptand::Error::UnsupportedVersion(_))), "{} is not CFF 2.0", p.display());
        // F-148: a read-only handle never changes the file.
        std::fs::copy(&p, &tmp).unwrap();
        if let Ok(mut e) = Engine::open_read_only(&tmp, None) {
            let _ = e.verify();
        }
        assert!(std::fs::read(&p).unwrap() == std::fs::read(&tmp).unwrap(), "{} changed under a read-only open", p.display());
        n += 1;
    }
    assert!(n > 0, "the fuzz-regress corpus is empty");
}

/// F-107: an extent length from the file is checked against the file before
/// the buffer exists (16 TB here; without the check the allocation aborts).
#[test]
fn an_extent_past_the_end_of_the_file_is_refused_before_allocating() {
    let mut e = Engine::open_read_only(&corpus(), None).unwrap();
    assert!(e.pager.read_extent(2, u32::MAX).is_err());
    assert!(e.pager.read_extent(u64::MAX / 2, 1).is_err());
}

/// F-109 (M3 fuzz `cke_roundtrip`): a NUMBER whose magnitude does not fit
/// its integer type code decoded, and §8's order then disagreed with memcmp.
#[test]
fn an_integer_that_does_not_fit_its_type_code_is_refused() {
    use cryptand::value::NumType;
    let mut k = cke::encode(&Value::Int { w: NumType::I16, neg: false, mag: 300 }).unwrap();
    *k.last_mut().unwrap() = NumType::I8.type_code();
    assert!(matches!(cke::decode_all(&k), Err(cryptand::Error::Corrupt(_))), "300 decoded as an i8");
    let mut k = cke::encode(&Value::Int { w: NumType::I64, neg: true, mag: 5 }).unwrap();
    *k.last_mut().unwrap() = NumType::U64.type_code();
    assert!(cke::decode_all(&k).is_err(), "-5 decoded as a u64");
    let min = cke::encode(&Value::Int { w: NumType::I8, neg: true, mag: 128 }).unwrap();
    assert!(cke::decode_all(&min).is_ok(), "i8::MIN is an i8");
}

/// Generator for `fuzz-regress/f111-segment-cycle.cryptand` (F-111): a real
/// segment whose root's last child points back at the root. Run once with
/// `cargo test --test hostile_test -- --ignored make_f111`.
#[test]
#[ignore]
fn make_f111_segment_cycle() {
    use cryptand::container::Profile;
    use cryptand::segment::Node;
    let tmp = std::env::temp_dir().join(format!("cryptand-f111-{}.cryptand", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut e = Engine::create(&tmp, Profile::Desktop).unwrap();
    for i in 0..20_000i64 {
        e.put(16, &Value::NitriteId(i), &[7u8; 24]).unwrap();
    }
    e.flush().unwrap();
    e.commit(cryptand::container::Durability::Sync).unwrap();
    let refs = e.all_refs().unwrap();
    drop(e);
    let mut b = std::fs::read(&tmp).unwrap();
    let ps = Superblock::parse(&b[..4096]).unwrap().page_size();
    let r = refs.iter().find(|r| r.pages > 2).expect("a multi-page segment");
    let at = ((r.start_page + r.root) as usize) * ps;
    let off = {
        let n = Node::parse(&b[at..at + ps], r.root).unwrap();
        assert!(!n.is_leaf && n.cell_count >= 2, "root is not internal");
        n.cell_suffix(n.cell_count - 1).unwrap().1
    };
    b[at + off..at + off + 8].copy_from_slice(&r.root.to_le_bytes());
    let page = &mut b[at..at + ps];
    let h = PageHeader::parse(page).unwrap();
    let end = PageHeader::checksum_range_end(page, &h);
    let crc = cryptand::hash::crc32c(&page[4..end]);
    page[..4].copy_from_slice(&crc.to_le_bytes());
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/files/fuzz-regress/f111-segment-cycle.cryptand");
    std::fs::write(out, &b).unwrap();
}

/// F-112 (M3 fuzz `open_file`): a BLOB pointer's length is checked against
/// the file before the buffer exists (4 GiB here aborted the fuzzer).
#[test]
fn a_blob_longer_than_the_file_is_refused_before_allocating() {
    let mut e = Engine::open_read_only(&corpus(), None).unwrap();
    let mut ptr = [0u8; 16];
    ptr[0..8].copy_from_slice(&2u64.to_le_bytes());
    ptr[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(e.read_blob(&ptr).is_err());
    ptr[0..8].copy_from_slice(&(u64::MAX / 2).to_le_bytes());
    assert!(e.read_blob(&ptr).is_err());
}

/// F-215: a BLOB whose head page claims `flags.ENCRYPTED` in a file opened
/// with no key is a typed refusal (it was an `unwrap` on the absent key ring).
#[test]
fn an_encrypted_blob_head_with_no_key_is_refused_not_a_panic() {
    let clean = std::fs::read(corpus()).unwrap();
    let ps = Superblock::parse(&clean[..4096]).unwrap().page_size();
    let tmp = std::env::temp_dir().join(format!("cryptand-f215-{}.cryptand", std::process::id()));
    // Any page the open itself does not read will do as the forged head.
    let (page, mut e) = (2..clean.len() / ps)
        .find_map(|page| {
            let mut b = clean.clone();
            b[page * ps + 5] |= 2; // flags.ENCRYPTED
            std::fs::write(&tmp, &b).unwrap();
            Engine::open_read_only(&tmp, None).ok().map(|e| (page, e))
        })
        .expect("a page the open does not read");
    let mut ptr = [0u8; 16];
    ptr[0..8].copy_from_slice(&(page as u64).to_le_bytes());
    ptr[8..12].copy_from_slice(&10u32.to_le_bytes());
    let r = e.read_blob(&ptr);
    let _ = std::fs::remove_file(&tmp);
    assert!(matches!(r, Err(cryptand::Error::CannotUnlock)), "{r:?}");
}

/// Generator for `fuzz-regress/f113-catalog-cycle.cryptand` (F-113): a real
/// catalog (a copy-on-write tree) whose root's last child points back at the
/// root. Run once with `cargo test --test hostile_test -- --ignored make_f113`.
#[test]
#[ignore]
fn make_f113_catalog_cycle() {
    use cryptand::container::{Durability, Profile};
    use cryptand::segment::Node;
    let tmp = std::env::temp_dir().join(format!("cryptand-f113-{}.cryptand", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut db = cryptand::database::Database::create(&tmp, Profile::Desktop).unwrap();
    for i in 0..400 {
        db.collection(&format!("{i:0200}")).unwrap();
    }
    db.commit(Durability::Sync).unwrap();
    db.close().unwrap();
    let mut b = std::fs::read(&tmp).unwrap();
    let sb = Superblock::parse(&b[..4096])
        .ok()
        .filter(|s| Superblock::parse(&b[4096..8192]).map_or(true, |t| s.commit_id >= t.commit_id))
        .unwrap_or_else(|| Superblock::parse(&b[4096..8192]).unwrap());
    let ps = sb.page_size();
    let root = sb.catalog_root;
    let at = root as usize * ps;
    let off = {
        let n = Node::parse(&b[at..at + ps], root).unwrap();
        assert!(!n.is_leaf && n.cell_count >= 2, "catalog root is not internal");
        n.cell_suffix(n.cell_count - 1).unwrap().1
    };
    b[at + off..at + off + 8].copy_from_slice(&root.to_le_bytes());
    let page = &mut b[at..at + ps];
    let h = PageHeader::parse(page).unwrap();
    let end = PageHeader::checksum_range_end(page, &h);
    let crc = cryptand::hash::crc32c(&page[4..end]);
    page[..4].copy_from_slice(&crc.to_le_bytes());
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/files/fuzz-regress/f113-catalog-cycle.cryptand");
    std::fs::write(out, &b).unwrap();
}

/// Generator for the files whose 1.x originals no longer reach their bug under
/// 2.0 (F-284): f107, f114, f148, f149. Needs f113's file. Run with
/// `cargo test --test hostile_test -- --ignored make_f107`.
#[test]
#[ignore]
fn make_f107_f114_f148_f149() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/files/fuzz-regress");
    let edit = |name: &str, f: &dyn Fn(&mut Engine)| {
        let out = dir.join(name);
        std::fs::copy(corpus(), &out).unwrap();
        let mut e = Engine::open(&out, None).unwrap();
        f(&mut e);
        e.commit(cryptand::container::Durability::Sync).unwrap();
    };
    // F-107: a manifest entry naming a 64 GB extent.
    edit("f107-extent-past-eof.cryptand", &|e| {
        let r = e.all_refs().unwrap().remove(0);
        let huge = cryptand::manifest::SegmentRef { pages: 1 << 24, ..r.clone() };
        e.manifest.remove(&mut e.pager, &r).unwrap();
        e.manifest.add(&mut e.pager, &huge).unwrap();
    });
    // The bytes of `page` changed by `f`, its checksum repaired.
    let patch = |b: &mut [u8], page: u64, ps: usize, f: &dyn Fn(&mut [u8])| {
        let page = &mut b[page as usize * ps..][..ps];
        f(page);
        let end = PageHeader::checksum_range_end(page, &PageHeader::parse(page).unwrap());
        let crc = cryptand::hash::crc32c(&page[4..end]);
        page[..4].copy_from_slice(&crc.to_le_bytes());
    };
    let newest = |b: &[u8]| {
        let a = Superblock::parse(&b[..4096]).unwrap();
        let ps = a.page_size();
        Superblock::parse(&b[ps..ps + 4096]).ok().filter(|t| t.commit_id > a.commit_id).unwrap_or(a)
    };
    // F-148: no `$tree_index` in the catalog.
    let mut b = std::fs::read(corpus()).unwrap();
    let ps = newest(&b).page_size();
    let at = b.windows(11).position(|w| w == b"$tree_index").unwrap() + 10;
    patch(&mut b, (at / ps) as u64, ps, &|p| p[at % ps] = b'y');
    std::fs::write(dir.join("f148-readonly-tree-index.cryptand"), &b).unwrap();
    // F-114: a free extent of 2^32 - 1 pages.
    edit("f114-free-extent.cryptand", &|e| {
        e.put(16, &Value::NitriteId(1), &[7u8; 24]).unwrap();
    });
    let mut b = std::fs::read(dir.join("f114-free-extent.cryptand")).unwrap();
    let sb = newest(&b);
    assert!(sb.freelist_root != 0, "no free extent to forge");
    patch(&mut b, sb.freelist_root, sb.page_size(), &|p| {
        let at = p.windows(6).position(|w| w == b"pages\x0a").unwrap() + 6;
        p[at..at + 4].fill(0xff);
    });
    std::fs::write(dir.join("f114-free-extent.cryptand"), &b).unwrap();
    // F-149: an internal catalog root with no cells.
    let mut b = std::fs::read(dir.join("f113-catalog-cycle.cryptand")).unwrap();
    let sb = newest(&b);
    patch(&mut b, sb.catalog_root, sb.page_size(), &|p| p[40..42].fill(0));
    std::fs::write(dir.join("f149-cow-empty-internal.cryptand"), &b).unwrap();
}

/// F-138: a record length near 2^64 must not wrap `n + len` past the bounds check.
#[test]
fn value_log_record_length_near_two_to_the_64_is_corrupt() {
    let mut b = vec![0xFFu8; 9];
    b.push(0x01);
    b.extend_from_slice(&[0u8; 16]);
    for encrypted in [false, true] {
        assert!(matches!(cryptand::vlog::decode_record(0, &b, encrypted), Err(cryptand::Error::Corrupt(_))));
    }
}

/// 04 §6.3: a record whose CRC is good but whose fields are not is corrupt,
/// never a panic or a shortened value.
#[test]
fn value_log_record_with_a_good_crc_and_bad_fields_is_corrupt() {
    // tree_id, seq, then `tail` = rflags | key_len | key | value_len | value.
    let rec = |tail: &[u8]| {
        let mut body = [&7u32.to_le_bytes()[..], &9u64.to_le_bytes()[..], tail].concat();
        let crc = cryptand::hash::crc32c_seeded(5, &body);
        body.extend_from_slice(&crc.to_le_bytes());
        [&[body.len() as u8][..], &body].concat()
    };
    let good = cryptand::vlog::decode_record(5, &rec(b"\0\x01k\x02vv"), false).unwrap();
    assert_eq!((good.tree_id, good.seq, &good.key[..], &good.value[..]), (7, 9, &b"k"[..], &b"vv"[..]));
    let huge = [&[0u8][..], &[0xFF; 9], &[1]].concat();
    for (what, tail) in [
        ("no rflags", &b""[..]),
        ("reserved rflags", b"\x02\x01k\x02vv"),
        ("no key_len", b"\0"),
        ("key_len past the end", b"\0\x09k\x02vv"),
        ("key_len near 2^64", &huge),
        ("no value_len", b"\0\x01k"),
        ("value_len past the end", b"\0\x01k\x03vv"),
    ] {
        let r = cryptand::vlog::decode_record(5, &rec(tail), false);
        assert!(matches!(r, Err(cryptand::Error::Corrupt(_))), "{what}: {r:?}");
    }
}

/// F-297: nanos past 999,999,999 are refused in keys and values, both ways,
/// not carried into seconds (which overflowed near i64::MAX).
#[test]
fn f297_out_of_range_nanos_are_refused() {
    for bad in [Value::TimestampNs(i64::MAX, u32::MAX), Value::Duration(1, 1_000_000_000)] {
        assert!(cke::encode(&bad).is_err() && cryptand::cve::check_writable(&bad).is_err(), "{bad:?}");
        assert_eq!(cryptand::compare::compare_values(&bad, &bad).unwrap(), std::cmp::Ordering::Equal);
    }
    // The earliest millisecond floors without overflow, in key and order.
    let first = Value::Timestamp(i64::MIN);
    assert!(cke::encode(&first).unwrap() < cke::encode(&Value::Timestamp(0)).unwrap());
    assert_eq!(cryptand::compare::compare_values(&first, &Value::Timestamp(0)).unwrap(), std::cmp::Ordering::Less);
    let bad = 1_000_000_000u32;
    for (sub, tag) in [(1u8, 0x15u8), (5, 0x19)] {
        let key = [&[0x40, sub][..], &[0x80; 8], &bad.to_be_bytes()].concat();
        assert!(cke::decode_all(&key).is_err());
        let val = [&[tag][..], &[0; 8], &bad.to_le_bytes()].concat();
        assert!(cryptand::cve::decode(&val, &|_| None).is_err());
    }
}

/// F-298: a field offset or vector size near 2^64 must not wrap past its check.
#[test]
fn f298_offsets_near_two_to_the_64_are_corrupt() {
    // One inline field "a": its offset is 2^64 - 2, which wraps back into the names.
    let doc = [&[0x22, 16, 1, 1, 1, 0xFE][..], &[0xFF; 8], &[1, 1, b'a', 0]].concat();
    // dim = 2^62: dim * 4 wraps to 0.
    let vector = [&[0x23, 0][..], &[0x80; 8], &[0x40, 0, 0, 0, 0]].concat();
    for b in [doc, vector] {
        let r = cryptand::cve::decode(&b, &|_| None);
        assert!(matches!(r, Err(cryptand::Error::Corrupt(_))), "{r:?}");
    }
}

/// F-166: the probe reads its one block from the segment's pages instead of a
/// decoded copy, and must answer exactly as the decoded filter does, on a
/// filter that spans pages (so a block can straddle two).
#[test]
fn f166_block_probe_matches_the_decoded_filter() {
    let seg = Segment::open(segment_with_filter(20_000), PAGE).unwrap();
    let f = seg.filter().unwrap().unwrap();
    assert!(20 + f.blocks.len() > PAGE - 40, "the filter fits one page; the straddle path is untested");
    for i in 0..40_000i64 {
        let c = cke::encode(&Value::NitriteId(i)).unwrap();
        let h = cryptand::hash::cfh64(&cryptand::filter::user_key_prefix(T, &c));
        assert_eq!(seg.may_contain_hash(h), f.may_contain_hash(h), "probe {i}");
    }
}
