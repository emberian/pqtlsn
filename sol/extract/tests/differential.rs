//! Differential test: random responses with mutations, the streaming extractor against a simple
//! buffered reference (`common::reference`: straightforward head parsing, de-chunking,
//! `serde_json` for JSON validity and the pointer value, a hand-written walk for the depth,
//! escaped-key and duplicate-key rules), and against `pqtlsn_tls::http::completeness` where its
//! semantics overlap. The reference reads the whole body, so the extractor is held to it with every
//! query asking for that (`WHOLE`); a query that takes its value at its first occurrence (the
//! default) must accept every response the whole reading accepts, with the same output, and read
//! the same under any split.

mod common;
use common::*;
use pqtlsn_sol_extract::*;
use pqtlsn_tls::http::{completeness, Completeness};
use std::collections::BTreeMap;

const CASES: usize = 40_000;

#[test]
fn extractor_agrees_with_reference_and_completeness() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut accepted = 0usize;
    let mut accepted_json = 0usize;
    let mut accepted_each = 0usize;
    let mut by_error: BTreeMap<String, usize> = BTreeMap::new();
    // Responses `completeness` calls Complete that the extractor refuses, by the extractor's
    // reason: where completeness is laxer.
    let mut lax: BTreeMap<String, usize> = BTreeMap::new();
    // Responses the extractor accepts that `completeness` does not call Complete.
    let mut stricter: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for i in 0..CASES {
        let case = gen_case(&mut rng);
        let (first_q, resp) = (&case.q, &case.resp);
        let whole_q = first_q.read_whole();
        let q = &whole_q;
        let show = || format!("case {i}, tags {:?}, query {q:?}\ninput {:?}", case.tags, String::from_utf8_lossy(resp));
        let mine = run(q, resp);
        let first = run(first_q, resp);
        if mine.is_ok() {
            assert_eq!(first, mine, "the first match differs from the whole reading's\n{}", show());
        }
        let refr = reference(q, resp);
        match (&mine, &refr) {
            (Ok(o), Ok(r)) => {
                assert_eq!((o.kind, o.value(), o.date_unix, o.body_len), (r.kind, r.value.as_slice(), r.date, r.body_len), "{}", show());
                accepted += 1;
                if q.extract_kind == EXTRACT_JSON {
                    accepted_json += 1;
                }
                if q.extract_kind == EXTRACT_EACH {
                    accepted_each += 1;
                }
            }
            (Err(e), Err(_)) => *by_error.entry(format!("{e:?}")).or_default() += 1,
            _ => panic!("extractor {mine:?} but reference {refr:?}\n{}", show()),
        }
        // sol-pqtlsn refuses HEAD requests (no query can be answered from a bodiless response), so
        // every response the extractor reads answers a method that frames as GET does.
        let c = completeness(resp, "GET");
        match (&mine, &c) {
            (Ok(_), Ok(Completeness::Complete)) => {}
            (Ok(_), other) => {
                let e = stricter.entry(format!("{other:?}")).or_insert((0, show()));
                e.0 += 1;
            }
            (Err(e), Ok(Completeness::Complete)) => *lax.entry(format!("{e:?}")).or_default() += 1,
            (Err(_), _) => {}
        }
        if i % 25 == 0 {
            let mut cuts: Vec<usize> = (0..rng.range(1, 20)).map(|_| rng.below(resp.len() + 1)).collect();
            cuts.sort_unstable();
            assert_eq!(run_cuts(q, resp, &cuts), mine, "split {cuts:?}\n{}", show());
            assert_eq!(run_cuts(first_q, resp, &cuts), first, "first match, split {cuts:?}\n{}", show());
        }
    }
    eprintln!("accepted {accepted} of {CASES} ({accepted_json} JSON, {accepted_each} lists); refusals {by_error:?}");
    eprintln!("completeness Complete but extractor refuses: {lax:?}");
    for (k, (n, ex)) in &stricter {
        eprintln!("extractor accepts, completeness says {k}: {n} cases, e.g. {ex}");
    }
    // The only accepted response `completeness` does not call Complete is a Content-Length with
    // trailing whitespace, which RFC 9110 allows and completeness's `trim_start` does not.
    for (k, (_, ex)) in &stricter {
        assert!(k.contains("non-numeric Content-Length") && ex.contains("cl-trailing-ows"), "unexpected completeness disagreement {k}: {ex}");
    }
    assert!(accepted > CASES / 5 && accepted_json > CASES / 10 && accepted_each > CASES / 100, "generator coverage: {accepted} accepted");
    for must in [
        "DuplicateKeyOnPath",
        "EscapedKeyOnPath",
        "TargetTypeMismatch",
        "Truncated",
        "JsonSyntax",
        "BadStatus",
        "ContentLengthAndTransferEncoding",
        "TrailingBytes",
        "TargetTooLong",
        "JsonDepth",
        "ListTooShort",
    ] {
        assert!(by_error.contains_key(must), "generator never produced {must}: {by_error:?}");
    }
}
