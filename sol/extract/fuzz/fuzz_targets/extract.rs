//! Arbitrary responses and splits: no panic, any split gives the same result as one feed, and
//! every accepted response is one `pqtlsn_tls::http::completeness` calls Complete (except a
//! Content-Length with trailing whitespace, which completeness refuses and RFC 9110 allows).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqtlsn_sol_extract::*;
use pqtlsn_tls::http::{completeness, Completeness};

fn query(sel: u8) -> Query {
    let ct = b"application/json";
    match sel % 8 {
        0 => Query::json(ct, &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 16, false),
        1 => Query::json(ct, &[Seg::Key(b"k")], TYPE_STRING, 1 << 16, sel & 0x80 != 0),
        2 => Query::json(ct, &[Seg::Key(b"a"), Seg::Index(1)], TYPE_BOOL, 1 << 16, false),
        3 => Query::json(ct, &[], TYPE_NUMBER, 1 << 16, false),
        4 => Query::json(ct, &[Seg::Index(0), Seg::Key(b"")], TYPE_NULL, 64, false),
        // A list query as the OSV batch reading asks it, and one whose elements are the targets.
        6 => Query::each(ct, &[Seg::Key(b"results"), Seg::Each, Seg::Key(b"vulns"), Seg::Index(0), Seg::Key(b"id")], u32::from(sel >> 6), 3, TYPE_STRING, 1 << 16, false),
        7 => Query::each(ct, &[Seg::Each], u32::from(sel >> 5), 4, TYPE_NUMBER, 1 << 16, false),
        _ => Query::byte_range(ct, u32::from(sel >> 4), 4, 1 << 16, false),
    }
    .expect("fixed queries are valid")
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let Some((&cut_seed, resp)) = rest.split_first() else { return };
    let q = query(sel);
    let mut whole = Extractor::new();
    let a = whole.feed(&q, resp).and_then(|()| whole.finish(&q));
    let mut split = Extractor::new();
    let mut at = 0usize;
    let mut step = usize::from(cut_seed % 17) + 1;
    let mut b = Ok(());
    while at < resp.len() && b.is_ok() {
        let end = (at + step).min(resp.len());
        let mut copy = split;
        b = copy.feed(&q, &resp[at..end]);
        split = copy;
        at = end;
        step = step * 7 % 23 + 1;
    }
    let b = b.and_then(|()| split.finish(&q));
    assert_eq!(a, b);
    if a.is_ok() {
        // The one known disagreement: a Content-Length value with trailing whitespace.
        let head_end = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(resp.len());
        let cl_ows = resp[..head_end].split(|&c| c == b'\n').any(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            line.len() > 15 && line[..15].eq_ignore_ascii_case(b"content-length:") && matches!(line.last(), Some(b' ' | b'\t'))
        });
        assert!(cl_ows || matches!(completeness(resp, "GET"), Ok(Completeness::Complete)));
    }
});
