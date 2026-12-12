//! The message splitter on arbitrary bytes: no panic; any split of the stream gives the same ends
//! and the same refusal as one feed; and on the first message, against the extractor (a fixed
//! query, chosen by the first byte): wherever the extractor reaches the end of the message the
//! splitter ends it at the same byte, wherever the extractor's framing refuses a byte the splitter
//! refuses it with the same code, and the splitter never refuses a byte the extractor did not
//! refuse first. A message the splitter ends is one `pqtlsn_tls::http` calls whole (but for a
//! Content-Length with trailing whitespace, which it refuses and RFC 9110 allows).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqtlsn_sol_extract::*;
use pqtlsn_tls::http::{completeness, Completeness};

fn query(sel: u8) -> Query {
    let ct = b"application/json";
    match sel % 4 {
        0 => Query::json(ct, &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 16, false),
        1 => Query::json(ct, &[Seg::Key(b"k")], TYPE_STRING, 64, sel & 0x80 != 0),
        2 => Query::each(ct, &[Seg::Each], 0, 4, TYPE_NUMBER, 1 << 16, false),
        _ => Query::byte_range(ct, u32::from(sel >> 4), 4, 1 << 16, false),
    }
    .expect("fixed queries are valid")
}

fn framing(e: Error) -> bool {
    use Error::*;
    matches!(
        e,
        BadStatusLine
            | BadVersion
            | BadReason
            | BareLf
            | BareCr
            | ObsFold
            | BadHeaderName
            | BadHeaderValue
            | LineTooLong
            | TooManyHeaders
            | BadContentLength
            | DuplicateContentLength
            | BadTransferEncoding
            | DuplicateTransferEncoding
            | ContentLengthAndTransferEncoding
            | CloseDelimited
            | BadChunkSize
            | ChunkExtension
            | BadChunkTerminator
            | InterimFraming
            | Trailers
    )
}

/// Every message end of `stream` fed in pieces of the sizes `steps` cycles through, and the
/// refusal, if any.
fn ends(stream: &[u8], steps: &[usize]) -> (Vec<usize>, Option<Error>) {
    let mut s = Splitter::new();
    let (mut out, mut at, mut i) = (Vec::new(), 0usize, 0usize);
    while at < stream.len() {
        let end = (at + steps[i % steps.len()]).min(stream.len());
        i += 1;
        let mut from = at;
        while from < end {
            match s.feed(&stream[from..end]) {
                Ok(Some(n)) => {
                    from += n;
                    out.push(from);
                }
                Ok(None) => from = end,
                Err(e) => return (out, Some(e)),
            }
        }
        at = end;
    }
    (out, None)
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let Some((&cut_seed, stream)) = rest.split_first() else { return };
    // Any split: the same ends, the same refusal.
    let one = ends(stream, &[stream.len().max(1)]);
    let step = usize::from(cut_seed % 31) + 1;
    assert_eq!(ends(stream, &[step, step * 7 % 13 + 1, 1]), one);
    assert_eq!(ends(stream, &[1]), one);

    // The first message against the extractor, byte by byte.
    let q = query(sel);
    let mut x = Extractor::new();
    let (mut done, mut xerr) = (None, None);
    for (i, b) in stream.iter().enumerate() {
        if let Err(e) = x.feed(&q, std::slice::from_ref(b)) {
            xerr = Some((i, e));
            break;
        }
        if done.is_none() && x.done() {
            done = Some(i + 1);
        }
    }
    let mut s = Splitter::new();
    let (mut end, mut serr) = (None, None);
    for (i, b) in stream.iter().enumerate() {
        match s.feed(std::slice::from_ref(b)) {
            Ok(Some(_)) => {
                end = Some(i + 1);
                break;
            }
            Ok(None) => {}
            Err(e) => {
                serr = Some((i, e));
                break;
            }
        }
    }
    assert_eq!(end, one.0.first().copied());
    if let Some((j, _)) = serr {
        let (i, _) = xerr.expect("the splitter refused a byte the extractor took");
        assert!(i <= j, "the splitter refused before the extractor");
    }
    match (done, xerr) {
        (Some(k), _) => assert_eq!(end, Some(k), "the extractor's message ended there"),
        (None, Some((i, e))) if framing(e) => assert_eq!(serr, Some((i, e)), "the extractor's framing refused there"),
        _ => {}
    }
    if let Some(n) = end {
        let head_end = stream.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(stream.len());
        let cl_ows = stream[..head_end].split(|&c| c == b'\n').any(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            line.len() > 15 && line[..15].eq_ignore_ascii_case(b"content-length:") && matches!(line.last(), Some(b' ' | b'\t'))
        });
        assert!(cl_ows || matches!(completeness(&stream[..n], "GET"), Ok(Completeness::Complete)));
    }
});
