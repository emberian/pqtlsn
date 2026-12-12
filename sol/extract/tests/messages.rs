//! The splitter over a stream of responses: each ends where its framing says, whatever its status,
//! at any split of the stream; a 1xx, a status outside 100 to 599 and a framing fault end the
//! splitting; a 204 or 304 ends with its head; after the caller's last message every byte is
//! refused.

mod common;
use common::*;
use pqtlsn_sol_extract::*;

/// `HTTP/1.1 {status}`, a JSON body of `body` with a Content-Length.
fn with_status(status: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn chunked(body: &str, sizes: &[usize]) -> Vec<u8> {
    [b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(), chunk_encode(body.as_bytes(), sizes)]
        .concat()
}

/// The ends the splitter finds in `stream` fed in pieces cut at `cuts`, and how it stands after.
fn ends(stream: &[u8], cuts: &[usize]) -> (Vec<usize>, Splitter, Option<Error>) {
    let mut s = Splitter::new();
    let mut out = Vec::new();
    let mut at = 0;
    let mut bounds: Vec<usize> = cuts.iter().copied().filter(|&c| c < stream.len()).collect();
    bounds.push(stream.len());
    for b in bounds {
        while at < b {
            match s.feed(&stream[at..b]) {
                Ok(Some(n)) => {
                    at += n;
                    out.push(at);
                }
                Ok(None) => at = b,
                Err(e) => return (out, s, Some(e)),
            }
        }
    }
    (out, s, None)
}

/// A batch's responses one after another, a 429 and a 404 among them, Content-Length and chunked,
/// a 204 and a 304 with no body: each ends at its own last byte, at every split, and the extractor
/// fed only one response's bytes reads it as it reads it alone.
#[test]
fn a_stream_of_responses_splits_at_each_end() {
    let parts = [
        with_status("200 OK", r#"{"data":{"price":1}}"#),
        with_status("429 Too Many Requests", r#"{"error":"slow down"}"#),
        chunked(r#"{"data":{"price":2}}"#, &[3, 5]),
        b"HTTP/1.1 204 No Content\r\nX-A: b\r\n\r\n".to_vec(),
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\n\r\n".to_vec(),
        with_status("404 Not Found", ""),
        with_status("200 OK", r#"{"data":{"price":3}}"#),
    ];
    let stream = parts.concat();
    let want: Vec<usize> = parts
        .iter()
        .scan(0, |at, p| {
            *at += p.len();
            Some(*at)
        })
        .collect();
    let (got, s, err) = ends(&stream, &[]);
    assert_eq!((got.as_slice(), err, s.messages, s.at_boundary()), (want.as_slice(), None, 7, true));
    for cut in 0..stream.len() {
        assert_eq!(ends(&stream, &[cut]).0, want, "cut at {cut}");
    }
    let mut rng = Rng(0x5711_7000);
    for _ in 0..200 {
        let mut cuts: Vec<usize> = (0..rng.below(12)).map(|_| rng.below(stream.len())).collect();
        cuts.sort_unstable();
        assert_eq!(ends(&stream, &cuts).0, want, "cuts {cuts:?}");
    }
    // The independent reader agrees there are seven whole messages (a GET's each).
    let c = pqtlsn_tls::http::completeness_each(&stream, &["GET"; 7]).unwrap();
    assert!(c.iter().all(|c| *c == pqtlsn_tls::http::Completeness::Complete) && c.len() == 7);
    // Each response's own extractor: matched, refused for its status, matched.
    let q = price_q();
    let mut from = 0;
    let verdicts: Vec<Result<Vec<u8>, Error>> = want
        .iter()
        .map(|&to| {
            let r = run(&q, &stream[from..to]).map(|o| o.value().to_vec());
            from = to;
            r
        })
        .collect();
    assert_eq!(verdicts[0], Ok(b"1".to_vec()));
    assert_eq!(verdicts[1], Err(Error::BadStatus));
    assert_eq!(verdicts[2], Ok(b"2".to_vec()));
    assert_eq!(
        (verdicts[3].clone(), verdicts[4].clone(), verdicts[5].clone()),
        (Err(Error::BadStatus), Err(Error::BadStatus), Err(Error::BadStatus))
    );
    assert_eq!(verdicts[6], Ok(b"3".to_vec()));
}

/// A 1xx would shift every later response onto the wrong request: refused at its last status
/// digit, with every status outside 100 to 599; 200 to 599 are taken (the control).
#[test]
fn an_interim_response_or_a_status_out_of_range_ends_the_splitting() {
    let ok = with_status("200 OK", "{}");
    for status in ["100 Continue", "103 Early Hints", "199 X", "099 X", "600 X", "999 X"] {
        let stream = [format!("HTTP/1.1 {status}\r\n\r\n").into_bytes(), ok.clone()].concat();
        let (got, s, err) = ends(&stream, &[]);
        assert_eq!((got, err, s.error()), (vec![], Some(Error::BadStatus), Some(Error::BadStatus)), "{status}");
        assert_eq!(Splitter::new().feed(&stream[..11]), Ok(None), "{status}: the status's first digits");
        assert_eq!(Splitter::new().feed(&stream[..12]), Err(Error::BadStatus), "{status}: its last");
    }
    for status in ["200 OK", "201 Created", "301 Moved", "404 Not Found", "429 Too Many", "500 Oops", "599 X"] {
        assert_eq!(ends(&with_status(status, "{}"), &[]).0.len(), 1, "{status}");
    }
}

/// Framing the splitter cannot read ends the splitting there: the responses before it stand, the
/// one it refuses and every later one have no end. A message cut short leaves the splitter
/// mid-message; a stream that ends between two messages leaves it at a boundary.
#[test]
fn a_framing_fault_or_a_cut_ends_the_splitting_where_it_is() {
    let a = with_status("200 OK", r#"{"data":{"price":1}}"#);
    let close = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}".to_vec();
    let both = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}".to_vec();
    let bare = b"HTTP/1.1 200 OK\nContent-Length: 2\r\n\r\n{}".to_vec();
    for (bad, e) in [(close, Error::CloseDelimited), (both, Error::ContentLengthAndTransferEncoding), (bare, Error::BareLf)] {
        let stream = [a.clone(), bad, a.clone()].concat();
        let (got, s, err) = ends(&stream, &[]);
        assert_eq!((got, err, s.messages), (vec![a.len()], Some(e), 1));
        assert!(!s.at_boundary());
    }
    let two = [a.clone(), a.clone()].concat();
    let (got, s, _) = ends(&two[..two.len() - 1], &[]);
    assert_eq!((got.len(), s.at_boundary(), s.error()), (1, false, None), "cut inside the second");
    let (got, s, _) = ends(&two, &[]);
    assert_eq!((got.len(), s.at_boundary()), (2, true), "ended between messages");
    assert!(Splitter::new().at_boundary(), "nothing yet: a boundary");
}

/// After the caller's last message ([`Splitter::stop`]) any byte is refused, and none is the
/// control.
#[test]
fn after_the_last_message_every_byte_is_trailing() {
    let a = with_status("200 OK", "{}");
    let mut s = Splitter::new();
    assert_eq!(s.feed(&a), Ok(Some(a.len())));
    s.stop();
    assert!(s.stopped() && !s.at_boundary());
    assert_eq!(s.feed(&[]), Ok(None));
    assert_eq!(s.feed(b"x"), Err(Error::TrailingBytes));
    assert_eq!((s.error(), s.stopped(), s.messages), (Some(Error::TrailingBytes), false, 1));
    assert_eq!(s.feed(b"HTTP/1.1 200 OK\r\n"), Err(Error::TrailingBytes), "sticky");
}

/// Random responses (the differential tests' generator), each the splitter frames alone, put one
/// after another: the splitter ends each at its own end, at random splits of the stream.
#[test]
fn random_responses_one_after_another_split_at_their_ends() {
    let mut rng = Rng(0xba7c_4000_0001);
    let mut streams = 0;
    for _ in 0..400 {
        let mut parts = Vec::new();
        while parts.len() < rng.range(2, 6) {
            let c = gen_case(&mut rng);
            if let Ok(Some(n)) = Splitter::new().feed(&c.resp) {
                if n == c.resp.len() {
                    parts.push(c.resp);
                }
            }
        }
        let stream = parts.concat();
        let want: Vec<usize> = parts
            .iter()
            .scan(0, |at, p| {
                *at += p.len();
                Some(*at)
            })
            .collect();
        let mut cuts: Vec<usize> = (0..rng.below(20)).map(|_| rng.below(stream.len())).collect();
        cuts.sort_unstable();
        let (got, s, err) = ends(&stream, &cuts);
        assert_eq!((got, err, s.at_boundary()), (want, None, true));
        streams += 1;
    }
    assert_eq!(streams, 400);
}

#[test]
fn state_layout() {
    assert_eq!(std::mem::size_of::<Splitter>(), Splitter::SIZE);
    assert_eq!(Splitter::SIZE, 40);
    assert_eq!(Splitter::default(), Splitter::new());
}
