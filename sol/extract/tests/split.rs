//! Split invariance: any split of the same bytes into feeds, through account bytes with a
//! speculative copy committed per feed, gives the identical result.

mod common;
use common::*;
use pqtlsn_sol_extract::*;

fn samples() -> Vec<(Query, Vec<u8>)> {
    let p = price_q();
    let s = json_q(&[Seg::Key(b"k")], TYPE_STRING);
    let price = r#"{"data":{"price":-12.5e+3,"o":[true,false,null,"\u00e9\ud83d\ude00"]}}"#;
    let chunked = |body: &str, sizes: &[usize]| {
        [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec(),
            chunk_encode(body.as_bytes(), sizes),
        ]
        .concat()
    };
    let mut v = vec![
        (p, json_resp(price)),
        (p, chunked(price, &[1, 2, 3, 5, 8, 13])),
        (p, chunked(price, &[100])),
        (s, json_resp(r#"{"k":"a\"b\\c\u0041é😀\ud83d\ude00"}"#)),
        (s, json_resp(r#"{"k":"\ud83d"}"#)),
        (s, cl_resp("Content-Type: application/json\r\n", b"{\"k\":\"\xe2\x82\"}")),
        (json_q(&[], TYPE_NUMBER), json_resp("12345")),
        (json_q(&[], TYPE_NUMBER), json_resp("12345 ")),
        (json_q(&[], TYPE_NUMBER), json_resp("0123")),
        (p, json_resp(r#"{"data":{"pr\u0069ce":1}}"#)),
        (p, json_resp(r#"{"data":{"price":1,"price":2}}"#)),
        (p, json_resp(r#"{"data":{"price":1}} x"#)),
        (p, json_resp(r#"{"data":{"price":1},}"#)),
        (p, json_resp(&format!("[{}]", "[".repeat(40)))),
        (p, b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n".to_vec()),
        (p, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec()),
        (p, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}".to_vec()),
        (p, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX: a\r\n b\r\nContent-Length: 2\r\n\r\n{}".to_vec()),
        (p, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2;x\r\n{}\r\n0\r\n\r\n".to_vec()),
        (p, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nT: v\r\n\r\n".to_vec()),
        (p, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 2\r\n\r\n{}".to_vec()),
        (Query::byte_range(b"application/json", 2, 5, 100, false).unwrap(), json_resp(price)),
    ];
    let full = json_resp(price);
    v.push((p, full[..full.len() - 3].to_vec()));
    v.push((p, [full.clone(), b"\r\n".to_vec()].concat()));
    v
}

fn check(q: &Query, resp: &[u8], rng: &mut Rng) {
    let whole = run(q, resp);
    let show = || String::from_utf8_lossy(resp).into_owned();
    for cut in 0..=resp.len() {
        assert_eq!(run_cuts(q, resp, &[cut]), whole, "cut at {cut}: {}", show());
    }
    let ones: Vec<usize> = (1..resp.len()).collect();
    assert_eq!(run_cuts(q, resp, &ones), whole, "1-byte feeds: {}", show());
    for _ in 0..50 {
        let mut cuts: Vec<usize> = (0..rng.range(1, 12)).map(|_| rng.below(resp.len() + 1)).collect();
        cuts.sort_unstable();
        assert_eq!(run_cuts(q, resp, &cuts), whole, "cuts {cuts:?}: {}", show());
    }
}

#[test]
fn every_split_gives_the_same_result() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut accepted = 0;
    for (q, resp) in samples() {
        if run(&q, &resp).is_ok() {
            accepted += 1;
        }
        check(&q, &resp, &mut rng);
    }
    assert!(accepted >= 5, "the samples include valid responses");
}

#[test]
fn random_responses_split_invariant() {
    let mut rng = Rng(0xfeed_beef_1234_5678);
    let mut outcomes = [0usize; 2];
    for _ in 0..400 {
        let case = gen_case(&mut rng);
        outcomes[usize::from(run(&case.q, &case.resp).is_ok())] += 1;
        check(&case.q, &case.resp, &mut rng);
    }
    assert!(outcomes[0] > 20 && outcomes[1] > 20, "{outcomes:?}");
}
