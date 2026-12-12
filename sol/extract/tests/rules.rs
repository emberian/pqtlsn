//! One test per refusal rule, each with a positive control that passes.

mod common;
use common::*;
use pqtlsn_sol_extract::*;

const BODY: &str = r#"{"data":{"price":"x","other":1}}"#;
const PRICE: &str = r#"{"data":{"price":42.50,"other":[1,2]}}"#;

fn ct() -> &'static str {
    "Content-Type: application/json\r\n"
}

fn with_head(head: &str, body: &str) -> Vec<u8> {
    let mut r = head.as_bytes().to_vec();
    r.extend_from_slice(body.as_bytes());
    r
}

#[test]
fn control_extracts_number_and_lengths() {
    let o = ok(&price_q(), &json_resp(PRICE));
    assert_eq!((o.kind, o.value(), o.body_len, o.date_unix), (TYPE_NUMBER, &b"42.50"[..], PRICE.len() as u64, 0));
    let s = json_q(&[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_STRING);
    assert_eq!(ok(&s, &json_resp(BODY)).value(), b"x");
}

// ------------------------------------------------------------------ status line

#[test]
fn status_must_be_200() {
    ok(&price_q(), &json_resp(PRICE));
    for code in ["404 Not Found", "201 Created", "101 Switching Protocols", "204 No Content", "999 X", "099 X"] {
        let r = with_head(&format!("HTTP/1.1 {code}\r\n{}Content-Length: {}\r\n\r\n", ct(), PRICE.len()), PRICE);
        refused(&price_q(), &r, Error::BadStatus);
    }
}

/// An interim response (a 1xx but `101`) before the 200 is skipped and the 200 is the answer, as
/// RFC 9110 section 15.2 says a client reads it: one or several, with headers or none. Its head is
/// held to the head rules and frames nothing (a `Content-Length` or `Transfer-Encoding` in it is
/// `InterimFraming`), and none of its headers is the response's (a `Content-Type` or a `Date` in
/// it is not read). `101 Switching Protocols` is refused; a stream that ends after an interim
/// response is cut short.
#[test]
fn an_interim_response_before_200_is_skipped() {
    let tail = String::from_utf8(json_resp(PRICE)).unwrap();
    let want = ok(&price_q(), tail.as_bytes()).value().to_vec();
    for interim in [
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
        "HTTP/1.1 199 X\r\nContent-Type: text/html\r\nDate: not a date\r\n\r\n",
    ] {
        assert_eq!(ok(&price_q(), format!("{interim}{tail}").as_bytes()).value(), want, "{interim:?}");
    }
    refused(&price_q(), format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n{tail}").as_bytes(), Error::BadStatus);
    refused(&price_q(), format!("HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\n{tail}").as_bytes(), Error::InterimFraming);
    refused(&price_q(), format!("HTTP/1.1 103 Early Hints\r\ntransfer-encoding: chunked\r\n\r\n{tail}").as_bytes(), Error::InterimFraming);
    refused(&price_q(), format!("HTTP/1.1 103 Early Hints\r\nLink: </a>\nX: y\r\n\r\n{tail}").as_bytes(), Error::BareLf);
    refused(&price_q(), format!("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n b\r\n\r\n{tail}").as_bytes(), Error::ObsFold);
    refused(&price_q(), b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", Error::Truncated);
    // The final response's own headers are read after it, a duplicate of an interim one included.
    let ct_twice = format!("HTTP/1.1 103 Early Hints\r\n{}\r\n{tail}", ct());
    assert_eq!(ok(&price_q(), ct_twice.as_bytes()).value(), want);
}

#[test]
fn version_must_be_http11() {
    ok(&price_q(), &json_resp(PRICE));
    let r = String::from_utf8(json_resp(PRICE)).unwrap();
    refused(&price_q(), r.replacen("HTTP/1.1", "HTTP/1.0", 1).as_bytes(), Error::BadVersion);
    refused(&price_q(), r.replacen("HTTP/1.1", "HTTP/2.0", 1).as_bytes(), Error::BadVersion);
    refused(&price_q(), r.replacen("HTTP/1.1", "http/1.1", 1).as_bytes(), Error::BadStatusLine);
    refused(&price_q(), format!("\r\n{r}").as_bytes(), Error::BadStatusLine);
}

#[test]
fn status_line_shape() {
    let mk = |sl: &str| with_head(&format!("{sl}\r\n{}Content-Length: {}\r\n\r\n", ct(), PRICE.len()), PRICE);
    ok(&price_q(), &mk("HTTP/1.1 200 "));
    ok(&price_q(), &mk("HTTP/1.1 200 All\tGood !"));
    refused(&price_q(), &mk("HTTP/1.1 200"), Error::BadStatusLine);
    refused(&price_q(), &mk("HTTP/1.1  200 OK"), Error::BadStatusLine);
    refused(&price_q(), &mk("HTTP/1.1 2000 OK"), Error::BadStatusLine);
}

#[test]
fn reason_is_vchar_sp_htab() {
    let mk = |reason: &[u8]| {
        let mut r = b"HTTP/1.1 200 ".to_vec();
        r.extend_from_slice(reason);
        r.extend_from_slice(format!("\r\n{}Content-Length: {}\r\n\r\n{PRICE}", ct(), PRICE.len()).as_bytes());
        r
    };
    ok(&price_q(), &mk(b"OK fine"));
    refused(&price_q(), &mk(b"O\x01K"), Error::BadReason);
    refused(&price_q(), &mk(b"O\x00K"), Error::BadReason);
    refused(&price_q(), &mk(b"O\x7fK"), Error::BadReason);
    refused(&price_q(), &mk("Ök".as_bytes()), Error::BadReason);
}

// ------------------------------------------------------------------ line structure

#[test]
fn bare_lf_refused() {
    ok(&price_q(), &json_resp(PRICE));
    let r = String::from_utf8(json_resp(PRICE)).unwrap();
    refused(&price_q(), r.replacen("OK\r\n", "OK\n", 1).as_bytes(), Error::BareLf);
    refused(&price_q(), r.replacen("json\r\n", "json\n", 1).as_bytes(), Error::BareLf);
    refused(&price_q(), r.replacen("\r\n\r\n", "\r\n\n", 1).as_bytes(), Error::BareLf);
    refused(&price_q(), r.replacen("Content-Type", "Content\n-Type", 1).as_bytes(), Error::BareLf);
}

#[test]
fn bare_cr_refused() {
    let r = String::from_utf8(json_resp(PRICE)).unwrap();
    refused(&price_q(), r.replacen("OK\r\n", "OK\rX\n", 1).as_bytes(), Error::BareCr);
    refused(&price_q(), r.replacen("json\r\n", "json\r\r\n", 1).as_bytes(), Error::BareCr);
    refused(&price_q(), r.replacen("\r\n\r\n", "\r\n\rx", 1).as_bytes(), Error::BareCr);
}

#[test]
fn obs_fold_refused() {
    ok(&price_q(), &cl_resp(&format!("{}X-A: b\r\n", ct()), PRICE.as_bytes()));
    refused(&price_q(), &cl_resp(&format!("{}X-A: b\r\n c\r\n", ct()), PRICE.as_bytes()), Error::ObsFold);
    refused(&price_q(), &cl_resp(&format!("{}X-A: b\r\n\tc\r\n", ct()), PRICE.as_bytes()), Error::ObsFold);
}

#[test]
fn header_name_is_a_token() {
    ok(&price_q(), &cl_resp(&format!("{}X-!#$%&'*+.^_`|~0: v\r\n", ct()), PRICE.as_bytes()));
    for bad in ["X A: v\r\n", "X-A : v\r\n", ": v\r\n", "X(A): v\r\n", "X\"A: v\r\n", "noColon\r\n"] {
        refused(&price_q(), &cl_resp(&format!("{}{bad}", ct()), PRICE.as_bytes()), Error::BadHeaderName);
    }
}

#[test]
fn header_value_has_no_ctl() {
    let mk = |v: &[u8]| {
        let mut h = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-A: ".to_vec();
        h.extend_from_slice(v);
        h.extend_from_slice(format!("\r\nContent-Length: {}\r\n\r\n{PRICE}", PRICE.len()).as_bytes());
        h
    };
    ok(&price_q(), &mk(b"a b\tc ~!"));
    ok(&price_q(), &mk(b""));
    for v in [&b"a\x00b"[..], b"a\x01", b"\x1f", b"a\x7f", b"\x80", b"\xff"] {
        refused(&price_q(), &mk(v), Error::BadHeaderValue);
    }
}

#[test]
fn line_length_cap() {
    let ok_v = "v".repeat(MAX_LINE as usize - "X-A: ".len());
    ok(&price_q(), &cl_resp(&format!("{}X-A: {ok_v}\r\n", ct()), PRICE.as_bytes()));
    let long = format!("{ok_v}v");
    refused(&price_q(), &cl_resp(&format!("{}X-A: {long}\r\n", ct()), PRICE.as_bytes()), Error::LineTooLong);
    let reason = "R".repeat(MAX_LINE as usize - "HTTP/1.1 200 ".len());
    let mk = |r: &str| with_head(&format!("HTTP/1.1 200 {r}\r\n{}Content-Length: {}\r\n\r\n", ct(), PRICE.len()), PRICE);
    ok(&price_q(), &mk(&reason));
    refused(&price_q(), &mk(&format!("{reason}R")), Error::LineTooLong);
}

#[test]
fn header_count_cap() {
    let many = |n: usize| (0..n).map(|i| format!("X-{i}: v\r\n")).collect::<String>();
    // Content-Type and Content-Length are two of the lines.
    ok(&price_q(), &cl_resp(&format!("{}{}", ct(), many(MAX_HEADERS as usize - 2)), PRICE.as_bytes()));
    refused(&price_q(), &cl_resp(&format!("{}{}", ct(), many(MAX_HEADERS as usize - 1)), PRICE.as_bytes()), Error::TooManyHeaders);
}

// ------------------------------------------------------------------ framing headers

fn with_cl_value(v: &str) -> Vec<u8> {
    with_head(&format!("HTTP/1.1 200 OK\r\n{}Content-Length:{v}\r\n\r\n", ct()), PRICE)
}

#[test]
fn content_length_is_digits() {
    let n = PRICE.len();
    ok(&price_q(), &with_cl_value(&format!(" {n}")));
    ok(&price_q(), &with_cl_value(&format!("{n}")));
    ok(&price_q(), &with_cl_value(&format!(" \t{n} \t")));
    ok(&price_q(), &with_cl_value(&format!(" 000{n}")));
    for bad in [
        format!(" +{n}"),
        format!(" {n}, {n}"),
        format!(" {n},{n}"),
        format!(" -{n}"),
        format!(" 0x{n:x}"),
        " ".into(),
        format!(" {n} 1"),
        format!(" {n}a"),
    ] {
        refused(&price_q(), &with_cl_value(&bad), Error::BadContentLength);
    }
    refused(&price_q(), &with_cl_value(" 99999999999999999999999"), Error::BodyTooLarge);
}

#[test]
fn duplicate_content_length_refused_even_if_equal() {
    let n = PRICE.len();
    refused(&price_q(), &cl_resp(&format!("{}Content-Length: {n}\r\n", ct()), PRICE.as_bytes()), Error::DuplicateContentLength);
    refused(&price_q(), &cl_resp(&format!("{}content-length: {n}\r\n", ct()), PRICE.as_bytes()), Error::DuplicateContentLength);
}

fn chunked_head(extra: &str) -> String {
    format!("HTTP/1.1 200 OK\r\n{}{extra}Transfer-Encoding: chunked\r\n\r\n", ct())
}

#[test]
fn content_length_with_transfer_encoding_refused() {
    let body = String::from_utf8(chunk_encode(PRICE.as_bytes(), &[5])).unwrap();
    ok(&price_q(), &with_head(&chunked_head(""), &body));
    refused(&price_q(), &with_head(&chunked_head(&format!("Content-Length: {}\r\n", body.len())), &body), Error::ContentLengthAndTransferEncoding);
}

#[test]
fn transfer_encoding_exactly_chunked() {
    let body = String::from_utf8(chunk_encode(PRICE.as_bytes(), &[7, 3])).unwrap();
    let mk = |te: &str| with_head(&format!("HTTP/1.1 200 OK\r\n{}Transfer-Encoding:{te}\r\n\r\n", ct()), &body);
    ok(&price_q(), &mk(" chunked"));
    ok(&price_q(), &mk(" ChUnKeD \t"));
    for bad in [" gzip, chunked", " chunked, chunked", " chunked,", " identity", " chunk", " chunkedx", " ", " chunked x"] {
        refused(&price_q(), &mk(bad), Error::BadTransferEncoding);
    }
}

#[test]
fn duplicate_transfer_encoding_refused() {
    let body = String::from_utf8(chunk_encode(PRICE.as_bytes(), &[7])).unwrap();
    refused(&price_q(), &with_head(&chunked_head("Transfer-Encoding: chunked\r\n"), &body), Error::DuplicateTransferEncoding);
}

#[test]
fn content_encoding_only_identity() {
    ok(&price_q(), &cl_resp(&format!("{}Content-Encoding: identity\r\n", ct()), PRICE.as_bytes()));
    ok(&price_q(), &cl_resp(&format!("{}content-encoding: IDENTITY \r\n", ct()), PRICE.as_bytes()));
    for bad in ["gzip", "br", "identity, gzip", "", "deflate"] {
        refused(&price_q(), &cl_resp(&format!("{}Content-Encoding: {bad}\r\n", ct()), PRICE.as_bytes()), Error::ContentEncoding);
    }
    refused(
        &price_q(),
        &cl_resp(&format!("{}Content-Encoding: identity\r\nContent-Encoding: identity\r\n", ct()), PRICE.as_bytes()),
        Error::ContentEncoding,
    );
}

#[test]
fn content_type_required_once_and_matching() {
    let mk = |h: &str| cl_resp(h, PRICE.as_bytes());
    for good in [
        "application/json",
        "application/json; charset=utf-8",
        "APPLICATION/Json",
        "application/json ;charset=x",
        "application/json  ",
        "application/json;",
    ] {
        ok(&price_q(), &mk(&format!("Content-Type: {good}\r\n")));
    }
    refused(&price_q(), &mk(""), Error::MissingContentType);
    refused(&price_q(), &mk("Content-Type: application/json\r\ncontent-type: application/json\r\n"), Error::DuplicateContentType);
    for bad in ["text/html", "application/jsonx", "application/json x", "application/jso", "", "application/json-seq", "xapplication/json"] {
        refused(&price_q(), &mk(&format!("Content-Type: {bad}\r\n")), Error::ContentTypeMismatch);
    }
}

// ------------------------------------------------------------------ Date

const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

fn date_q() -> Query {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 4096, true).unwrap()
}

#[test]
fn date_parsed_when_present() {
    let o = ok(&date_q(), &cl_resp(&format!("{}Date: {DATE}\r\n", ct()), PRICE.as_bytes()));
    assert_eq!(o.date_unix, 784_111_777);
    let o = ok(&price_q(), &cl_resp(&format!("{}date:   {DATE}  \r\n", ct()), PRICE.as_bytes()));
    assert_eq!(o.date_unix, 784_111_777);
    assert_eq!(parse_imf_fixdate(b"Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
    assert_eq!(parse_imf_fixdate(b"Thu, 29 Feb 2024 23:59:59 GMT"), Some(1_709_251_199));
    for t in [0u64, 951_782_400, 1_709_251_199, 4_102_444_800, 253_402_300_799] {
        assert_eq!(parse_imf_fixdate(format_date(t).as_bytes()), Some(t), "{}", format_date(t));
    }
}

#[test]
fn date_required() {
    ok(&date_q(), &cl_resp(&format!("{}Date: {DATE}\r\n", ct()), PRICE.as_bytes()));
    refused(&date_q(), &json_resp(PRICE), Error::MissingDate);
}

#[test]
fn date_must_be_imf_fixdate() {
    for bad in [
        "Mon, 06 Nov 1994 08:49:37 GMT", // weekday wrong
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
        "Sun, 6 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 UTC",
        "sun, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 08:60:00 GMT",
        "Sun, 06 Nov 1994 08:49:60 GMT",
        "Thu, 29 Feb 2023 00:00:00 GMT",
        "Wed, 31 Dec 1969 23:59:59 GMT",
        "Sun, 06 Nov 1994 08:49:37 GMTx",
        "Sun,  06 Nov 1994 08:49:37 GMT",
        "",
    ] {
        // Refused when required, and also when merely present: a Date the program reports must be
        // the one the server sent.
        refused(&date_q(), &cl_resp(&format!("{}Date: {bad}\r\n", ct()), PRICE.as_bytes()), Error::BadDate);
        refused(&price_q(), &cl_resp(&format!("{}Date: {bad}\r\n", ct()), PRICE.as_bytes()), Error::BadDate);
    }
}

#[test]
fn duplicate_date_refused() {
    refused(&date_q(), &cl_resp(&format!("{}Date: {DATE}\r\nDate: {DATE}\r\n", ct()), PRICE.as_bytes()), Error::DuplicateDate);
}

// ------------------------------------------------------------------ body framing

#[test]
fn close_delimited_refused() {
    refused(&price_q(), &with_head(&format!("HTTP/1.1 200 OK\r\n{}\r\n", ct()), PRICE), Error::CloseDelimited);
}

#[test]
fn trailing_bytes_refused() {
    let mut r = json_resp(PRICE);
    ok(&price_q(), &r);
    r.push(b'x');
    refused(&price_q(), &r, Error::TrailingBytes);
    let mut c = with_head(&chunked_head(""), &String::from_utf8(chunk_encode(PRICE.as_bytes(), &[4])).unwrap());
    ok(&price_q(), &c);
    c.extend_from_slice(b"\r\n");
    refused(&price_q(), &c, Error::TrailingBytes);
    // A second response pipelined after the first.
    let mut two = json_resp(PRICE);
    two.extend_from_slice(&json_resp(PRICE));
    refused(&price_q(), &two, Error::TrailingBytes);
}

#[test]
fn truncation_refused_at_every_cut() {
    let full = json_resp(PRICE);
    ok(&price_q(), &full);
    for cut in 0..full.len() {
        refused(&price_q(), &full[..cut], Error::Truncated);
    }
    let c = with_head(&chunked_head(""), &String::from_utf8(chunk_encode(PRICE.as_bytes(), &[3, 9])).unwrap());
    ok(&price_q(), &c);
    for cut in 0..c.len() {
        refused(&price_q(), &c[..cut], Error::Truncated);
    }
}

#[test]
fn chunk_extensions_refused() {
    let body = format!("{:x};name=v\r\n{PRICE}\r\n0\r\n\r\n", PRICE.len());
    refused(&price_q(), &with_head(&chunked_head(""), &body), Error::ChunkExtension);
    let body = format!("{:x}\r\n{PRICE}\r\n0;x\r\n\r\n", PRICE.len());
    refused(&price_q(), &with_head(&chunked_head(""), &body), Error::ChunkExtension);
}

#[test]
fn trailers_refused() {
    let ok_body = format!("{:x}\r\n{PRICE}\r\n0\r\n\r\n", PRICE.len());
    ok(&price_q(), &with_head(&chunked_head(""), &ok_body));
    let body = format!("{:x}\r\n{PRICE}\r\n0\r\nX-T: v\r\n\r\n", PRICE.len());
    refused(&price_q(), &with_head(&chunked_head(""), &body), Error::Trailers);
}

#[test]
fn chunk_size_syntax() {
    let mk = |size: &str| with_head(&chunked_head(""), &format!("{size}\r\n{PRICE}\r\n0\r\n\r\n"));
    let n = PRICE.len();
    ok(&price_q(), &mk(&format!("{n:x}")));
    ok(&price_q(), &mk(&format!("{n:X}")));
    ok(&price_q(), &mk(&format!("{n:016x}")));
    for bad in [String::new(), format!("{n:017x}"), format!(" {n:x}"), format!("{n:x} "), format!("+{n:x}"), "g".into(), format!("0x{n:x}")] {
        refused(&price_q(), &mk(&bad), Error::BadChunkSize);
    }
    refused(&price_q(), &mk(&format!("{n:x}\n")), Error::BadChunkSize);
}

#[test]
fn chunk_data_must_end_in_crlf() {
    let n = PRICE.len();
    refused(&price_q(), &with_head(&chunked_head(""), &format!("{:x}\r\n{PRICE}\r\n0\r\n\r\n", n - 1)), Error::BadChunkTerminator);
    refused(&price_q(), &with_head(&chunked_head(""), &format!("{n:x}\r\n{PRICE}0\r\n\r\n")), Error::BadChunkTerminator);
    refused(&price_q(), &with_head(&chunked_head(""), &format!("{n:x}\r\n{PRICE}\r\n0\r\n\rx")), Error::BadChunkTerminator);
}

#[test]
fn body_size_cap() {
    let n = PRICE.len() as u32;
    let at = |max| Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, max, false).unwrap();
    ok(&at(n), &json_resp(PRICE));
    refused(&at(n - 1), &json_resp(PRICE), Error::BodyTooLarge);
    let c = with_head(&chunked_head(""), &String::from_utf8(chunk_encode(PRICE.as_bytes(), &[10, 10])).unwrap());
    ok(&at(n), &c);
    refused(&at(n - 1), &c, Error::BodyTooLarge);
    refused(&at(n), &with_head(&chunked_head(""), "ffffffffffff\r\n"), Error::BodyTooLarge);
}

// ------------------------------------------------------------------ JSON tokenizer

/// The tokenizer's rules over the whole body: `k` read with `WHOLE`, so what follows its value is
/// held to them too.
fn jq(body: &str) -> Result<Output, Error> {
    run(&json_q(&[Seg::Key(b"k")], TYPE_NUMBER).read_whole(), &json_resp(body))
}

#[allow(dead_code)]
fn jq_bytes(body: &[u8]) -> Result<Output, Error> {
    run(&json_q(&[Seg::Key(b"k")], TYPE_NUMBER).read_whole(), &cl_resp(ct(), body))
}

/// A query that takes its value at its first occurrence (the default, without `WHOLE`): what
/// follows the value is not parsed (a second occurrence of the key, a broken literal, bytes after
/// the value) and the answer is the first occurrence's; what precedes it is held to every rule;
/// and the message's framing after it still is (its end where `Content-Length` or the last chunk
/// says, the body within `max_body`, nothing after it).
#[test]
fn a_first_match_parses_nothing_after_the_value_but_the_framing() {
    let k = json_q(&[Seg::Key(b"k")], TYPE_NUMBER);
    for after in [r#","k":2}"#, r#","z":tru}"#, r#"}}{"#, r#"} 2"#, r#",,,"#] {
        let body = format!(r#"{{"k":1{after}"#);
        assert_eq!(run(&k, &json_resp(&body)).map(|o| o.value().to_vec()), Ok(b"1".to_vec()), "{body}");
        assert!(run(&k.read_whole(), &json_resp(&body)).is_err(), "{body}: read whole, refused");
    }
    // Before the value every rule holds.
    assert_eq!(run(&k, &json_resp(r#"{"z":tru,"k":1}"#)), Err(Error::JsonBadLiteral));
    assert_eq!(run(&k, &json_resp(r#"{"k":1,"k":2}"#)).map(|o| o.value().to_vec()), Ok(b"1".to_vec()));
    // The framing after the value: bytes past the body, a short body, a chunk past max_body.
    let mut extra = json_resp(r#"{"k":1,"z":"rest"}"#);
    extra.extend_from_slice(b"x");
    assert_eq!(run(&k, &extra), Err(Error::TrailingBytes));
    let short = json_resp(r#"{"k":1,"z":"rest"}"#);
    assert_eq!(run(&k, &short[..short.len() - 3]), Err(Error::Truncated));
    let small = Query::json(b"application/json", &[Seg::Key(b"k")], TYPE_NUMBER, 12, false).unwrap();
    let chunked = with_head(&chunked_head(""), "7\r\n{\"k\":1,\r\n8\r\n\"z\":\"xyz\r\n2\r\n\"}\r\n0\r\n\r\n");
    assert_eq!(run(&small, &chunked), Err(Error::BodyTooLarge));
}

#[test]
fn numbers_follow_rfc8259() {
    for good in ["0", "-0", "1", "-12", "0.5", "10.25", "1e5", "1E+5", "1e-05", "-0.0e0", "123456789012345678901234567890", "1e999"] {
        let o = jq(&format!(r#"{{"k":{good}}}"#)).unwrap_or_else(|e| panic!("{good}: {e:?}"));
        assert_eq!(o.value(), good.as_bytes());
        assert_eq!(jq(&format!(r#"{{"k": {good} }}"#)).unwrap().value(), good.as_bytes());
    }
    for bad in ["01", "-01", "+1", ".5", "1.", "1e", "1e+", "-", "--1", "1.e5", "0x1", "1.5.5", "1ee5", "Infinity", "NaN", "- 1"] {
        assert!(matches!(jq(&format!(r#"{{"k":{bad}}}"#)), Err(Error::JsonBadNumber | Error::JsonSyntax | Error::TargetTypeMismatch)), "{bad}");
    }
    assert_eq!(jq(r#"{"k":01}"#), Err(Error::JsonBadNumber));
    assert_eq!(jq(r#"{"k":1.}"#), Err(Error::JsonBadNumber));
    // A number at the very end of the body (root scalar) ends at finish.
    let root = json_q(&[], TYPE_NUMBER);
    assert_eq!(ok(&root, &json_resp("-1.5e3")).value(), b"-1.5e3");
    refused(&root, &json_resp("-1.5e"), Error::JsonBadNumber);
}

#[test]
fn literals_exact() {
    let b = json_q(&[Seg::Key(b"k")], TYPE_BOOL);
    assert_eq!(ok(&b, &json_resp(r#"{"k":true}"#)).value(), b"true");
    assert_eq!(ok(&b, &json_resp(r#"{"k":false}"#)).value(), b"false");
    assert_eq!(ok(&json_q(&[Seg::Key(b"k")], TYPE_NULL), &json_resp(r#"{"k":null}"#)).value(), b"null");
    for bad in ["tru", "True", "nul", "falsee", "truefalse", "nulll"] {
        let r = run(&b.read_whole(), &json_resp(&format!(r#"{{"k":true,"z":{bad}}}"#)));
        assert!(matches!(r, Err(Error::JsonBadLiteral | Error::JsonSyntax)), "{bad}: {r:?}");
    }
    refused(&b, &json_resp(r#"{"k":true,"z":tru}"#), Error::JsonBadLiteral);
    refused(&b, &json_resp(r#"{"k":true,"z":truex}"#), Error::JsonSyntax);
}

#[test]
fn structure_commas_and_colons() {
    assert!(jq(r#"{"k":1,"a":[1,2,{}],"b":{}}"#).is_ok());
    assert!(jq(" \t\r\n{\"k\" : 1 } \n").is_ok());
    for bad in [
        r#"{"k":1,}"#,
        r#"{"k":[1,2,],"z":0}"#,
        r#"{"k":1 "a":2}"#,
        r#"{"k" 1}"#,
        r#"{"k"::1}"#,
        r#"{,"k":1}"#,
        r#"{"k":1}}"#,
        r#"{"k":1}{}"#,
        r#"{'k':1}"#,
        r#"{"k":1]"#,
        r#"[1}"#,
        r#"{"k":[1 2]}"#,
        r#"{k:1}"#,
        r#"{"k":1,,"a":2}"#,
    ] {
        assert!(jq(bad).is_err(), "{bad}");
    }
    assert_eq!(jq(r#"{"k":1,}"#), Err(Error::JsonSyntax));
    assert_eq!(jq(r#"{"k":1} 2"#), Err(Error::JsonSyntax));
}

#[test]
fn body_must_hold_one_complete_value() {
    assert_eq!(jq(""), Err(Error::JsonIncomplete));
    assert_eq!(jq("  "), Err(Error::JsonIncomplete));
    assert_eq!(jq(r#"{"k":1"#), Err(Error::JsonIncomplete));
    assert_eq!(jq(r#"{"k":"#), Err(Error::JsonIncomplete));
}

#[test]
fn string_escapes() {
    let s = json_q(&[Seg::Key(b"k")], TYPE_STRING);
    let good = r#"a\"b\\c\/d\be\ff\ng\rh\ti\u00e9\uD83D\uDE00\u0000"#;
    assert_eq!(ok(&s, &json_resp(&format!(r#"{{"k":"{good}"}}"#))).value(), good.as_bytes());
    for bad in [r#"\x"#, r#"\u12"#, r#"\u12g4"#, r#"\U0041"#, r#"\'"#, r#"\a"#] {
        refused(&s, &json_resp(&format!(r#"{{"k":"{bad}"}}"#)), Error::JsonBadEscape);
    }
}

#[test]
fn surrogates_must_pair() {
    let s = json_q(&[Seg::Key(b"k")], TYPE_STRING);
    ok(&s, &json_resp(r#"{"k":"\ud83d\ude00"}"#));
    for bad in [r#"\ud83d"#, r#"\ude00"#, r#"\ud83dx"#, r#"\ud83d\n"#, r#"\ud83d\u0041"#, r#"\ud83d\ud83d"#, r#"\ude00\ud83d"#] {
        refused(&s, &json_resp(&format!(r#"{{"k":"{bad}"}}"#)), Error::JsonLoneSurrogate);
    }
}

#[test]
fn raw_control_chars_in_strings_refused() {
    let s = json_q(&[Seg::Key(b"k")], TYPE_STRING);
    ok(&s, &json_resp("{\"k\":\"a\x7fb\"}"));
    for c in [0u8, 1, 9, 10, 13, 0x1f] {
        let mut body = br#"{"k":"a"#.to_vec();
        body.push(c);
        body.extend_from_slice(br#""}"#);
        refused(&s, &cl_resp(ct(), &body), Error::JsonControlChar);
    }
}

#[test]
fn string_content_is_utf8() {
    let s = json_q(&[Seg::Key(b"k")], TYPE_STRING);
    for good in ["é", "€", "😀", "\u{10FFFF}", "\u{FFFF}", "\u{D7FF}", "\u{E000}"] {
        assert_eq!(ok(&s, &json_resp(&format!(r#"{{"k":"{good}"}}"#))).value(), good.as_bytes());
    }
    for bad in [
        &b"\x80"[..],
        b"\xc0\x80",
        b"\xc1\xbf",
        b"\xe0\x80\x80",
        b"\xed\xa0\x80",
        b"\xf0\x80\x80\x80",
        b"\xf4\x90\x80\x80",
        b"\xf5\x80\x80\x80",
        b"\xff",
        b"\xc3",
        b"\xe2\x82",
        b"\xc3\x28",
    ] {
        let body = [&br#"{"k":""#[..], bad, br#""}"#].concat();
        refused(&s, &cl_resp(ct(), &body), Error::JsonBadUtf8);
    }
    // Keys are strings too.
    refused(&s, &cl_resp(ct(), b"{\"\xff\":1,\"k\":\"v\"}"), Error::JsonBadUtf8);
}

#[test]
fn depth_limit() {
    let nest = |n: usize| format!("{{\"k\":1,\"z\":{}0{}}}", "[".repeat(n - 1), "]".repeat(n - 1));
    assert!(jq(&nest(MAX_DEPTH as usize)).is_ok());
    assert_eq!(jq(&nest(MAX_DEPTH as usize + 1)), Err(Error::JsonDepth));
    refused(&price_q(), &json_resp(&"[".repeat(40)), Error::JsonDepth);
}

// ------------------------------------------------------------------ path rules

#[test]
fn escaped_key_on_path_refused() {
    let q = price_q();
    ok(&q, &json_resp(r#"{"data":{"price":1}}"#));
    // The selected key written with an escape.
    refused(&q, &json_resp(r#"{"data":{"pr\u0069ce":1}}"#), Error::EscapedKeyOnPath);
    refused(&q, &json_resp(r#"{"d\u0061ta":{"price":1}}"#), Error::EscapedKeyOnPath);
    // Any escaped key in an object on the path, even one that is not selected.
    refused(&q, &json_resp(r#"{"data":{"a\nb":0,"price":1}}"#), Error::EscapedKeyOnPath);
    refused(&q, &json_resp(r#"{"x\"y":0,"data":{"price":1}}"#), Error::EscapedKeyOnPath);
    // Off the path escapes are fine, in keys and values.
    ok(&q, &json_resp(r#"{"data":{"price":1,"o":{"a\nb":"\u0041"}},"z":{"\"":1}}"#));
}

#[test]
fn duplicate_key_on_path_refused() {
    let q = price_q();
    refused(&q, &json_resp(r#"{"data":{"price":1,"price":1}}"#), Error::DuplicateKeyOnPath);
    refused(&q, &json_resp(r#"{"data":{"price":1,"x":0,"price":2}}"#), Error::DuplicateKeyOnPath);
    refused(&q, &json_resp(r#"{"data":{"price":1},"data":{"y":2}}"#), Error::DuplicateKeyOnPath);
    refused(&q, &json_resp(r#"{"data":0,"data":{"price":1}}"#), Error::DuplicateKeyOnPath);
    // Duplicates that are not the selected key, or off the path, are allowed.
    ok(&q, &json_resp(r#"{"data":{"price":1,"x":0,"x":1},"o":{"price":1,"price":2}}"#));
    ok(&q, &json_resp(r#"{"x":{"data":{"price":3}},"data":{"price":1,"q":{"price":5}}}"#));
}

#[test]
fn keys_compare_bytewise() {
    let q = json_q(&[Seg::Key("é".as_bytes()), Seg::Key(b"")], TYPE_NUMBER);
    assert_eq!(ok(&q, &json_resp(r#"{"é":{"":7}}"#)).value(), b"7");
    refused(&q, &json_resp(r#"{"É":{"":7}}"#), Error::TargetNotFound);
    refused(&price_q(), &json_resp(r#"{"data":{"Price":1,"pric":2,"prices":3}}"#), Error::TargetNotFound);
}

#[test]
fn array_index_segments() {
    let q = json_q(&[Seg::Key(b"a"), Seg::Index(2), Seg::Key(b"v")], TYPE_STRING);
    assert_eq!(ok(&q, &json_resp(r#"{"a":[{"v":"0"},{"v":"1"},{"v":"2"},{"v":"3"}]}"#)).value(), b"2");
    assert_eq!(ok(&q, &json_resp(r#"{"a":[[{"v":"x"}],{"v":"1"},{"v":"2"}]}"#)).value(), b"2");
    refused(&q, &json_resp(r#"{"a":[{"v":"0"},{"v":"1"}]}"#), Error::TargetNotFound);
    let nested = json_q(&[Seg::Index(1), Seg::Index(0)], TYPE_NUMBER);
    assert_eq!(ok(&nested, &json_resp("[[9],[8,7]]")).value(), b"8");
    // Typed segments: an index does not select an object member named "0", a key not an element.
    refused(&json_q(&[Seg::Index(0)], TYPE_NUMBER), &json_resp(r#"{"0":1}"#), Error::TargetNotFound);
    refused(&json_q(&[Seg::Key(b"0")], TYPE_NUMBER), &json_resp("[1]"), Error::TargetNotFound);
}

#[test]
fn root_scalar_target() {
    assert_eq!(ok(&json_q(&[], TYPE_STRING), &json_resp(r#" "hi" "#)).value(), b"hi");
    refused(&json_q(&[], TYPE_STRING), &json_resp(r#"{"a":1}"#), Error::TargetNotScalar);
}

#[test]
fn target_must_be_scalar() {
    refused(&price_q(), &json_resp(r#"{"data":{"price":{"v":1}}}"#), Error::TargetNotScalar);
    refused(&price_q(), &json_resp(r#"{"data":{"price":[1]}}"#), Error::TargetNotScalar);
}

#[test]
fn target_type_must_match() {
    ok(&price_q(), &json_resp(r#"{"data":{"price":1}}"#));
    for v in [r#""1""#, "true", "null"] {
        refused(&price_q(), &json_resp(&format!(r#"{{"data":{{"price":{v}}}}}"#)), Error::TargetTypeMismatch);
    }
}

#[test]
fn target_length_cap() {
    let s = json_q(&[Seg::Key(b"k")], TYPE_STRING);
    let at = "a".repeat(MAX_VALUE);
    assert_eq!(ok(&s, &json_resp(&format!(r#"{{"k":"{at}"}}"#))).value(), at.as_bytes());
    refused(&s, &json_resp(&format!(r#"{{"k":"{at}a"}}"#)), Error::TargetTooLong);
    let n = "9".repeat(MAX_VALUE);
    assert_eq!(jq(&format!(r#"{{"k":{n}}}"#)).unwrap().value(), n.as_bytes());
    assert_eq!(jq(&format!(r#"{{"k":{n}9}}"#)), Err(Error::TargetTooLong));
}

#[test]
fn target_must_be_found() {
    ok(&price_q(), &json_resp(r#"{"data":{"price":1}}"#));
    for body in [r#"{"data":{}}"#, r#"{"data":1}"#, r#"{"data":[{"price":1}]}"#, r#"{"other":{"price":1}}"#, r#"[]"#, r#""data""#] {
        refused(&price_q(), &json_resp(body), Error::TargetNotFound);
    }
}

#[test]
fn whole_body_validated_after_target() {
    refused(&price_q(), &json_resp(r#"{"data":{"price":1},"z":[01]}"#), Error::JsonBadNumber);
    refused(&price_q(), &json_resp(r#"{"data":{"price":1}"#), Error::JsonIncomplete);
}

// ------------------------------------------------------------------ byte range

#[test]
fn byte_range_extraction() {
    let q = Query::byte_range(b"application/octet-stream", 3, 4, 4096, false).unwrap();
    let body = b"\x00\x01\x02ABCD\xff not json";
    let r = cl_resp("Content-Type: application/octet-stream\r\n", body);
    let o = ok(&q, &r);
    assert_eq!((o.kind, o.value(), o.body_len), (TYPE_RAW, &b"ABCD"[..], body.len() as u64));
    let c = with_head("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n", "");
    let c = [c, chunk_encode(body, &[1, 3, 2])].concat();
    assert_eq!(ok(&q, &c).value(), b"ABCD");
    let exact = Query::byte_range(b"application/octet-stream", body.len() as u32 - 4, 4, 4096, false).unwrap();
    ok(&exact, &r);
    let past = Query::byte_range(b"application/octet-stream", body.len() as u32 - 3, 4, 4096, false).unwrap();
    refused(&past, &r, Error::BodyTooShort);
}

// ------------------------------------------------------------------ state, query, stickiness

#[test]
fn errors_are_sticky() {
    let q = price_q();
    let mut x = Extractor::new();
    assert_eq!(x.feed(&q, b"HTTP/1.0 "), Err(Error::BadVersion));
    assert_eq!(x.err, Error::BadVersion.code());
    let rest = json_resp(PRICE);
    assert_eq!(x.feed(&q, &rest[9..]), Err(Error::BadVersion));
    assert_eq!(x.feed(&q, b""), Err(Error::BadVersion));
    assert_eq!(x.finish(&q), Err(Error::BadVersion));
    // A finish error is sticky too.
    let mut y = Extractor::new();
    y.feed(&q, &rest[..10]).unwrap();
    assert_eq!(y.finish(&q), Err(Error::Truncated));
    assert_eq!(y.feed(&q, &rest[10..]), Err(Error::Truncated));
    // Feeding after a successful finish is a byte after the end.
    let mut z = Extractor::new();
    z.feed(&q, &rest).unwrap();
    assert!(z.finish(&q).is_ok());
    assert!(z.finish(&q).is_ok());
    assert_eq!(z.feed(&q, b" "), Err(Error::TrailingBytes));
}

#[test]
fn state_layout() {
    assert_eq!(std::mem::size_of::<Extractor>(), Extractor::SIZE);
    assert_eq!(Extractor::SIZE, 256);
    assert_eq!(std::mem::align_of::<Extractor>(), 8);
    assert_eq!(std::mem::size_of::<Query>(), Query::SIZE);
    assert_eq!(std::mem::size_of::<Output>(), Output::SIZE);
    let mut buf = vec![0u64; Extractor::SIZE / 8 + 1];
    let bytes = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len() * 8) };
    assert_eq!(*Extractor::from_bytes_mut(bytes).unwrap(), Extractor::new());
    assert!(Extractor::from_bytes_mut(&mut bytes[1..]).is_none(), "misaligned");
    assert!(Extractor::from_bytes_mut(&mut bytes[..Extractor::SIZE - 1]).is_none(), "short");
    assert!(Extractor::from_bytes(&bytes[8..]).is_some());
    assert_eq!(Extractor::init(&price_q()), Ok(Extractor::new()));
}

#[test]
fn query_encoding_roundtrip_and_validation() {
    let q = Query::json(b"application/json", &[Seg::Key(b"a"), Seg::Index(7), Seg::Key(b"bc")], TYPE_STRING, 1000, true).unwrap();
    let e = q.encode();
    assert_eq!(Query::decode(&e), Ok(q));
    assert_eq!(&e[0..4], &1000u32.to_le_bytes());
    assert_eq!(&e[8 + 4..8 + 8], &7u32.to_le_bytes());
    assert_eq!(e[34..40], [EXTRACT_JSON, TYPE_STRING, 1, 16, 3, 0]);
    assert_eq!(e[40..43], [SEG_KEY, SEG_INDEX, SEG_KEY]);
    assert_eq!(e[46..49], [1, 1, 3]);
    assert_eq!(&e[52..68], b"application/json");
    assert_eq!(&e[100..103], b"abc");
    let r = Query::byte_range(b"x/y", 5, 128, 9, false).unwrap();
    assert_eq!(Query::decode(&r.encode()), Ok(r));
    // Every single-byte change either decodes to a different valid query or is refused, and
    // non-canonical bytes are refused.
    for i in 0..Query::SIZE {
        let mut m = e;
        m[i] ^= 0x80;
        if let Ok(d) = Query::decode(&m) {
            assert_ne!(d, q);
        }
    }
    let mut pad = e;
    pad[Query::SIZE - 1] = 1;
    assert_eq!(Query::decode(&pad), Err(Error::InvalidQuery));
    assert_eq!(Query::decode(&e[1..]), Err(Error::InvalidQuery));
    assert!(Query::json(b"application/json", &[Seg::Key(b"a\\b")], TYPE_STRING, 1, false).is_err());
    assert!(Query::json(b"application/json", &[Seg::Key(b"a\"b")], TYPE_STRING, 1, false).is_err());
    assert!(Query::json(b"application/json", &[Seg::Index(0); 7], TYPE_STRING, 1, false).is_err());
    assert!(Query::json(b"application/json", &[Seg::Key(&[b'a'; 97])], TYPE_STRING, 1, false).is_err());
    assert!(Query::json(b"application/json", &[], 0, 1, false).is_err());
    assert!(Query::json(b"", &[], TYPE_NULL, 1, false).is_err());
    assert!(Query::json(b"application/json;x", &[], TYPE_NULL, 1, false).is_err());
    assert!(Query::byte_range(b"a/b", 0, 0, 1, false).is_err());
    assert!(Query::byte_range(b"a/b", 0, 129, 1, false).is_err());
    // An invalid query is refused by feed, stickily.
    let mut bad = q;
    bad.whole = 2;
    let mut x = Extractor::new();
    assert_eq!(x.feed(&bad, b"H"), Err(Error::InvalidQuery));
    assert_eq!(x.feed(&q, b"H"), Err(Error::InvalidQuery));
}

#[test]
fn arbitrary_state_and_query_bytes_never_panic() {
    let mut rng = Rng(0x5eed_0bad_cafe_f00d);
    let good = json_resp(PRICE);
    for _ in 0..20_000 {
        let mut st = vec![0u64; Extractor::SIZE / 8];
        for w in st.iter_mut() {
            *w = rng.next();
            if rng.pct(50) {
                *w &= 0x0101_0101_0101_0101 * (rng.next() & 0x1f);
            }
        }
        let bytes = unsafe { std::slice::from_raw_parts_mut(st.as_mut_ptr().cast::<u8>(), Extractor::SIZE) };
        let x = Extractor::from_bytes_mut(bytes).unwrap();
        if rng.pct(50) {
            x.err = 0;
        }
        let q = if rng.pct(80) {
            price_q()
        } else {
            let mut qb = price_q().encode();
            qb[rng.below(Query::SIZE)] = rng.next() as u8;
            Query::decode(&qb).unwrap_or(price_q())
        };
        let n = rng.below(good.len());
        let mut input = good[rng.below(n + 1)..].to_vec();
        if rng.pct(50) {
            input = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
        }
        let _ = x.feed(&q, &input);
        let _ = x.finish(&q);
    }
}

// ------------------------------------------------------------------ list queries

/// OSV's `querybatch` answer shape: one result per query, `{}` for a version with no advisory.
const BATCH: &str = r#"{"results":[{"vulns":[{"id":"RUSTSEC-2023-0033","modified":"2024-01-01T00:00:00Z"},{"id":"GHSA-x"}]},{},{"vulns":[]},{"vulns":[{"id":"GHSA-fjx5-qpf4-xjf2"}]},{}]}"#;

fn batch_q(first: u32, count: u16) -> Query {
    Query::each(
        b"application/json",
        &[Seg::Key(b"results"), Seg::Each, Seg::Key(b"vulns"), Seg::Index(0), Seg::Key(b"id")],
        first,
        count,
        TYPE_STRING,
        4096,
        false,
    )
    .unwrap()
}

/// The items of a list output: `(index, value)`, after its element count.
fn items(o: &Output) -> (u16, Vec<(u16, Vec<u8>)>) {
    let v = o.value();
    let n = u16::from_le_bytes([v[0], v[1]]);
    let mut out = Vec::new();
    let mut at = 2;
    while at < v.len() {
        let ix = u16::from_le_bytes([v[at], v[at + 1]]);
        let len = usize::from(v[at + 2]);
        out.push((ix, v[at + 3..at + 3 + len].to_vec()));
        at += 3 + len;
    }
    (n, out)
}

#[test]
fn a_list_names_each_present_target_and_absent_ones_add_nothing() {
    let o = ok(&batch_q(0, 5), &json_resp(BATCH));
    assert_eq!(o.kind, TYPE_LIST);
    assert_eq!(items(&o), (5, vec![(0, b"RUSTSEC-2023-0033".to_vec()), (3, b"GHSA-fjx5-qpf4-xjf2".to_vec())]), "`{{}}` and `[]` are negatives");
    // A sub-range: only its elements, the whole array's count all the same.
    assert_eq!(items(&ok(&batch_q(1, 3), &json_resp(BATCH))), (5, vec![(3, b"GHSA-fjx5-qpf4-xjf2".to_vec())]));
    assert_eq!(items(&ok(&batch_q(1, 2), &json_resp(BATCH))), (5, vec![]), "an authenticated empty list");
    // Every split gives the same output.
    let r = json_resp(BATCH);
    for cut in 0..r.len() {
        assert_eq!(run_cuts(&batch_q(0, 5), &r, &[cut]), Ok(o), "cut {cut}");
    }
}

#[test]
fn a_list_refuses_a_short_array_another_type_a_container_and_more_than_it_holds() {
    refused(&batch_q(3, 3), &json_resp(BATCH), Error::ListTooShort);
    refused(&batch_q(0, 1), &json_resp(r#"{"results":[{"vulns":[{"id":7}]}]}"#), Error::TargetTypeMismatch);
    refused(&batch_q(0, 1), &json_resp(r#"{"results":[{"vulns":[{"id":{"a":1}}]}]}"#), Error::TargetNotScalar);
    refused(&batch_q(0, 1), &json_resp(r#"{"results":{"0":1}}"#), Error::TargetNotFound);
    refused(&batch_q(0, 1), &json_resp(r#"{"other":[]}"#), Error::TargetNotFound);
    // The rules of the path hold in every element of the range, and only there.
    refused(&batch_q(0, 1), &json_resp(r#"{"results":[{"vulns":[{"id":"a"}],"vulns":[]}]}"#), Error::DuplicateKeyOnPath);
    refused(&batch_q(0, 1), &json_resp(r#"{"results":[{"vu\u006cns":[]}]}"#), Error::EscapedKeyOnPath);
    assert_eq!(
        items(&ok(&batch_q(1, 1), &json_resp(r#"{"results":[{"vu\u006cns":[]},{}]}"#))),
        (2, vec![]),
        "an element outside the range is not on the path"
    );
    refused(&batch_q(0, 1), &json_resp(r#"{"results":[{}],"results":[]}"#), Error::DuplicateKeyOnPath);
    // 128 bytes at most: items that do not fit are refused, not dropped.
    let many: Vec<String> = (0..7).map(|i| format!(r#"{{"vulns":[{{"id":"RUSTSEC-2026-{i:04}"}}]}}"#)).collect();
    let body = format!(r#"{{"results":[{}]}}"#, many.join(","));
    assert_eq!(items(&ok(&batch_q(0, 6), &json_resp(&body))).1.len(), 6, "6 x 20 + 2 = 122 bytes");
    refused(&batch_q(0, 7), &json_resp(&body), Error::TargetTooLong);
}

#[test]
fn a_list_query_is_canonical_and_only_a_list_has_each() {
    let q = batch_q(2, 9);
    assert_eq!(Query::decode(&q.encode()), Ok(q));
    assert_eq!((q.each_level(), q.segment(1)), (Some(1), Some(Seg::Each)));
    let p = [Seg::Key(b"results"), Seg::Each];
    assert!(Query::json(b"application/json", &p, TYPE_STRING, 1, false).is_err(), "SEG_EACH in a scalar query");
    assert!(Query::each(b"application/json", &[Seg::Key(b"results")], 0, 1, TYPE_STRING, 1, false).is_err(), "no SEG_EACH");
    assert!(Query::each(b"application/json", &[Seg::Each, Seg::Each], 0, 1, TYPE_STRING, 1, false).is_err(), "two");
    assert!(Query::each(b"application/json", &p, 0, 0, TYPE_STRING, 1, false).is_err(), "an empty range");
    assert!(Query::each(b"application/json", &p, 65_535, 2, TYPE_STRING, 1, false).is_err(), "an index past u16");
    assert!(Query::each(b"application/json", &p, 65_535, 1, TYPE_STRING, 1, false).is_ok());
    let mut b = q.encode();
    b[8 + 4] = 1; // SEG_EACH's seg_index must be 0
    assert_eq!(Query::decode(&b), Err(Error::InvalidQuery));
}

// ------------------------------------------------------------------ the message splitter

/// Every case above, run again with the splitter beside the extractor (`common::split_check`, which
/// every `run` makes): wherever the extractor reaches the end of a message the splitter ends it at
/// the same byte, wherever the extractor's framing refuses a byte the splitter refuses it with the
/// same code, the splitter refuses no byte before the extractor did, and where the extractor
/// refused the content the splitter framed on to a message `pqtlsn_tls::http` calls whole. The
/// tally says how many cases took each path, so a path no case reaches shows here.
#[test]
fn the_splitter_agrees_with_the_extractor_on_single_messages() {
    let cases: &[fn()] = &[
        control_extracts_number_and_lengths,
        status_must_be_200,
        an_interim_response_before_200_is_skipped,
        version_must_be_http11,
        status_line_shape,
        reason_is_vchar_sp_htab,
        bare_lf_refused,
        bare_cr_refused,
        obs_fold_refused,
        header_name_is_a_token,
        header_value_has_no_ctl,
        line_length_cap,
        header_count_cap,
        content_length_is_digits,
        duplicate_content_length_refused_even_if_equal,
        content_length_with_transfer_encoding_refused,
        transfer_encoding_exactly_chunked,
        duplicate_transfer_encoding_refused,
        content_encoding_only_identity,
        content_type_required_once_and_matching,
        date_parsed_when_present,
        date_required,
        date_must_be_imf_fixdate,
        duplicate_date_refused,
        close_delimited_refused,
        trailing_bytes_refused,
        truncation_refused_at_every_cut,
        chunk_extensions_refused,
        trailers_refused,
        chunk_size_syntax,
        chunk_data_must_end_in_crlf,
        body_size_cap,
        numbers_follow_rfc8259,
        literals_exact,
        structure_commas_and_colons,
        body_must_hold_one_complete_value,
        string_escapes,
        surrogates_must_pair,
        raw_control_chars_in_strings_refused,
        string_content_is_utf8,
        depth_limit,
        escaped_key_on_path_refused,
        duplicate_key_on_path_refused,
        keys_compare_bytewise,
        array_index_segments,
        root_scalar_target,
        target_must_be_scalar,
        target_type_must_match,
        target_length_cap,
        target_must_be_found,
        whole_body_validated_after_target,
        byte_range_extraction,
        a_list_names_each_present_target_and_absent_ones_add_nothing,
        a_list_refuses_a_short_array_another_type_a_container_and_more_than_it_holds,
    ];
    TALLY.with(|t| t.set(SplitTally::default()));
    for case in cases {
        case();
    }
    let t = TALLY.with(|t| t.get());
    eprintln!("{t:?}");
    assert!(t.same_end > 100 && t.same_refusal > 50 && t.framed_past_content > 20 && t.both_mid_message > 100 && t.trailing >= 3, "{t:?}");
}
