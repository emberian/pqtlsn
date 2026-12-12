//! The HTTP/1.1 request the notary client sends, and the completeness check of a response.
//!
//! Nobody can read the response before the release, so the prover cannot delimit it by its HTTP
//! framing: it reads until the server closes (`Connection: close`) or falls silent, and commits to
//! what arrived. After the release, [`completeness`] says whether the decrypted bytes are one whole
//! HTTP/1.1 message answering the request, whose method frames it too (a `HEAD` response ends with
//! its header section), and [`completeness_each`] splits the answers to a session's list of
//! requests, message by message.
//!
//! An interim response (a 1xx other than `101 Switching Protocols`, RFC 9110 section 15.2) is not
//! an answer: it is followed by the final response to the same request, on the same exchange, and
//! the reader skips it (its head, which ends the interim response, RFC 9112 section 6.3) and reads
//! that final response as the answer, as the chain's splitter and extractor do
//! (`pqtlsn_sol_extract`): one rule for both, so an interim response never moves a later response
//! onto another request. An interim response carrying `Content-Length` or `Transfer-Encoding`
//! (which RFC 9110 section 8.6 and RFC 9112 section 6.1 forbid a server to send) and a `101` are
//! refused, as the chain refuses them.

use crate::error::{http, Error, Result};

fn reject_ctl(label: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return http(format!("CRLF/NUL injection in {label}"));
    }
    Ok(())
}

/// Build a strict HTTP/1.1 GET request. `headers` are `(name, value)`; the caller owns any cookie
/// or authorization secrets they contain.
pub fn build_get_request(host: &str, path: &str, headers: &[(String, String)]) -> Result<Vec<u8>> {
    let mut out = request_line("GET", host, path)?;
    out.extend_from_slice(format!("Host: {host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\n").as_bytes());
    push_headers(&mut out, headers)?;
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(out)
}

/// Build a strict HTTP/1.1 POST request with `body` and its exact `Content-Length`. The caller's
/// `headers` come right after the request line, so that with a key-update split
/// (`pqtlsn_mpc::keyupdate`) only the request line and those lines are encrypted inside the
/// computation when they hold the hidden values.
pub fn build_post_request(host: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Vec<u8>> {
    let mut out = request_line("POST", host, path)?;
    push_headers(&mut out, headers)?;
    out.extend_from_slice(format!("Host: {host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    Ok(out)
}

fn request_line(method: &str, host: &str, path: &str) -> Result<Vec<u8>> {
    reject_ctl("host", host)?;
    if path.is_empty() || !path.starts_with('/') {
        return http("HTTPS URL path must be absolute");
    }
    reject_ctl("path", path)?;
    Ok(format!("{method} {path} HTTP/1.1\r\n").into_bytes())
}

fn push_headers(out: &mut Vec<u8>, headers: &[(String, String)]) -> Result<()> {
    for (name, value) in headers {
        if name.is_empty() || !name.bytes().all(|b| matches!(b, b'!'..=b'~') && b != b':' && b != b' ') {
            return http("invalid HTTP header field name");
        }
        reject_ctl("HTTP header value", value)?;
        if ["host", "content-length", "connection", "transfer-encoding"].iter().any(|h| name.eq_ignore_ascii_case(h)) {
            return http(format!("the {name} header is set by the request builder"));
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    Ok(())
}

fn parse_content_length(headers: &[(String, Vec<u8>)]) -> Result<Option<usize>> {
    let mut found = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let text = std::str::from_utf8(value).map_err(|_| Error::Http("non-ASCII Content-Length".into()))?;
            if !text.bytes().all(|b| b.is_ascii_digit()) {
                return http("non-numeric Content-Length");
            }
            let n = text.parse::<usize>().map_err(|_| Error::Http("Content-Length overflow".into()))?;
            if found.replace(n).is_some_and(|old| old != n) {
                return http("conflicting Content-Length headers");
            }
        }
    }
    Ok(found)
}

fn is_chunked(headers: &[(String, Vec<u8>)]) -> bool {
    headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && String::from_utf8_lossy(v).split(',').any(|x| x.trim().eq_ignore_ascii_case("chunked"))
    })
}

fn parse_head(response: &[u8]) -> Result<Option<(usize, u16, String, Vec<(String, Vec<u8>)>)>> {
    let Some(pos) = response.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head_len = pos + 4;
    let head = &response[..pos];
    let text = std::str::from_utf8(head).map_err(|_| Error::Http("response head is not UTF-8/ASCII".into()))?;
    let mut lines = text.split("\r\n");
    let status = lines.next().ok_or_else(|| Error::Http("empty response head".into()))?;
    let mut sp = status.splitn(3, ' ');
    if sp.next() != Some("HTTP/1.1") && !status.starts_with("HTTP/1.0 ") {
        return http("unsupported HTTP response version");
    }
    let code = sp.next().and_then(|s| s.parse::<u16>().ok()).ok_or_else(|| Error::Http("malformed status line".into()))?;
    if !(100..=999).contains(&code) {
        return http("HTTP status code outside valid range");
    }
    let reason = sp.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(|| Error::Http("malformed response header line".into()))?;
        if name.is_empty() {
            return http("empty response header name");
        }
        headers.push((name.to_string(), value.trim_start().as_bytes().to_vec()));
    }
    Ok(Some((head_len, code, reason, headers)))
}

fn decode_chunked(mut input: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
    let mut body = Vec::new();
    let mut consumed = 0;
    loop {
        let Some(line_end) = input.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&input[..line_end]).map_err(|_| Error::Http("non-ASCII chunk size".into()))?;
        let size_text = line.split(';').next().unwrap_or("");
        if size_text.is_empty() || size_text.len() > 12 || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return http("malformed chunk size");
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| Error::Http("chunk size overflow".into()))?;
        let after_line = line_end + 2;
        if size == 0 {
            // last-chunk is followed by an (empty) trailer section and a final CRLF; unlike a
            // non-zero chunk there is no zero-byte chunk-data plus data-terminating CRLF.
            if input.len() < after_line + 2 {
                return Ok(None);
            }
            if &input[after_line..after_line + 2] != b"\r\n" {
                return http("non-empty or malformed HTTP trailers");
            }
            consumed += after_line + 2;
            return Ok(Some((body, consumed)));
        }
        if input.len() < after_line + size + 2 {
            return Ok(None);
        }
        let chunk_start = after_line;
        let chunk_end = chunk_start + size;
        body.extend_from_slice(&input[chunk_start..chunk_end]);
        if &input[chunk_end..chunk_end + 2] != b"\r\n" {
            return http("missing CRLF after chunk");
        }
        consumed += chunk_end + 2;
        input = &input[chunk_end + 2..];
    }
}

/// Whether a decrypted response is one whole HTTP/1.1 message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completeness {
    /// The head and a body delimited by `Content-Length` or the last chunk (or a status that has
    /// no body); bytes after the message are not allowed.
    Complete,
    /// No `Content-Length` and not chunked: the body runs to the end of the connection, so it is
    /// complete exactly when the record stream ended with `close_notify`.
    CloseDelimited,
    /// The head, the declared length or the last chunk is missing.
    Truncated,
}

/// Whether the answer to a `method` request with status `code` has no body whatever its headers
/// say (RFC 9112 section 6.3, rule 1): the answer to `HEAD` (whose `Content-Length` is the one a
/// `GET` would have been answered with), and `204`, `304` (a `304` carries the `Content-Length`
/// of the representation it stands for). An interim 1xx is no answer ([`interim`]).
fn bodiless(method: &str, code: u16) -> bool {
    method == "HEAD" || code == 204 || code == 304
}

/// Whether `code` is an interim response's: a 1xx other than `101 Switching Protocols`
/// (`pqtlsn_sol_extract::interim`, the chain's rule).
#[must_use]
pub fn interim(code: u16) -> bool {
    (100..200).contains(&code) && code != 101
}

/// The first message of `bytes` answering a `method` request, after any interim responses
/// ([`interim`]), which it skips: `Ok(None)` without the final response's whole head; else its
/// completeness, the bytes it spans (the interim responses' included) and its body (decoded, when
/// it is whole).
fn message(bytes: &[u8], method: &str) -> Result<Option<(Completeness, usize, Vec<u8>)>> {
    let mut skipped = 0;
    let (head_len, code, headers) = loop {
        let Some((head_len, code, _reason, headers)) = parse_head(&bytes[skipped..])? else {
            return Ok(None);
        };
        if code == 101 {
            return http("101 Switching Protocols: the connection left HTTP");
        }
        if !interim(code) {
            break (skipped + head_len, code, headers);
        }
        if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding")) {
            return http("an interim (1xx) response with a framing header");
        }
        skipped += head_len;
    };
    let body = &bytes[head_len..];
    if bodiless(method, code) {
        return Ok(Some((Completeness::Complete, head_len, Vec::new())));
    }
    if is_chunked(&headers) {
        return Ok(Some(match decode_chunked(body)? {
            Some((b, used)) => (Completeness::Complete, head_len + used, b),
            None => (Completeness::Truncated, bytes.len(), Vec::new()),
        }));
    }
    if let Some(len) = parse_content_length(&headers)? {
        return Ok(Some(match body.get(..len) {
            Some(b) => (Completeness::Complete, head_len + len, b.to_vec()),
            None => (Completeness::Truncated, bytes.len(), Vec::new()),
        }));
    }
    Ok(Some((Completeness::CloseDelimited, bytes.len(), body.to_vec())))
}

/// [`Completeness`] of `response` as the answer to a request with `method`. The method frames the
/// response as much as its bytes do: a `HEAD` response ends with its header section, whatever its
/// `Content-Length` says. A verifier reads the method from the request template the receipt
/// carries, whose digest the seats signed (`pqtlsn_mpc::receipt`), never from the response.
///
/// Malformed heads, conflicting lengths and trailing bytes after a delimited message are errors.
pub fn completeness(response: &[u8], method: &str) -> Result<Completeness> {
    match completeness_each(response, &[method])?.as_slice() {
        [] => Ok(Completeness::Truncated),
        [c] => Ok(*c),
        _ => unreachable!("one method, at most one message"),
    }
}

/// The body of a whole HTTP/1.1 response to a request with `method`, as its framing delimits it:
/// none for a `HEAD` request or a bodiless status, the chunks decoded, the `Content-Length` bytes,
/// or the rest of a close-delimited message. `None` if the head is incomplete or the body is cut
/// short ([`Completeness::Truncated`]).
pub fn body(response: &[u8], method: &str) -> Result<Option<Vec<u8>>> {
    Ok(body_each(response, &[method])?.pop().flatten())
}

/// The messages of a stream that answers a session's requests in order, `methods[i]` being the
/// method of request `i` (from the templates the seats signed): one [`Completeness`] per message
/// present. A message cut short is the last entry ([`Completeness::Truncated`]); a stream that ends
/// cleanly after `k` whole messages has `k` entries; a body with neither length nor chunks runs to
/// the end of the stream ([`Completeness::CloseDelimited`]) and so is the last. Bytes after the
/// answer to the last request, a malformed head and conflicting lengths are errors.
pub fn completeness_each(stream: &[u8], methods: &[&str]) -> Result<Vec<Completeness>> {
    Ok(split(stream, methods)?.into_iter().map(|(c, _)| c).collect())
}

/// [`completeness_each`]'s messages' bodies: each whole message's ([`body`]), `None` for a message
/// cut short.
pub fn body_each(stream: &[u8], methods: &[&str]) -> Result<Vec<Option<Vec<u8>>>> {
    Ok(split(stream, methods)?.into_iter().map(|(c, b)| (c != Completeness::Truncated).then_some(b)).collect())
}

fn split(stream: &[u8], methods: &[&str]) -> Result<Vec<(Completeness, Vec<u8>)>> {
    let mut out = Vec::with_capacity(methods.len());
    let mut at = 0;
    for method in methods {
        if at == stream.len() {
            return Ok(out);
        }
        let Some((c, used, body)) = message(&stream[at..], method)? else {
            out.push((Completeness::Truncated, Vec::new()));
            return Ok(out);
        };
        at += used;
        out.push((c, body));
        if c != Completeness::Complete {
            return Ok(out);
        }
    }
    if at != stream.len() {
        return http("bytes after the end of the HTTP message");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET: &str = "GET";

    #[test]
    fn the_body_is_what_the_framing_delimits() {
        let len = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(body(len, GET).unwrap().as_deref(), Some(&b"hello"[..]));
        assert_eq!(body(&len[..len.len() - 1], GET).unwrap(), None, "cut short");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(body(chunked, GET).unwrap().as_deref(), Some(&b"abcde"[..]));
        let closed = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nto the end";
        assert_eq!(body(closed, GET).unwrap().as_deref(), Some(&b"to the end"[..]));
        assert_eq!(body(b"HTTP/1.1 200 OK\r\nContent-Le", GET).unwrap(), None, "no whole head");
    }

    #[test]
    fn requests_are_strict() {
        let r = build_get_request("example.com", "/a?b", &[("Authorization".into(), "Bearer x".into())]).unwrap();
        assert_eq!(
            r,
            b"GET /a?b HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nAuthorization: Bearer x\r\nConnection: close\r\n\r\n"
        );
        assert!(build_get_request("example.com", "a", &[]).is_err());
        assert!(build_get_request("example.com", "/\r\nX: y", &[]).is_err());
        assert!(build_get_request("example.com", "/", &[("X".into(), "a\r\nY: b".into())]).is_err());
        assert!(build_get_request("example.com", "/", &[("Bad Name".into(), "v".into())]).is_err());
        assert!(build_get_request("example.com", "/", &[("host".into(), "evil.test".into())]).is_err());
        let p = build_post_request("example.com", "/v1", &[("x-api-key".into(), "k".into())], b"{}").unwrap();
        assert_eq!(
            p,
            b"POST /v1 HTTP/1.1\r\nx-api-key: k\r\nHost: example.com\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        );
        assert!(crate::request::check_templates(&crate::request::encode_template(&p, &[]), "example.com").is_ok());
        assert!(build_post_request("example.com", "/", &[("Content-Length".into(), "9".into())], b"{}").is_err());
    }
    #[test]
    fn completeness_is_decided_by_the_framing() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        assert_eq!(completeness(&[&head[..], b"hello"].concat(), GET).unwrap(), Completeness::Complete);
        assert_eq!(completeness(&[&head[..], b"hel"].concat(), GET).unwrap(), Completeness::Truncated);
        assert!(completeness(&[&head[..], b"hello!"].concat(), GET).is_err());
        assert_eq!(completeness(b"HTTP/1.1 200 OK\r\nContent-Le", GET).unwrap(), Completeness::Truncated);
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(completeness(chunked, GET).unwrap(), Completeness::Complete);
        assert_eq!(completeness(&chunked[..chunked.len() - 5], GET).unwrap(), Completeness::Truncated);
        assert_eq!(completeness(b"HTTP/1.1 200 OK\r\n\r\nanything", GET).unwrap(), Completeness::CloseDelimited);
        assert_eq!(completeness(b"HTTP/1.1 204 No Content\r\n\r\n", GET).unwrap(), Completeness::Complete);
        // Audit N1: a 304 with the representation's Content-Length has no body, and is whole.
        let not_modified = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 1200\r\nETag: \"x\"\r\n\r\n";
        assert_eq!(completeness(not_modified, GET).unwrap(), Completeness::Complete);
        assert_eq!(body(not_modified, GET).unwrap().as_deref(), Some(&b""[..]));
        assert!(completeness(&[&not_modified[..], b"x"].concat(), GET).is_err(), "bytes after a bodiless response");
        // The control: a 200 with the same length and no body is still cut short.
        assert_eq!(completeness(b"HTTP/1.1 200 OK\r\nContent-Length: 1200\r\n\r\n", GET).unwrap(), Completeness::Truncated);
        assert!(completeness(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx", GET).is_err());
    }

    /// A stream of answers splits message by message by each request's method; it ends early
    /// cleanly, or with a message cut short, or runs close-delimited only as its last.
    #[test]
    fn a_stream_splits_into_the_answers_to_each_request() {
        let a = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec();
        let b = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n".to_vec();
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec();
        let h = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n".to_vec();
        let whole = [a.clone(), b.clone(), c.clone(), h.clone()].concat();
        let m = ["GET", "GET", "GET", "HEAD"];
        use Completeness::{CloseDelimited, Complete, Truncated};
        assert_eq!(completeness_each(&whole, &m).unwrap(), [Complete; 4]);
        assert_eq!(body_each(&whole, &m).unwrap(), [Some(b"hi".to_vec()), Some(vec![]), Some(b"abc".to_vec()), Some(vec![])]);
        // The HEAD answer read as a GET's is cut short: the method frames it.
        assert_eq!(completeness_each(&whole, &["GET"; 4]).unwrap(), [Complete, Complete, Complete, Truncated]);
        // Two whole answers, then the stream ends.
        assert_eq!(completeness_each(&[a.clone(), b.clone()].concat(), &m).unwrap(), [Complete, Complete]);
        // The third cut mid-way: the last entry.
        let cut = [a.clone(), b.clone(), c[..c.len() - 3].to_vec()].concat();
        assert_eq!(completeness_each(&cut, &m).unwrap(), [Complete, Complete, Truncated]);
        assert_eq!(body_each(&cut, &m).unwrap()[2], None);
        // Bytes after the last answer, and a close-delimited body that is not last.
        assert!(completeness_each(&[whole.clone(), b"x".to_vec()].concat(), &m).is_err());
        let open = b"HTTP/1.1 200 OK\r\n\r\nto the end".to_vec();
        assert_eq!(completeness_each(&[a.clone(), open.clone()].concat(), &["GET", "GET"]).unwrap(), [Complete, CloseDelimited]);
        assert_eq!(completeness_each(&[open, a].concat(), &["GET", "GET"]).unwrap(), [CloseDelimited]);
    }

    /// An interim response is skipped and the final one is the answer, alone or in a list: it
    /// never counts as a message. A stream that ends after one is the answer cut short; a `101`
    /// and an interim response with a framing header are refused.
    #[test]
    fn an_interim_response_is_skipped_and_the_final_one_answers() {
        use Completeness::{Complete, Truncated};
        let a = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec();
        let early = b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n".to_vec();
        let cont = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
        assert_eq!(body(&[early.clone(), a.clone()].concat(), GET).unwrap().as_deref(), Some(&b"hi"[..]));
        assert_eq!(completeness(&[cont.clone(), early.clone(), a.clone()].concat(), GET).unwrap(), Complete);
        let list = [a.clone(), early.clone(), a.clone(), a.clone()].concat();
        assert_eq!(completeness_each(&list, &[GET; 3]).unwrap(), [Complete; 3], "three answers, not four messages");
        assert_eq!(completeness_each(&[a.clone(), early.clone()].concat(), &[GET; 2]).unwrap(), [Complete, Truncated], "cut after an interim");
        assert!(completeness(&[b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n".to_vec(), a.clone()].concat(), GET).is_err());
        assert!(completeness(&[b"HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\n".to_vec(), a.clone()].concat(), GET).is_err());
        assert!(completeness_each(&[a.clone(), early].concat(), &[GET]).is_err(), "an interim after the last answer is bytes after it");
    }

    /// A HEAD response carries the Content-Length its GET would have had, and ends with its
    /// header section: the method decides.
    #[test]
    fn a_head_response_ends_with_its_headers() {
        let head = "HEAD";
        let r = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1234\r\n\r\n";
        assert_eq!(completeness(r, head).unwrap(), Completeness::Complete);
        assert_eq!(body(r, head).unwrap().as_deref(), Some(&b""[..]));
        // The same bytes answering GET are cut short.
        assert_eq!(completeness(r, GET).unwrap(), Completeness::Truncated);
        assert_eq!(body(r, GET).unwrap(), None);
        // Chunked or close-delimited, a HEAD response is still whole at its header section.
        for r in [&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..], b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"] {
            assert_eq!(completeness(r, head).unwrap(), Completeness::Complete);
            assert_ne!(completeness(r, GET).unwrap(), Completeness::Complete);
        }
        // A byte after the header section is not part of a HEAD response.
        assert!(completeness(&[&r[..], b"{"].concat(), head).is_err());
        assert_eq!(completeness(&r[..r.len() - 2], head).unwrap(), Completeness::Truncated, "no whole head");
    }
}
