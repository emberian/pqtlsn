//! The request grammar every notary seat checks before it helps encrypt a request.
//!
//! A seat never sees the bytes the prover marks private: its copy of the plaintext has zeros
//! there. What it sees is a *template*: the public bytes and the positions of the holes. Unless
//! the template fixes the request's structure and the holes cannot change it, a prover can hide
//! CR LF inside a "redacted header value" and so a header, a body or a second request that no
//! seat ever sees and the server acts on (`tests/malice.rs`).
//!
//! So a seat accepts a template only if it is one HTTP/1.1 request whose structure is entirely
//! public, and each hole carries a [`ByteClass`] the computation enforces on the prover's bytes
//! (`pqtlsn_mpc::session::request_stage`; validity is opened to every party, and in the asymmetric
//! engine it is an output the proof covers):
//!
//! * the request line `METHOD SP target SP HTTP/1.1` is public; the method is one of
//!   [`METHODS`], the target an origin-form path of visible ASCII;
//! * each header line is `name ":" value`, the name a public token and the colon public; holes
//!   only inside values, of class [`ByteClass::Printable`] (`0x20..=0x7E`: no CR, LF, NUL or
//!   DEL), so every line break and the end of the header section are public bytes;
//! * exactly one `Host`, equal to the attested server name; exactly one `Connection: close` (the
//!   notary reads the response until the server closes, and one request is one session);
//!   `Content-Length`, `Host` and `Connection` are public; `Transfer-Encoding`, `Expect`,
//!   `Upgrade`, `TE`, `Trailer`, `Keep-Alive` and `Proxy-Connection` are refused;
//! * a body only for `POST`, `PUT` and `PATCH`, with an exact public `Content-Length` equal to the
//!   bytes after the header section, so nothing can follow it; holes in the body are
//!   [`ByteClass::Any`] (the length fixes the body, whatever its bytes); other methods have no
//!   body and at most `Content-Length: 0`.
//!
//! The rules follow the strict request of panzk's zkTLS exchange (`panzk-zktls/src/session.rs`:
//! "a strict `GET` or `POST` with `Host` equal to the attested server name and an exact
//! `Content-Length`; its credential header values may be hidden as printable ASCII (no CR or LF
//! can hide in them)"), and RFC 9112 sections 3, 5 and 6 for the framing.
//!
//! What it does not stop: a server that parses differently from RFC 9112 for a request that is
//! well formed by it. The statement carries [`template_digest`], and the receipt the template, so
//! a relying party can see exactly what was asked.

use crate::error::{http, Result};
use pqtlsn_crypto::keccak::keccak256_parts;
use std::ops::Range;

/// Methods a seat accepts; not `CONNECT` or `TRACE`, which are not requests for a resource. A
/// `HEAD` response ends with its header section whatever its `Content-Length` says (RFC 9112
/// section 6.3), so its framing needs the method: the request line is the start of the template
/// whose digest the statement carries, and a verifier frames the response by the method there
/// ([`crate::http::completeness`]).
pub const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Headers a template may not carry at all: each changes how the request or the connection is
/// framed.
const REFUSED: [&str; 7] = ["transfer-encoding", "expect", "upgrade", "te", "trailer", "keep-alive", "proxy-connection"];

/// Headers whose value must be public.
const PUBLIC_VALUE: [&str; 3] = ["host", "content-length", "connection"];

/// What a byte of the prover's plaintext may be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ByteClass {
    /// Shown to every seat.
    Public,
    /// Private, and `0x20..=0x7E`: inside a header value it cannot end the line.
    Printable,
    /// Private, any byte: only inside a body whose length a public `Content-Length` fixes.
    Any,
}

impl ByteClass {
    /// The byte that names the class in [`template_digest`] and in stage identifiers.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Printable => 1,
            Self::Any => 2,
        }
    }

    /// Whether `b` is in the class (the clear reference of the in-circuit check).
    #[must_use]
    pub const fn admits(self, b: u8) -> bool {
        match self {
            Self::Public | Self::Any => true,
            Self::Printable => b >= 0x20 && b <= 0x7e,
        }
    }

    #[must_use]
    pub const fn is_private(self) -> bool {
        !matches!(self, Self::Public)
    }
}

/// The class of every byte of an accepted request template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedRequest {
    pub classes: Vec<ByteClass>,
    pub method: String,
    pub target: String,
}

/// Whether a Host value names `host`: the name alone, or the name and a port other than 443
/// (`name:8443`, RFC 9110 7.2: what a client sends to a non-default port). The port is the
/// prover's word: TLS authenticates the server's key, not the port it was reached at.
fn host_names(value: &str, host: &str) -> bool {
    let (name, port) = match value.rsplit_once(':') {
        Some((n, p)) if !host.contains(':') => (n, Some(p)),
        _ => (value, None),
    };
    let port_ok =
        port.is_none_or(|p| !p.starts_with('0') && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|p| p != 443));
    port_ok && name.eq_ignore_ascii_case(host)
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Check `template` (the plaintext as a seat holds it: zeros in the private ranges) with its
/// `private` ranges against the grammar above, for a request to `host`. Returns every byte's class.
pub fn check_request(template: &[u8], private: &[Range<usize>], host: &str) -> Result<CheckedRequest> {
    let mut hole = vec![false; template.len()];
    // One encoding per request: each range nonempty, inside the request, and after the one before
    // it (no overlap, no repeat), so the holes are listed once, in order.
    let mut after = 0;
    for r in private {
        if r.start >= r.end || r.end > template.len() {
            return http("a private range is empty or outside the request");
        }
        if r.start < after {
            return http("the private ranges overlap or are out of order");
        }
        after = r.end;
        hole[r.clone()].fill(true);
    }
    // The end of the header section: the first CR LF CR LF, all four bytes public. Holes before
    // it are header bytes and cannot be CR or LF, so no earlier one can exist in the real bytes.
    let end = (0..template.len().saturating_sub(3))
        .find(|&i| &template[i..i + 4] == b"\r\n\r\n" && !hole[i..i + 4].iter().any(|h| *h))
        .ok_or_else(|| crate::Error::Http("the request has no public end of its header section".into()))?;
    let mut classes = vec![ByteClass::Public; template.len()];
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < end + 2 {
        if hole[i] {
            i += 1;
            continue;
        }
        match template[i] {
            b'\r' if template.get(i + 1) == Some(&b'\n') && !hole[i + 1] => {
                lines.push(start..i);
                i += 2;
                start = i;
            }
            b'\r' | b'\n' => return http("a bare CR or LF in the request head"),
            0x20..=0x7e => i += 1,
            _ => return http("a control or non-ASCII byte in the request head"),
        }
    }
    let (first, headers) = lines.split_first().ok_or_else(|| crate::Error::Http("empty request".into()))?;
    if hole[first.clone()].iter().any(|h| *h) {
        return http("the request line must be public");
    }
    let line = std::str::from_utf8(&template[first.clone()]).expect("checked ASCII");
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return http("the request line is not METHOD SP target SP version");
    };
    if !METHODS.contains(&method) {
        return http(format!("method {method} is not accepted"));
    }
    if !target.starts_with('/') || !target.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return http("the request target is not an origin-form path");
    }
    if version != "HTTP/1.1" {
        return http("the request is not HTTP/1.1");
    }
    let (mut host_seen, mut close_seen, mut content_length) = (0, 0, None::<usize>);
    for l in headers {
        let colon = (l.start..l.end)
            .find(|&j| !hole[j] && template[j] == b':')
            .ok_or_else(|| crate::Error::Http("a header line without a public colon".into()))?;
        let name = &template[l.start..colon];
        if name.is_empty() || hole[l.start..colon].iter().any(|h| *h) || !name.iter().all(|b| tchar(*b)) {
            return http("a header name is not a public token");
        }
        let name = std::str::from_utf8(name).expect("token").to_ascii_lowercase();
        let value_at = colon + 1;
        let private_value = hole[value_at..l.end].iter().any(|h| *h);
        if REFUSED.contains(&name.as_str()) {
            return http(format!("header {name} is not accepted"));
        }
        if private_value && PUBLIC_VALUE.contains(&name.as_str()) {
            return http(format!("the value of {name} must be public"));
        }
        for j in value_at..l.end {
            if hole[j] {
                classes[j] = ByteClass::Printable;
            }
        }
        let value = std::str::from_utf8(&template[value_at..l.end]).map(str::trim);
        match name.as_str() {
            "host" => {
                host_seen += 1;
                if !value.is_ok_and(|v| host_names(v, host)) {
                    return http("Host is not the attested server name");
                }
            }
            "connection" => {
                close_seen += 1;
                if !value.is_ok_and(|v| v.eq_ignore_ascii_case("close")) {
                    return http("Connection must be close");
                }
            }
            "content-length" => {
                let v = value.ok().filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && v.len() <= 9);
                let n = v.and_then(|v| v.parse().ok()).ok_or_else(|| crate::Error::Http("Content-Length is not a number".into()))?;
                if content_length.replace(n).is_some() {
                    return http("more than one Content-Length");
                }
            }
            _ => {}
        }
    }
    if host_seen != 1 || close_seen != 1 {
        return http("exactly one Host and one Connection: close are required");
    }
    let body = end + 4..template.len();
    match method {
        "POST" | "PUT" | "PATCH" => {
            if content_length != Some(body.len()) {
                return http("Content-Length must be exactly the length of the body");
            }
            for j in body {
                if hole[j] {
                    classes[j] = ByteClass::Any;
                }
            }
        }
        _ => {
            if !body.is_empty() || content_length.is_some_and(|n| n != 0) {
                return http(format!("{method} carries no body"));
            }
        }
    }
    Ok(CheckedRequest { classes, method: method.into(), target: target.into() })
}

/// Domain of [`template_digest`].
pub const TEMPLATE_DOMAIN: &[u8] = b"pqtlsn/request-template";

/// The one encoding of a template, as seats receive it and receipts carry it:
/// `u32 len || plaintext with private bytes zeroed || u32 count || count x (u32 start, u32 end)`.
#[must_use]
pub fn encode_template(redacted: &[u8], private: &[Range<usize>]) -> Vec<u8> {
    let mut v = (redacted.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(redacted);
    v.extend_from_slice(&(private.len() as u32).to_be_bytes());
    for r in private {
        v.extend_from_slice(&(r.start as u32).to_be_bytes());
        v.extend_from_slice(&(r.end as u32).to_be_bytes());
    }
    v
}

/// The inverse of [`encode_template`]; refuses anything but an exact encoding whose private bytes
/// are zero.
pub fn decode_template(b: &[u8]) -> Result<(Vec<u8>, Vec<Range<usize>>)> {
    let bad = || crate::Error::Http("malformed request template".into());
    let u32_at = |i: usize| -> Result<usize> { Ok(u32::from_be_bytes(b.get(i..i + 4).ok_or_else(bad)?.try_into().unwrap()) as usize) };
    let len = u32_at(0)?;
    let text = b.get(4..4usize.checked_add(len).ok_or_else(bad)?).ok_or_else(bad)?.to_vec();
    let count = u32_at(4 + len)?;
    if count > text.len() {
        return Err(bad());
    }
    let mut at = 8 + len;
    let mut ranges = Vec::with_capacity(count);
    for _ in 0..count {
        let (s, e) = (u32_at(at)?, u32_at(at + 4)?);
        if s > e || e > text.len() || text[s..e].iter().any(|x| *x != 0) {
            return Err(bad());
        }
        ranges.push(s..e);
        at += 8;
    }
    if at != b.len() {
        return Err(bad());
    }
    Ok((text, ranges))
}

/// `Keccak-256(domain || encoded)` (the legacy `0x01` padding) of an [`encode_template`] encoding:
/// the request as every seat saw it, with its holes. The statement carries it; anyone holding the
/// template recomputes it (`pqtlsn_wire::digest::template_digest`, the same bytes).
#[must_use]
pub fn template_digest(encoded: &[u8]) -> [u8; 32] {
    keccak256_parts(&[TEMPLATE_DOMAIN, encoded])
}

/// Decode, check against the grammar for `host`, and digest a template: what a seat and a
/// verifier both run.
pub fn check_template(encoded: &[u8], host: &str) -> Result<(CheckedRequest, [u8; 32])> {
    let (text, ranges) = decode_template(encoded)?;
    Ok((check_request(&text, &ranges, host)?, template_digest(encoded)))
}

/// The template a seat holds: `plaintext` with every private byte zeroed.
#[must_use]
pub fn redact(plaintext: &[u8], private: &[Range<usize>]) -> Vec<u8> {
    let mut v = plaintext.to_vec();
    for r in private {
        if r.start <= r.end && r.end <= v.len() {
            v[r.clone()].fill(0);
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET: &[u8] = b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer 0123456789\r\nConnection: close\r\n\r\n";

    fn range(req: &[u8], needle: &[u8]) -> Range<usize> {
        let s = req.windows(needle.len()).position(|w| w == needle).unwrap();
        s..s + needle.len()
    }

    #[test]
    fn an_honest_request_with_a_private_header_value_passes() {
        let r = range(GET, b"0123456789");
        let c = check_request(&redact(GET, std::slice::from_ref(&r)), std::slice::from_ref(&r), "notary.test").unwrap();
        assert!(c.classes[r].iter().all(|k| *k == ByteClass::Printable));
        assert_eq!(c.classes.iter().filter(|k| k.is_private()).count(), 10);
        let post = b"POST /x HTTP/1.1\r\nHost: notary.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd";
        let b = range(post, b"abcd");
        let c = check_request(&redact(post, std::slice::from_ref(&b)), std::slice::from_ref(&b), "notary.test").unwrap();
        assert!(c.classes[b].iter().all(|k| *k == ByteClass::Any));
    }

    #[test]
    fn every_structural_deviation_is_refused() {
        let host = "notary.test";
        let ok = |req: &[u8], p: &[Range<usize>]| check_request(&redact(req, p), p, host).is_ok();
        assert!(ok(GET, &[]));
        // Private bytes in the request line, a header name, the colon, the Host value, or across
        // the end of a line.
        for needle in [&b"/v1/models"[..], b"Authorization", b": Bearer", b"notary.test", b"0123456789\r\n", b"close"] {
            assert!(!ok(GET, &[range(GET, needle)]), "{}", String::from_utf8_lossy(needle));
        }
        let refuse = |req: &[u8]| assert!(!ok(req, &[]), "{}", String::from_utf8_lossy(req));
        refuse(b"GET /x HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n");
        // HEAD and OPTIONS, without a body like GET.
        assert!(ok(b"HEAD /x HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n", &[]));
        refuse(b"HEAD /x HTTP/1.1\r\nHost: notary.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd");
        assert!(ok(b"OPTIONS /x HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n", &[]));
        // A port: any but the default (sent without one), canonical decimal.
        assert!(ok(b"GET /x HTTP/1.1\r\nHost: notary.test:8443\r\nConnection: close\r\n\r\n", &[]));
        for bad in
            ["notary.test:443", "notary.test:", "notary.test:08443", "notary.test:65536", "notary.test:84a3", "other.test:8443", "notary.test:8443:1"]
        {
            refuse(format!("GET /x HTTP/1.1\r\nHost: {bad}\r\nConnection: close\r\n\r\n").as_bytes());
        }
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\nHost: notary.test\r\nConnection: close\r\n\r\n");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\n\r\n");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\nConnection: keep-alive\r\n\r\n");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\nExpect: 100-continue\r\n\r\n");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\nGET /y HTTP/1.1\r\n\r\n");
        refuse(b"GET /x HTTP/1.0\r\nHost: notary.test\r\nConnection: close\r\n\r\n");
        refuse(b"BREW /x HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n");
        refuse(b"GET http://a/ HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\nX: y\r\nConnection: close\r\n\r\n");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\n folded\r\nConnection: close\r\n\r\n");
        refuse(b"POST /x HTTP/1.1\r\nHost: notary.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabcd");
        refuse(b"POST /x HTTP/1.1\r\nHost: notary.test\r\nContent-Length: 4\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd");
        refuse(b"GET /x HTTP/1.1\r\nHost: notary.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd");
        // No public end of the header section.
        let h = range(GET, b"\r\n\r\n");
        assert!(!ok(GET, &[h]));
    }

    #[test]
    fn the_digest_names_the_holes() {
        let r = range(GET, b"0123456789");
        let c = check_request(&redact(GET, std::slice::from_ref(&r)), std::slice::from_ref(&r), "notary.test").unwrap();
        assert_eq!(c.classes.iter().filter(|k| k.is_private()).count(), r.len());
        let hidden = encode_template(&redact(GET, std::slice::from_ref(&r)), std::slice::from_ref(&r));
        let (back, digest) = check_template(&hidden, "notary.test").unwrap();
        assert_eq!(back, c);
        assert_ne!(digest, template_digest(&encode_template(GET, &[])));
        // A template whose private bytes are not zero, or with bytes after it, is refused.
        assert!(decode_template(&encode_template(GET, &[r])).is_err());
        assert!(decode_template(&[hidden, vec![0]].concat()).is_err());
        assert!(ByteClass::Printable.admits(b'~') && !ByteClass::Printable.admits(b'\r') && !ByteClass::Printable.admits(0x7f));
    }
}
