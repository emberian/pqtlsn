//! Shared by the integration tests: drivers, a xorshift PRNG, a simple buffered reference, and a
//! generator of random HTTP responses.
#![allow(dead_code)]

use pqtlsn_sol_extract::*;

pub fn json_q(path: &[Seg<'_>], ty: u8) -> Query {
    Query::json(b"application/json", path, ty, 4096, false).unwrap()
}

/// The default query: `/data/price`, a number.
pub fn price_q() -> Query {
    json_q(&[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER)
}

pub fn run(q: &Query, resp: &[u8]) -> Result<Output, Error> {
    split_check(q, resp);
    let mut x = Extractor::new();
    x.feed(q, resp)?;
    x.finish(q)
}

/// How the splitter and the extractor stood on one response ([`split_check`]), counted per thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SplitTally {
    /// The extractor reached the end of the message: the splitter ended it at the same byte.
    pub same_end: usize,
    /// The extractor's framing refused a byte: the splitter refused the same byte, same code.
    pub same_refusal: usize,
    /// The extractor refused for the response's content (status, content type, date, size,
    /// JSON): the splitter framed on, to the message's end or to a framing refusal of its own.
    pub framed_past_content: usize,
    /// The splitter refused where the extractor had already refused for content.
    pub refused_after_content: usize,
    /// The message never ended (cut): neither refused, the splitter mid-message.
    pub both_mid_message: usize,
    /// The extractor reached the end and refused a later byte (`TrailingBytes`): the splitter
    /// ended the message at the same byte and read the rest as the next message's start.
    pub trailing: usize,
}

thread_local! {
    pub static TALLY: std::cell::Cell<SplitTally> = std::cell::Cell::new(SplitTally::default());
}

fn tally(f: impl FnOnce(&mut SplitTally)) {
    TALLY.with(|t| {
        let mut v = t.get();
        f(&mut v);
        t.set(v);
    });
}

/// The extractor's refusals of the framing, which the splitter makes too. Every other refusal is
/// of the response's content, which the splitter does not read; `BadStatus` and `BodyTooLarge`
/// are either (a 1xx or a length past `u32::MAX` is framing; a 404 or a body past `max_body` is
/// content), and the splitter's verdict on them is checked for what it is.
pub fn framing(e: Error) -> bool {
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

/// The splitter against the extractor on `resp`, both fed a byte at a time (so each verdict is
/// placed at its byte), and the splitter fed `resp` whole and at every cut of a few: wherever the
/// extractor reaches the end of the message, the splitter ends it at the same byte; wherever the
/// extractor's framing refuses a byte, the splitter refuses that byte with the same code; the
/// splitter never refuses a byte before the extractor has refused one; and where the extractor
/// refused for content, the message the splitter ends is one `pqtlsn_tls::http` calls whole.
pub fn split_check(q: &Query, resp: &[u8]) {
    // The extractor: the byte after which its message is done, its first refusal and where.
    let mut x = Extractor::new();
    let (mut done, mut xerr) = (None, None);
    for (i, b) in resp.iter().enumerate() {
        if let Err(e) = x.feed(q, std::slice::from_ref(b)) {
            xerr = Some((i, e));
            break;
        }
        if done.is_none() && x.done() {
            done = Some(i + 1);
        }
    }
    // The splitter, the same way: the first message's end, or its refusal.
    let mut s = Splitter::new();
    let (mut end, mut serr) = (None, None);
    for (i, b) in resp.iter().enumerate() {
        match s.feed(std::slice::from_ref(b)) {
            Ok(Some(1)) => {
                end = Some(i + 1);
                break;
            }
            Ok(Some(n)) => panic!("one byte fed, {n} consumed"),
            Ok(None) => {}
            Err(e) => {
                serr = Some((i, e));
                break;
            }
        }
    }
    // Whole, and in pieces: the same first message.
    let whole = Splitter::new().feed(resp);
    match (end, serr) {
        (Some(n), _) => assert_eq!(whole, Ok(Some(n)), "whole feed: {}", String::from_utf8_lossy(resp)),
        (None, Some((_, e))) => assert_eq!(whole, Err(e), "whole feed: {}", String::from_utf8_lossy(resp)),
        (None, None) => assert_eq!(whole, Ok(None)),
    }
    for cut in [1, 7, resp.len() / 2] {
        let mut p = Splitter::new();
        let first = p.feed(&resp[..cut.min(resp.len())]);
        let got = match first {
            Ok(None) => p.feed(&resp[cut.min(resp.len())..]).map(|o| o.map(|n| n + cut.min(resp.len()))),
            other => other,
        };
        assert_eq!(got, whole, "cut at {cut}: {}", String::from_utf8_lossy(resp));
    }
    let ctx = || String::from_utf8_lossy(resp).into_owned();
    // The splitter refuses nothing the extractor has not refused already.
    if let Some((j, e)) = serr {
        let (i, xe) = xerr.unwrap_or_else(|| panic!("the splitter refused byte {j} ({e:?}) and the extractor nothing: {}", ctx()));
        assert!(i <= j, "the splitter refused byte {j} ({e:?}) before the extractor's {i} ({xe:?}): {}", ctx());
    }
    match (done, xerr) {
        (Some(k), Some((i, Error::TrailingBytes))) => {
            assert_eq!((end, i), (Some(k), k), "{}", ctx());
            tally(|t| t.trailing += 1);
        }
        (Some(k), None) => {
            assert_eq!(end, Some(k), "the extractor's message ends after byte {k}: {}", ctx());
            tally(|t| t.same_end += 1);
        }
        (Some(k), Some((i, e))) => panic!("the extractor ended at {k} and refused byte {i} with {e:?}"),
        (None, Some((i, e))) if framing(e) || (e == Error::BodyTooLarge && serr.is_some_and(|(j, _)| j == i)) => {
            assert_eq!(serr, Some((i, e)), "the extractor's framing refused byte {i}: {}", ctx());
            tally(|t| t.same_refusal += 1);
        }
        (None, Some((_, Error::BadStatus))) if serr.is_some_and(|(_, se)| se == Error::BadStatus) => {
            // A 101, or a status outside 100 to 599: refused by both at the status's last digit
            // (of the final response, after any interim ones).
            let (j, _) = serr.unwrap();
            assert!(resp.get(j - 2..=j).is_some_and(|d| d == b"101" || d[0] == b'0' || d[0] > b'5'), "{}", ctx());
            tally(|t| t.same_refusal += 1);
        }
        (None, Some(_)) => {
            match (end, serr) {
                (Some(n), _) => {
                    // The one known disagreement (as in the fuzz target): a Content-Length value
                    // with trailing whitespace, which RFC 9110 allows and `pqtlsn_tls::http` refuses.
                    // The final response's head: after the interim responses both skip.
                    let mut start = 0;
                    let head_end = loop {
                        let end = resp[start..].windows(4).position(|w| w == b"\r\n\r\n").map_or(resp.len(), |e| start + e);
                        let line = &resp[start..];
                        if end < resp.len() && line.starts_with(b"HTTP/1.1 1") && !line.starts_with(b"HTTP/1.1 101") {
                            start = end + 4;
                            continue;
                        }
                        break end;
                    };
                    let cl_ows = resp[start..head_end].split(|&c| c == b'\n').any(|line| {
                        let line = line.strip_suffix(b"\r").unwrap_or(line);
                        line.len() > 15 && line[..15].eq_ignore_ascii_case(b"content-length:") && matches!(line.last(), Some(b' ' | b'\t'))
                    });
                    let whole = pqtlsn_tls::http::completeness(&resp[..n], "GET");
                    assert!(
                        cl_ows || matches!(whole, Ok(pqtlsn_tls::http::Completeness::Complete)),
                        "the splitter's message is not whole ({whole:?}): {}",
                        ctx()
                    );
                    tally(|t| t.framed_past_content += 1);
                }
                (None, Some(_)) => tally(|t| t.refused_after_content += 1),
                (None, None) => tally(|t| t.framed_past_content += 1),
            }
        }
        (None, None) => {
            assert_eq!((end, serr), (None, None), "neither ended: {}", ctx());
            tally(|t| t.both_mid_message += 1);
        }
    }
}

/// Run with the response split at the sorted positions `cuts`, the way the program does: the
/// state lives in account bytes, each feed runs on a speculative copy that is committed on
/// success.
pub fn run_cuts(q: &Query, resp: &[u8], cuts: &[usize]) -> Result<Output, Error> {
    let mut committed = vec![0u64; Extractor::SIZE / 8];
    let mut speculative = vec![0u64; Extractor::SIZE / 8];
    let mut at = 0;
    let mut ends: Vec<usize> = cuts.iter().copied().filter(|&c| c <= resp.len()).collect();
    ends.push(resp.len());
    for end in ends {
        let end = end.max(at);
        speculative.copy_from_slice(&committed);
        let spec = Extractor::from_bytes_mut(bytemuck(&mut speculative)).unwrap();
        spec.feed(q, &resp[at..end])?;
        committed.copy_from_slice(&speculative);
        at = end;
    }
    let st = Extractor::from_bytes_mut(bytemuck(&mut committed)).unwrap();
    st.finish(q)
}

fn bytemuck(v: &mut [u64]) -> &mut [u8] {
    let len = v.len() * 8;
    // SAFETY: u64 storage reinterpreted as bytes of the same length; u8 has no alignment needs.
    unsafe { std::slice::from_raw_parts_mut(v.as_mut_ptr().cast::<u8>(), len) }
}

/// What `q` reads of `resp`, which it must accept: read whole (`WHOLE`) and at the value's first
/// occurrence alike, with the same output.
pub fn ok(q: &Query, resp: &[u8]) -> Output {
    let whole = match run(&q.read_whole(), resp) {
        Ok(o) => o,
        Err(e) => panic!("refused with {e:?}: {}", String::from_utf8_lossy(resp)),
    };
    assert_eq!(run(q, resp), Ok(whole), "the first match differs from the whole reading: {}", String::from_utf8_lossy(resp));
    whole
}

/// `q`, reading the whole body (`WHOLE`), refuses `resp` with `want`: the rules of the body after
/// the value are the whole reading's.
pub fn refused(q: &Query, resp: &[u8], want: Error) {
    match run(&q.read_whole(), resp) {
        Err(e) if e == want => {}
        other => panic!("expected {want:?}, got {other:?}: {}", String::from_utf8_lossy(resp)),
    }
}

/// `HTTP/1.1 200 OK`, `headers` (each ending in CRLF), a `Content-Length` for `body`, `body`.
pub fn cl_resp(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

/// JSON response with the standard content type.
pub fn json_resp(body: &str) -> Vec<u8> {
    cl_resp("Content-Type: application/json\r\n", body.as_bytes())
}

pub fn chunk_encode(body: &[u8], sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    let mut i = 0;
    while at < body.len() {
        let n = sizes.get(i).copied().unwrap_or(body.len()).max(1).min(body.len() - at);
        out.extend_from_slice(format!("{n:x}\r\n").as_bytes());
        out.extend_from_slice(&body[at..at + n]);
        out.extend_from_slice(b"\r\n");
        at += n;
        i += 1;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

// ------------------------------------------------------------------ PRNG

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }
    /// True with probability `pct` percent.
    pub fn pct(&mut self, pct: usize) -> bool {
        self.below(100) < pct
    }
    pub fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T {
        &s[self.below(s.len())]
    }
}

// ------------------------------------------------------------------ dates (independent of the crate)

const DAY_NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTH_NAMES: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn month_len(y: u64, m: usize) -> u64 {
    [31, if leap(y) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m]
}

/// IMF-fixdate of Unix time `t`, by counting years and months.
pub fn format_date(t: u64) -> String {
    let (mut days, rem) = (t / 86400, t % 86400);
    let dow = (days + 4) % 7;
    let mut y = 1970;
    while days >= if leap(y) { 366 } else { 365 } {
        days -= if leap(y) { 366 } else { 365 };
        y += 1;
    }
    let mut m = 0;
    while days >= month_len(y, m) {
        days -= month_len(y, m);
        m += 1;
    }
    format!("{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT", DAY_NAMES[dow as usize], days + 1, MONTH_NAMES[m], y, rem / 3600, rem / 60 % 60, rem % 60)
}

/// Reference IMF-fixdate parser: the inverse of `format_date`, by counting.
pub fn ref_parse_date(s: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(s).ok()?;
    if s.len() != 29 || &s[3..5] != ", " || &s[25..] != " GMT" {
        return None;
    }
    let num = |a: usize, b: usize| -> Option<u64> {
        let t = s.get(a..b)?;
        if t.bytes().all(|c| c.is_ascii_digit()) {
            t.parse().ok()
        } else {
            None
        }
    };
    let dow = DAY_NAMES.iter().position(|d| *d == &s[0..3])? as u64;
    let day = num(5, 7)?;
    let m = MONTH_NAMES.iter().position(|d| *d == &s[8..11])?;
    let y = num(12, 16)?;
    let (h, mi, se) = (num(17, 19)?, num(20, 22)?, num(23, 25)?);
    if [7, 11, 16].iter().any(|&i| &s[i..i + 1] != " ") || &s[19..20] != ":" || &s[22..23] != ":" {
        return None;
    }
    if y < 1970 || day == 0 || day > month_len(y, m) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let mut days = 0;
    for yy in 1970..y {
        days += if leap(yy) { 366 } else { 365 };
    }
    for mm in 0..m {
        days += month_len(y, mm);
    }
    days += day - 1;
    if (days + 4) % 7 != dow {
        return None;
    }
    Some(days * 86400 + h * 3600 + mi * 60 + se)
}

// ------------------------------------------------------------------ the buffered reference

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefOut {
    pub kind: u8,
    pub value: Vec<u8>,
    pub date: u64,
    pub body_len: u64,
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn vchar_ows(b: u8) -> bool {
    (0x21..=0x7e).contains(&b) || b == b' ' || b == b'\t'
}

fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

/// The reference: buffer the whole response, parse it with straightforward code. Interim responses
/// (a 1xx but 101) are skipped first, each head held to the head rules and carrying no framing
/// header.
pub fn reference(q: &Query, mut resp: &[u8]) -> Result<RefOut, String> {
    while resp.len() >= 13
        && resp.starts_with(b"HTTP/1.1 1")
        && resp[10..12].iter().all(u8::is_ascii_digit)
        && &resp[9..12] != b"101"
        && resp[12] == b' '
    {
        let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no end of an interim head")?;
        for (i, &b) in resp[..pos + 4].iter().enumerate() {
            if (b == b'\r' && resp.get(i + 1) != Some(&b'\n')) || (b == b'\n' && (i == 0 || resp[i - 1] != b'\r')) {
                return Err("bare CR or LF".into());
            }
        }
        let mut lines = resp[..pos].split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        let status = lines.next().unwrap();
        if status.len() > 8192 || !status[13..].iter().all(|&b| vchar_ows(b)) {
            return Err("interim status line".into());
        }
        let mut n = 0;
        for line in lines {
            n += 1;
            if line.len() > 8192 || matches!(line.first(), Some(b' ' | b'\t')) {
                return Err("interim header line".into());
            }
            let colon = line.iter().position(|&b| b == b':').ok_or("no colon")?;
            let (name, value) = (&line[..colon], &line[colon + 1..]);
            if name.is_empty() || !name.iter().all(|&b| tchar(b)) || !value.iter().all(|&b| vchar_ows(b)) {
                return Err("interim header".into());
            }
            if name.eq_ignore_ascii_case(b"content-length") || name.eq_ignore_ascii_case(b"transfer-encoding") {
                return Err("interim framing".into());
            }
        }
        if n > 100 {
            return Err("too many headers".into());
        }
        resp = &resp[pos + 4..];
    }
    let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no end of head")?;
    let head = &resp[..pos];
    for (i, &b) in resp[..pos + 4].iter().enumerate() {
        if b == b'\r' && resp.get(i + 1) != Some(&b'\n') {
            return Err("bare CR".into());
        }
        if b == b'\n' && (i == 0 || resp[i - 1] != b'\r') {
            return Err("bare LF".into());
        }
    }
    let mut lines = head.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status = lines.next().unwrap();
    if status.len() > 8192 {
        return Err("long line".into());
    }
    let reason = status.strip_prefix(b"HTTP/1.1 200 ").ok_or("status line")?;
    if !reason.iter().all(|&b| vchar_ows(b)) {
        return Err("reason".into());
    }
    let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for line in lines {
        if line.len() > 8192 {
            return Err("long line".into());
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return Err("obs-fold".into());
        }
        let colon = line.iter().position(|&b| b == b':').ok_or("no colon")?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() || !name.iter().all(|&b| tchar(b)) {
            return Err("name".into());
        }
        if !value.iter().all(|&b| vchar_ows(b)) {
            return Err("value".into());
        }
        hdrs.push((name.to_ascii_lowercase(), trim_ows(value).to_vec()));
    }
    if hdrs.len() > 100 {
        return Err("too many headers".into());
    }
    let all = |n: &str| hdrs.iter().filter(|(k, _)| k == n.as_bytes()).map(|(_, v)| v.clone()).collect::<Vec<_>>();
    let (cl, te, ce, ct, date) = (all("content-length"), all("transfer-encoding"), all("content-encoding"), all("content-type"), all("date"));
    if cl.len() > 1 || te.len() > 1 || ce.len() > 1 || ct.len() > 1 || date.len() > 1 {
        return Err("duplicate".into());
    }
    if let Some(v) = te.first() {
        if !v.eq_ignore_ascii_case(b"chunked") {
            return Err("TE".into());
        }
    }
    if let Some(v) = ce.first() {
        if !v.eq_ignore_ascii_case(b"identity") {
            return Err("CE".into());
        }
    }
    let cl_val = match cl.first() {
        None => None,
        Some(v) => {
            if v.is_empty() || !v.iter().all(|b| b.is_ascii_digit()) {
                return Err("CL".into());
            }
            let n = v.iter().fold(0u128, |a, &d| (a * 10 + u128::from(d - b'0')).min(u128::from(u64::MAX)));
            Some(n)
        }
    };
    let ctv = ct.first().ok_or("no CT")?;
    let prefix = q.content_type();
    if ctv.len() < prefix.len() || !ctv[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return Err("CT".into());
    }
    let rest = &ctv[prefix.len()..];
    let after = trim_ows(rest);
    if !(rest.is_empty() || rest[0] == b';' || (matches!(rest[0], b' ' | b'\t') && after.first() == Some(&b';'))) {
        return Err("CT suffix".into());
    }
    let date_unix = match date.first() {
        Some(v) => ref_parse_date(v).ok_or("date")?,
        None if q.require_date == 1 => return Err("no date".into()),
        None => 0,
    };
    let rest = &resp[pos + 4..];
    let body: Vec<u8> = match (cl_val, te.is_empty()) {
        (Some(_), false) => return Err("CL+TE".into()),
        (None, true) => return Err("close-delimited".into()),
        (Some(n), true) => {
            if n > u128::from(q.max_body) {
                return Err("too large".into());
            }
            if rest.len() as u128 != n {
                return Err("CL length".into());
            }
            rest.to_vec()
        }
        (None, false) => dechunk(rest, q.max_body)?,
    };
    let body_len = body.len() as u64;
    if q.extract_kind == EXTRACT_RANGE {
        let (o, l) = (q.range_offset as usize, q.range_len as usize);
        let v = body.get(o..o + l).ok_or("range")?;
        return Ok(RefOut { kind: TYPE_RAW, value: v.to_vec(), date: date_unix, body_len });
    }
    let (kind, value) = json_extract(q, &body)?;
    Ok(RefOut { kind, value, date: date_unix, body_len })
}

fn dechunk(mut s: &[u8], max_body: u32) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let le = s.windows(2).position(|w| w == b"\r\n").ok_or("chunk line")?;
        let size_text = &s[..le];
        if size_text.is_empty() || size_text.len() > 16 || !size_text.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err("chunk size".into());
        }
        let size = u128::from_str_radix(std::str::from_utf8(size_text).unwrap(), 16).unwrap();
        s = &s[le + 2..];
        if size == 0 {
            if s != b"\r\n" {
                return Err("last chunk".into());
            }
            return Ok(body);
        }
        if body.len() as u128 + size > u128::from(max_body) {
            return Err("too large".into());
        }
        let size = size as usize;
        if s.len() < size + 2 || &s[size..size + 2] != b"\r\n" {
            return Err("chunk data".into());
        }
        body.extend_from_slice(&s[..size]);
        s = &s[size + 2..];
    }
}

// A minimal JSON tree over raw spans. Only run on bytes serde_json accepted, so it can be simple.
#[derive(Debug)]
enum J {
    Obj(Vec<(Vec<u8>, J)>),
    Arr(Vec<J>),
    Scalar(u8, Vec<u8>),
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    max_depth: usize,
}

impl P<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn raw_string(&mut self) -> Vec<u8> {
        self.i += 1;
        let start = self.i;
        while self.s[self.i] != b'"' {
            self.i += if self.s[self.i] == b'\\' { 2 } else { 1 };
        }
        self.i += 1;
        self.s[start..self.i - 1].to_vec()
    }
    fn value(&mut self, depth: usize) -> J {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.max_depth = self.max_depth.max(depth + 1);
                self.i += 1;
                let mut m = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return J::Obj(m);
                }
                loop {
                    self.ws();
                    let k = self.raw_string();
                    self.ws();
                    self.i += 1; // ':'
                    let v = self.value(depth + 1);
                    m.push((k, v));
                    self.ws();
                    let c = self.s[self.i];
                    self.i += 1;
                    if c == b'}' {
                        return J::Obj(m);
                    }
                }
            }
            b'[' => {
                self.max_depth = self.max_depth.max(depth + 1);
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return J::Arr(a);
                }
                loop {
                    a.push(self.value(depth + 1));
                    self.ws();
                    let c = self.s[self.i];
                    self.i += 1;
                    if c == b']' {
                        return J::Arr(a);
                    }
                }
            }
            b'"' => {
                let r = self.raw_string();
                J::Scalar(TYPE_STRING, r)
            }
            c => {
                let start = self.i;
                while matches!(self.s.get(self.i), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E' | b'a'..=b'z')) {
                    self.i += 1;
                }
                let ty = match c {
                    b't' | b'f' => TYPE_BOOL,
                    b'n' => TYPE_NULL,
                    _ => TYPE_NUMBER,
                };
                J::Scalar(ty, self.s[start..self.i].to_vec())
            }
        }
    }
}

fn pointer_string(q: &Query) -> String {
    let mut p = String::new();
    for i in 0..q.nseg as usize {
        p.push('/');
        match q.segment(i).unwrap() {
            Seg::Key(k) => p.push_str(&String::from_utf8_lossy(k).replace('~', "~0").replace('/', "~1")),
            Seg::Index(ix) => p.push_str(&ix.to_string()),
            Seg::Each => p.push('*'),
        }
    }
    p
}

/// One step of a path through the raw tree: the member or element `seg` selects. `Err` for the
/// rules that refuse (an escaped key in an object on the path, the selected key twice); `Ok(None)`
/// when the step selects nothing.
fn step<'j>(cur: &'j J, seg: Seg<'_>) -> Result<Option<&'j J>, String> {
    Ok(match cur {
        J::Obj(members) => {
            if members.iter().any(|(k, _)| k.contains(&b'\\')) {
                return Err("escaped key on path".into());
            }
            let Seg::Key(want) = seg else { return Ok(None) };
            let hits: Vec<&J> = members.iter().filter(|(k, _)| k.as_slice() == want).map(|(_, v)| v).collect();
            match hits.len() {
                0 => None,
                1 => Some(hits[0]),
                _ => return Err("duplicate key on path".into()),
            }
        }
        J::Arr(items) => {
            let Seg::Index(ix) = seg else { return Ok(None) };
            items.get(ix as usize)
        }
        J::Scalar(..) => None,
    })
}

/// The reference list query: the prefix path must reach an array of at least the range's
/// elements; each element in range walks the rest of the path, an element where it selects nothing
/// adds no item, any refusal on the way refuses the whole response.
fn each_extract(q: &Query, v: &serde_json::Value, tree: &J, body: &[u8]) -> Result<(u8, Vec<u8>), String> {
    let lvl = q.each_level().expect("a list query");
    let mut cur = tree;
    for i in 0..lvl {
        cur = step(cur, q.segment(i).unwrap())?.ok_or("not found")?;
    }
    let J::Arr(items) = cur else { return Err("not found".into()) };
    let (lo, n) = (q.range_offset as usize, q.range_len as usize);
    if items.len() < lo + n {
        return Err("list too short".into());
    }
    let mut out = (items.len() as u16).to_le_bytes().to_vec();
    for (ix, item) in items.iter().enumerate().skip(lo).take(n) {
        let mut at = Some(item);
        for i in lvl + 1..q.nseg as usize {
            at = match at {
                Some(j) => step(j, q.segment(i).unwrap())?,
                None => None,
            };
        }
        let Some(target) = at else { continue };
        let J::Scalar(ty, raw) = target else { return Err("target not scalar".into()) };
        if *ty != q.expected_type {
            return Err("type".into());
        }
        out.extend_from_slice(&(ix as u16).to_le_bytes());
        out.push(raw.len() as u8);
        out.extend_from_slice(raw);
        if out.len() > 128 {
            return Err("too long".into());
        }
        // Cross-check against serde_json at this element's pointer.
        let ptr = pointer_string(q).replacen('*', &ix.to_string(), 1);
        let via_serde = v.pointer(&ptr).unwrap_or_else(|| panic!("serde_json finds nothing at {ptr} in {}", String::from_utf8_lossy(body)));
        let token = if *ty == TYPE_STRING { [b"\"".as_slice(), raw, b"\""].concat() } else { raw.clone() };
        let decoded: serde_json::Value = serde_json::from_slice(&token).expect("a raw token parses");
        assert_eq!(&decoded, via_serde, "serde_json pointer value differs from the raw token in {}", String::from_utf8_lossy(body));
    }
    Ok((TYPE_LIST, out))
}

/// JSON layer of the reference: serde_json decides validity and cross-checks the value; a
/// hand-written walk over the raw tree applies the depth, escaped-key and duplicate-key rules.
pub fn json_extract(q: &Query, body: &[u8]) -> Result<(u8, Vec<u8>), String> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| format!("serde: {e}"))?;
    let mut p = P { s: body, i: 0, max_depth: 0 };
    let tree = p.value(0);
    if p.max_depth > 32 {
        return Err("depth".into());
    }
    if q.extract_kind == EXTRACT_EACH {
        return each_extract(q, &v, &tree, body);
    }
    let mut cur = &tree;
    for i in 0..q.nseg as usize {
        let seg = q.segment(i).unwrap();
        cur = match cur {
            J::Obj(members) => {
                if members.iter().any(|(k, _)| k.contains(&b'\\')) {
                    return Err("escaped key on path".into());
                }
                let Seg::Key(want) = seg else { return Err("not found".into()) };
                let hits: Vec<&J> = members.iter().filter(|(k, _)| k.as_slice() == want).map(|(_, v)| v).collect();
                match hits.len() {
                    0 => return Err("not found".into()),
                    1 => hits[0],
                    _ => return Err("duplicate key on path".into()),
                }
            }
            J::Arr(items) => {
                let Seg::Index(ix) = seg else { return Err("not found".into()) };
                items.get(ix as usize).ok_or("not found")?
            }
            J::Scalar(..) => return Err("not found".into()),
        };
    }
    let J::Scalar(ty, raw) = cur else { return Err("target not scalar".into()) };
    if *ty != q.expected_type {
        return Err("type".into());
    }
    if raw.len() > 128 {
        return Err("too long".into());
    }
    // Cross-check against serde_json's own pointer lookup and decoding of the raw token.
    let ptr = pointer_string(q);
    let via_serde = v.pointer(&ptr).unwrap_or_else(|| panic!("serde_json finds nothing at {ptr} in {}", String::from_utf8_lossy(body)));
    let token = if *ty == TYPE_STRING { [b"\"".as_slice(), raw, b"\""].concat() } else { raw.clone() };
    let decoded: serde_json::Value =
        serde_json::from_slice(&token).unwrap_or_else(|e| panic!("raw token {:?} does not parse: {e}", String::from_utf8_lossy(&token)));
    assert_eq!(&decoded, via_serde, "serde_json pointer value differs from the raw token in {}", String::from_utf8_lossy(body));
    Ok((*ty, raw.clone()))
}

// ------------------------------------------------------------------ random responses

pub struct Case {
    pub q: Query,
    pub resp: Vec<u8>,
    /// Mutations applied, for reporting.
    pub tags: Vec<&'static str>,
}

enum G {
    Obj(Vec<(Vec<u8>, G)>),
    Arr(Vec<G>),
    Sc(u8, Vec<u8>),
}

const KEYS: [&[u8]; 12] = [b"a", b"b", b"price", b"data", b"0", b"x y", "é".as_bytes(), b"", br"pr\u0069ce", br"a\nb", b"~/", b"k"];

fn gen_string(rng: &mut Rng, clean: bool) -> Vec<u8> {
    let pieces: [&[u8]; 14] = [
        b"a",
        b"Zz",
        b" ",
        br#"\""#,
        br"\\",
        br"\/",
        br"\n",
        br"\u00e9",
        br"\ud83d\ude00",
        "é".as_bytes(),
        "😀".as_bytes(),
        b"\x7f",
        b"0123456789",
        b"~",
    ];
    let bad: [&[u8]; 7] = [b"\x01", b"\xff", br"\ud800", br"\udc00x", br"\x", b"\xc3", b"\n"];
    let mut s = Vec::new();
    let n = if rng.pct(5) { rng.range(110, 140) } else { rng.below(6) };
    while s.len() < n {
        if !clean && rng.pct(2) {
            s.extend_from_slice(rng.pick(&bad));
        } else if n > 20 {
            s.push(b'a' + rng.below(26) as u8);
        } else {
            s.extend_from_slice(rng.pick(&pieces));
        }
    }
    s
}

fn gen_number(rng: &mut Rng, clean: bool) -> Vec<u8> {
    if !clean && rng.pct(3) {
        return rng.pick(&[&b"01"[..], b"1.", b".5", b"+1", b"1e", b"-", b"1e+", b"00", b"-a"]).to_vec();
    }
    let mut s = Vec::new();
    if rng.pct(30) {
        s.push(b'-');
    }
    if rng.pct(20) {
        s.push(b'0');
    } else {
        let digits = if rng.pct(3) { rng.range(120, 135) } else { rng.range(1, 6) };
        s.push(b'1' + rng.below(9) as u8);
        for _ in 1..digits {
            s.push(b'0' + rng.below(10) as u8);
        }
    }
    if rng.pct(30) {
        s.push(b'.');
        for _ in 0..rng.range(1, 4) {
            s.push(b'0' + rng.below(10) as u8);
        }
    }
    if rng.pct(20) {
        s.push(*rng.pick(b"eE"));
        if rng.pct(50) {
            s.push(*rng.pick(b"+-"));
        }
        for _ in 0..rng.range(1, 2) {
            s.push(b'0' + rng.below(10) as u8);
        }
    }
    s
}

fn gen_value(rng: &mut Rng, depth: usize, clean: bool) -> G {
    let container = depth < 5 && rng.pct(if depth == 0 { 90 } else { 40 });
    if container {
        let n = rng.below(5);
        if rng.pct(55) {
            let mut members: Vec<(Vec<u8>, G)> = Vec::new();
            for _ in 0..n {
                let mut k = if clean { rng.pick(&KEYS[..8]).to_vec() } else { rng.pick(&KEYS).to_vec() };
                if rng.pct(70) {
                    // Mostly unique keys; the rest may repeat.
                    while members.iter().any(|(m, _)| *m == k) {
                        k.push(b'a' + rng.below(26) as u8);
                    }
                }
                members.push((k, gen_value(rng, depth + 1, clean)));
            }
            G::Obj(members)
        } else {
            G::Arr((0..n).map(|_| gen_value(rng, depth + 1, clean)).collect())
        }
    } else {
        match rng.below(6) {
            0 | 1 => G::Sc(TYPE_STRING, gen_string(rng, clean)),
            2 | 3 => G::Sc(TYPE_NUMBER, gen_number(rng, clean)),
            4 if clean || rng.pct(90) => G::Sc(TYPE_BOOL, rng.pick(&[&b"true"[..], b"false"]).to_vec()),
            4 => G::Sc(TYPE_BOOL, rng.pick(&[&b"tru"[..], b"True"]).to_vec()),
            _ if clean || rng.pct(90) => G::Sc(TYPE_NULL, b"null".to_vec()),
            _ => G::Sc(TYPE_NULL, b"nul".to_vec()),
        }
    }
}

fn ws(rng: &mut Rng, out: &mut Vec<u8>) {
    if rng.pct(15) {
        for _ in 0..rng.range(1, 3) {
            out.push(*rng.pick(b" \t\r\n"));
        }
    }
}

fn ser(g: &G, rng: &mut Rng, out: &mut Vec<u8>) {
    ws(rng, out);
    match g {
        G::Obj(m) => {
            out.push(b'{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                ws(rng, out);
                out.push(b'"');
                out.extend_from_slice(k);
                out.push(b'"');
                ws(rng, out);
                out.push(b':');
                ser(v, rng, out);
            }
            ws(rng, out);
            out.push(b'}');
        }
        G::Arr(a) => {
            out.push(b'[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                ser(v, rng, out);
            }
            out.push(b']');
        }
        G::Sc(TYPE_STRING, s) => {
            out.push(b'"');
            out.extend_from_slice(s);
            out.push(b'"');
        }
        G::Sc(_, s) => out.extend_from_slice(s),
    }
    ws(rng, out);
}

enum OwnedSeg {
    Key(Vec<u8>),
    Index(u32),
}

fn scalar_paths(g: &G, prefix: &mut Vec<OwnedSeg>, out: &mut Vec<(Vec<(bool, Vec<u8>, u32)>, u8)>) {
    if prefix.len() > MAX_SEGS {
        return;
    }
    match g {
        G::Sc(ty, _) => out.push((
            prefix
                .iter()
                .map(|s| match s {
                    OwnedSeg::Key(k) => (true, k.clone(), 0),
                    OwnedSeg::Index(i) => (false, Vec::new(), *i),
                })
                .collect(),
            *ty,
        )),
        G::Obj(m) => {
            for (k, v) in m {
                if k.contains(&b'\\') {
                    continue;
                }
                prefix.push(OwnedSeg::Key(k.clone()));
                scalar_paths(v, prefix, out);
                prefix.pop();
            }
        }
        G::Arr(a) => {
            for (i, v) in a.iter().enumerate() {
                prefix.push(OwnedSeg::Index(i as u32));
                scalar_paths(v, prefix, out);
                prefix.pop();
            }
        }
    }
}

fn mutate_json(rng: &mut Rng, body: &mut Vec<u8>, tags: &mut Vec<&'static str>) {
    if body.is_empty() {
        return;
    }
    let at = rng.below(body.len());
    match rng.below(3) {
        0 => {
            body.remove(at);
            tags.push("json-delete");
        }
        1 => {
            body.insert(at, *rng.pick(b",:}]{[\"\\ 0e-."));
            tags.push("json-insert");
        }
        _ => {
            body[at] = *rng.pick(b",:}]\"\\0a\x00\xff");
            tags.push("json-replace");
        }
    }
}

/// A roll of `rng.below(100)`, or 99 (the well-formed default branch) in a clean case.
fn roll(rng: &mut Rng, clean: bool) -> usize {
    if clean {
        99
    } else {
        rng.below(100)
    }
}

pub fn gen_case(rng: &mut Rng) -> Case {
    let mut tags = Vec::new();
    // Half the cases are well formed apart from what the JSON tree itself contains.
    let clean = rng.pct(50);
    let bad = |rng: &mut Rng, pct: usize| !clean && rng.pct(pct);
    let mut tree = gen_value(rng, 0, clean);
    if bad(rng, 4) {
        let n = rng.range(28, 36);
        for _ in 0..n {
            tree = G::Arr(vec![tree]);
        }
        tags.push("deep");
    }
    let mut paths = Vec::new();
    scalar_paths(&tree, &mut Vec::new(), &mut paths);
    let (segs, mut ty): (Vec<(bool, Vec<u8>, u32)>, u8) = if !paths.is_empty() && rng.pct(85) {
        let (p, t) = rng.pick(&paths);
        (p.clone(), *t)
    } else {
        let n = rng.below(4);
        (
            (0..n).map(|_| if rng.pct(70) { (true, rng.pick(&KEYS[..8]).to_vec(), 0) } else { (false, Vec::new(), rng.below(3) as u32) }).collect(),
            TYPE_STRING,
        )
    };
    if bad(rng, 10) {
        ty = rng.range(1, 4) as u8;
        tags.push("type");
    }
    let mut body = Vec::new();
    ser(&tree, rng, &mut body);
    if bad(rng, 10) {
        mutate_json(rng, &mut body, &mut tags);
    }
    let ctype: &[u8] = if rng.pct(90) { b"application/json" } else { b"application/vnd.api+json" };
    let max_body = if bad(rng, 8) { rng.below(body.len() + 2) as u32 } else { 1 << 16 };
    let require_date = rng.pct(30);
    // A list query over the array of one of the path's index segments, its range around that index
    // (sometimes past the array's end).
    let each_at = segs.iter().position(|(is_key, _, _)| !is_key);
    let q = if let Some(at) = each_at.filter(|_| rng.pct(30)) {
        tags.push("each");
        let ix = segs[at].2;
        let lo = ix.saturating_sub(rng.below(3) as u32);
        let n = rng.range(1, 6) as u16;
        let sv: Vec<Seg<'_>> = segs
            .iter()
            .enumerate()
            .map(|(j, (is_key, k, i))| {
                if j == at {
                    Seg::Each
                } else if *is_key {
                    Seg::Key(k)
                } else {
                    Seg::Index(*i)
                }
            })
            .collect();
        Query::each(ctype, &sv, lo, n, ty, max_body, require_date).unwrap()
    } else if rng.pct(15) {
        tags.push("range");
        let (off, len) = if clean && !body.is_empty() {
            let off = rng.below(body.len());
            (off as u32, rng.range(1, (body.len() - off).min(MAX_VALUE)) as u16)
        } else {
            (rng.below(body.len() + 8) as u32, rng.range(1, MAX_VALUE) as u16)
        };
        Query::byte_range(ctype, off, len, max_body, require_date).unwrap()
    } else {
        let sv: Vec<Seg<'_>> = segs.iter().map(|(is_key, k, i)| if *is_key { Seg::Key(k) } else { Seg::Index(*i) }).collect();
        Query::json(ctype, &sv, ty, max_body, require_date).unwrap()
    };

    // Head.
    let mut resp: Vec<u8> = match roll(rng, clean) {
        0 => b"HTTP/1.1 404 Not Found\r\n".to_vec(),
        1 => b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n".to_vec(),
        2 => b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n".to_vec(),
        3 => b"HTTP/1.0 200 OK\r\n".to_vec(),
        4 => b"HTTP/1.1 200\r\n".to_vec(),
        5 => b"HTTP/1.1 200 \r\n".to_vec(),
        6 => b"HTTP/1.1 200 O\x01K\r\n".to_vec(),
        7 => b"HTTP/1.1 204 No Content\r\n".to_vec(),
        _ => b"HTTP/1.1 200 OK\r\n".to_vec(),
    };
    if !resp.starts_with(b"HTTP/1.1 200 OK") {
        tags.push("status");
    }
    let mut headers: Vec<Vec<u8>> = Vec::new();
    let ct_value = std::str::from_utf8(ctype).unwrap();
    match roll(rng, clean) {
        0..=2 => tags.push("ct-missing"),
        3..=5 => {
            headers.push(format!("Content-Type: {ct_value}").into_bytes());
            headers.push(format!("content-type: {ct_value}").into_bytes());
            tags.push("ct-dup");
        }
        6..=9 => {
            headers.push(
                format!("Content-Type: {}", rng.pick(&["text/html", "application/jsonx", "application/json x", "application/xml"])).into_bytes(),
            );
            tags.push("ct-bad");
        }
        _ => {
            let v = rng.pick(&["", "; charset=utf-8", " ; charset=UTF-8", ";", "  "]);
            let base = if rng.pct(20) { ct_value.to_ascii_uppercase() } else { ct_value.to_string() };
            headers.push(format!("Content-Type:{}{base}{v}", if rng.pct(80) { " " } else { "" }).into_bytes());
        }
    }
    let t = rng.next() % 4_000_000_000;
    match if clean && require_date { 0 } else { roll(rng, clean) } {
        0..=49 => headers.push(format!("Date: {}", format_date(t)).into_bytes()),
        50..=55 => {
            let d = format_date(t);
            let other = DAY_NAMES[(DAY_NAMES.iter().position(|x| *x == &d[..3]).unwrap() + 1) % 7];
            headers.push(format!("Date: {other}{}", &d[3..]).into_bytes());
            tags.push("date-weekday");
        }
        56..=58 => {
            headers.push(b"Date: Sunday, 06-Nov-94 08:49:37 GMT".to_vec());
            tags.push("date-rfc850");
        }
        59..=61 => {
            headers.push(format!("Date: {}", format_date(t)).into_bytes());
            headers.push(format!("Date: {}", format_date(t)).into_bytes());
            tags.push("date-dup");
        }
        _ => {}
    }
    match if clean { rng.below(100).min(4) + 95 * usize::from(rng.pct(90)) } else { rng.below(100) } {
        0..=4 => headers.push(b"Content-Encoding: identity".to_vec()),
        5..=7 => {
            headers.push(b"Content-Encoding: gzip".to_vec());
            tags.push("ce-gzip");
        }
        _ => {}
    }
    for _ in 0..rng.below(4) {
        headers.push(rng.pick(&[&b"Server: x"[..], b"X-A:  v  ", b"cache-control: no-cache", b"Vary: *", b"X-Empty:"]).to_vec());
    }

    // Framing.
    let n = body.len();
    let mut framed = Vec::new();
    match if clean {
        if rng.pct(55) {
            0
        } else {
            99
        }
    } else {
        rng.below(100)
    } {
        0..=44 => headers.push(format!("Content-Length: {n}").into_bytes()),
        45..=46 => {
            headers.push(format!("Content-Length: {}", if rng.pct(50) { n + 1 } else { n.saturating_sub(1) }).into_bytes());
            tags.push("cl-wrong");
        }
        47..=48 => {
            headers.push(format!("Content-Length: {n}").into_bytes());
            headers.push(format!("Content-Length: {n}").into_bytes());
            tags.push("cl-dup");
        }
        49..=50 => {
            headers.push(format!("Content-Length: +{n}").into_bytes());
            tags.push("cl-plus");
        }
        51..=53 => {
            headers.push(format!("Content-Length: {n} ").into_bytes());
            tags.push("cl-trailing-ows");
        }
        54..=56 => {
            headers.push(format!("Content-Length: {n}").into_bytes());
            headers.push(b"Transfer-Encoding: chunked".to_vec());
            tags.push("cl+te");
        }
        57..=58 => tags.push("close-delimited"),
        59..=60 => {
            headers.push(b"Transfer-Encoding: gzip, chunked".to_vec());
            tags.push("te-list");
        }
        _ => {
            headers.push(if rng.pct(80) { b"Transfer-Encoding: chunked".to_vec() } else { b"transfer-encoding: Chunked".to_vec() });
        }
    }
    let chunked = headers.iter().any(|h| h.to_ascii_lowercase().starts_with(b"transfer-encoding"));
    if chunked {
        let mut at = 0;
        while at < n {
            let k = rng.range(1, 40).min(n - at);
            let size = match rng.below(100) {
                0..=2 => {
                    tags.push("chunk-zeros");
                    format!("000{k:x}")
                }
                3..=5 => format!("{k:X}"),
                _ => format!("{k:x}"),
            };
            framed.extend_from_slice(size.as_bytes());
            if bad(rng, 1) {
                framed.extend_from_slice(b";ext=1");
                tags.push("chunk-ext");
            }
            framed.extend_from_slice(b"\r\n");
            framed.extend_from_slice(&body[at..at + k]);
            if bad(rng, 1) {
                tags.push("chunk-no-crlf");
            } else {
                framed.extend_from_slice(b"\r\n");
            }
            at += k;
        }
        framed.extend_from_slice(b"0\r\n");
        if bad(rng, 3) {
            framed.extend_from_slice(b"X-Trailer: v\r\n");
            tags.push("trailer");
        }
        framed.extend_from_slice(b"\r\n");
    } else {
        framed = body.clone();
    }

    // Header-level injections.
    let order_swap = rng.pct(50) && headers.len() > 1;
    if order_swap {
        let i = rng.below(headers.len());
        let j = rng.below(headers.len());
        headers.swap(i, j);
    }
    if bad(rng, 6) && !headers.is_empty() {
        let i = rng.below(headers.len());
        match rng.below(4) {
            0 => {
                headers.insert(i, b" folded".to_vec());
                tags.push("obs-fold");
            }
            1 => {
                headers[i].push(0);
                tags.push("nul");
            }
            2 => {
                let c = headers[i].iter().position(|&b| b == b':').unwrap_or(0);
                headers[i].insert(c, b' ');
                tags.push("space-before-colon");
            }
            _ => {
                headers[i].extend_from_slice(b"\xc3\xa9");
                tags.push("obs-text");
            }
        }
    }
    let bare_lf = bad(rng, 2);
    for (i, h) in headers.iter().enumerate() {
        resp.extend_from_slice(h);
        if bare_lf && i == 0 {
            resp.push(b'\n');
            tags.push("bare-lf");
        } else {
            resp.extend_from_slice(b"\r\n");
        }
    }
    resp.extend_from_slice(b"\r\n");
    resp.extend_from_slice(&framed);
    if bad(rng, 3) {
        resp.extend_from_slice(rng.pick(&[&b"x"[..], b"\r\n", b"HTTP/1.1 200 OK\r\n\r\n"]));
        tags.push("trailing");
    }
    if bad(rng, 4) {
        let cut = rng.below(resp.len());
        resp.truncate(cut);
        tags.push("truncated");
    }
    Case { q, resp, tags }
}
