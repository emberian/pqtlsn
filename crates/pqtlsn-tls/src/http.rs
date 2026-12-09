//! Minimal strict HTTP/1.1 client over the TLS record stream.

use std::io::{Read, Write};

use crate::client::{TlsConnection, TlsEvent};
use crate::error::{http, Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpExchange {
    pub request: Vec<u8>,
    pub response_head: Vec<u8>,
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
    /// Complete response bytes exactly as reassembled across TLS records. This is plaintext kept in
    /// memory for parsing only; receipts commit records and disclose selected leaves instead of
    /// storing this whole value.
    pub response: Vec<u8>,
}

fn reject_ctl(label: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return http(format!("CRLF/NUL injection in {label}"));
    }
    Ok(())
}

/// Build a strict HTTP/1.1 GET request. `headers` are `(name, value)`; the caller owns any cookie
/// or authorization secrets they contain.
pub fn build_get_request(host: &str, path: &str, headers: &[(String, String)]) -> Result<Vec<u8>> {
    reject_ctl("host", host)?;
    if path.is_empty() || !path.starts_with('/') {
        return http("HTTPS URL path must be absolute");
    }
    reject_ctl("path", path)?;
    let mut out =
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\n")
            .into_bytes();
    let mut host_seen = false;
    for (name, value) in headers {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| matches!(b, b'!'..=b'~') && b != b':' && b != b' ')
        {
            return http("invalid HTTP header field name");
        }
        reject_ctl("HTTP header value", value)?;
        if name.eq_ignore_ascii_case("host") {
            host_seen = true;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let _ = host_seen;
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(out)
}

fn parse_content_length(headers: &[(String, Vec<u8>)]) -> Result<Option<usize>> {
    let mut found = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let text = std::str::from_utf8(value)
                .map_err(|_| Error::Http("non-ASCII Content-Length".into()))?;
            if !text.bytes().all(|b| b.is_ascii_digit()) {
                return http("non-numeric Content-Length");
            }
            let n = text
                .parse::<usize>()
                .map_err(|_| Error::Http("Content-Length overflow".into()))?;
            if found.replace(n).is_some_and(|old| old != n) {
                return http("conflicting Content-Length headers");
            }
        }
    }
    Ok(found)
}

fn is_chunked(headers: &[(String, Vec<u8>)]) -> bool {
    headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v)
                .split(',')
                .any(|x| x.trim().eq_ignore_ascii_case("chunked"))
    })
}

fn parse_head(response: &[u8]) -> Result<Option<(usize, u16, String, Vec<(String, Vec<u8>)>)>> {
    let Some(pos) = response.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head_len = pos + 4;
    let head = &response[..pos];
    let text = std::str::from_utf8(head)
        .map_err(|_| Error::Http("response head is not UTF-8/ASCII".into()))?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| Error::Http("empty response head".into()))?;
    let mut sp = status.splitn(3, ' ');
    if sp.next() != Some("HTTP/1.1") && !status.starts_with("HTTP/1.0 ") {
        return http("unsupported HTTP response version");
    }
    let code = sp
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::Http("malformed status line".into()))?;
    if !(100..=999).contains(&code) {
        return http("HTTP status code outside valid range");
    }
    let reason = sp.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::Http("malformed response header line".into()))?;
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
        let line = std::str::from_utf8(&input[..line_end])
            .map_err(|_| Error::Http("non-ASCII chunk size".into()))?;
        let size_text = line.split(';').next().unwrap_or("");
        if size_text.is_empty()
            || size_text.len() > 12
            || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return http("malformed chunk size");
        }
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| Error::Http("chunk size overflow".into()))?;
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

/// Send one GET request and read a complete HTTP/1.x response.
pub fn get<S: Read + Write>(
    conn: &mut TlsConnection<S>,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    max_response_bytes: usize,
) -> Result<HttpExchange> {
    let request = build_get_request(host, path, headers)?;
    conn.write_application_data(&request)?;
    let mut response = Vec::new();
    loop {
        if response.len() > max_response_bytes {
            return http("response exceeds caller's byte bound");
        }
        if let Some((head_len, code, reason, headers)) = parse_head(&response)? {
            let body_bytes = &response[head_len..];
            let complete_body = if is_chunked(&headers) {
                match decode_chunked(body_bytes)? {
                    Some((body, _)) => Some(body),
                    None => None,
                }
            } else if let Some(len) = parse_content_length(&headers)? {
                if body_bytes.len() >= len {
                    Some(body_bytes[..len].to_vec())
                } else {
                    None
                }
            } else if code == 204 || code == 304 || (100..200).contains(&code) {
                Some(Vec::new())
            } else {
                None
            };
            if let Some(body) = complete_body {
                return Ok(HttpExchange {
                    request,
                    response_head: response[..head_len].to_vec(),
                    status_code: code,
                    reason,
                    headers,
                    body,
                    response,
                });
            }
        }
        match conn.read_event()? {
            TlsEvent::ApplicationData(bytes) => response.extend_from_slice(&bytes),
            TlsEvent::CloseNotify | TlsEvent::TransportClosed => {
                if let Some((head_len, code, reason, headers)) = parse_head(&response)? {
                    if !is_chunked(&headers) && parse_content_length(&headers)?.is_none() {
                        return Ok(HttpExchange {
                            request,
                            response_head: response[..head_len].to_vec(),
                            status_code: code,
                            reason,
                            headers,
                            body: response[head_len..].to_vec(),
                            response,
                        });
                    }
                }
                let head_preview = String::from_utf8_lossy(&response[..response.len().min(300)])
                    .replace('\r', "\\r")
                    .replace('\n', "\\n");
                let tail: String = response[response.len().saturating_sub(64)..]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                return http(format!("connection closed before a complete bounded HTTP response ({} response bytes), head={head_preview}, tail={tail}", response.len()));
            }
            TlsEvent::Alert { level, description } => {
                return http(format!(
                    "TLS alert during HTTP response: level={level} description={description}"
                ))
            }
        }
    }
}
