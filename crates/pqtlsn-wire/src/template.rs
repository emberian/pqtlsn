//! The request template: what every seat checked of a request, the one encoding seats receive it in
//! and receipts carry it in. The grammar a template must satisfy is `pqtlsn_tls::request`'s; this
//! module is only its bytes.
//!
//! One template is `u32 len (BE) ‖ text ‖ u32 count (BE) ‖ count × (u32 start (BE), u32 end (BE))`:
//! the request's plaintext with every private byte zero, then its private ranges, nonempty or
//! empty, in order, none overlapping the one before it, every byte inside them zero. A session's
//! list is its requests' encodings concatenated, 1 to [`crate::records::MAX_REQUESTS`] of them
//! (each is self-delimiting); its digest is [`crate::digest::requests_digest`] of each
//! [`crate::digest::template_digest`].

use crate::records::MAX_REQUESTS;
use crate::Keccak;
use alloc::vec::Vec;
use core::ops::Range;

/// One request as every seat held it: the text with its private bytes zero, and the private
/// ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub text: Vec<u8>,
    pub private: Vec<Range<usize>>,
}

/// Why a template encoding is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateError {
    /// Short, or bytes after the last encoding.
    Length,
    /// A range outside the text, reversed, or over a byte that is not zero; or more ranges than
    /// bytes.
    Range,
    /// No request, or more than [`MAX_REQUESTS`].
    Count,
}

/// `text` with every byte in `private` zeroed (ranges outside the text are ignored).
#[must_use]
pub fn redact(text: &[u8], private: &[Range<usize>]) -> Vec<u8> {
    let mut v = text.to_vec();
    for r in private {
        if r.start <= r.end && r.end <= v.len() {
            v[r.clone()].fill(0);
        }
    }
    v
}

/// The encoding of one template (`redacted` must already be zero in the private ranges for
/// [`decode`] to accept it).
#[must_use]
pub fn encode(redacted: &[u8], private: &[Range<usize>]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + redacted.len() + 8 * private.len());
    v.extend_from_slice(&(redacted.len() as u32).to_be_bytes());
    v.extend_from_slice(redacted);
    v.extend_from_slice(&(private.len() as u32).to_be_bytes());
    for r in private {
        v.extend_from_slice(&(r.start as u32).to_be_bytes());
        v.extend_from_slice(&(r.end as u32).to_be_bytes());
    }
    v
}

/// One encoding at the start of `b`, and how many bytes it took.
pub fn decode_prefix(b: &[u8]) -> Result<(Template, usize), TemplateError> {
    let u32_at = |i: usize| -> Result<usize, TemplateError> {
        let s = b.get(i..i.checked_add(4).ok_or(TemplateError::Length)?).ok_or(TemplateError::Length)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize)
    };
    let len = u32_at(0)?;
    let text = b.get(4..4usize.checked_add(len).ok_or(TemplateError::Length)?).ok_or(TemplateError::Length)?.to_vec();
    let count = u32_at(4 + len)?;
    if count > text.len() {
        return Err(TemplateError::Range);
    }
    let mut at = 8 + len;
    let mut private = Vec::with_capacity(count);
    for _ in 0..count {
        let (s, e) = (u32_at(at)?, u32_at(at + 4)?);
        if s > e || e > text.len() || text[s..e].iter().any(|x| *x != 0) {
            return Err(TemplateError::Range);
        }
        private.push(s..e);
        at += 8;
    }
    Ok((Template { text, private }, at))
}

/// The inverse of [`encode`]: exactly one encoding.
pub fn decode(b: &[u8]) -> Result<Template, TemplateError> {
    let (t, used) = decode_prefix(b)?;
    if used != b.len() {
        return Err(TemplateError::Length);
    }
    Ok(t)
}

/// The encoding of a list: each template's [`encode`], concatenated.
#[must_use]
pub fn encode_list(list: &[Template]) -> Vec<u8> {
    list.iter().flat_map(|t| encode(&t.text, &t.private)).collect()
}

/// The inverse of [`encode_list`]: 1 to [`MAX_REQUESTS`] encodings and nothing after.
pub fn decode_list(b: &[u8]) -> Result<Vec<Template>, TemplateError> {
    let mut list = Vec::new();
    let mut at = 0;
    while at < b.len() {
        if list.len() == MAX_REQUESTS {
            return Err(TemplateError::Count);
        }
        let (t, used) = decode_prefix(&b[at..])?;
        list.push(t);
        at += used;
    }
    if list.is_empty() {
        return Err(TemplateError::Count);
    }
    Ok(list)
}

/// The statement's `template` field of an encoded list: [`crate::digest::requests_digest`] of each
/// request's [`crate::digest::template_digest`]. `None` unless `b` decodes as a list.
pub fn list_digest<H: Keccak>(h: &H, b: &[u8]) -> Option<[u8; 32]> {
    let list = decode_list(b).ok()?;
    let digests: Vec<[u8; 32]> = list.iter().map(|t| crate::digest::template_digest(h, &encode(&t.text, &t.private))).collect();
    crate::digest::requests_digest(h, &digests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn a_list_round_trips_and_refuses_what_is_not_an_encoding() {
        let a = Template { text: b"GET / HTTP/1.1\r\nx: \0\0\r\n\r\n".to_vec(), private: alloc::vec![19..21] };
        let b = Template { text: b"GET /b HTTP/1.1\r\n\r\n".to_vec(), private: alloc::vec![] };
        let e = encode_list(&[a.clone(), b.clone()]);
        assert_eq!(decode_list(&e).unwrap(), [a.clone(), b]);
        assert_eq!(decode(&encode(&a.text, &a.private)).unwrap(), a);
        assert_eq!(decode_list(&[]), Err(TemplateError::Count));
        assert_eq!(decode_list(&e[..e.len() - 1]), Err(TemplateError::Length));
        // A private byte that is not zero.
        let mut bad = encode(&a.text, &a.private);
        bad[4 + 19] = b'k';
        assert_eq!(decode(&bad), Err(TemplateError::Range));
        assert_eq!(redact(b"abcd", &[1..3]), b"a\0\0d");
        let one = encode(&a.text, &a.private);
        assert_eq!(list_digest(&H, &one), Some(crate::digest::template_digest(&H, &one)));
    }
}
