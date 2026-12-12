//! The DER this checker reads: definite lengths only, one TLV at a time, no allocation.

use crate::{Error, Result};

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const ENUMERATED: u8 = 0x0a;
pub const UTF8_STRING: u8 = 0x0c;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

const BAD: Error = Error::Malformed("DER");

/// One TLV: its tag, its contents and all its bytes (header included).
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

/// A cursor over consecutive TLVs.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    #[must_use]
    pub fn new(b: &'a [u8]) -> Self {
        Self { rest: b }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next TLV, whatever its tag. Lengths in long form must be minimal (DER), at most 4 bytes.
    /// Never inlined: every typed read goes through it, and one copy is much smaller than one per caller.
    #[inline(never)]
    pub fn any(&mut self) -> Result<Tlv<'a>> {
        let b = self.rest;
        let tag = *b.first().ok_or(BAD)?;
        if tag & 0x1f == 0x1f {
            return Err(BAD); // high tag numbers never occur in what this reads
        }
        let l0 = *b.get(1).ok_or(BAD)?;
        let (hdr, len) = if l0 < 0x80 {
            (2, usize::from(l0))
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 || n > 4 {
                return Err(BAD);
            }
            let bytes = b.get(2..2 + n).ok_or(BAD)?;
            if bytes[0] == 0 {
                return Err(BAD);
            }
            let len = bytes.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x));
            if len < 0x80 {
                return Err(BAD);
            }
            (2 + n, len)
        };
        let end = hdr.checked_add(len).ok_or(BAD)?;
        let raw = b.get(..end).ok_or(BAD)?;
        self.rest = &b[end..];
        Ok(Tlv { tag, value: &raw[hdr..], raw })
    }

    /// The next TLV, which must carry `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>> {
        let t = self.any()?;
        if t.tag == tag {
            Ok(t)
        } else {
            Err(BAD)
        }
    }

    /// The next TLV if it carries `tag`; otherwise nothing is consumed.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>> {
        match self.rest.first() {
            Some(&t) if t == tag => self.expect(tag).map(Some),
            _ => Ok(None),
        }
    }

    /// The contents of the next TLV, a SEQUENCE, as a reader.
    pub fn sequence(&mut self) -> Result<Reader<'a>> {
        Ok(Reader::new(self.expect(SEQUENCE)?.value))
    }
}

/// The contents of a DER INTEGER as an unsigned big-endian number without its sign byte, rejecting
/// negatives and non-minimal encodings.
pub fn unsigned(v: &[u8]) -> Result<&[u8]> {
    match v {
        [] => Err(BAD),
        [x, ..] if x & 0x80 != 0 => Err(BAD),
        [0, y, ..] if y & 0x80 == 0 => Err(BAD),
        [0, rest @ ..] if !rest.is_empty() => Ok(rest),
        _ => Ok(v),
    }
}

/// A small non-negative INTEGER (or ENUMERATED) as a `u32`.
pub fn small(v: &[u8]) -> Result<u32> {
    let u = unsigned(v)?;
    if u.len() > 4 {
        return Err(BAD);
    }
    Ok(u.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)))
}

/// An ECDSA-Sig-Value (`SEQUENCE { r INTEGER, s INTEGER }`) as P-256's `r ‖ s`.
pub fn ecdsa_sig(der: &[u8]) -> Result<[u8; 64]> {
    let mut outer = Reader::new(der);
    let mut seq = outer.sequence()?;
    if !outer.is_empty() {
        return Err(BAD);
    }
    let mut out = [0u8; 64];
    for half in out.chunks_exact_mut(32) {
        let v = unsigned(seq.expect(INTEGER)?.value)?;
        if v.len() > 32 {
            return Err(BAD);
        }
        half[32 - v.len()..].copy_from_slice(v);
    }
    if !seq.is_empty() {
        return Err(BAD);
    }
    Ok(out)
}

/// A P-256 SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, uncompressed point) as x ‖ y.
pub fn p256_spki(raw: &[u8]) -> Result<[u8; 64]> {
    const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut outer = Reader::new(raw);
    let mut spki = outer.sequence()?;
    let mut alg = spki.sequence()?;
    if alg.expect(OID)?.value != EC_PUBLIC_KEY || alg.expect(OID)?.value != PRIME256V1 || !alg.is_empty() {
        return Err(Error::Malformed("not a P-256 key"));
    }
    let bits = spki.expect(BIT_STRING)?.value;
    match bits {
        [0, 4, point @ ..] if point.len() == 64 => Ok(point.try_into().expect("64")),
        _ => Err(Error::Malformed("not an uncompressed P-256 point")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_must_be_minimal() {
        assert!(Reader::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).any().is_err());
        assert!(Reader::new(&[0x04, 0x82, 0x00, 0x80]).any().is_err());
        let mut long = [0u8; 3 + 0x80];
        long[..3].copy_from_slice(&[0x04, 0x81, 0x80]);
        assert_eq!(Reader::new(&long).any().unwrap().value.len(), 0x80);
    }

    #[test]
    fn integers_are_unsigned_and_minimal() {
        assert_eq!(unsigned(&[0x00, 0x80]).unwrap(), &[0x80]);
        assert!(unsigned(&[0x00, 0x7f]).is_err());
        assert!(unsigned(&[0x80]).is_err());
        assert_eq!(small(&[0x01, 0x00]).unwrap(), 256);
    }
}
