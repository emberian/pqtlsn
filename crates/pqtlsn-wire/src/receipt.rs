//! The notarization receipt's bytes, `pqtlsn-receipt/6`: what it carries, parsed and encoded, with
//! no cryptographic check. `pqtlsn_mpc::receipt` verifies a receipt (signatures, certificate,
//! hellos, the records against the signed commitments, and the disclosed secrets against theirs).
//!
//! Integers are big-endian; `vec32(x)` is a four-byte length then `x`, `vec16`, `vec8` likewise.
//!
//! ```text
//! magic              16 bytes  "pqtlsn-receipt/6"
//! signed_message     vec32     the statement every seat signed (`pqtlsn/statement` v2, 387 bytes
//!                              for kinds 1, 2 and 4, 351 for kind 3), then its preimage
//!                              (`crate::signed`)
//! seat_keys          u16 count, then count x vec16(ML-DSA-87 verification key), by seat index
//! signatures         u16 count, then count x (u16 seat, vec16(ML-DSA-87 signature on the statement))
//! certificate_chain  u16 count, then count x vec32(DER), as transmitted
//! client_hello       vec32     the handshake message as sent; absent for kind 3
//! server_hello       vec32     the handshake message as received; absent for kind 3
//! request_template   vec32     the list of requests as every seat checked it (`crate::template`),
//!                              whose digest is the statement's `template`
//! request_records    u32 count, then count x vec32(record), in sequence order
//! response_records   u32 count, then count x vec32(record), in sequence order
//! disclosed_sats     vec8      server_application_traffic_secret_0, or empty
//! disclosed_cats     vec8      client_application_traffic_secret_0, or empty
//! ```
//!
//! Nothing may follow. A record is its wire bytes: the five-byte header (the AEAD's additional
//! data), the ciphertext and the tag. Response record `i` has sequence number `i` under `SATS_0`
//! (and the generations a server `KeyUpdate` moves to); the request records open in order under
//! `CATS_0` and, after a client `KeyUpdate` record, under `CATS_1` numbered from 0 again.
//!
//! The two disclosed secrets are independent: `SATS_0` opens the response and nothing of the
//! request; `CATS_0` opens every request record, the private bytes of the prover's template
//! included (its credential, a hidden body), and nothing of the response. A prover discloses
//! either, both or neither.

use crate::statement::{kind_of, Kind};
use alloc::vec::Vec;

/// The receipt's first 16 bytes.
pub const MAGIC: &[u8; 16] = b"pqtlsn-receipt/6";

/// A notarization receipt (the module documentation has its byte format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The bytes every signing seat signed the head of (`crate::signed`).
    pub signed_message: Vec<u8>,
    /// The seats' ML-DSA-87 verification keys, by seat index.
    pub seat_keys: Vec<Vec<u8>>,
    pub signatures: Vec<SeatSignature>,
    pub certificate_chain: Vec<Vec<u8>>,
    /// The hellos of the notarized connection; absent for a resumed statement (kind 3), whose
    /// seat never saw them.
    pub hellos: Option<Hellos>,
    /// The list of requests as every seat checked it (`crate::template::encode_list`): the
    /// statement signs its digest.
    pub request_template: Vec<u8>,
    pub request_records: Vec<Vec<u8>>,
    pub response_records: Vec<Vec<u8>>,
    /// `server_application_traffic_secret_0`, if the prover disclosed it.
    pub disclosed_sats: Option<Vec<u8>>,
    /// `client_application_traffic_secret_0`, if the prover disclosed it.
    pub disclosed_cats: Option<Vec<u8>>,
}

/// One seat's signature on the statement at the head of the signed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatSignature {
    /// Seat index, `0..N`.
    pub seat: usize,
    /// ML-DSA-87 signature on the statement under `crate::statement::MLDSA_CONTEXT`.
    pub signature: Vec<u8>,
}

/// The hellos of a shared handshake, as the wire carried them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hellos {
    pub client_hello: Vec<u8>,
    pub server_hello: Vec<u8>,
}

/// Why receipt bytes are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    Magic,
    /// The signed message does not begin with a statement of a known kind.
    StatementKind,
    Truncated,
    /// Bytes after the last field.
    Trailing,
}

impl core::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Magic => "not a pqtlsn-receipt/6",
            Self::StatementKind => "the signed message does not begin with a statement this version reads",
            Self::Truncated => "the receipt is truncated",
            Self::Trailing => "bytes after the receipt",
        })
    }
}

impl Receipt {
    /// The canonical encoding.
    ///
    /// # Panics
    /// If a field is longer than its length prefix holds (a count of more than 65,535 seat keys,
    /// signatures or certificates; a disclosed secret of more than 255 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        fn vec32(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&u32::try_from(b.len()).expect("field fits").to_be_bytes());
            out.extend_from_slice(b);
        }
        fn vec16(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&u16::try_from(b.len()).expect("field fits").to_be_bytes());
            out.extend_from_slice(b);
        }
        fn vec8(out: &mut Vec<u8>, b: &[u8]) {
            out.push(u8::try_from(b.len()).expect("a traffic secret is short"));
            out.extend_from_slice(b);
        }
        let count16 = |n: usize| u16::try_from(n).expect("count fits").to_be_bytes();
        let mut v = MAGIC.to_vec();
        vec32(&mut v, &self.signed_message);
        v.extend_from_slice(&count16(self.seat_keys.len()));
        for k in &self.seat_keys {
            vec16(&mut v, k);
        }
        v.extend_from_slice(&count16(self.signatures.len()));
        for s in &self.signatures {
            v.extend_from_slice(&count16(s.seat));
            vec16(&mut v, &s.signature);
        }
        v.extend_from_slice(&count16(self.certificate_chain.len()));
        for c in &self.certificate_chain {
            vec32(&mut v, c);
        }
        if let Some(h) = &self.hellos {
            vec32(&mut v, &h.client_hello);
            vec32(&mut v, &h.server_hello);
        }
        vec32(&mut v, &self.request_template);
        for list in [&self.request_records, &self.response_records] {
            v.extend_from_slice(&u32::try_from(list.len()).expect("count fits").to_be_bytes());
            for r in list {
                vec32(&mut v, r);
            }
        }
        vec8(&mut v, self.disclosed_sats.as_deref().unwrap_or_default());
        vec8(&mut v, self.disclosed_cats.as_deref().unwrap_or_default());
        v
    }

    /// Parse exactly the bytes [`Receipt::to_bytes`] produces. Whether the hellos are present is
    /// read from the signed message's kind: absent exactly for kind 3.
    pub fn from_bytes(b: &[u8]) -> Result<Self, ReceiptError> {
        let mut r = Reader { b, at: 0 };
        if r.take(16)? != MAGIC {
            return Err(ReceiptError::Magic);
        }
        let signed_message = r.vec(4)?;
        let kind = kind_of(&signed_message).ok_or(ReceiptError::StatementKind)?;
        let seat_keys = (0..r.int(2)?).map(|_| r.vec(2)).collect::<Result<_, _>>()?;
        let signatures = (0..r.int(2)?).map(|_| Ok(SeatSignature { seat: r.int(2)?, signature: r.vec(2)? })).collect::<Result<_, _>>()?;
        let certificate_chain = (0..r.int(2)?).map(|_| r.vec(4)).collect::<Result<_, _>>()?;
        let hellos = match kind {
            Kind::Resumed => None,
            Kind::SharedRelayed | Kind::SharedDeferred | Kind::SharedSealed => Some(Hellos { client_hello: r.vec(4)?, server_hello: r.vec(4)? }),
        };
        let request_template = r.vec(4)?;
        let request_records = (0..r.int(4)?).map(|_| r.vec(4)).collect::<Result<_, _>>()?;
        let response_records = (0..r.int(4)?).map(|_| r.vec(4)).collect::<Result<_, _>>()?;
        let sats = r.vec(1)?;
        let cats = r.vec(1)?;
        if r.at != b.len() {
            return Err(ReceiptError::Trailing);
        }
        Ok(Self {
            signed_message,
            seat_keys,
            signatures,
            certificate_chain,
            hellos,
            request_template,
            request_records,
            response_records,
            disclosed_sats: (!sats.is_empty()).then_some(sats),
            disclosed_cats: (!cats.is_empty()).then_some(cats),
        })
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], ReceiptError> {
        let s = self.b.get(self.at..self.at.checked_add(n).ok_or(ReceiptError::Truncated)?).ok_or(ReceiptError::Truncated)?;
        self.at += n;
        Ok(s)
    }

    fn int(&mut self, width: usize) -> Result<usize, ReceiptError> {
        Ok(self.take(width)?.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b)))
    }

    fn vec(&mut self, width: usize) -> Result<Vec<u8>, ReceiptError> {
        let n = self.int(width)?;
        Ok(self.take(n)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample(kind: u8) -> Receipt {
        let mut signed_message = b"pqtlsn/statement\x02".to_vec();
        signed_message.push(kind);
        signed_message.extend_from_slice(&[0; 40]);
        Receipt {
            signed_message,
            seat_keys: vec![vec![1; 3], vec![2; 4]],
            signatures: vec![SeatSignature { seat: 1, signature: vec![9; 5] }],
            certificate_chain: vec![vec![7; 6]],
            hellos: (kind != 3).then(|| Hellos { client_hello: vec![1, 2], server_hello: vec![3] }),
            request_template: vec![4; 8],
            request_records: vec![vec![0x17, 3, 3, 0, 1, 5]],
            response_records: vec![],
            disclosed_sats: Some(vec![5; 32]),
            disclosed_cats: Some(vec![6; 48]),
        }
    }

    #[test]
    fn round_trip_and_exactness() {
        for kind in [1, 2, 3, 4] {
            for (sats, cats) in [(true, true), (true, false), (false, true), (false, false)] {
                let mut r = sample(kind);
                if !sats {
                    r.disclosed_sats = None;
                }
                if !cats {
                    r.disclosed_cats = None;
                }
                let b = r.to_bytes();
                assert_eq!(&b[..16], MAGIC);
                assert_eq!(Receipt::from_bytes(&b), Ok(r));
                assert_eq!(Receipt::from_bytes(&b[..b.len() - 1]), Err(ReceiptError::Truncated));
                assert_eq!(Receipt::from_bytes(&[b.as_slice(), &[0]].concat()), Err(ReceiptError::Trailing));
            }
        }
        let mut b = sample(1).to_bytes();
        b[15] = b'5';
        assert_eq!(Receipt::from_bytes(&b), Err(ReceiptError::Magic), "a pqtlsn-receipt/5 is not read as /6");
    }
}
