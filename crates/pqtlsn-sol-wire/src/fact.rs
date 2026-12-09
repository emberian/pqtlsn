//! A FACT outcome: a request whose disclosure policy is "fact" concludes with a predicate of one
//! field of the response, proved to the seats, and never with the response itself. No share is
//! released and nothing is decrypted on-chain.
//!
//! The request fixes the predicate and its constant ([`FactPolicy`], in the request account, so
//! every consumer reads it). After its commitment the submitter, and only the submitter, posts the
//! claimed output ([`FactBody`]: the policy and one output byte); the program stores
//! [`FactBody::digest`]. A seat's [`FactRelease`] signs that digest together with the request, the
//! statement digest and the response commitment it read, and the program counts a release only if
//! its digest is the one the submitter posted. So a false fact needs the submitter **and** `t`
//! seats, as a false answer does today; `t` seats alone, or a counterparty seat alone, cannot
//! conclude anything the submitter did not post, and a release signed for one commitment or one
//! output is worthless for another.

use crate::Keccak;

/// The value at the pointer, a nonnegative decimal integer, is at least the constant.
pub const AT_LEAST: u8 = 1;
/// ... at most the constant.
pub const AT_MOST: u8 = 2;
/// ... equals the constant.
pub const EQUALS: u8 = 3;
/// The value at the pointer, a JSON string without escapes of at most [`MAX_STRING`] bytes, has
/// the constant as its Keccak-256 (legacy `0x01` padding, `sol_keccak256`). An assertion: the
/// proof exists only when it holds, so its output is always 1.
pub const KECCAK256: u8 = 4;

/// Most digits of a decimal constant or value.
pub const MAX_DIGITS: usize = 20;
/// Most bytes of a hashed string value (one Keccak-f block).
pub const MAX_STRING: usize = 134;

/// The answer's `RESULT_KIND` for a concluded fact; its value is the one output byte.
pub const KIND_FACT: u8 = 0x10;

/// Instruction tags: the submitter's `PostFact` (data: the output byte) and a seat's
/// `FactRelease` (data: the seat index, its Everyday80 signature over [`FactRelease::digest`]).
pub const POST_FACT: u8 = 28;
pub const FACT_RELEASE: u8 = 29;

/// Domains.
pub const BODY_DOMAIN: &[u8] = b"sol-pqtlsn/fact-body/v1";
pub const FACT_RELEASE_DOMAIN: &[u8] = b"sol-pqtlsn/fact-release/v1";

/// The predicate a request names, with its constant: decimal ASCII digits (no leading zero) for
/// [`AT_LEAST`], [`AT_MOST`], [`EQUALS`]; the 32-byte digest for [`KECCAK256`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactPolicy {
    pub predicate: u8,
    pub len: u8,
    pub constant: [u8; 32],
}

/// Length of [`FactPolicy::to_bytes`].
pub const POLICY_BYTES: usize = 2 + 32;

impl FactPolicy {
    /// A checked policy: `None` for an unknown predicate or a malformed constant.
    #[must_use]
    pub fn new(predicate: u8, constant: &[u8]) -> Option<Self> {
        let ok = match predicate {
            AT_LEAST | AT_MOST | EQUALS => {
                (1..=MAX_DIGITS).contains(&constant.len()) && constant.iter().all(u8::is_ascii_digit) && (constant.len() == 1 || constant[0] != b'0')
            }
            KECCAK256 => constant.len() == 32,
            _ => false,
        };
        if !ok {
            return None;
        }
        let mut c = [0u8; 32];
        c[..constant.len()].copy_from_slice(constant);
        Some(Self { predicate, len: constant.len() as u8, constant: c })
    }

    #[must_use]
    pub fn constant(&self) -> &[u8] {
        &self.constant[..usize::from(self.len).min(32)]
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; POLICY_BYTES] {
        let mut b = [0u8; POLICY_BYTES];
        b[0] = self.predicate;
        b[1] = self.len;
        b[2..].copy_from_slice(&self.constant);
        b
    }

    /// The policy, checked as [`FactPolicy::new`] checks it (unused constant bytes must be zero).
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != POLICY_BYTES {
            return None;
        }
        let len = usize::from(b[1]);
        let p = Self::new(b[0], b.get(2..2 + len)?)?;
        (p.to_bytes() == *b).then_some(p)
    }
}

/// A claimed fact: the request's policy and the output the submitter posts (1 or 0; always 1 for
/// [`KECCAK256`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactBody {
    pub policy: FactPolicy,
    pub output: u8,
}

impl FactBody {
    /// `None` unless the output is 0 or 1, and 1 for an assertion.
    #[must_use]
    pub fn new(policy: FactPolicy, output: u8) -> Option<Self> {
        (output <= 1 && (policy.predicate != KECCAK256 || output == 1)).then_some(Self { policy, output })
    }

    /// `Keccak-256(domain || predicate || len || constant (32) || output)`.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[BODY_DOMAIN, &self.policy.to_bytes(), &[self.output]])
    }
}

/// A seat's release of a fact: as [`crate::release::SeatRelease`] with the fact's digest in place
/// of a share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactRelease {
    pub program_id: [u8; 32],
    pub request: [u8; 32],
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    pub n_records: u32,
    pub seat: u8,
    pub fact: [u8; 32],
}

/// Length of [`FactRelease::to_bytes`].
pub const FACT_RELEASE_BYTES: usize = 32 * 5 + 4 + 1;

impl FactRelease {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FACT_RELEASE_BYTES] {
        let mut b = [0u8; FACT_RELEASE_BYTES];
        b[..32].copy_from_slice(&self.program_id);
        b[32..64].copy_from_slice(&self.request);
        b[64..96].copy_from_slice(&self.statement_digest);
        b[96..128].copy_from_slice(&self.resp_commit);
        b[128..132].copy_from_slice(&self.n_records.to_le_bytes());
        b[132] = self.seat;
        b[133..].copy_from_slice(&self.fact);
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != FACT_RELEASE_BYTES {
            return None;
        }
        let a = |i: usize| -> [u8; 32] { b[i..i + 32].try_into().expect("32 bytes") };
        Some(Self {
            program_id: a(0),
            request: a(32),
            statement_digest: a(64),
            resp_commit: a(96),
            n_records: u32::from_le_bytes(b[128..132].try_into().ok()?),
            seat: b[132],
            fact: a(133),
        })
    }

    /// What the seat signs: `Keccak-256(domain || program_id || request || statement_digest ||
    /// resp_commit || n_records (4, LE) || seat || fact)`.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            FACT_RELEASE_DOMAIN,
            &self.program_id,
            &self.request,
            &self.statement_digest,
            &self.resp_commit,
            &self.n_records.to_le_bytes(),
            &[self.seat],
            &self.fact,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn policies_are_checked_and_round_trip() {
        assert!(FactPolicy::new(AT_LEAST, b"1000").is_some());
        assert!(FactPolicy::new(AT_LEAST, b"0").is_some());
        assert!(FactPolicy::new(AT_LEAST, b"0100").is_none());
        assert!(FactPolicy::new(AT_LEAST, b"").is_none());
        assert!(FactPolicy::new(AT_LEAST, b"12a").is_none());
        assert!(FactPolicy::new(AT_LEAST, &[b'9'; 21]).is_none());
        assert!(FactPolicy::new(KECCAK256, &[7; 31]).is_none());
        assert!(FactPolicy::new(9, b"1").is_none());
        let p = FactPolicy::new(AT_MOST, b"42").unwrap();
        assert_eq!(FactPolicy::from_bytes(&p.to_bytes()), Some(p));
        let mut b = p.to_bytes();
        b[10] = 1; // a byte past the constant
        assert_eq!(FactPolicy::from_bytes(&b), None);
        assert!(FactBody::new(FactPolicy::new(KECCAK256, &[1; 32]).unwrap(), 0).is_none());
        assert!(FactBody::new(p, 2).is_none());
    }

    #[test]
    fn a_release_digest_binds_every_field() {
        let p = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        let yes = FactBody::new(p, 1).unwrap().digest(&H);
        let no = FactBody::new(p, 0).unwrap().digest(&H);
        assert_ne!(yes, no);
        let r =
            FactRelease { program_id: [1; 32], request: [2; 32], statement_digest: [3; 32], resp_commit: [4; 32], n_records: 5, seat: 0, fact: yes };
        assert_eq!(FactRelease::from_bytes(&r.to_bytes()), Some(r));
        let d = r.digest(&H);
        assert_ne!(d, FactRelease { fact: no, ..r }.digest(&H));
        assert_ne!(d, FactRelease { resp_commit: [9; 32], ..r }.digest(&H));
        assert_ne!(d, FactRelease { seat: 1, ..r }.digest(&H));
    }
}
