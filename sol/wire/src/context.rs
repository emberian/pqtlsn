//! The 32 bytes a sol-pqtlsn session gives the notary as its context (`Config::context`, which
//! the notary hashes into the session id and signs at offset 50 of its statement without reading
//! it), and the admission block the prover hands a seat at the hello so the seat can check it.
//!
//! `context = Keccak-256("sol-pqtlsn/context/v2" ‖ program_id ‖ genesis ‖ request ‖ submitter ‖
//! seat)`: the program, the cluster (the genesis the seat's owner declared), the request account,
//! the key that will commit for it and the seat that serves it. A statement is therefore one
//! submitter's with one seat: another prover cannot commit it, and where a request lists several
//! seats no other seat's endorsement fits it.
//!
//! A seat cannot find the request from the hash, and a request names no submitter before its
//! commitment, so the admission block names both: `request (32) ‖ submitter (32) ‖ Ed25519
//! signature of the submitter over (SUBMITTER_DOMAIN ‖ sid) (64)`. The seat reads the request
//! account, checks that it lists the seat and allows the submitter, recomputes the context from
//! its own program, genesis and address, and refuses unless it is the session's; `Commit` refuses
//! a statement whose context is not this hash of its own id, the seat's genesis, the request's
//! address, the signing submitter and the seat account it is given.

use pqtlsn_wire::Keccak;

/// Domain of [`context`].
pub const DOMAIN: &[u8] = b"sol-pqtlsn/context/v2";
/// What the submitter's Ed25519 key signs, followed by the session id, to show the seat that the
/// prover dialing it holds the key the session's context names.
pub const SUBMITTER_DOMAIN: &[u8] = b"\xffpqtlsn/hello-submitter/v1";
/// Length of [`Admission::to_bytes`].
pub const ADMISSION_LEN: usize = 32 + 32 + 64;

/// The session context of a request.
#[must_use]
pub fn context<H: Keccak>(h: &H, program_id: &[u8; 32], genesis: &[u8; 32], request: &[u8; 32], submitter: &[u8; 32], seat: &[u8; 32]) -> [u8; 32] {
    h.hashv(&[DOMAIN, program_id, genesis, request, submitter, seat])
}

/// The prover's admission block for a sol-pqtlsn session (`pqtlsn_mpc::release::Admission::proof`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// The request account the session is for.
    pub request: [u8; 32],
    /// The Solana key that will commit the session's statement (`account::request::SUBMITTER` once
    /// it has).
    pub submitter: [u8; 32],
    /// The submitter's Ed25519 signature over [`SUBMITTER_DOMAIN`] ‖ `sid`.
    pub submitter_sig: [u8; 64],
}

impl Admission {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ADMISSION_LEN] {
        let mut b = [0u8; ADMISSION_LEN];
        b[..32].copy_from_slice(&self.request);
        b[32..64].copy_from_slice(&self.submitter);
        b[64..].copy_from_slice(&self.submitter_sig);
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != ADMISSION_LEN {
            return None;
        }
        let mut s = Self { request: [0; 32], submitter: [0; 32], submitter_sig: [0; 64] };
        s.request.copy_from_slice(&b[..32]);
        s.submitter.copy_from_slice(&b[32..64]);
        s.submitter_sig.copy_from_slice(&b[64..]);
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn the_context_binds_every_field() {
        let f = |i: usize| -> [u8; 32] {
            let mut v = [[1u8; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
            if i < 5 {
                v[i] = [9; 32];
            }
            context(&H, &v[0], &v[1], &v[2], &v[3], &v[4])
        };
        for i in 0..5 {
            assert_ne!(f(5), f(i), "field {i}");
        }
        let a = Admission { request: [3; 32], submitter: [4; 32], submitter_sig: [5; 64] };
        assert_eq!(Admission::from_bytes(&a.to_bytes()), Some(a));
        assert_eq!(Admission::from_bytes(&a.to_bytes()[1..]), None);
    }
}
