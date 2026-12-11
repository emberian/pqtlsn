//! The 32 bytes a sol-pqtlsn session gives the notary as its context (`Config::context`, which
//! the notary hashes into the session id and signs at offset 50 of its statement without reading
//! it), and the admission block the prover hands a seat at the hello so the seat can check it.
//!
//! `context = Keccak-256("sol-pqtlsn/context/v1" ‖ program_id ‖ genesis ‖ request ‖ submitter)`:
//! the program, the cluster (the genesis its seat's owner declared), the request account and the
//! key allowed to commit for it. A seat cannot find the request from the hash, so the admission
//! block names it: `request (32) ‖ Ed25519 signature of the submitter over
//! (SUBMITTER_DOMAIN ‖ sid) (64)`. The seat reads the request account, recomputes the context from
//! its own program and genesis, the address and the account's submitter, and refuses unless it is
//! the session's; `Commit` refuses a statement whose context is not this hash of its own id, the
//! seat's genesis, the request's address and the request's submitter.

use pqtlsn_wire::Keccak;

/// Domain of [`context`].
pub const DOMAIN: &[u8] = b"sol-pqtlsn/context/v1";
/// What the submitter's Ed25519 key signs, followed by the session id, to show the seat that the
/// prover dialing it is the request's submitter.
pub const SUBMITTER_DOMAIN: &[u8] = b"\xffpqtlsn/hello-submitter/v1";
/// Length of [`Admission::to_bytes`].
pub const ADMISSION_LEN: usize = 32 + 64;

/// The session context of a request.
#[must_use]
pub fn context<H: Keccak>(h: &H, program_id: &[u8; 32], genesis: &[u8; 32], request: &[u8; 32], submitter: &[u8; 32]) -> [u8; 32] {
    h.hashv(&[DOMAIN, program_id, genesis, request, submitter])
}

/// The prover's admission block for a sol-pqtlsn session (`pqtlsn_mpc::release::Admission::proof`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// The request account the session is for.
    pub request: [u8; 32],
    /// The submitter's Ed25519 signature over [`SUBMITTER_DOMAIN`] ‖ `sid`.
    pub submitter_sig: [u8; 64],
}

impl Admission {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ADMISSION_LEN] {
        let mut b = [0u8; ADMISSION_LEN];
        b[..32].copy_from_slice(&self.request);
        b[32..].copy_from_slice(&self.submitter_sig);
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != ADMISSION_LEN {
            return None;
        }
        let mut s = Self { request: [0; 32], submitter_sig: [0; 64] };
        s.request.copy_from_slice(&b[..32]);
        s.submitter_sig.copy_from_slice(&b[32..]);
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn the_context_binds_every_field() {
        let c = context(&H, &[1; 32], &[2; 32], &[3; 32], &[4; 32]);
        assert_ne!(c, context(&H, &[9; 32], &[2; 32], &[3; 32], &[4; 32]));
        assert_ne!(c, context(&H, &[1; 32], &[9; 32], &[3; 32], &[4; 32]));
        assert_ne!(c, context(&H, &[1; 32], &[2; 32], &[9; 32], &[4; 32]));
        assert_ne!(c, context(&H, &[1; 32], &[2; 32], &[3; 32], &[9; 32]));
        let a = Admission { request: [3; 32], submitter_sig: [5; 64] };
        assert_eq!(Admission::from_bytes(&a.to_bytes()), Some(a));
        assert_eq!(Admission::from_bytes(&a.to_bytes()[1..]), None);
    }
}
