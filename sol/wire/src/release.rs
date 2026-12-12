//! The seat's part in a request's commitment and its release, as the program takes them.
//!
//! **The endorsement.** At the end of a session, before the prover commits anything, the seat signs
//! [`Endorsement::digest`] once with its Jorts Everyday80 key: the request, which instance of it
//! (its creation slot) and which attempt of that instance (`Reopen` counts them), itself, the notary's statement by its Keccak-256 digest
//! ([`pqtlsn_wire::statement::Statement::digest`], which the seat signs with ML-DSA-87 only), the
//! response records the seat saw (`R`, as `Commit` hashes them), a release lock ([`lock`] of a token
//! the seat drew and journaled) and a commit-by slot. The prover puts the lock, the commit-by slot
//! and the signature in its buffer ([`ENDORSEMENT_LEN`] bytes), and `Commit` takes a statement only
//! with the seat's signature over exactly these, strictly before the commit-by slot: a commitment
//! on-chain is one the seat's session produced, of the records the seat saw, at a time the seat
//! named.
//!
//! **One clock.** The commit-by slot is the seat's own bound on the commitment, in the chain's
//! slots: the seat waits for the commitment until its finalized view has passed that slot, and
//! keeps its token (journaled before the signature leaves) until then. So a commitment the program
//! takes is one the seat is still waiting for, and a release that does not land by the release end
//! the program computes from the same slot is the seat's own.
//!
//! **The release.** The seat releases by posting its masked secret, `SATS_0 ⊕ pad` as the
//! application stage gave it, and the token. The program takes them if the token opens the lock the
//! seat signed and the masked secret xor the pad the prover posted is the secret the statement
//! commits to ([`open`]). The seat never holds `SATS_0`; nothing from the prover is needed after its
//! commitment.
//!
//! The token and not a second signature: a request is committed once and its commitment never
//! changes afterwards, and the endorsement already names the records, so a release needs only the
//! seat's consent. The token and not the masked secret alone: under the asymmetric engine a prover
//! that garbles dishonestly can learn `SATS_0`, and so the masked secret; it never learns the token,
//! which the seat reveals only after it read the commitment and the prover's proof verified. One
//! leaf of the seat's key is spent per endorsed session.

use crate::jorts::SIG_LEN;
use pqtlsn_wire::Keccak;

/// Domain of [`Endorsement::digest`].
pub const ENDORSE_DOMAIN: &[u8] = b"sol-pqtlsn/endorse/v3";
/// Domain of [`lock`].
pub const LOCK_DOMAIN: &[u8] = b"sol-pqtlsn/release-lock/v1";

/// Bytes of the masked secret: `SATS_0` of a SHA-256 suite, the only hash the program opens
/// under.
pub const MASKED_LEN: usize = 32;
/// Bytes of a release token.
pub const TOKEN_LEN: usize = 32;
/// What the seat hands the prover for its buffer: the lock (32), the commit-by slot (8, LE), then
/// the Jorts signature on [`Endorsement::digest`] ([`SIG_LEN`]). In the buffer right after its head
/// ([`crate::account::request::BUFFER_HEAD`]).
pub const ENDORSEMENT_LEN: usize = 32 + 8 + SIG_LEN;

/// The release lock of `token`: `Keccak-256(domain || token)`.
#[must_use]
pub fn lock<H: Keccak>(h: &H, token: &[u8; TOKEN_LEN]) -> [u8; 32] {
    h.hashv(&[LOCK_DOMAIN, token])
}

/// What the seat signs for a session of a request, before the prover's commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endorsement {
    pub program_id: [u8; 32],
    pub request: [u8; 32],
    /// The request's creation slot (`account::request::CREATED_SLOT`): this instance of the
    /// request at its address, and no later one.
    pub instance: u64,
    /// The request's attempt (`account::request::ATTEMPT`): one more after each `Reopen`, so an
    /// endorsement of one attempt never commits a later one.
    pub attempt: u32,
    /// The seat's own account: of a request's listed seats, the one that served.
    pub seat: [u8; 32],
    /// Keccak-256 of the 355 bytes of the session's `pqtlsn/statement` (kind 2), as `Commit`
    /// computes it from the statement it is given (`account::request::STATEMENT_DIGEST`).
    pub statement_digest: [u8; 32],
    /// `Keccak-256` of the response records the seat saw the prover commit to
    /// ([`pqtlsn_wire::records::buffer_commitment`]), as `Commit` checks the buffer against it
    /// (`account::request::RESP_COMMIT`).
    pub resp_commit: [u8; 32],
    /// [`lock`] of the seat's release token (`account::request::RELEASE_LOCK`).
    pub lock: [u8; 32],
    /// `Commit` lands strictly before this slot (`account::request::COMMIT_BY`); the seat waits
    /// for it, token kept, until its finalized view has passed it.
    pub commit_by: u64,
}

/// Length of [`Endorsement::to_bytes`].
pub const ENDORSEMENT_BYTES: usize = 32 * 6 + 8 + 4 + 8;

impl Endorsement {
    /// How a serving process hands an endorsement to a signer process: `program_id, request, seat,
    /// statement_digest, resp_commit, lock` (32 each), then `instance (8), attempt (4), commit_by
    /// (8)`, little-endian.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ENDORSEMENT_BYTES] {
        let mut b = [0u8; ENDORSEMENT_BYTES];
        for (i, f) in [&self.program_id, &self.request, &self.seat, &self.statement_digest, &self.resp_commit, &self.lock].into_iter().enumerate() {
            b[32 * i..32 * (i + 1)].copy_from_slice(f);
        }
        b[192..200].copy_from_slice(&self.instance.to_le_bytes());
        b[200..204].copy_from_slice(&self.attempt.to_le_bytes());
        b[204..].copy_from_slice(&self.commit_by.to_le_bytes());
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != ENDORSEMENT_BYTES {
            return None;
        }
        let a = |i: usize| -> [u8; 32] { b[32 * i..32 * (i + 1)].try_into().expect("32 bytes") };
        let u = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        let attempt = u32::from_le_bytes(b[200..204].try_into().expect("4 bytes"));
        Some(Self {
            program_id: a(0),
            request: a(1),
            seat: a(2),
            statement_digest: a(3),
            resp_commit: a(4),
            lock: a(5),
            instance: u(192),
            attempt,
            commit_by: u(204),
        })
    }

    /// What the seat signs: `Keccak-256(domain || program_id || request || instance (8, LE) ||
    /// attempt (4, LE) || seat || statement_digest || resp_commit || lock || commit_by (8, LE))`.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            ENDORSE_DOMAIN,
            &self.program_id,
            &self.request,
            &self.instance.to_le_bytes(),
            &self.attempt.to_le_bytes(),
            &self.seat,
            &self.statement_digest,
            &self.resp_commit,
            &self.lock,
            &self.commit_by.to_le_bytes(),
        ])
    }

    /// The [`ENDORSEMENT_LEN`] bytes of a buffer's endorsement for this lock, commit-by slot and
    /// `sig`.
    #[must_use]
    pub fn in_buffer(&self, sig: &[u8; SIG_LEN]) -> [u8; ENDORSEMENT_LEN] {
        let mut b = [0u8; ENDORSEMENT_LEN];
        b[..32].copy_from_slice(&self.lock);
        b[32..40].copy_from_slice(&self.commit_by.to_le_bytes());
        b[40..].copy_from_slice(sig);
        b
    }
}

/// What a buffer carries of an endorsement: the lock, the commit-by slot and the signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InBuffer<'a> {
    pub lock: &'a [u8; 32],
    pub commit_by: u64,
    pub sig: &'a [u8; SIG_LEN],
}

/// A buffer's endorsement split into its parts; `None` unless it is [`ENDORSEMENT_LEN`] bytes.
#[must_use]
pub fn endorsement_parts(b: &[u8]) -> Option<InBuffer<'_>> {
    if b.len() != ENDORSEMENT_LEN {
        return None;
    }
    Some(InBuffer { lock: b[..32].try_into().ok()?, commit_by: u64::from_le_bytes(b[32..40].try_into().ok()?), sig: b[40..].try_into().ok()? })
}

/// What a release opens to, as the program's `Release` computes it: the secret `masked ⊕ pad`,
/// if it opens the statement's SATS commitment ([`pqtlsn_wire::digest::sats_commitment`]), else `None`
/// (and nothing lands).
#[must_use]
pub fn open<H: Keccak>(h: &H, masked: &[u8; MASKED_LEN], pad: &[u8; MASKED_LEN], sats_commit: &[u8; 32]) -> Option<[u8; MASKED_LEN]> {
    let mut secret = *masked;
    secret.iter_mut().zip(pad).for_each(|(s, p)| *s ^= p);
    (pqtlsn_wire::digest::sats_commitment(h, &secret) == *sats_commit).then_some(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    #[test]
    fn the_endorsement_binds_every_field_and_a_lock_opens_to_one_token() {
        let base = Endorsement {
            program_id: [1; 32],
            request: [2; 32],
            instance: 7,
            attempt: 1,
            seat: [3; 32],
            statement_digest: [4; 32],
            resp_commit: [6; 32],
            lock: [5; 32],
            commit_by: 9,
        };
        let d = base.digest(&H);
        for other in [
            Endorsement { program_id: [0; 32], ..base },
            Endorsement { request: [0; 32], ..base },
            Endorsement { instance: 8, ..base },
            Endorsement { attempt: 2, ..base },
            Endorsement { seat: [0; 32], ..base },
            Endorsement { statement_digest: [0; 32], ..base },
            Endorsement { resp_commit: [0; 32], ..base },
            Endorsement { lock: [0; 32], ..base },
            Endorsement { commit_by: 10, ..base },
        ] {
            assert_ne!(d, other.digest(&H));
            assert_ne!(base.to_bytes(), other.to_bytes());
        }
        assert_eq!(Endorsement::from_bytes(&base.to_bytes()), Some(base));
        assert_eq!(Endorsement::from_bytes(&base.to_bytes()[1..]), None);
        let sig = [9u8; SIG_LEN];
        let b = base.in_buffer(&sig);
        assert_eq!(endorsement_parts(&b), Some(InBuffer { lock: &base.lock, commit_by: 9, sig: &sig }));
        assert_eq!(endorsement_parts(&b[1..]), None);
        assert_ne!(lock(&H, &[1; 32]), lock(&H, &[2; 32]));
        // A lock is not the bare hash of its token: a digest signed elsewhere is no lock.
        assert_ne!(lock(&H, &[1; 32]), H.hashv(&[&[1u8; 32]]));
    }
}
