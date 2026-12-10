//! The statement the notary seats sign, `H_C`, every field fixed-width (integers little-endian):
//!
//! | offset | bytes | field |
//! |---|---|---|
//! | 0 | 16 | [`TAG`] `"sol-pqtlsn/C/v6\0"` |
//! | 16 | 32 | `program_id`: the Solana program that may consume it (zero off-chain) |
//! | 48 | 32 | `genesis`: the cluster's genesis hash (zero off-chain) |
//! | 80 | 32 | `sid`: the session id |
//! | 112 | 32 | `request_account`: `Config::context`, the account the session was registered under |
//! | 144 | 2 | TLS `NamedGroup` |
//! | 146 | 2 | TLS `CipherSuite` |
//! | 148 | 1 | engine and key exchange (`pqtlsn_mpc::split_hybrid::KeyExchange::engine_byte`) |
//! | 149 | 1 | request binding: 0 the prover held the connection, `k` seat `k` held it |
//! | 150 | 1 | request split (`pqtlsn_mpc::keyupdate::RequestSplit::id`): 0 joint; at a client key update, 1 or 2 the seats seal the rest, 3 or 4 the notary seals it and proves it to the prover (a proved tail), 5 or 6 the prover seals a private body alone; the odd value without, the even with `update_requested` |
//! | 151 | 1 | seats `N` |
//! | 152 | 1 | threshold `t` |
//! | 153 | 1 | [`Release`] |
//! | 154 | 8 | `time_unix`, the proposed time each signing seat checked against its clock |
//! | 162 | 32 | `server_id` ([`crate::digest::server_id`]) |
//! | 194 | 32 | `transcript_id` ([`crate::digest::transcript_id`]) |
//! | 226 | 32 | `sats_commit` ([`crate::digest::sats_commitment`]) |
//! | 258 | 32 | `template`: the request as every seat checked it (`pqtlsn_tls::request::template_digest`) |
//! | 290 | 32 | `req_commit`: [`crate::records::commitment`] of the request records |
//! | 322 | 32 | `resp_commit`: the response records' commitment under [`Release::Relayed`], zero under [`Release::ChainOrdered`] |
//! | 354 | 32 | `share_root` ([`crate::digest::share_root`]) |
//! | 386 | 32 | `submitter`: the Solana key allowed to post the response commitment (zero off-chain) |
//! | 418 | 32 | `pad_commit`: under [`Release::ChainOrdered`] `Keccak-256("pqtlsn/pad" ‖ pad ‖ salt)` of the prover's pad on the released secret ([`crate::digest::pad_commitment`]), computed in the MPC; zero under [`Release::Relayed`] |
//! | 450 | 32 | `seat_keys` ([`crate::digest::seat_keys`]): the seats' ML-DSA-87 keys, by seat index, as each signing seat holds them |
//!
//! The statement names no slot: when a session ran is not bound beyond `time_unix` (within 300 s
//! of the chain's clock at `Commit`). Choosing the moment, or running again, is not something this
//! protocol resists; what it keeps is that no record opens under a secret the seats released before
//! the commitment that names it was fixed.
//!
//! The seats hold `SATS_0 ⊕ pad` (shared among them off-chain; whole, under chain-ordered release,
//! which has one seat). Under chain-ordered release the prover posts the pad and salt with its
//! response commitment and the program refuses them unless they open `pad_commit`, so the seat
//! never holds `SATS_0` before the response is fixed on-chain, and a release that fails
//! `sats_commit` is never the pad's doing.
//!
//! [`STATEMENT_LEN`] = 482 bytes. The seats sign the bytes with ML-DSA-87 for verifiers
//! off-chain and their Keccak-256, [`Statement::digest`], with Jorts Everyday80 for the program.

use crate::Keccak;

/// The statement's first 16 bytes.
pub const TAG: [u8; 16] = *b"sol-pqtlsn/C/v6\0";
/// The most seats a statement names: every seat computes with the prover, and at most five
/// parties compute (`pqtlsn_mpc::session::MAX_SEATS`).
pub const MAX_SEATS: u32 = 4;
/// The split byte of a proved tail (`RequestSplit::ProvedTail`): the notary sealed the request after
/// a client `KeyUpdate` and proved its keystream to the prover before it was sent; with `_ASK`, the
/// `KeyUpdate` asked the server to update too. A notary also on the network path could have
/// replaced that part once.
pub const SPLIT_PROVED_TAIL: u8 = 3;
pub const SPLIT_PROVED_TAIL_ASK: u8 = 4;
/// The split byte of a prover-held tail (`RequestSplit::ProverTail`): after the `KeyUpdate`, a
/// private body the prover sealed alone, attested only by its length.
pub const SPLIT_PROVER_TAIL: u8 = 5;
pub const SPLIT_PROVER_TAIL_ASK: u8 = 6;
/// Length of an encoded statement.
pub const STATEMENT_LEN: usize = 482;
/// The engine byte of the authenticated engine with the key exchange shared: nobody on the
/// prover's side can read the response before it is committed.
pub const ENGINE_AUTHENTICATED_SHARED: u8 = 1;
/// The engine byte of the two-party garble-then-prove engine with the key exchange shared. A
/// prover can read the response key before committing, but a seat signs only after the commitment
/// is final and the proof of everything it decoded verifies, so records fabricated after a peek get
/// no signature. What it does not stop is a prover that peeks and walks away (a reroll): nothing
/// in the security argument rests on the prover not reading first, and a consumer that cares
/// reads the engine byte the request stores (`crate::account::Answer::engine`).
pub const ENGINE_ASYMMETRIC_SHARED: u8 = 2;

/// When the seats release their shares of the server application traffic secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// After a certificate of `t` signatures on a statement naming the response commitment the
    /// seats saw relayed to them (`resp_commit`).
    Relayed = 0,
    /// After each releasing seat saw, at finalized commitment on the chain, the response
    /// commitment posted for `request_account` by `submitter` with this statement's digest. The
    /// statement names no response.
    ChainOrdered = 1,
}

impl Release {
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Relayed),
            1 => Some(Self::ChainOrdered),
            _ => None,
        }
    }
}

/// [`STATEMENT_LEN`] bytes, field by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    pub program_id: [u8; 32],
    pub genesis: [u8; 32],
    pub sid: [u8; 32],
    pub request_account: [u8; 32],
    pub group: u16,
    pub suite: u16,
    pub engine: u8,
    pub binding: u8,
    pub split: u8,
    pub seats: u8,
    pub threshold: u8,
    pub release: Release,
    pub time_unix: u64,
    pub server_id: [u8; 32],
    pub transcript_id: [u8; 32],
    pub sats_commit: [u8; 32],
    pub template: [u8; 32],
    pub req_commit: [u8; 32],
    pub resp_commit: [u8; 32],
    pub share_root: [u8; 32],
    pub submitter: [u8; 32],
    pub pad_commit: [u8; 32],
    pub seat_keys: [u8; 32],
}

/// Why an encoding is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementError {
    Length,
    Tag,
    Release,
    /// `0 < t <= N` and `2t > N` fail, or more than [`MAX_SEATS`] seats.
    Quorum,
    /// A chain-ordered statement that names a response commitment, or a relayed one that names a
    /// pad commitment.
    ResponseUnderChainOrder,
}

fn arr<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut o = [0u8; N];
    o.copy_from_slice(&b[at..at + N]);
    o
}

impl Statement {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; STATEMENT_LEN] {
        let mut b = [0u8; STATEMENT_LEN];
        b[0..16].copy_from_slice(&TAG);
        b[16..48].copy_from_slice(&self.program_id);
        b[48..80].copy_from_slice(&self.genesis);
        b[80..112].copy_from_slice(&self.sid);
        b[112..144].copy_from_slice(&self.request_account);
        b[144..146].copy_from_slice(&self.group.to_le_bytes());
        b[146..148].copy_from_slice(&self.suite.to_le_bytes());
        b[148] = self.engine;
        b[149] = self.binding;
        b[150] = self.split;
        b[151] = self.seats;
        b[152] = self.threshold;
        b[153] = self.release as u8;
        b[154..162].copy_from_slice(&self.time_unix.to_le_bytes());
        b[162..194].copy_from_slice(&self.server_id);
        b[194..226].copy_from_slice(&self.transcript_id);
        b[226..258].copy_from_slice(&self.sats_commit);
        b[258..290].copy_from_slice(&self.template);
        b[290..322].copy_from_slice(&self.req_commit);
        b[322..354].copy_from_slice(&self.resp_commit);
        b[354..386].copy_from_slice(&self.share_root);
        b[386..418].copy_from_slice(&self.submitter);
        b[418..450].copy_from_slice(&self.pad_commit);
        b[450..482].copy_from_slice(&self.seat_keys);
        b
    }

    /// The inverse of [`Statement::to_bytes`]: exactly [`STATEMENT_LEN`] bytes, the tag, a known
    /// release, a quorum shape the seats could have run (`0 < t <= N <= MAX_SEATS`, `2t > N`), and
    /// no response commitment under chain order.
    pub fn from_bytes(b: &[u8]) -> Result<Self, StatementError> {
        if b.len() != STATEMENT_LEN {
            return Err(StatementError::Length);
        }
        if b[..16] != TAG {
            return Err(StatementError::Tag);
        }
        let release = Release::from_byte(b[153]).ok_or(StatementError::Release)?;
        let s = Self {
            program_id: arr(b, 16),
            genesis: arr(b, 48),
            sid: arr(b, 80),
            request_account: arr(b, 112),
            group: u16::from_le_bytes(arr(b, 144)),
            suite: u16::from_le_bytes(arr(b, 146)),
            engine: b[148],
            binding: b[149],
            split: b[150],
            seats: b[151],
            threshold: b[152],
            release,
            time_unix: u64::from_le_bytes(arr(b, 154)),
            server_id: arr(b, 162),
            transcript_id: arr(b, 194),
            sats_commit: arr(b, 226),
            template: arr(b, 258),
            req_commit: arr(b, 290),
            resp_commit: arr(b, 322),
            share_root: arr(b, 354),
            submitter: arr(b, 386),
            pad_commit: arr(b, 418),
            seat_keys: arr(b, 450),
        };
        let (n, t) = (u32::from(s.seats), u32::from(s.threshold));
        if t == 0 || t > n || 2 * t <= n || n > MAX_SEATS {
            return Err(StatementError::Quorum);
        }
        if (release == Release::ChainOrdered && s.resp_commit != [0; 32]) || (release == Release::Relayed && s.pad_commit != [0; 32]) {
            return Err(StatementError::ResponseUnderChainOrder);
        }
        Ok(s)
    }

    /// `D = Keccak-256(H_C)`, what each seat's Jorts key signs.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hash(&self.to_bytes())
    }

    /// What a program that releases on chain order must require of a statement before it accepts
    /// one, and what a seat requires of its own configuration before it runs one (plan attacks A1
    /// and A3): chain-ordered release; one seat (a session on the chain path is two-party; several
    /// seats are read as independent sessions); the key exchange shared, under the authenticated
    /// engine or the garble-then-prove engine (the seat signs only after it reads the commitment,
    /// and under the latter only after its proof verifies, so records forged after a peek are
    /// never signed); not the resumption engine, whose seat signs a transcript it never held, nor
    /// the split key exchange, whose integrity rests on X25519; the prover holding the connection
    /// (no seat alone vouches for what the server received), with the request made by the
    /// computation, or split at a client `KeyUpdate` with the rest proved to the prover by the
    /// notary (two-party asymmetric) or a private body sealed by the prover (the split byte);
    /// the named program and cluster (`genesis` as the caller has it: on-chain, the one the seat's
    /// owner declared, the program having no other); and the prover's pad committed (opened at
    /// `Seal` before the seat releases its masked secret; under a fact, which releases no secret,
    /// never opened). Which of the two engines a request accepts is the request's rule, not this
    /// one.
    pub fn check_chain_profile(&self, program_id: &[u8; 32], genesis: &[u8; 32]) -> Result<(), &'static str> {
        if self.release != Release::ChainOrdered {
            return Err("the statement is not for chain-ordered release");
        }
        if self.engine != ENGINE_AUTHENTICATED_SHARED && self.engine != ENGINE_ASYMMETRIC_SHARED {
            return Err("chain-ordered release needs the authenticated or two-party asymmetric engine with the key exchange shared");
        }
        if (self.seats, self.threshold) != (1, 1) {
            return Err("chain-ordered release has one seat");
        }
        if self.binding != 0 {
            return Err("chain-ordered release needs the request sent by the prover");
        }
        match self.split {
            0 | SPLIT_PROVER_TAIL | SPLIT_PROVER_TAIL_ASK => {}
            SPLIT_PROVED_TAIL | SPLIT_PROVED_TAIL_ASK if self.engine == ENGINE_ASYMMETRIC_SHARED => {}
            SPLIT_PROVED_TAIL | SPLIT_PROVED_TAIL_ASK => return Err("a proved tail is an asymmetric session"),
            _ => return Err("chain-ordered release needs the request made by the computation, a proved tail or a prover-held tail"),
        }
        if self.program_id != *program_id || self.genesis != *genesis {
            return Err("the statement names another program or cluster");
        }
        if self.pad_commit == [0; 32] {
            return Err("a chain-ordered statement commits to the prover's pad");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    pub(crate) fn sample() -> Statement {
        Statement {
            program_id: [1; 32],
            genesis: [2; 32],
            sid: [3; 32],
            request_account: [4; 32],
            group: 0x11ec,
            suite: 0x1303,
            engine: 1,
            binding: 0,
            split: 0,
            seats: 3,
            threshold: 2,
            release: Release::ChainOrdered,
            time_unix: 1_765_000_000,
            server_id: [5; 32],
            transcript_id: [6; 32],
            sats_commit: [7; 32],
            template: [8; 32],
            req_commit: [9; 32],
            resp_commit: [0; 32],
            share_root: [10; 32],
            submitter: [11; 32],
            pad_commit: [13; 32],
            seat_keys: [14; 32],
        }
    }

    #[test]
    fn round_trip_and_every_byte_moves_the_digest() {
        let s = sample();
        let b = s.to_bytes();
        assert_eq!(Statement::from_bytes(&b), Ok(s));
        let d = s.digest(&H);
        // A flip of any byte either is refused or changes the digest (it always changes it: the
        // digest is over the bytes; refusal is checked separately).
        for i in 0..STATEMENT_LEN {
            let mut c = b;
            c[i] ^= 0x01;
            if let Ok(t) = Statement::from_bytes(&c) {
                assert_ne!(t.digest(&H), d, "byte {i}");
                assert_ne!(t, s, "byte {i}");
            }
        }
        assert_eq!(Statement::from_bytes(&b[1..]), Err(StatementError::Length));
    }

    #[test]
    fn refusals() {
        let s = sample();
        let mut b = s.to_bytes();
        b[0] ^= 1;
        assert_eq!(Statement::from_bytes(&b), Err(StatementError::Tag));
        let bad = |f: &dyn Fn(&mut Statement)| {
            let mut t = sample();
            f(&mut t);
            Statement::from_bytes(&t.to_bytes())
        };
        assert_eq!(bad(&|t| t.resp_commit = [1; 32]), Err(StatementError::ResponseUnderChainOrder));
        assert_eq!(bad(&|t| t.threshold = 1), Err(StatementError::Quorum));
        assert_eq!(bad(&|t| t.threshold = 4), Err(StatementError::Quorum));
        // Every seat computes, so at most four.
        assert!(bad(&|t| {
            t.seats = 4;
            t.threshold = 3;
        })
        .is_ok());
        assert_eq!(
            bad(&|t| {
                t.seats = 5;
                t.threshold = 3;
            }),
            Err(StatementError::Quorum)
        );
        assert!(bad(&|t| {
            t.release = Release::Relayed;
            t.resp_commit = [1; 32];
            t.pad_commit = [0; 32];
        })
        .is_ok());
        // Two parties: one seat, threshold one.
        assert!(bad(&|t| {
            t.seats = 1;
            t.threshold = 1;
        })
        .is_ok());
    }

    #[test]
    fn chain_profile() {
        let quorum = sample();
        // One seat on the chain path, under either engine.
        assert!(quorum.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "2 of 3");
        assert!(Statement { seats: 2, threshold: 2, ..quorum }.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "2 of 2");
        let s = Statement { seats: 1, threshold: 1, ..quorum };
        assert!(s.check_chain_profile(&[1; 32], &[2; 32]).is_ok());
        assert!(s.check_chain_profile(&[9; 32], &[2; 32]).is_err());
        assert!(s.check_chain_profile(&[1; 32], &[9; 32]).is_err());
        for engine in [0, 3, 4, 5, 6] {
            assert!(Statement { engine, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "engine {engine}");
        }
        assert!(Statement { engine: 2, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_ok());
        assert!(Statement { binding: 1, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { split: 1, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { split: 2, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { split: 7, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        // A proved tail: the asymmetric engine only. A prover-held tail: either engine.
        let asym = Statement { engine: 2, ..s };
        for split in [SPLIT_PROVED_TAIL, SPLIT_PROVED_TAIL_ASK] {
            assert!(Statement { split, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "split {split}");
            assert!(Statement { split, ..asym }.check_chain_profile(&[1; 32], &[2; 32]).is_ok(), "split {split}");
        }
        for split in [SPLIT_PROVER_TAIL, SPLIT_PROVER_TAIL_ASK] {
            assert!(Statement { split, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_ok(), "split {split}");
            assert!(Statement { split, ..asym }.check_chain_profile(&[1; 32], &[2; 32]).is_ok(), "split {split}");
        }
        assert!(Statement { release: Release::Relayed, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { pad_commit: [0; 32], ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "no pad commitment");
        // A relayed statement names no pad commitment.
        let r = Statement { release: Release::Relayed, pad_commit: [0; 32], ..s };
        assert_eq!(Statement::from_bytes(&r.to_bytes()), Ok(r));
        assert_eq!(Statement::from_bytes(&Statement { pad_commit: [1; 32], ..r }.to_bytes()), Err(StatementError::ResponseUnderChainOrder));
    }
}
