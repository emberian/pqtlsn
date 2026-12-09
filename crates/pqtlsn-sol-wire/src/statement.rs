//! The statement the notary seats sign, `H_C`, every field fixed-width (integers little-endian):
//!
//! | offset | bytes | field |
//! |---|---|---|
//! | 0 | 16 | [`TAG`] `"sol-pqtlsn/C/v4\0"` |
//! | 16 | 32 | `program_id`: the Solana program that may consume it (zero off-chain) |
//! | 48 | 32 | `genesis`: the cluster's genesis hash (zero off-chain) |
//! | 80 | 32 | `sid`: the session id |
//! | 112 | 32 | `request_account`: `Config::context`, the account the session was registered under |
//! | 144 | 2 | TLS `NamedGroup` |
//! | 146 | 2 | TLS `CipherSuite` |
//! | 148 | 1 | engine and key exchange (`pqtlsn_mpc::split_hybrid::KeyExchange::engine_byte`) |
//! | 149 | 1 | request binding: 0 the prover held the connection, `k` seat `k` held it |
//! | 150 | 1 | request split: 0 joint, 1 or 2 at a key update |
//! | 151 | 1 | seats `N` |
//! | 152 | 1 | threshold `t` |
//! | 153 | 1 | [`Release`] |
//! | 154 | 16 | committee: bit `s - 1` for seat `s` (zero: every seat computes) |
//! | 170 | 8 | `time_unix`, the proposed time each signing seat checked against its clock |
//! | 178 | 32 | `server_id` ([`crate::digest::server_id`]) |
//! | 210 | 32 | `transcript_id` ([`crate::digest::transcript_id`]) |
//! | 242 | 32 | `sats_commit` ([`crate::digest::sats_commitment`]) |
//! | 274 | 32 | `template`: the request as every seat checked it (`pqtlsn_tls::request::template_digest`) |
//! | 306 | 32 | `req_commit`: [`crate::records::commitment`] of the request records |
//! | 338 | 32 | `resp_commit`: the response records' commitment under [`Release::Relayed`], zero under [`Release::ChainOrdered`] |
//! | 370 | 32 | `share_root` ([`crate::digest::share_root`]) |
//! | 402 | 32 | `submitter`: the Solana key allowed to post the response commitment (zero off-chain) |
//! | 434 | 8 | `slot`: a slot of the cluster at or after the claim, finalized when the session began (zero off-chain) |
//! | 442 | 32 | `slot_hash`: that slot's bank hash, as the `SlotHashes` sysvar holds it ([`crate::slots`]) |
//! | 474 | 32 | `pad_commit`: under [`Release::ChainOrdered`] `Keccak-256("pqtlsn/pad" ‖ pad ‖ salt)` of the prover's pad on the released secret ([`crate::digest::pad_commitment`]), computed in the MPC; zero under [`Release::Relayed`] |
//! | 506 | 32 | `seat_keys` ([`crate::digest::seat_keys`]): the seats' ML-DSA-87 keys, by seat index, as each signing seat holds them |
//!
//! The prover proposes `(slot, slot_hash)` in the session's configuration, so it is fixed in the
//! session id before any key exists; each seat checks it against the chain it watches and the
//! request's claim window, and the program checks it against `SlotHashes` at `Commit`. A session
//! run before the request was claimed cannot name a slot after the claim.
//!
//! The seats share `SATS_0 ⊕ pad`. Under chain-ordered release the prover posts the pad and salt
//! with its response commitment and the program refuses them unless they open `pad_commit`, so no
//! coalition of seats holds `SATS_0` before the response is fixed on-chain, and a reconstruction
//! that fails `sats_commit` is never the pad's doing.
//!
//! [`STATEMENT_LEN`] = 538 bytes. The seats sign the bytes with ML-DSA-87 for verifiers
//! off-chain and their Keccak-256, [`Statement::digest`], with Jorts Everyday80 for the program.

use crate::Keccak;

/// The statement's first 16 bytes.
pub const TAG: [u8; 16] = *b"sol-pqtlsn/C/v4\0";
/// Length of an encoded statement.
pub const STATEMENT_LEN: usize = 538;
/// The engine byte of the authenticated engine with the key exchange shared: nobody on the
/// prover's side can read the response before it is committed.
pub const ENGINE_AUTHENTICATED_SHARED: u8 = 1;
/// The engine byte of the two-party garble-then-prove engine with the key exchange shared. A
/// prover can read the response key before committing, but a seat signs only after the commitment
/// is final and the proof of everything it decoded verifies, so records fabricated after a peek get
/// no signature. What it does not stop is a prover that peeks and walks away (a reroll): only its
/// bond deters that, and a request that needs no reroll by construction demands
/// [`ENGINE_AUTHENTICATED_SHARED`].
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
    pub committee: u128,
    pub time_unix: u64,
    pub server_id: [u8; 32],
    pub transcript_id: [u8; 32],
    pub sats_commit: [u8; 32],
    pub template: [u8; 32],
    pub req_commit: [u8; 32],
    pub resp_commit: [u8; 32],
    pub share_root: [u8; 32],
    pub submitter: [u8; 32],
    pub slot: u64,
    pub slot_hash: [u8; 32],
    pub pad_commit: [u8; 32],
    pub seat_keys: [u8; 32],
}

/// Why an encoding is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementError {
    Length,
    Tag,
    Release,
    /// `0 < t <= N` and `2t > N` fail, or the committee names a seat beyond `N` or fewer than `t`.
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
        b[154..170].copy_from_slice(&self.committee.to_le_bytes());
        b[170..178].copy_from_slice(&self.time_unix.to_le_bytes());
        b[178..210].copy_from_slice(&self.server_id);
        b[210..242].copy_from_slice(&self.transcript_id);
        b[242..274].copy_from_slice(&self.sats_commit);
        b[274..306].copy_from_slice(&self.template);
        b[306..338].copy_from_slice(&self.req_commit);
        b[338..370].copy_from_slice(&self.resp_commit);
        b[370..402].copy_from_slice(&self.share_root);
        b[402..434].copy_from_slice(&self.submitter);
        b[434..442].copy_from_slice(&self.slot.to_le_bytes());
        b[442..474].copy_from_slice(&self.slot_hash);
        b[474..506].copy_from_slice(&self.pad_commit);
        b[506..538].copy_from_slice(&self.seat_keys);
        b
    }

    /// The inverse of [`Statement::to_bytes`]: exactly [`STATEMENT_LEN`] bytes, the tag, a known
    /// release, a quorum shape the seats could have run (`0 < t <= N`, `2t > N`, a committee of at
    /// least `t` seats among `1..=N` or none), and no response commitment under chain order.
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
            committee: u128::from_le_bytes(arr(b, 154)),
            time_unix: u64::from_le_bytes(arr(b, 170)),
            server_id: arr(b, 178),
            transcript_id: arr(b, 210),
            sats_commit: arr(b, 242),
            template: arr(b, 274),
            req_commit: arr(b, 306),
            resp_commit: arr(b, 338),
            share_root: arr(b, 370),
            submitter: arr(b, 402),
            slot: u64::from_le_bytes(arr(b, 434)),
            slot_hash: arr(b, 442),
            pad_commit: arr(b, 474),
            seat_keys: arr(b, 506),
        };
        let (n, t) = (u32::from(s.seats), u32::from(s.threshold));
        let within = n >= 128 || s.committee >> n == 0;
        let committee_ok = s.committee == 0 || (within && s.committee.count_ones() >= t);
        if t == 0 || t > n || 2 * t <= n || !committee_ok {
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
    /// and A3): chain-ordered release; the key exchange shared, under the authenticated engine or
    /// the two-party garble-then-prove engine (each seat signs only after the commitment is final,
    /// and under the latter only after its proof verifies, so records forged after a peek are
    /// never signed); not the resumption engine, whose seat signs a transcript it never held, nor
    /// the split key exchange, whose integrity rests on X25519; the prover holding the connection
    /// with the request encrypted jointly (no seat alone vouches for what the server received);
    /// the named program and cluster; and a slot hash (whose slot the program and the seats check
    /// against the chain and the claim). Which of the two engines a request accepts is the
    /// request's rule, not this one.
    pub fn check_chain_profile(&self, program_id: &[u8; 32], genesis: &[u8; 32]) -> Result<(), &'static str> {
        if self.release != Release::ChainOrdered {
            return Err("the statement is not for chain-ordered release");
        }
        if self.engine != ENGINE_AUTHENTICATED_SHARED && self.engine != ENGINE_ASYMMETRIC_SHARED {
            return Err("chain-ordered release needs the authenticated or two-party asymmetric engine with the key exchange shared");
        }
        if self.engine == ENGINE_ASYMMETRIC_SHARED && (self.seats, self.threshold) != (1, 1) {
            return Err("the asymmetric engine is two-party");
        }
        if self.binding != 0 || self.split != 0 {
            return Err("chain-ordered release needs one joint request record sent by the prover");
        }
        if self.program_id != *program_id || self.genesis != *genesis {
            return Err("the statement names another program or cluster");
        }
        if self.slot_hash == [0; 32] {
            return Err("a chain-ordered statement names the slot its session began after");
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
            committee: 0,
            time_unix: 1_765_000_000,
            server_id: [5; 32],
            transcript_id: [6; 32],
            sats_commit: [7; 32],
            template: [8; 32],
            req_commit: [9; 32],
            resp_commit: [0; 32],
            share_root: [10; 32],
            submitter: [11; 32],
            slot: 77,
            slot_hash: [12; 32],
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
        assert_eq!(bad(&|t| t.committee = 0b1000), Err(StatementError::Quorum));
        assert_eq!(bad(&|t| t.committee = 0b0001), Err(StatementError::Quorum));
        assert!(bad(&|t| t.committee = 0b0011).is_ok());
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
        let s = sample();
        assert!(s.check_chain_profile(&[1; 32], &[2; 32]).is_ok());
        assert!(s.check_chain_profile(&[9; 32], &[2; 32]).is_err());
        assert!(s.check_chain_profile(&[1; 32], &[9; 32]).is_err());
        for engine in [0, 3, 4, 5, 6] {
            assert!(Statement { engine, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "engine {engine}");
        }
        // The asymmetric engine, two parties only.
        assert!(Statement { engine: 2, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { engine: 2, seats: 1, threshold: 1, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_ok());
        assert!(Statement { binding: 1, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { split: 1, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { release: Release::Relayed, ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err());
        assert!(Statement { slot_hash: [0; 32], ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "no slot hash");
        assert!(Statement { pad_commit: [0; 32], ..s }.check_chain_profile(&[1; 32], &[2; 32]).is_err(), "no pad commitment");
        // A relayed statement names no pad commitment.
        let r = Statement { release: Release::Relayed, pad_commit: [0; 32], ..s };
        assert_eq!(Statement::from_bytes(&r.to_bytes()), Ok(r));
        assert_eq!(Statement::from_bytes(&Statement { pad_commit: [1; 32], ..r }.to_bytes()), Err(StatementError::ResponseUnderChainOrder));
    }
}
