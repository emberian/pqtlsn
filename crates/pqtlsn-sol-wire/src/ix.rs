//! The sol-pqtlsn program's instructions: the first data byte is the tag, the rest the fields in
//! the order listed, integers little-endian. The account lists are fixed per instruction
//! (`w` writable, `s` signer); token accounts are Token-2022 accounts of the pinned DREGG mint.
//!
//! The encoders write into a caller's buffer and return the length used (`None` if it is too
//! short), so the prover's command line and the seats share them without allocating.

use crate::jorts::SIG_LEN as EV80_SIG_LEN;
use crate::statement::STATEMENT_LEN;

/// `[admin s w, config w, treasury, mint, system]`
/// `seats_bps u16, burn_bps u16, treasury_bps u16, opener_reward u64, server_fee u64`; `treasury`
/// is a DREGG token account.
pub const INIT_CONFIG: u8 = 0;
/// `[admin s, config w, treasury, mint]` with the same data.
pub const SET_CONFIG: u8 = 1;
/// `[payer s w, server w, system, payer_token w, treasury w, mint, token_program, config]`
/// `spki_sha256 (32), name_len u8, name`; pays the configured server fee to the treasury.
pub const REGISTER_SERVER: u8 = 2;
/// `[creator s w, seat_set w, vault w, mint, token_program, system]`
/// `set_id u64, genesis (32), t u8, n u8, n x (owner (32), pk_seed (20), pk_root (20), expiry_slot u64)`.
pub const CREATE_SEAT_SET: u8 = 3;
/// `[payer s, seat_set w]` `seat u8, new_pk_seed (20), new_pk_root (20), new_expiry_slot u64,
/// sig (868)`; the signature is by the seat's current (unexpired) key over [`Rotation::digest`].
pub const ROTATE_SEAT_ROOT: u8 = 4;
/// `[owner s, seat_set w, owner_token w, vault w, mint, token_program]` `seat u8, amount u64`.
pub const DEPOSIT_STAKE: u8 = 5;
/// `[requester s w, request w, escrow w, server, seat_set, requester_token w, mint, token_program, system]`
/// `nonce u64, fee u64, bond u64, deadline_slot u64, require_authenticated u8, template (32),
/// url_len u16, url, claim_window u64, query (pqtlsn_sol_extract::Query bytes)`.
pub const CREATE_REQUEST: u8 = 6;
/// `[prover s, request w, prover_token w, escrow w, mint, token_program]`: posts the bond, becomes
/// the submitter.
pub const CLAIM: u8 = 7;
/// `[submitter s, request w, seat_set, slot_hashes sysvar]` `statement (474), resp_commit (32), n_records u32`. Within
/// the claim window. Once per request, under either engine: the seats sign the statement, which
/// under chain order names no response, so a second commitment (records a prover encrypted itself
/// after the release) would open under the same signatures.
pub const COMMIT: u8 = 8;
/// `[payer s, request w, seat_set w]` `seat u8, sig (868)` over the stored statement digest.
pub const ATTEST: u8 = 9;
/// `[opener s, request w]` `sats (32)`. Anyone; the opener alone streams until it is silent for
/// 64 slots, when anyone may reveal again and restart from record 0.
pub const REVEAL: u8 = 10;
/// `[opener s, request w]` `flags u8, (header (5), tag (16) if flags & STREAM_BEGIN), ciphertext`.
pub const STREAM: u8 = 11;
/// `[request w, escrow w, seat_set w, vault w, prover_token w, requester_token w, opener_token w,
/// treasury w, mint w, token_program, config]`.
pub const SETTLE: u8 = 12;
/// `[requester s w, request w, escrow w, requester_token w, token_program]`: after settlement.
pub const CLOSE_REQUEST: u8 = 13;
/// `[challenger s w, slash w, seat_set, system]` `seat u8, digest (32), sig (868)`.
pub const SLASH_STAGE: u8 = 14;
/// `[challenger s w, slash w, seat_set w, vault w, challenger_token w, mint, token_program]`
/// `digest (32), sig (868)`: a second valid signature by the staged leaf over another digest.
pub const SLASH_FINISH: u8 = 15;
/// `[owner s, seat_set w, owner_token w, vault w, mint, token_program]` `seat u8, amount u64`: from
/// earned fees only (stake stays while the seat set exists).
pub const WITHDRAW_EARNED: u8 = 16;
/// `[authority s, seat_set w]` `seat u8`: the seat's owner or the set's creator ends the seat's
/// key now.
pub const EXPIRE_SEAT: u8 = 17;

/// [`STREAM`] flag: this transaction begins the next record with its header and tag.
pub const STREAM_BEGIN: u8 = 1;

/// Domain of [`Rotation::digest`].
pub const ROTATION_DOMAIN: &[u8] = b"sol-pqtlsn/rotate/v2";

/// A seat's root rotation: which seat of which set, at which epoch of its key, to which new key
/// and expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub program_id: [u8; 32],
    pub seat_set: [u8; 32],
    pub seat: u8,
    pub epoch: u32,
    pub new_pk_seed: [u8; 20],
    pub new_pk_root: [u8; 20],
    pub new_expiry: u64,
}

impl Rotation {
    /// What the seat's current key signs: `Keccak-256(domain || program_id || seat_set || seat ||
    /// epoch (4, LE) || new_pk_seed || new_pk_root || new_expiry (8, LE))`.
    #[must_use]
    pub fn digest<H: crate::Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            ROTATION_DOMAIN,
            &self.program_id,
            &self.seat_set,
            &[self.seat],
            &self.epoch.to_le_bytes(),
            &self.new_pk_seed,
            &self.new_pk_root,
            &self.new_expiry.to_le_bytes(),
        ])
    }
}

fn put(out: &mut [u8], at: &mut usize, b: &[u8]) -> Option<()> {
    out.get_mut(*at..*at + b.len())?.copy_from_slice(b);
    *at += b.len();
    Some(())
}

/// [`COMMIT`] data: `1 + 474 + 32 + 4` bytes.
pub const COMMIT_LEN: usize = 1 + STATEMENT_LEN + 32 + 4;

#[must_use]
pub fn commit(out: &mut [u8], statement: &[u8; STATEMENT_LEN], resp_commit: &[u8; 32], n_records: u32) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[COMMIT])?;
    put(out, &mut at, statement)?;
    put(out, &mut at, resp_commit)?;
    put(out, &mut at, &n_records.to_le_bytes())?;
    Some(at)
}

/// [`ATTEST`] data: `1 + 1 + 868` bytes.
pub const ATTEST_LEN: usize = 2 + EV80_SIG_LEN;

#[must_use]
pub fn attest(out: &mut [u8], seat: u8, sig: &[u8; EV80_SIG_LEN]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[ATTEST, seat])?;
    put(out, &mut at, sig)?;
    Some(at)
}

#[must_use]
pub fn reveal(out: &mut [u8], sats: &[u8; 32]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[REVEAL])?;
    put(out, &mut at, sats)?;
    Some(at)
}

/// [`STREAM`] data carrying `ciphertext`, beginning a record when `begin` is given. The program
/// requires `ciphertext` to be whole 64-byte chunks except at the end of a record.
#[must_use]
pub fn stream(out: &mut [u8], begin: Option<(&[u8; 5], &[u8; 16])>, ciphertext: &[u8]) -> Option<usize> {
    let mut at = 0;
    match begin {
        Some((header, tag)) => {
            put(out, &mut at, &[STREAM, STREAM_BEGIN])?;
            put(out, &mut at, header)?;
            put(out, &mut at, tag)?;
        }
        None => put(out, &mut at, &[STREAM, 0])?,
    }
    put(out, &mut at, ciphertext)?;
    Some(at)
}
