//! The sol-pqtlsn program's instructions: the first data byte is the tag, the rest the fields in
//! the order listed, integers little-endian. The account lists are fixed per instruction
//! (`w` writable, `s` signer); token accounts are Token-2022 accounts of the pinned DREGG mint.
//!
//! The encoders write into a caller's buffer and return the length used (`None` if it is too
//! short), so the prover's command line and the seats share them without allocating.

use crate::jorts::SIG_LEN as EV80_SIG_LEN;
use crate::statement::STATEMENT_LEN;

/// `[admin s w, config w, system, program_data]` `seats_bps u16, burn_bps u16, opener_reward u64`.
pub const INIT_CONFIG: u8 = 0;
/// `[admin s, config w]` with the same data.
pub const SET_CONFIG: u8 = 1;
/// `[payer s w, server w, system]` `spki_sha256 (32), name_len u8, name`; the payer pays the
/// pin's rent and nothing else, and may take it back with [`CLOSE_SERVER`].
pub const REGISTER_SERVER: u8 = 2;
/// `[creator s w, seat_set w, vault w, mint, token_program, system]`
/// `set_id u64, genesis (32), t u8, n u8, n x (owner (32), pk_seed (20), pk_root (20), expiry_slot u64)`.
pub const CREATE_SEAT_SET: u8 = 3;
/// `[payer s w, seat_set w, system, seat_key w]` `seat u8, new_pk_seed (20), new_pk_root (20),
/// new_expiry_slot u64, sig (868)`; the signature is by the seat's current (unexpired) key over
/// [`Rotation::digest`]. The key it replaces is kept in `seat_key`
/// ([`crate::account::SEAT_KEY_SEED`] at the current epoch), so its double signatures stay
/// slashable.
pub const ROTATE_SEAT_ROOT: u8 = 4;
/// `[owner s, seat_set w, owner_token w, vault w, mint, token_program]` `seat u8, amount u64`.
pub const DEPOSIT_STAKE: u8 = 5;
/// `[payer s w, requester s, request w, escrow w, server, seat_set w, requester_token w, mint,
/// token_program, system, config]` `nonce u64, fee u64, bond u64, deadline_slot u64,
/// require_authenticated u8, template (32), url_len u16, url, claim_window u64, query
/// (pqtlsn_sol_extract::Query bytes)`. The payer pays the rent of the request and its escrow and
/// gets it back at [`CLOSE_REQUEST`]; the requester pays the fee.
pub const CREATE_REQUEST: u8 = 6;
/// `[prover s, request w, prover_token w, escrow w, mint, token_program]`: posts the bond, becomes
/// the submitter.
pub const CLAIM: u8 = 7;
/// `[submitter s, request w, seat_set, slot_hashes sysvar]` `statement (474), resp_commit (32),
/// n_records u32`. Within the claim window, once per request under either engine. A seat's release
/// signs the stored commitment besides the statement ([`crate::release::SeatRelease`]).
pub const COMMIT: u8 = 8;
/// `[payer s, request w, seat_set w]` `seat u8, share (32), sig (868)`: seat `seat` releases its
/// share, signed over [`crate::release::SeatRelease::digest`] of the stored commitment. Before the
/// deadline, by the seat (the payer is anyone; the signature is the seat's). When `t` releases are
/// on-chain the lowest `t` are tried at once; [`RECONSTRUCT`] tries any other `t`.
pub const RELEASE: u8 = 9;
/// `[payer s, request w]` `seats u32`: reconstruct the secret from exactly `t` released shares,
/// bit `k` naming seat `k`; anyone, for when a released share is wrong.
pub const RECONSTRUCT: u8 = 10;
/// `[payer s, request w]` `flags u8, (header (5), tag (16) if flags & STREAM_BEGIN), n_proof u8,
/// proof (n_proof x 32), ciphertext`. Anyone, in order from record 0; the stream so far with
/// `proof` ([`crate::records::RecordStream::commitment_with`]) must give the stored commitment, or
/// the transaction fails.
pub const STREAM: u8 = 11;
/// `[request w, escrow w, seat_set w, vault w, prover_token w, requester_token w, mint w,
/// token_program]`.
pub const SETTLE: u8 = 12;
/// `[requester s, request w, escrow w, requester_token w, mint, token_program, payer w]`: after
/// settlement, by the requester (a consumer program by CPI); whatever the escrow still holds goes
/// to `requester_token`, the rent of both accounts to `payer`, the account that paid it.
pub const CLOSE_REQUEST: u8 = 13;
/// `[challenger s w, slash w, seat_set w, system, seat_key?]` `seat u8, digest (32), sig (868)`: a
/// signature by the seat's current key, or, with its [`crate::account::SEAT_KEY_SEED`] account,
/// by a key it held in an earlier epoch.
pub const SLASH_STAGE: u8 = 14;
/// `[challenger s w, slash w, seat_set w, vault w, challenger_token w, mint, token_program]`
/// `digest (32), sig (868)`: a second valid signature by the staged key and leaf over another
/// digest; the stake goes to the challenger and the seat's key expires now.
pub const SLASH_FINISH: u8 = 15;
/// `[owner s, seat_set w, owner_token w, vault w, mint, token_program]` `seat u8, amount u64`: from
/// earned fees only (stake stays while the seat set exists).
pub const WITHDRAW_EARNED: u8 = 16;
/// `[owner s, seat_set w]` `seat u8`: the seat's owner ends the seat's key now.
pub const EXPIRE_SEAT: u8 = 17;
/// `[owner s, seat_set w, owner_token w, vault w, mint, token_program]` `seat u8`: the seat's
/// whole stake, once its key has expired and [`crate::account::seats::STAKE_CHALLENGE_SLOTS`]
/// have passed since.
pub const WITHDRAW_STAKE: u8 = 18;
/// `[creator s w, seat_set w, vault w, creator_token w, mint, token_program]`: the creator closes
/// a seat set nothing refers to (see [`crate::account::seats`]); what the vault still holds goes
/// to `creator_token`, the rent of the set and the vault to the creator.
pub const CLOSE_SEAT_SET: u8 = 19;
/// `[owner s, seat_set w, seat_key w, payer w]`: the seat's owner closes a key log once the seat's
/// key has expired and [`crate::account::seats::STAKE_CHALLENGE_SLOTS`] have passed; the rent to
/// `payer`, who posted the rotation.
pub const CLOSE_KEY_LOG: u8 = 20;
/// `[payer s w, server w]`: whoever registered a server pin closes it and takes its rent back.
pub const CLOSE_SERVER: u8 = 21;
/// `[challenger s w, slash w, seat_set w]`: a challenger withdraws a challenge it staged and
/// takes its rent back.
pub const CANCEL_SLASH: u8 = 22;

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

/// [`COMMIT`] data: `1 + 538 + 32 + 4 + 32 + 32` bytes: the statement, the response commitment,
/// the record count, and the prover's pad with the salt that open the statement's pad commitment.
pub const COMMIT_LEN: usize = 1 + STATEMENT_LEN + 32 + 4 + 64;

#[must_use]
pub fn commit(
    out: &mut [u8],
    statement: &[u8; STATEMENT_LEN],
    resp_commit: &[u8; 32],
    n_records: u32,
    pad: &[u8; 32],
    salt: &[u8; 32],
) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[COMMIT])?;
    put(out, &mut at, statement)?;
    put(out, &mut at, resp_commit)?;
    put(out, &mut at, &n_records.to_le_bytes())?;
    put(out, &mut at, pad)?;
    put(out, &mut at, salt)?;
    Some(at)
}

/// [`RELEASE`] data: `1 + 1 + 32 + 868` bytes.
pub const RELEASE_LEN: usize = 2 + crate::release::SHARE_LEN + EV80_SIG_LEN;

#[must_use]
pub fn release(out: &mut [u8], seat: u8, share: &[u8; crate::release::SHARE_LEN], sig: &[u8; EV80_SIG_LEN]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[RELEASE, seat])?;
    put(out, &mut at, share)?;
    put(out, &mut at, sig)?;
    Some(at)
}

#[must_use]
pub fn reconstruct(out: &mut [u8], seats: u32) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[RECONSTRUCT])?;
    put(out, &mut at, &seats.to_le_bytes())?;
    Some(at)
}

/// [`STREAM`] data carrying `ciphertext` with the `proof` that checks the stream after it,
/// beginning a record when `begin` is given. The program requires `ciphertext` to be whole 64-byte
/// chunks except at the end of a record, and at most 255 proof elements.
#[must_use]
pub fn stream(out: &mut [u8], begin: Option<(&[u8; 5], &[u8; 16])>, proof: &[[u8; 32]], ciphertext: &[u8]) -> Option<usize> {
    let mut at = 0;
    match begin {
        Some((header, tag)) => {
            put(out, &mut at, &[STREAM, STREAM_BEGIN])?;
            put(out, &mut at, header)?;
            put(out, &mut at, tag)?;
        }
        None => put(out, &mut at, &[STREAM, 0])?,
    }
    put(out, &mut at, &[u8::try_from(proof.len()).ok()?])?;
    for p in proof {
        put(out, &mut at, p)?;
    }
    put(out, &mut at, ciphertext)?;
    Some(at)
}
