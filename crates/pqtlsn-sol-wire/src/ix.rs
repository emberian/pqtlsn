//! The sol-pqtlsn program's instructions: the first data byte is the tag, the rest the fields in
//! the order listed, integers little-endian. The account lists are fixed per instruction
//! (`w` writable, `s` signer); token accounts are Token-2022 accounts of the pinned DREGG mint.
//!
//! The encoders write into a caller's buffer and return the length used (`None` if it is too
//! short), so the prover's command line and the seats share them without allocating.

use crate::jorts::SIG_LEN as EV80_SIG_LEN;
use crate::statement::STATEMENT_LEN;

// Tags 0, 1, 2 and 21 (a configuration and server pins) are retired: fees are amounts each request
// sets, and the program computes the server's id from the name and key the request names.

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
/// `[payer s w, requester s, request w, escrow w, seat_set w, requester_token w, mint,
/// token_program, system]` with [`CreateRequest`] data. The payer pays the rent of the request and
/// its escrow and gets it back at [`CLOSE_REQUEST`]; the requester escrows the prover fee and a
/// seat fee for every seat of the set.
pub const CREATE_REQUEST: u8 = 6;
/// `[prover s, request w, prover_token w, escrow w, mint, token_program]`: posts the bond, becomes
/// the submitter. Only an open request ([`crate::account::request::MODE_POOL`]).
pub const CLAIM: u8 = 7;
/// `[submitter s, request w, seat_set, slot_hashes sysvar]` `statement (STATEMENT_LEN), resp_commit (32),
/// n_records u32, pad (32), salt (32)`. Within the claim window, once per request under either engine. A seat's release
/// signs the stored commitment besides the statement ([`crate::release::SeatRelease`]).
pub const COMMIT: u8 = 8;
/// `[payer s, request w, seat_set w]` `seat u8, share (32), sig (868)`: seat `seat` releases its
/// share, signed over [`crate::release::SeatRelease::digest`] of the stored commitment. Until
/// [`crate::account::request::release_end`] and settlement, by the seat (the payer is anyone; the
/// signature is the seat's). When `t` releases are on-chain the lowest `t` are tried at once;
/// [`RECONSTRUCT`] tries any other `t`. After the secret is reconstructed a release is still taken,
/// checked against the polynomial, and marked wrong if it is off it.
pub const RELEASE: u8 = 9;
/// `[payer s, request w]` `seats u32`: reconstruct the secret from exactly `t` released shares,
/// bit `k` naming seat `k`; anyone, for when a released share is wrong.
pub const RECONSTRUCT: u8 = 10;
/// `[payer s, request w]` `flags u8, (header (5), tag (16) if flags & STREAM_BEGIN), n_proof u8,
/// proof (n_proof x 32), ciphertext`. Anyone, in order from record 0; the stream so far with
/// `proof` ([`crate::records::RecordStream::commitment_with`]) must give the stored commitment, or
/// the transaction fails.
pub const STREAM: u8 = 11;
/// `[request w, escrow w, seat_set w, vault w, prover_token w, requester_token w, mint,
/// token_program]`: pays out the outcome (see [`crate::account::request`]) once nothing can change
/// it, or reopens a pool request whose claim lapsed uncommitted before the deadline (the bond back
/// to the prover). A concluded request settles after its release window, or at once when every
/// seat has released.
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

/// [`CREATE_REQUEST`] data after the tag: `nonce u64, prover_fee u64, seat_fee u64, bond u64,
/// deadline_slot u64, claim_window u64, mode u8, spki_sha256 (32), name_len u8, name, template
/// (32), template_len u16, template bytes, url_len u16, url, query` (the query's bytes are the
/// rest: `pqtlsn_sol_extract::Query`).
///
/// In [`crate::account::request::MODE_SELF`] the prover fee, the bond and the claim window are
/// zero (the requester is its own prover) and the template's bytes may be left out; in
/// [`crate::account::request::MODE_POOL`] the claim window is positive and the template's bytes
/// are given. When given, the program recomputes [`crate::digest::template_digest`] from them and
/// refuses a `template` that differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateRequest<'a> {
    pub nonce: u64,
    pub prover_fee: u64,
    pub seat_fee: u64,
    pub bond: u64,
    pub deadline_slot: u64,
    pub claim_window: u64,
    pub mode: u8,
    /// The server: its DNS name and the SHA-256 of the key its certificate must certify; the
    /// program pins [`crate::digest::server_id`] of the two.
    pub spki_sha256: [u8; 32],
    pub server_name: &'a [u8],
    pub template: [u8; 32],
    pub template_bytes: &'a [u8],
    pub url: &'a [u8],
    pub query: &'a [u8],
}

impl<'a> CreateRequest<'a> {
    /// Bytes [`Self::encode`] writes, the tag included.
    #[must_use]
    pub const fn len(&self) -> usize {
        1 + 6 * 8 + 1 + 32 + 1 + self.server_name.len() + 32 + 2 + self.template_bytes.len() + 2 + self.url.len() + self.query.len()
    }

    /// Never empty: the tag at least.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// The instruction data, tag first; `None` if `out` is too short or a length does not fit its
    /// field.
    #[must_use]
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut at = 0;
        put(out, &mut at, &[CREATE_REQUEST])?;
        for v in [self.nonce, self.prover_fee, self.seat_fee, self.bond, self.deadline_slot, self.claim_window] {
            put(out, &mut at, &v.to_le_bytes())?;
        }
        put(out, &mut at, &[self.mode])?;
        put(out, &mut at, &self.spki_sha256)?;
        put(out, &mut at, &[u8::try_from(self.server_name.len()).ok()?])?;
        put(out, &mut at, self.server_name)?;
        put(out, &mut at, &self.template)?;
        put(out, &mut at, &u16::try_from(self.template_bytes.len()).ok()?.to_le_bytes())?;
        put(out, &mut at, self.template_bytes)?;
        put(out, &mut at, &u16::try_from(self.url.len()).ok()?.to_le_bytes())?;
        put(out, &mut at, self.url)?;
        put(out, &mut at, self.query)?;
        Some(at)
    }

    /// The fields of `d`, the data after the tag; `None` unless it is exactly an encoding.
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let mut at = 0usize;
        let mut take = |n: usize| -> Option<&'a [u8]> {
            let s = d.get(at..at.checked_add(n)?)?;
            at += n;
            Some(s)
        };
        let mut u64s = [0u64; 6];
        for v in &mut u64s {
            *v = u64::from_le_bytes(take(8)?.try_into().ok()?);
        }
        let mode = take(1)?[0];
        let spki_sha256 = take(32)?.try_into().ok()?;
        let n = usize::from(take(1)?[0]);
        let server_name = take(n)?;
        let template = take(32)?.try_into().ok()?;
        let n = usize::from(u16::from_le_bytes(take(2)?.try_into().ok()?));
        let template_bytes = take(n)?;
        let n = usize::from(u16::from_le_bytes(take(2)?.try_into().ok()?));
        let url = take(n)?;
        let query = d.get(at..)?;
        let [nonce, prover_fee, seat_fee, bond, deadline_slot, claim_window] = u64s;
        Some(Self {
            nonce,
            prover_fee,
            seat_fee,
            bond,
            deadline_slot,
            claim_window,
            mode,
            spki_sha256,
            server_name,
            template,
            template_bytes,
            url,
            query,
        })
    }
}

/// [`COMMIT`] data: `1 + STATEMENT_LEN + 32 + 4 + 32 + 32` bytes: the statement, the response commitment,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_request_round_trips_and_a_cut_encoding_does_not_parse() {
        let q = [7u8; 40];
        let c = CreateRequest {
            nonce: 1,
            prover_fee: 2,
            seat_fee: 3,
            bond: 4,
            deadline_slot: 5,
            claim_window: 6,
            mode: crate::account::request::MODE_POOL,
            spki_sha256: [8; 32],
            server_name: b"api.example.com",
            template: [9; 32],
            template_bytes: b"GET / HTTP/1.1\r\n\r\n",
            url: b"https://api.example.com/",
            query: &q,
        };
        let mut out = [0u8; 512];
        let n = c.encode(&mut out).unwrap();
        assert_eq!(n, c.len());
        assert_eq!(out[0], CREATE_REQUEST);
        assert_eq!(CreateRequest::parse(&out[1..n]), Some(c));
        // Cut inside the url: its length no longer fits.
        let cut = 1 + 6 * 8 + 1 + 32 + 1 + 15 + 32 + 2 + 18 + 2 + 3;
        assert_eq!(CreateRequest::parse(&out[1..cut]), None);
        assert_eq!(c.encode(&mut out[..n - 1]), None);
    }
}
