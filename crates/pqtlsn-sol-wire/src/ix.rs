//! The sol-pqtlsn program's instructions: the first data byte is the tag, the rest the fields in
//! the order listed, integers little-endian. The account lists are fixed per instruction
//! (`w` writable, `s` signer); token accounts are Token-2022 accounts of the pinned DREGG mint.
//!
//! The encoders write into a caller's buffer and return the length used (`None` if it is too
//! short), so the prover's command line and the seats share them without allocating.

use crate::jorts::SIG_LEN as EV80_SIG_LEN;
use crate::statement::STATEMENT_LEN;

// Tags 0, 1, 2 and 21 (a configuration and server pins) are retired: fees are amounts each request
// sets, and the program computes the server's id from the name and key the request names. Tags 5,
// 14, 15, 18, 20 and 22 (stake, slashing, the logs of rotated-out keys) are retired: a seat holds
// no stake, and a Jorts leaf is kept from a second signature by the seat's journal and its
// account's leaf bitmap. Tags 3 and 27 (seat sets) are retired: a session on the chain path has one
// seat, and a seat is its own account (tags 31 to 35). Tags 4, 9, 10, 16, 17 and 19 (a seat's
// rotation, release and expiry naming its index in a set, the reconstruction from `t` shares, fees
// held in a set's vault, closing a set) are retired with them.

/// `[owner s w, seat w, key w, system]` `genesis (32), pk_seed (20), pk_root (20), expiry_slot
/// u64, link key hash (32)` ([`crate::account::seat::created`],
/// [`crate::account::seat::CREATE_LEN`] bytes): the owner creates its seat at the PDA of
/// [`crate::account::seat::digest`] of its key and these bytes, and the record of its Jorts key
/// (`key`, [`crate::account::KEY_SEED`]; refused if the key has one), paying both rents. The link
/// key hash names the seat's ML-DSA-87 link key for the seat's life
/// ([`crate::account::seat::LINK_KEY`]).
pub const CREATE_SEAT: u8 = 31;
/// `[payer s w, seat w, key w, system]` `new_pk_seed (20), new_pk_root (20), new_expiry_slot u64,
/// sig (868)`; anyone posts it, the signature is by the seat's current (unexpired) key, with a leaf
/// that signed no release, over [`Rotation::digest`]. `payer` pays the rent of the new key's record
/// (`key`, [`crate::account::KEY_SEED`]): a key with a record, the seat's own included, is refused.
/// So is an attested seat ([`crate::account::seat::ATTESTED_UNTIL`] not zero): its key is the one
/// its attestation names, for good.
pub const ROTATE_SEAT_ROOT: u8 = 32;
/// `[payer s w, requester s, request w, escrow w, seat, requester_token w, mint,
/// token_program, system, builder_token]` with [`CreateRequest`] data: the fields in order, the server name, template
/// bytes and url each after its length, then the queries (1 to `MAX_QUERIES` of `QUERY_SIZE` bytes). The payer pays the rent of the request and
/// its escrow and gets it back at [`CLOSE_REQUEST`]; the requester escrows the prover fee, the
/// seat fee and the builders' share of each
/// ([`crate::account::request::escrow_total`]). `builder_token` is the builders' associated
/// Token-2022 account for the pinned mint, which must exist and take a plain transfer: a request
/// is never funded against a missing destination. (Tag 6, a request without its policy fields,
/// tag 30, a request without [`crate::account::request::PROVER_PAY`], and tag 42, a request without
/// [`crate::account::request::CHECK`], are retired.)
pub const CREATE_REQUEST: u8 = 47;
/// `[prover s, request w]`, and for a request under [`crate::account::request::CHECK_TAGS`]
/// `[prover s, request w, prover_token w, escrow w, mint, token_program, lapsed_token w]`: becomes
/// the submitter of an open request ([`crate::account::request::MODE_POOL`]), if the request names
/// no prover or names it ([`crate::account::request::PROVER`]). It holds the request for the claim
/// window, after which, with nothing sealed, `Settle` reopens it, and so does a `Claim` itself: a
/// claimed request whose claim lapsed unsealed before the deadline is taken by the next claim
/// directly (a buffer the lapsed claimant began is then an orphan, see [`CLOSE_BUFFER`]).
///
/// Under [`crate::account::request::CHECK_TAGS`] the claim posts the bond
/// ([`crate::account::request::bond`]) from `prover_token` (the prover's DREGG account) into the
/// request's escrow, and a lapsed claim's bond goes back to `lapsed_token`, a DREGG account of the
/// lapsed claimant (read only when the claim reopens a lapsed one; pass any account otherwise). A
/// request without the check takes no bond and the two accounts.
pub const CLAIM: u8 = 7;
/// `[submitter s, request w, seat, buffer w]` `statement (STATEMENT_LEN), buffer_len u32`: the
/// statement, and the response buffer ([`crate::account::request::BUFFER`]): an account of the
/// program at `create_with_seed(submitter, buffer_seed(request), program)`, created by the
/// submitter in the same transaction (`buffer_len` (at most
/// [`crate::account::request::MAX_BUFFER`]) plus [`crate::account::request::BUFFER_HEAD`] bytes,
/// all zero), whose head this request claims. Anyone may send lamports to that address first, and
/// the system program's `CreateAccountWithSeed` refuses an address holding any: create it with a
/// transfer of its rent and `AllocateWithSeed` (which assigns it too), as the stock client does. Within the claim window, once per request under
/// either engine. The commitment is fixed, and the pad posted, by [`SEAL`].
pub const COMMIT: u8 = 8;
/// `[payer s, request w, seat w]` `masked (32), sig (868)`: the seat releases its masked secret
/// (`SATS_0 xor pad`), signed over [`crate::release::SeatRelease::digest`] of the stored
/// commitment, once, until [`crate::account::request::release_end`]; the payer is anyone, the
/// signature is the seat's. Taken only if the masked secret xor the posted pad is the secret the
/// statement commits to: the request is then released. An attested seat
/// ([`crate::account::seat::ATTESTED_UNTIL`] not zero) releases only until that time: after it,
/// until the seat registers a fresh quote, its release is refused, and a request that waits for
/// it expires with the seat silent and unpaid.
pub const RELEASE: u8 = 33;
// Tag 11 (the Merkle-proved stream) is retired: the response is opened from the sealed buffer.
/// `[request w, escrow w, seat, prover_token w, requester_token w, seat_owner_token w, mint,
/// token_program, builder_token w]`: pays out the outcome (see [`crate::account::request`]) once nothing can change
/// it, or reopens a pool request whose claim lapsed unsealed before the deadline (a buffer it
/// began is an orphan, see [`CLOSE_BUFFER`]). The seat fee goes to a token account of the seat's
/// owner. `requester_token` is read only when the requester is owed a refund, and paid only if it
/// is a plain Token-2022 account of the requester's that takes a transfer; otherwise the refund
/// stays in the escrow, for [`CLOSE_REQUEST`] to deliver, and the workers are paid all the same.
/// With each fee paid goes its builders' share
/// ([`crate::account::request::BUILDER_ON_PROVER`], [`crate::account::request::BUILDER_ON_SEAT`])
/// to `builder_token`, which must be the builders' associated token account (refused otherwise);
/// if that account no longer exists or no longer takes a plain transfer (its owner closed it or
/// added an extension), the share goes to the requester instead, so the builders' account can
/// never hold a settlement up. A concluded request settles at once; a released one unopened after
/// [`crate::account::request::OPEN_GRACE`].
pub const SETTLE: u8 = 12;
/// `[closer, request w, escrow w, requester_token w, mint, token_program, payer w]`: after
/// settlement, by the requester at once (`closer` is the requester and signs; a consumer program
/// signs by CPI), or by anyone after [`crate::account::request::CLOSE_GRACE`] (`closer` any
/// account); whatever the escrow still holds goes to `requester_token`, the rent of both accounts
/// to `payer`, the account that paid it.
pub const CLOSE_REQUEST: u8 = 13;
/// `[owner s, seat w]`: the seat's owner ends the seat's key now: its expiry becomes the slot
/// before this one (if earlier than it was), so the key releases and rotates in no later
/// transaction, this slot's included. Refused at slot 0, which has no slot before it.
pub const EXPIRE_SEAT: u8 = 34;
/// `[owner s w, seat w]`: the owner closes its seat, at any time (see [`crate::account::seat`]):
/// its rent, less [`crate::account::seat::CLOSED_LEN`] bytes' worth (the tombstone left at the
/// address, which keeps the owner for the seat fees still to settle), to the owner. Requests naming
/// it are never released after this and expire as usual.
pub const CLOSE_SEAT: u8 = 35;

/// `[submitter s, request, buffer w]` `offset u32, bytes`: the submitter writes `bytes` into the
/// buffer at `offset`, in any order and in parallel, until [`SEAL`].
pub const WRITE: u8 = 23;
/// `[submitter s, request w, buffer]` `pad (32), salt (32), R (32)`: every record header in the
/// buffer is `17 03 03` with a length the program opens, the records tiling it
/// ([`crate::records::tile`]), and `Keccak-256(buffer)` is the `R` the submitter signs here (so
/// what the buffer holds is the submitter's, whatever an RPC endpoint reported of its writes);
/// fixes `R` and the record count, takes the pad
/// that opens the statement's pad commitment with the salt (both zero under a fact), and the
/// request is committed. Within the claim window and strictly before the deadline slot (a seat
/// refuses a commitment at the deadline). Seats release only on a sealed buffer.
pub const SEAL: u8 = 24;
/// `[payer s, request w, buffer]` `budget u32`: anyone, after the secret is reconstructed, opens
/// the next `budget` ciphertext bytes of the sealed buffer (rounded to whole 64-byte chunks, at
/// least one), from record 0 in order, concluding at the last record.
pub const OPEN: u8 = 25;
/// `[request w, buffer w, submitter w]`: anyone closes a buffer, its rent to the key its address
/// derives from (`create_with_seed(submitter, buffer_seed(request), program)`): the request's own
/// buffer once the request settled (`CloseRequest` waits for it), any other at once (one never
/// committed, or the upload of a pool claim that lapsed unsealed, or one whose request is gone).
pub const CLOSE_BUFFER: u8 = 26;

/// Domain of [`Rotation::digest`].
pub const ROTATION_DOMAIN: &[u8] = b"sol-pqtlsn/rotate/v3";

/// A seat's root rotation: which seat, at which epoch of its key, to which new key and expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub program_id: [u8; 32],
    pub seat: [u8; 32],
    pub epoch: u32,
    pub new_pk_seed: [u8; 20],
    pub new_pk_root: [u8; 20],
    pub new_expiry: u64,
}

impl Rotation {
    /// What the seat's current key signs: `Keccak-256(domain || program_id || seat || epoch (4,
    /// LE) || new_pk_seed || new_pk_root || new_expiry (8, LE))`.
    #[must_use]
    pub fn digest<H: crate::Keccak>(&self, h: &H) -> [u8; 32] {
        h.hashv(&[
            ROTATION_DOMAIN,
            &self.program_id,
            &self.seat,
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

/// [`CREATE_REQUEST`] data after the tag: `nonce u64, prover_fee u64, seat_fee u64,
/// deadline_slot u64, claim_window u64, mode u8, shape u8, disclosure u8, prover_pay u8, check u8,
/// fact_policy (34), prover
/// (32), spki_sha256 (32), name_len u8, name, template (32), template_len u16, template bytes,
/// url_len u16, url, query` (the query's bytes are the rest: `pqtlsn_sol_extract::Query`).
///
/// In [`crate::account::request::MODE_SELF`] the prover fee, the prover and the claim window are
/// zero and `prover_pay` is [`crate::account::request::PAY_ON_ANSWER`] (the requester is its own
/// prover) and the template's bytes may be left out; in [`crate::account::request::MODE_POOL`] the
/// claim window is positive, the template's bytes are given, the shape is
/// [`crate::account::request::SHAPE_JOINT`] and the disclosure is
/// [`crate::account::request::DISCLOSE_FULL`] (a fact is self-proving only: its credential is the
/// requester's). When given, the program
/// recomputes [`crate::digest::template_digest`] from them and refuses a `template` that differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateRequest<'a> {
    pub nonce: u64,
    pub prover_fee: u64,
    pub seat_fee: u64,
    /// After the creating slot, by at most [`crate::account::request::MAX_DEADLINE_SLOTS`].
    pub deadline_slot: u64,
    pub claim_window: u64,
    pub mode: u8,
    /// The request's policy (`crate::account::request::{REQUEST_SHAPE, DISCLOSURE,
    /// FACT_POLICY}`): how it is sent, what is disclosed, and under a fact the predicate
    /// (`crate::fact::FactPolicy` bytes, zero otherwise).
    pub shape: u8,
    pub disclosure: u8,
    /// [`crate::account::request::PROVER_PAY`]: whether an [`crate::account::request::UNANSWERED`]
    /// outcome pays the prover.
    pub prover_pay: u8,
    /// [`crate::account::request::CHECK`]: the response check the request demands (0 none).
    pub check: u8,
    pub fact_policy: [u8; crate::account::request::FACT_POLICY_LEN],
    /// In a pool request the only key that may claim it, or zero for any
    /// ([`crate::account::request::PROVER`]).
    pub prover: [u8; 32],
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
    /// The policy these terms ask for, on the axes of the table of combinations
    /// ([`crate::combos::Request`]); `None` for a byte no axis has. The subject flag counts under
    /// a fact only (elsewhere the fact policy must be zero, which the program checks beside this).
    #[must_use]
    pub const fn policy(&self) -> Option<crate::combos::Request> {
        let subject = self.disclosure == crate::account::request::DISCLOSE_FACT && self.fact_policy[0] & crate::fact::SUBJECT_FLAG != 0;
        crate::combos::Request::of(self.mode, self.disclosure, subject, self.shape, self.check, self.prover_pay)
    }

    /// Why the program refuses these terms' policy, if it does ([`crate::combos::request`], the
    /// rule the program itself applies at `CreateRequest`), for a client or a page to say before
    /// it signs or sends anything.
    #[must_use]
    pub const fn refusal(&self) -> Option<&'static str> {
        match self.policy() {
            None => Some("the request's policy holds a value this build does not know"),
            Some(p) => match crate::combos::request(&p) {
                Ok(()) => None,
                Err(rule) => Some(rule.why()),
            },
        }
    }

    /// Bytes [`Self::encode`] writes, the tag included.
    #[must_use]
    pub const fn len(&self) -> usize {
        1 + 5 * 8
            + 1
            + 4
            + crate::account::request::FACT_POLICY_LEN
            + 32
            + 32
            + 1
            + self.server_name.len()
            + 32
            + 2
            + self.template_bytes.len()
            + 2
            + self.url.len()
            + self.query.len()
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
        for v in [self.nonce, self.prover_fee, self.seat_fee, self.deadline_slot, self.claim_window] {
            put(out, &mut at, &v.to_le_bytes())?;
        }
        put(out, &mut at, &[self.mode, self.shape, self.disclosure, self.prover_pay, self.check])?;
        put(out, &mut at, &self.fact_policy)?;
        put(out, &mut at, &self.prover)?;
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
        let mut u64s = [0u64; 5];
        for v in &mut u64s {
            *v = u64::from_le_bytes(take(8)?.try_into().ok()?);
        }
        let mode = take(1)?[0];
        let shape = take(1)?[0];
        let disclosure = take(1)?[0];
        let prover_pay = take(1)?[0];
        let check = take(1)?[0];
        let fact_policy = take(crate::account::request::FACT_POLICY_LEN)?.try_into().ok()?;
        let prover = take(32)?.try_into().ok()?;
        let spki_sha256 = take(32)?.try_into().ok()?;
        let n = usize::from(take(1)?[0]);
        let server_name = take(n)?;
        let template = take(32)?.try_into().ok()?;
        let n = usize::from(u16::from_le_bytes(take(2)?.try_into().ok()?));
        let template_bytes = take(n)?;
        let n = usize::from(u16::from_le_bytes(take(2)?.try_into().ok()?));
        let url = take(n)?;
        let query = d.get(at..)?;
        let [nonce, prover_fee, seat_fee, deadline_slot, claim_window] = u64s;
        Some(Self {
            nonce,
            prover_fee,
            seat_fee,
            deadline_slot,
            claim_window,
            mode,
            shape,
            disclosure,
            prover_pay,
            check,
            fact_policy,
            prover,
            spki_sha256,
            server_name,
            template,
            template_bytes,
            url,
            query,
        })
    }
}

/// [`COMMIT`] data: `1 + STATEMENT_LEN + 4` bytes: the statement and the buffer's length.
pub const COMMIT_LEN: usize = 1 + STATEMENT_LEN + 4;

#[must_use]
pub fn commit(out: &mut [u8], statement: &[u8; STATEMENT_LEN], buffer_len: u32) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[COMMIT])?;
    put(out, &mut at, statement)?;
    put(out, &mut at, &buffer_len.to_le_bytes())?;
    Some(at)
}

/// [`SEAL`] data: `1 + 32 + 32 + 32` bytes: the prover's pad and the salt that open the
/// statement's pad commitment, and the response commitment `R` the buffer must hash to
/// ([`crate::records::buffer_commitment`] of the records the prover means to commit).
pub const SEAL_LEN: usize = 1 + 96;

#[must_use]
pub fn seal(out: &mut [u8], pad: &[u8; 32], salt: &[u8; 32], resp_commit: &[u8; 32]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[SEAL])?;
    put(out, &mut at, pad)?;
    put(out, &mut at, salt)?;
    put(out, &mut at, resp_commit)?;
    Some(at)
}

/// [`WRITE`] data: the offset and the bytes.
#[must_use]
pub fn write(out: &mut [u8], offset: u32, bytes: &[u8]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[WRITE])?;
    put(out, &mut at, &offset.to_le_bytes())?;
    put(out, &mut at, bytes)?;
    Some(at)
}

/// [`RELEASE`] data: `1 + 32 + 868` bytes.
pub const RELEASE_LEN: usize = 1 + crate::release::MASKED_LEN + EV80_SIG_LEN;

#[must_use]
pub fn release(out: &mut [u8], masked: &[u8; crate::release::MASKED_LEN], sig: &[u8; EV80_SIG_LEN]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[RELEASE])?;
    put(out, &mut at, masked)?;
    put(out, &mut at, sig)?;
    Some(at)
}

/// [`OPEN`] data: the opcode and the bytes to open, `budget` (little-endian).
#[must_use]
pub fn open(budget: u32) -> [u8; 5] {
    let b = budget.to_le_bytes();
    [OPEN, b[0], b[1], b[2], b[3]]
}

/// Ciphertext bytes one `Open` transaction asks for: about 91 CU a byte, within the 1.4M
/// compute units a transaction may ask for.
pub const OPEN_BUDGET: u32 = 14_336;

/// [`OPEN_BUDGET`] for a request of `n_queries` queries, each fed every byte: opening costs about
/// 72 CU a byte plus 17 a byte for each query (measured, LiteSVM, 16.5 kB fixture), so the bytes
/// one transaction opens scale by `89 / (72 + 17 n)`, in whole 64-byte chunks.
#[must_use]
pub fn open_budget(n_queries: usize) -> u32 {
    let n = n_queries.clamp(1, crate::account::request::MAX_QUERIES) as u32;
    (OPEN_BUDGET * 89 / (72 + 17 * n)) & !63
}

/// Compute units kept for the seat's `Release` when an `Open` follows it in the same transaction:
/// a release takes about 70k (one Everyday80 verification, the secret's check and the open
/// state's keying).
pub const RELEASE_ROOM: u32 = 100_000;

/// [`open_budget`] for the `Open` that shares its transaction with the `Release`: the bytes that
/// fit beside [`RELEASE_ROOM`].
#[must_use]
pub fn open_budget_after_release(n_queries: usize) -> u32 {
    let n = n_queries.clamp(1, crate::account::request::MAX_QUERIES) as u32;
    ((OPEN_BUDGET * 89 - RELEASE_ROOM) / (72 + 17 * n)) & !63
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes an `Open` opens beside a `Release` in one transaction, as the tab seat's page
    /// computes them too (`seat/web/release.js`, `seat/release-open.test.mjs` pins the same
    /// numbers); within `open_budget`, whose transaction has no release in it.
    #[test]
    fn the_open_budget_beside_a_release() {
        assert_eq!((open_budget_after_release(1), open_budget_after_release(8)), (13_184, 5_632));
        assert_eq!(open_budget_after_release(0), open_budget_after_release(1));
        assert_eq!(open_budget_after_release(99), open_budget_after_release(8));
        for n in 1..=crate::account::request::MAX_QUERIES {
            assert!(open_budget_after_release(n) < open_budget(n));
            assert_eq!(open_budget_after_release(n) % 64, 0);
        }
        assert_eq!(open(13_184), [OPEN, 0x80, 0x33, 0, 0]);
    }

    #[test]
    fn create_request_round_trips_and_a_cut_encoding_does_not_parse() {
        let q = [7u8; 40];
        let c = CreateRequest {
            nonce: 1,
            prover_fee: 2,
            seat_fee: 3,
            deadline_slot: 5,
            claim_window: 6,
            mode: crate::account::request::MODE_POOL,
            shape: crate::account::request::SHAPE_JOINT,
            disclosure: crate::account::request::DISCLOSE_FULL,
            prover_pay: crate::account::request::PAY_ON_MATCH,
            check: crate::account::request::CHECK_TAGS | crate::account::request::CHECK_CLOSE,
            fact_policy: [3; 34],
            prover: [4; 32],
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
        let cut = 1 + 5 * 8 + 5 + 34 + 32 + 32 + 1 + 15 + 32 + 2 + 18 + 2 + 3;
        assert_eq!(CreateRequest::parse(&out[1..cut]), None);
        assert_eq!(c.encode(&mut out[..n - 1]), None);
    }
}
