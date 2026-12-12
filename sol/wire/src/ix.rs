//! The sol-pqtlsn program's instructions: the first data byte is the tag, the rest the fields in
//! the order listed, integers little-endian. The account lists are fixed per instruction
//! (`w` writable, `s` signer); token accounts are Token-2022 accounts of the pinned DREGG mint.
//!
//! The encoders write into a caller's buffer and return the length used (`None` if it is too
//! short), so the prover's command line and the seats share them without allocating.

use pqtlsn_wire::statement::SHARED_LEN as STATEMENT_LEN;

// Tags 0, 1, 2 and 21 (a configuration and server pins) are retired: fees are amounts each request
// sets, and the program computes the server's id from the name and key the request names. Tags 5,
// 14, 15, 18, 20 and 22 (stake, slashing, the logs of rotated-out keys) are retired: a seat holds
// no stake, and a Jorts leaf is kept from a second signature by the seat's journal and its
// account's leaf bitmap. Tags 3 and 27 (seat sets) are retired: a session on the chain path has one
// seat, and a seat is its own account (tags 31 to 35). Tags 4, 9, 10, 16, 17 and 19 (a seat's
// rotation, release and expiry naming its index in a set, the reconstruction from `t` shares, fees
// held in a set's vault, closing a set) are retired with them. Tags 7, 8, 24, 33 and 47 (a claim, a
// commitment in two steps, `Commit` then `Seal`, a release signed by the seat's key, and requests
// with a claim window and one seat) are retired: a request is committed by one instruction that
// carries the seat's signature, and released with a token.

/// `[owner s w, seat w, key w, system]` `genesis (32), pk_seed (20), pk_root (20), expiry_slot
/// u64, link key hash (32), height u8` ([`crate::account::seat::created`],
/// [`crate::account::seat::CREATE_LEN`] bytes), `bump u8` ([`create_seat`]): the owner creates its
/// seat at the PDA of [`crate::account::seat::digest`] of its key and those bytes, with `bump`
/// (the client derives it; the program checks the address with it and stores it,
/// [`crate::account::seat::BUMP`]), and the record of its Jorts key (`key`,
/// [`crate::account::KEY_SEED`], at its canonical bump, which the program searches for: a key has
/// one record address; refused if the key has a record), paying both rents. The link key hash
/// names the seat's ML-DSA-87 link key for the seat's life ([`crate::account::seat::LINK_KEY`]).
/// The height (1 to [`crate::jorts::MAX_HEIGHT`]) is its keys' ([`crate::account::seat::HEIGHT`]):
/// it sizes the seat's leaf bitmap, and so its rent.
pub const CREATE_SEAT: u8 = 31;
/// `[payer s w, seat w, key w, system]` `new_pk_seed (20), new_pk_root (20), new_expiry_slot u64,
/// sig` (`crate::jorts::sig_len` of the seat's height: 988 bytes at 16, so a v1 transaction); anyone
/// posts it, the signature is by the seat's current (unexpired) key, with a leaf no `Commit` took,
/// over [`Rotation::digest`]. The new key has the seat's height, and its bitmap starts clear. `payer` pays the rent of the new key's record
/// (`key`, [`crate::account::KEY_SEED`]): a key with a record, the seat's own included, is refused.
/// So is an attested seat ([`crate::account::seat::ATTESTED_UNTIL`] not zero): its key is the one
/// its attestation names, for good.
pub const ROTATE_SEAT_ROOT: u8 = 32;
/// `[payer s w, requester s, request w, escrow w, requester_token w, mint, token_program, system,
/// builder_token, template w (pool only), results w (more than one request only), seat...]` with
/// [`CreateRequest`] data: the bumps of the request's and the escrow's addresses
/// ([`RequestBumps`]), then the fields in order, the server name and url each after its length,
/// then the queries (1 to `MAX_QUERIES` of `QUERY_SIZE` bytes). The accounts after
/// `builder_token` (and a pool request's `template`, a batch's `results`) are the seats the request
/// lists ([`crate::account::request::SEATS`]): 1 to [`crate::account::request::MAX_SEATS`] live
/// seat accounts, no two the same: each one's key unexpired at this slot, and an attested one's
/// registration counting now (refused otherwise, `SEAT_EXPIRED`, `ATTESTATION_LAPSED`).
///
/// A pool request's templates are public, in `template`: the account at
/// `create_with_seed(requester, template_seed(request), program)`
/// ([`crate::account::request::template_seed`]), which the requester made and wrote beforehand
/// ([`WRITE`]) as for a response buffer: its head zero, then the list of `n_requests` templates
/// ([`crate::account::request::split_template`]), 1 to [`crate::account::request::MAX_TEMPLATE`]
/// bytes whose [`crate::account::request::list_digest`] is the request's `template` and none of
/// which is a `HEAD` request. `CreateRequest` sets its head to the request (so nobody writes it
/// again) and stores its length ([`crate::account::request::TEMPLATE_LEN`]); it closes with the
/// request ([`CLOSE_REQUEST`]), its rent to the request's payer. A self-proving request takes no
/// template account and stores none.
///
/// A request of more than one request (`n_requests`, joint only) takes its results account,
/// `results`: the account at `create_with_seed(requester, results_seed(request), program)`
/// ([`crate::account::request::results_seed`]) the requester made for the program, all zero, of
/// [`crate::account::request::results_len`] bytes, where `Open` writes the rows of responses
/// `1..`. `CreateRequest` sets its head to the request; it closes with the request, its rent to
/// the request's payer.
/// The payer pays the rent of the request and its escrow and gets it back at [`CLOSE_REQUEST`];
/// the requester escrows the prover fee, the seat fee and the builders' share of each
/// ([`crate::account::request::escrow_total`]). `builder_token` is the builders' associated
/// Token-2022 account for the pinned mint, which must exist and take a plain transfer: a request
/// is never funded against a missing destination.
pub const CREATE_REQUEST: u8 = 50;
/// `[submitter s, request w, seat w, attestation, buffer w]`, and for a request that takes a bond
/// ([`crate::account::request::bond`] not zero) `[..., prover_token w, escrow w, mint,
/// token_program]`; data `statement (355), pad (32), salt (32)` ([`COMMIT_LEN`]; a sealed request's
/// `statement (355), sealed pad (80)`, [`COMMIT_SEALED_LEN`]). The whole commitment, in
/// one instruction, of an open request strictly before the seat's commit-by slot (which is at most
/// the request's deadline slot), by a key the request allows
/// ([`crate::account::request::may_commit`]):
///
/// * `seat` is one of the request's seats, the one the session ran with: a live seat whose key does
///   not expire before the release end ([`crate::account::request::release_end`] of the commit-by
///   slot), and, if attested, whose registration counts now;
/// * `attestation` is the seat's attestation record (`crate::attest::attestation`, at
///   `[ATTEST_SEED, seat]` by the bump it stores) if the seat is attested; for a seat that is not,
///   any account (the address of that PDA, which does not exist, as the stock client passes);
/// * the statement is the session's `pqtlsn/statement` (kind 2, [`pqtlsn_wire::statement`]),
///   whose context is [`crate::context::context`] of this program, the seat's genesis, the
///   request, the submitter and the seat, for the request's server and template, of a session the
///   policy serves ([`crate::policy::serve`]), and `pad`, `salt` open its pad commitment;
/// * `buffer` is the account at `create_with_seed(submitter, buffer_seed(request), program)`,
///   which the submitter made and wrote beforehand ([`WRITE`]): its head zero, then the seat's
///   endorsement ([`crate::release::ENDORSEMENT_LEN`] bytes: the release lock, the commit-by slot
///   and the seat's Jorts signature over [`crate::release::Endorsement::digest`] of this request's
///   instance, the seat, the statement, `R`, the lock and the commit-by slot, on a leaf no
///   `Commit` took),
///   then the response records, every header `17 03 03` with a length the program opens, tiling
///   the rest ([`pqtlsn_wire::records::tile`]), at most the request's byte limit
///   ([`crate::account::request::MAX_RESPONSE_BYTES`]) and one record of
///   [`crate::account::request::MAX_RECORD`] bytes, whose `Keccak-256` is `R`: the program hashes
///   the buffer's records itself, and the seat's endorsement must sign that hash, so a write
///   missing or wrong (whatever an RPC endpoint reported of the submitter's writes) fails the
///   signature;
/// * the records are within the request's limits, or cross one at their last record
///   ([`pqtlsn_wire::records::over_limit`] `Crossed`, recorded in
///   [`crate::account::request::OVER`]); records past the crossing one are refused.
///
/// The request is then committed: its submitter, serving seat, the seat's appraisal (copied from
/// its record, [`crate::account::request::APPRAISAL`]), statement digest, `R`, record count, pad,
/// release lock, commit-by slot and [`crate::account::request::OVER`] are fixed for good, the buffer's head is the request, and the bond
/// has moved from `prover_token` (the submitter's DREGG account) into the escrow. A request is
/// committed once: any later `Commit`, another prover's included, fails and moves nothing.
pub const COMMIT: u8 = 48;
/// `[payer s, request w, seat]` `masked (32), token (32)`: the serving seat's release of its
/// masked secret (`SATS_0 xor pad`), with the token that opens the release lock its endorsement
/// signed ([`crate::release::lock`]), once, until [`crate::account::request::release_end`]; the
/// payer is anyone. Taken only if the masked secret xor the posted pad is the secret the statement
/// commits to: the request is then released. The seat must still be a seat with an unexpired key
/// (`Commit` took it only if its key outlives the release end). An attested seat's registration is
/// not read here: `Commit` took its endorsement while the registration counted, and the release is
/// no signature.
pub const RELEASE: u8 = 49;
// Tag 11 (the Merkle-proved stream) is retired: the response is opened from the sealed buffer.
/// `[request w, escrow w, seat, prover_token w, requester_token w, seat_owner_token w, mint,
/// token_program, builder_token w]`: pays out the outcome (see [`crate::account::request`]) once
/// nothing can change it. `seat` is the request's serving seat
/// ([`crate::account::request::SEAT`]), named so the seat's own ledger holds the settlement (a
/// missing release logged against it, `pqtlsn/unreleased`); its account is not read, and may be closed. The
/// seat fee goes to `seat_owner_token`, a token account of the owner the request recorded at
/// `Commit` ([`crate::account::request::SEAT_OWNER`]). A request that was never committed has no
/// serving seat, and any account stands in. `requester_token` is read only when the
/// requester is owed a refund, and paid only if it
/// is a plain Token-2022 account of the requester's that takes a transfer; otherwise the refund
/// stays in the escrow, for [`CLOSE_REQUEST`] to deliver, and the workers are paid all the same.
/// With each fee paid goes its builders' share
/// ([`crate::account::request::BUILDER_ON_PROVER`], [`crate::account::request::BUILDER_ON_SEAT`])
/// to `builder_token`, which must be the builders' associated token account (refused otherwise);
/// if that account no longer exists or no longer takes a plain transfer (its owner closed it or
/// added an extension), the share goes to the requester instead, so the builders' account can
/// never hold a settlement up. A concluded request settles at once; a released one unopened after
/// [`crate::account::request::OPEN_GRACE`]; a committed one with no release once its release end
/// and its deadline have both passed (before the deadline it reopens instead, [`REOPEN`]); an open
/// one after its deadline, or at once when every seat it lists is struck.
pub const SETTLE: u8 = 12;
/// `[closer, request w, escrow w, requester_token w, mint, token_program, payer w]`, then for a pool
/// request `template w` and for a request of more than one request `results w`: after settlement, by the requester at once (`closer` is the
/// requester and signs; a consumer program signs by CPI), or by anyone after
/// [`crate::account::request::CLOSE_GRACE`] (`closer` any account); whatever the escrow still
/// holds goes to `requester_token`, and the rent of the request, its escrow, a pool request's
/// template buffer and a batch's results account to `payer`, the account that paid the request's
/// ([`crate::account::request::PAYER`]).
pub const CLOSE_REQUEST: u8 = 13;
/// `[owner s, seat w]`: the seat's owner ends the seat's key now: its expiry becomes the slot
/// before this one (if earlier than it was), so the key releases and rotates in no later
/// transaction, this slot's included. Refused at slot 0, which has no slot before it.
pub const EXPIRE_SEAT: u8 = 34;
/// `[owner s w, seat w]`: the owner closes its seat, at any time (see [`crate::account::seat`]):
/// the account closes and its whole rent goes to the owner. A request the seat released settles as
/// usual, its seat fee to the owner the request recorded; one it serves is never released after
/// this and expires as usual; one that lists other seats too is served by them. The address is
/// never a seat again (`CreateSeat` of it meets its first key's record).
pub const CLOSE_SEAT: u8 = 35;

/// `[submitter s, request, buffer w]` `offset u32, bytes`: the submitter writes `bytes` into one of
/// its buffers for `request`, which it created for the program, all zero: its response buffer
/// (`create_with_seed(submitter, buffer_seed(request), program)`) until a `Commit` takes it, or a
/// requester's template buffer (`template_seed`, [`CREATE_REQUEST`]) until `CreateRequest` takes
/// it; at `offset` past the buffer's head, in any order and in parallel. Either take sets the
/// head, and a buffer whose head is set is never written again. The request is only an address
/// here: nothing of it is read, so any number of provers upload for one request at once. Anyone may send lamports to a buffer's address first, and the system program's
/// `CreateAccountWithSeed` refuses an address holding any: create it with a transfer of its rent
/// and `AllocateWithSeed` (which assigns it too), as the stock client does.
pub const WRITE: u8 = 23;
/// `[payer s, request w, buffer]`, and for a request of more than one request `[..., results w]`
/// ([`crate::account::request::results_seed`]), `budget u32`: anyone, after the secret is
/// reconstructed, opens the next `budget` ciphertext bytes of the sealed buffer (rounded to whole
/// 64-byte chunks, at least one), from record 0 in order, splitting the responses as they end and
/// writing each one's entry, concluding at the last record.
pub const OPEN: u8 = 25;
/// `[request w, buffer w, submitter w]`: a buffer closes, its rent to the key its address derives
/// from. A response buffer (`create_with_seed(submitter, buffer_seed(request), program)`): the
/// request's own buffer by anyone once the request settled (`CloseRequest` waits for it); a
/// buffer the request does not hold (its head zero, or naming the request whose attempt `Reopen`
/// ended) at once, by anyone if its request is no longer open (the upload of a prover whose
/// `Commit` came second, of an expired request, or of one that is gone) and by its maker alone
/// (`submitter` signs) while the request is open, so nobody else can undo an upload before its
/// `Commit`. A template buffer (`template_seed`) whose head is zero, by its maker alone; one a
/// `CreateRequest` took closes only with its request ([`CLOSE_REQUEST`]).
pub const CLOSE_BUFFER: u8 = 26;
/// `[request w, escrow w, prover_token w, mint, token_program]`, no data, no signer: a committed
/// request with no release by its release end ([`crate::account::request::release_end`]), before
/// its deadline, opens again for another attempt (at or past the deadline [`SETTLE`] expires it
/// instead). A bond the committing prover posted goes back to `prover_token` (a DREGG account of
/// the submitter's; the token accounts are read only then); every committed field is zeroed (the
/// submitter, the serving seat, its appraisal, the engine, the statement digest, `R`, the record count, the pad,
/// the SATS commitment, the session id, the release lock, the commit-by slot, the buffer and its
/// length, the commit slot, [`crate::account::request::OVER`]), [`crate::account::request::ATTEMPT`] counts one more and the state is
/// [`crate::account::request::OPEN`]. Under the authenticated engine the serving seat did not
/// release: it is logged (`pqtlsn/unreleased`) and struck from the request
/// ([`crate::account::request::STRUCK`]); under the asymmetric engine nobody is. The ended
/// attempt's buffer is no longer the request's: its maker closes it ([`CLOSE_BUFFER`]). The seat's
/// leaf stays marked.
pub const REOPEN: u8 = 51;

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
    pub fn digest<H: pqtlsn_wire::Keccak>(&self, h: &H) -> [u8; 32] {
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

/// [`CREATE_SEAT`] data: the tag, the [`crate::account::seat::CREATE_LEN`] bytes the seat is
/// created with ([`crate::account::seat::created`]), then the bump of its address.
pub const CREATE_SEAT_LEN: usize = 1 + crate::account::seat::CREATE_LEN + 1;

/// [`CREATE_SEAT`] data for a seat created with `created`, at the PDA of its digest with `bump`.
#[must_use]
pub fn create_seat(created: &[u8; crate::account::seat::CREATE_LEN], bump: u8) -> [u8; CREATE_SEAT_LEN] {
    let mut out = [0u8; CREATE_SEAT_LEN];
    out[0] = CREATE_SEAT;
    out[1..CREATE_SEAT_LEN - 1].copy_from_slice(created);
    out[CREATE_SEAT_LEN - 1] = bump;
    out
}

fn put(out: &mut [u8], at: &mut usize, b: &[u8]) -> Option<()> {
    out.get_mut(*at..*at + b.len())?.copy_from_slice(b);
    *at += b.len();
    Some(())
}

/// The bumps of the two PDAs `CreateRequest` creates: the request's (seeds
/// `[REQUEST_SEED, requester, nonce]`, [`crate::account::request::BUMP`]) and its escrow's (seeds
/// `[ESCROW_SEED, request]`, [`crate::account::request::ESCROW_BUMP`]). The client derives them
/// (`find_program_address`) and the program checks each address with one `create_program_address`
/// and stores the bump, which every later instruction and reader derives the address with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestBumps {
    pub request: u8,
    pub escrow: u8,
}

/// [`CREATE_REQUEST`] data after the tag: [`RequestBumps`] `(request u8, escrow u8)`, then the
/// terms, `nonce u64, prover_fee u64, seat_fee u64, deadline_slot u64, mode u8,
/// prover_pay u8, check u8, engines u8, answer u8, suite u8, n_requests u8, max_response_records u16,
/// max_response_bytes u32, n_provers u8, provers (32 each), recipient (32), spki_sha256 (32),
/// name_len u8, name, template (32), url_len u16, url, query` (the query's bytes are the rest:
/// `pqtlsn_sol_extract::Query`).
///
/// In [`crate::account::request::MODE_SELF`] the prover fee is zero, no prover is listed and `prover_pay` is [`crate::account::request::PAY_ON_ANSWER`] (the requester is its own
/// prover), and the template stays the requester's; in [`crate::account::request::MODE_POOL`] the
/// template's bytes are in the template buffer, which the program checks against `template`, `engines` is
/// [`crate::account::request::ENGINES_AUTHENTICATED_ONLY`], and the provers listed are 0 to
/// [`crate::account::request::MAX_PROVERS`] distinct keys, none zero
/// ([`crate::account::request::PROVERS`]). The clients write `engines` from
/// [`crate::policy::Engines::default_for`] of the mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateRequest<'a> {
    pub nonce: u64,
    pub prover_fee: u64,
    pub seat_fee: u64,
    /// After the creating slot, by at most [`crate::account::request::MAX_DEADLINE_SLOTS`].
    pub deadline_slot: u64,
    pub mode: u8,
    /// [`crate::account::request::PROVER_PAY`]: whether an [`crate::account::request::UNANSWERED`]
    /// outcome pays the prover.
    pub prover_pay: u8,
    /// [`crate::account::request::CHECK`]: the response check the request demands (0 none).
    pub check: u8,
    /// [`crate::account::request::ENGINES`]: the engines whose sessions may commit it.
    pub engines: u8,
    /// [`crate::account::request::ANSWER`]: who can read the answer.
    pub answer: u8,
    /// [`crate::account::request::SUITE`]: the suite a session for it runs (the low byte of its
    /// code point), the one its fees are priced by.
    pub suite: u8,
    /// [`crate::account::request::RECIPIENT`]: a sealed request's recipient (an Ed25519 public
    /// key), zero for a public one ([`Self::recipient_fits`]).
    pub recipient: [u8; 32],
    /// [`crate::account::request::N_REQUESTS`]: 1 to [`crate::account::request::MAX_REQUESTS`].
    pub n_requests: u8,
    /// [`crate::account::request::MAX_RESPONSE_RECORDS`], 0 for the largest ([`Self::limits`]).
    pub max_response_records: u16,
    /// [`crate::account::request::MAX_RESPONSE_BYTES`], 0 for the largest ([`Self::limits`]).
    pub max_response_bytes: u32,
    /// In a pool request the provers that may commit it, the first at once and the others once
    /// its window has passed ([`crate::account::request::PROVERS`],
    /// [`crate::account::request::may_commit`]); none: any key.
    pub provers: &'a [[u8; 32]],
    /// The server: its DNS name and the SHA-256 of the key its certificate must certify; the
    /// program pins [`pqtlsn_wire::digest::server_id`] of the two.
    pub spki_sha256: [u8; 32],
    pub server_name: &'a [u8],
    pub template: [u8; 32],
    pub url: &'a [u8],
    pub query: &'a [u8],
}

/// Bytes of a [`CreateRequest`] encoding besides its server name, URL and query: the tag, the two
/// bumps, four `u64`s, the six policy bytes (the suite last), the request count and the two limits, the provers'
/// count, the recipient, the key digest, the name's length, the template digest and the URL's `u16`
/// length. A caller sizing a buffer for the largest terms it accepts adds its maxima of the provers
/// (32 bytes each), the name, the URL and the query to this.
pub const CREATE_REQUEST_FIXED_LEN: usize = 1 + 2 + 4 * 8 + 6 + 1 + 2 + 4 + 1 + 32 + 32 + 1 + 32 + 2;

impl<'a> CreateRequest<'a> {
    /// The policy these terms ask for, on the axes of the table of combinations
    /// ([`crate::policy::Request`]); `None` for a byte no axis has.
    #[must_use]
    pub const fn policy(&self) -> Option<crate::policy::Request> {
        crate::policy::Request::of(self.mode, self.check, self.prover_pay, self.engines, self.answer, self.suite)
    }

    /// Whether the recipient fits the answer: a sealed request names one (not zero), a public one
    /// none. The program refuses the terms otherwise (`POLICY`). Whether the key has a secret
    /// (lies on the curve, outside the small subgroup) is the requester's to check: a box to a key
    /// nobody holds is lost to its own requester.
    #[must_use]
    pub fn recipient_fits(&self) -> bool {
        (self.answer == crate::account::request::ANSWER_SEALED) == (self.recipient != [0; 32])
    }

    /// Why the program refuses these terms' policy, if it does ([`crate::policy::request`], the
    /// rule the program itself applies at `CreateRequest`), for a client or a page to say before
    /// it signs or sends anything.
    #[must_use]
    pub const fn refusal(&self) -> Option<&'static str> {
        match self.policy() {
            None => Some("the request's policy holds a value this build does not know"),
            Some(p) => match crate::policy::request(&p) {
                Ok(()) => None,
                Err(rule) => Some(rule.why()),
            },
        }
    }

    /// The response limits the request account stores for these terms: `(records, bytes)`, a
    /// limit of 0 read as the largest ([`crate::account::request::LARGEST_RECORDS`],
    /// [`crate::account::request::MAX_BUFFER`]); `None` for a limit above the largest, which the
    /// program refuses.
    #[must_use]
    pub const fn limits(&self) -> Option<(u16, u32)> {
        use crate::account::request::{LARGEST_RECORDS, MAX_BUFFER};
        let records = if self.max_response_records == 0 { LARGEST_RECORDS } else { self.max_response_records };
        let bytes = if self.max_response_bytes == 0 { MAX_BUFFER } else { self.max_response_bytes };
        if records > LARGEST_RECORDS || bytes > MAX_BUFFER {
            return None;
        }
        Some((records, bytes))
    }

    /// Bytes [`Self::encode`] writes, the tag included.
    #[must_use]
    pub const fn len(&self) -> usize {
        CREATE_REQUEST_FIXED_LEN + 32 * self.provers.len() + self.server_name.len() + self.url.len() + self.query.len()
    }

    /// Never empty: the tag at least.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// The instruction data, tag first, for the request and escrow at `bumps`; `None` if `out` is
    /// too short or a length does not fit its field.
    #[must_use]
    pub fn encode(&self, bumps: RequestBumps, out: &mut [u8]) -> Option<usize> {
        let mut at = 0;
        put(out, &mut at, &[CREATE_REQUEST, bumps.request, bumps.escrow])?;
        for v in [self.nonce, self.prover_fee, self.seat_fee, self.deadline_slot] {
            put(out, &mut at, &v.to_le_bytes())?;
        }
        put(out, &mut at, &[self.mode, self.prover_pay, self.check, self.engines, self.answer, self.suite, self.n_requests])?;
        put(out, &mut at, &self.max_response_records.to_le_bytes())?;
        put(out, &mut at, &self.max_response_bytes.to_le_bytes())?;
        put(out, &mut at, &[u8::try_from(self.provers.len()).ok()?])?;
        for p in self.provers {
            put(out, &mut at, p)?;
        }
        put(out, &mut at, &self.recipient)?;
        put(out, &mut at, &self.spki_sha256)?;
        put(out, &mut at, &[u8::try_from(self.server_name.len()).ok()?])?;
        put(out, &mut at, self.server_name)?;
        put(out, &mut at, &self.template)?;
        put(out, &mut at, &u16::try_from(self.url.len()).ok()?.to_le_bytes())?;
        put(out, &mut at, self.url)?;
        put(out, &mut at, self.query)?;
        Some(at)
    }

    /// The terms and bumps of `d`, the data after the tag; `None` unless it is exactly an
    /// encoding.
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<(Self, RequestBumps)> {
        let mut at = 0usize;
        let mut take = |n: usize| -> Option<&'a [u8]> {
            let s = d.get(at..at.checked_add(n)?)?;
            at += n;
            Some(s)
        };
        let bumps = RequestBumps { request: take(1)?[0], escrow: take(1)?[0] };
        let mut u64s = [0u64; 4];
        for v in &mut u64s {
            *v = u64::from_le_bytes(take(8)?.try_into().ok()?);
        }
        let mode = take(1)?[0];
        let prover_pay = take(1)?[0];
        let check = take(1)?[0];
        let engines = take(1)?[0];
        let answer = take(1)?[0];
        let suite = take(1)?[0];
        let n_requests = take(1)?[0];
        let max_response_records = u16::from_le_bytes(take(2)?.try_into().ok()?);
        let max_response_bytes = u32::from_le_bytes(take(4)?.try_into().ok()?);
        let n = usize::from(take(1)?[0]);
        let provers = take(n.checked_mul(32)?)?.as_chunks::<32>().0;
        let recipient = take(32)?.try_into().ok()?;
        let spki_sha256 = take(32)?.try_into().ok()?;
        let n = usize::from(take(1)?[0]);
        let server_name = take(n)?;
        let template = take(32)?.try_into().ok()?;
        let n = usize::from(u16::from_le_bytes(take(2)?.try_into().ok()?));
        let url = take(n)?;
        let query = d.get(at..)?;
        let [nonce, prover_fee, seat_fee, deadline_slot] = u64s;
        let terms = Self {
            nonce,
            prover_fee,
            seat_fee,
            deadline_slot,
            mode,
            prover_pay,
            check,
            engines,
            answer,
            suite,
            recipient,
            n_requests,
            max_response_records,
            max_response_bytes,
            provers,
            spki_sha256,
            server_name,
            template,
            url,
            query,
        };
        Some((terms, bumps))
    }
}

/// [`COMMIT`] data: `1 + 355 + 32 + 32` bytes: the statement and the prover's pad and the salt that
/// open the statement's pad commitment. The response commitment `R` is not in it: the program
/// hashes the buffer's records ([`pqtlsn_wire::records::buffer_commitment`]) and stores that.
pub const COMMIT_LEN: usize = 1 + STATEMENT_LEN + 64;

/// [`COMMIT`] data of a sealed request: `1 + 355 + 80` bytes: the statement (kind 4) and the
/// prover's pad sealed to the request's recipient
/// ([`crate::account::request::SEALED_PAD_LEN`] bytes, under [`crate::release::sealed_pad_info`]
/// and the statement digest; the program stores it and does not read it).
pub const COMMIT_SEALED_LEN: usize = 1 + STATEMENT_LEN + crate::account::request::SEALED_PAD_LEN;

/// [`COMMIT`] data of a sealed request ([`COMMIT_SEALED_LEN`]).
#[must_use]
pub fn commit_sealed(out: &mut [u8], statement: &[u8], sealed_pad: &[u8; crate::account::request::SEALED_PAD_LEN]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[COMMIT])?;
    put(out, &mut at, statement)?;
    put(out, &mut at, sealed_pad)?;
    Some(at)
}

/// [`COMMIT`] data for `statement`, the bytes of a `pqtlsn/statement` (355 for the kind 2 the
/// program takes; another kind's length is written as given and refused by the program).
#[must_use]
pub fn commit(out: &mut [u8], statement: &[u8], pad: &[u8; 32], salt: &[u8; 32]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[COMMIT])?;
    put(out, &mut at, statement)?;
    put(out, &mut at, pad)?;
    put(out, &mut at, salt)?;
    Some(at)
}

/// [`WRITE`] data: the offset past the buffer's head and the bytes. In a response buffer the seat's
/// endorsement goes at offset 0, the records from [`WRITE_RECORDS`]; in a template buffer the
/// template from offset 0.
#[must_use]
pub fn write(out: &mut [u8], offset: u32, bytes: &[u8]) -> Option<usize> {
    let mut at = 0;
    put(out, &mut at, &[WRITE])?;
    put(out, &mut at, &offset.to_le_bytes())?;
    put(out, &mut at, bytes)?;
    Some(at)
}

/// The [`WRITE`] offset of a buffer's first record: past the seat's endorsement.
pub const WRITE_RECORDS: u32 = crate::release::ENDORSEMENT_LEN as u32;

/// [`RELEASE`] data: `1 + 32 + 32` bytes.
pub const RELEASE_LEN: usize = 1 + crate::release::MASKED_LEN + crate::release::TOKEN_LEN;

#[must_use]
pub fn release(masked: &[u8; crate::release::MASKED_LEN], token: &[u8; crate::release::TOKEN_LEN]) -> [u8; RELEASE_LEN] {
    let mut out = [0u8; RELEASE_LEN];
    out[0] = RELEASE;
    out[1..33].copy_from_slice(masked);
    out[33..].copy_from_slice(token);
    out
}

/// [`OPEN`] data: the opcode and the bytes to open, `budget` (little-endian).
#[must_use]
pub fn open(budget: u32) -> [u8; 5] {
    let b = budget.to_le_bytes();
    [OPEN, b[0], b[1], b[2], b[3]]
}

/// Ciphertext bytes one `Open` transaction asks for under ChaCha20-Poly1305 with one query: about
/// 89 CU a byte, within the 1.4M compute units a transaction may ask for.
pub const OPEN_BUDGET: u32 = 14_336;

/// The compute units an `Open`'s bytes are budgeted against: [`OPEN_BUDGET`] at 89 a byte.
pub const OPEN_CU: u32 = OPEN_BUDGET * 89;

/// What a record costs in an `Open`'s budget besides its ciphertext bytes, in ciphertext bytes (its
/// key block, its tag, the content-type decision, each query's extractor copied at its start and
/// finished): many small records stop an `Open` sooner than few large. Measured in LiteSVM
/// (`sol/program/tests/attribution.rs`, `a_record_s_open_cost_is_measured`).
pub const RECORD_COST: u32 = 256;

/// What a ciphertext byte costs the record opener of the committed suite
/// ([`crate::account::request::SUITE`]), compute units, before the queries' share, and what the
/// opener costs once a transaction (AES-128-GCM's round keys and GHASH tables, made again in
/// every `Open`). Measured in LiteSVM on the 16.5 kB fixture (`sol/program/tests/attribution.rs`,
/// `aes128_gcm_opens_within_the_cap_and_is_measured`, 2026-12-12): a whole `Open` is 92.4 CU a byte
/// with one query and 207.0 with eight under ChaCha20-Poly1305, 116.2 and 230.9 under AES-128-GCM
/// (23.8 more a byte at either count), and an AES-128-GCM transaction 1,828 CU more besides.
#[must_use]
pub const fn opener_cu(suite: u8) -> (u32, u32) {
    if suite == crate::account::request::SUITE_AES_128_GCM {
        (96, 1_830)
    } else {
        (72, 0)
    }
}

/// What a byte costs each query's extractor in an `Open`, compute units (measured, LiteSVM, 16.5 kB
/// fixture): the share of a byte's units that grows with the request's queries.
pub const QUERY_CU: u32 = 17;

/// What a ciphertext byte costs an `Open` that only authenticates it (Poly1305, or GHASH, over a
/// byte no reader reads: the early exit, `sol/program`'s `OpenState::open`), compute units, under
/// the committed session's suite ([`crate::account::request::SUITE`]). The budget charges such a
/// byte this much of a read byte's units ([`opener_cu`] and [`QUERY_CU`] for each query). Measured
/// at 14.0 (ChaCha20-Poly1305) and 27.5 (AES-128-GCM) in LiteSVM, one `Open` of an 8.5 kB response
/// against one of 16.5 kB, the value first (`sol/program/tests/attribution.rs`,
/// `an_early_value_opens_in_fewer_transactions_and_is_measured`, 2026-12-12), with room above.
#[must_use]
pub const fn absorb_cu(suite: u8) -> u32 {
    if suite == crate::account::request::SUITE_AES_128_GCM {
        30
    } else {
        16
    }
}

/// [`OPEN_BUDGET`] for a request of `n_queries` queries, each fed every byte, whose session ran
/// `suite` ([`crate::account::request::SUITE`]): opening costs the opener's units a byte
/// ([`opener_cu`]) plus [`QUERY_CU`] a byte for each query, so the bytes one transaction opens are
/// [`OPEN_CU`] over that, in whole 64-byte chunks. A byte no reader reads costs less
/// ([`absorb_cu`]), and the program charges it so: a response whose queries take their values
/// early opens in fewer transactions than this count says.
#[must_use]
pub const fn open_budget(suite: u8, n_queries: usize) -> u32 {
    open_budget_beside(suite, n_queries, 0)
}

/// Compute units kept for the seat's `Release` when an `Open` follows it in the same transaction:
/// the lock's and the secret's checks and the open state's keying, measured at 7,632 (one query)
/// and 8,570 (eight queries) in LiteSVM (`sol/program/tests/attribution.rs`,
/// `commit_and_release_compute_units`), with room above that.
pub const RELEASE_ROOM: u32 = 12_000;

/// [`open_budget`] for the `Open` that shares its transaction with the `Release`: the bytes that
/// fit beside [`RELEASE_ROOM`].
#[must_use]
pub fn open_budget_after_release(suite: u8, n_queries: usize) -> u32 {
    open_budget_beside(suite, n_queries, RELEASE_ROOM)
}

/// [`open_budget`] for an `Open` that leaves `room` compute units of its transaction to other
/// instructions.
#[must_use]
pub const fn open_budget_beside(suite: u8, n_queries: usize, room: u32) -> u32 {
    let max = crate::account::request::MAX_QUERIES;
    let n = (if n_queries < 1 {
        1
    } else if n_queries > max {
        max
    } else {
        n_queries
    }) as u32;
    let (per_byte, fixed) = opener_cu(suite);
    ((OPEN_CU - room - fixed) / (per_byte + QUERY_CU * n)) & !63
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes an `Open` opens beside a `Release` in one transaction, as the tab seat's page
    /// computes them too (`seat/web/release.js`, `seat/release-open.test.mjs` pins the same
    /// numbers); within `open_budget`, whose transaction has no release in it.
    #[test]
    fn the_open_budget_beside_a_release() {
        use crate::account::request::{SUITE_AES_128_GCM as AES, SUITE_CHACHA20_POLY1305 as CHACHA};
        assert_eq!((open_budget_after_release(CHACHA, 1), open_budget_after_release(CHACHA, 8)), (14_144, 6_016));
        assert_eq!(open_budget(CHACHA, 1), OPEN_BUDGET);
        assert_eq!((open_budget(AES, 1), open_budget(AES, 8)), (11_264, 5_440));
        assert_eq!((open_budget_after_release(AES, 1), open_budget_after_release(AES, 8)), (11_136, 5_376));
        for suite in [CHACHA, AES] {
            assert_eq!(open_budget_after_release(suite, 0), open_budget_after_release(suite, 1));
            assert_eq!(open_budget_after_release(suite, 99), open_budget_after_release(suite, 8));
            for n in 1..=crate::account::request::MAX_QUERIES {
                assert!(open_budget_after_release(suite, n) < open_budget(suite, n));
                assert_eq!(open_budget_after_release(suite, n) % 64, 0);
                // AES-128-GCM costs more a byte: fewer bytes a transaction.
                assert!(suite == CHACHA || open_budget(AES, n) < open_budget(CHACHA, n));
            }
        }
        assert_eq!(open(14_144), [OPEN, 0x40, 0x37, 0, 0]);
    }

    #[test]
    fn create_request_round_trips_and_a_cut_encoding_does_not_parse() {
        let q = [7u8; 40];
        let c = CreateRequest {
            nonce: 1,
            prover_fee: 2,
            seat_fee: 3,
            deadline_slot: 5,
            mode: crate::account::request::MODE_POOL,
            prover_pay: crate::account::request::PAY_ON_MATCH,
            check: crate::account::request::CHECK_TAGS | crate::account::request::CHECK_CLOSE,
            engines: crate::account::request::ENGINES_AUTHENTICATED_ONLY,
            answer: crate::account::request::ANSWER_PUBLIC,
            suite: crate::account::request::SUITE_CHACHA20_POLY1305,
            recipient: [0; 32],
            n_requests: 22,
            max_response_records: 70,
            max_response_bytes: 66_000,
            provers: &[[4; 32], [6; 32]],
            spki_sha256: [8; 32],
            server_name: b"api.example.com",
            template: [9; 32],
            url: b"https://api.example.com/",
            query: &q,
        };
        let bumps = RequestBumps { request: 254, escrow: 251 };
        let mut out = [0u8; 512];
        let n = c.encode(bumps, &mut out).unwrap();
        assert_eq!(n, c.len());
        assert_eq!(out[..3], [CREATE_REQUEST, 254, 251]);
        assert_eq!(CreateRequest::parse(&out[1..n]), Some((c, bumps)));
        // Cut inside the url: its length no longer fits.
        let cut = 1 + 2 + 4 * 8 + 6 + 7 + 1 + 64 + 32 + 32 + 1 + 15 + 32 + 2 + 3;
        assert_eq!(CreateRequest::parse(&out[1..cut]), None);
        assert_eq!(c.encode(bumps, &mut out[..n - 1]), None);
        // The six policy bytes after the `u64`s (mode, prover pay, check, engines, answer, suite),
        // then the request count and the two limits.
        assert_eq!(out[1 + 2 + 32..1 + 2 + 32 + 6], [c.mode, c.prover_pay, c.check, c.engines, c.answer, c.suite]);
        assert_eq!(out[1 + 2 + 32 + 6..1 + 2 + 32 + 6 + 7], [22, 70, 0, 0xd0, 0x01, 0x01, 0]);
        // The provers' count, then the keys in order.
        let at = 1 + 2 + 32 + 6 + 7;
        assert_eq!((out[at], out[at + 1], out[at + 33]), (2, 4, 6));
        // A count claiming more keys than the data holds does not parse.
        out[at] = 200;
        assert_eq!(CreateRequest::parse(&out[1..n]), None);
        // None listed: the count alone.
        let open = CreateRequest { provers: &[], ..c };
        let m = open.encode(bumps, &mut out).unwrap();
        assert_eq!((m, out[at]), (n - 64, 0));
        assert_eq!(CreateRequest::parse(&out[1..m]), Some((open, bumps)));
        // A sealed request: its answer byte after the engines, its recipient after the provers.
        let sealed = CreateRequest {
            mode: crate::account::request::MODE_SELF,
            answer: crate::account::request::ANSWER_SEALED,
            recipient: [0x5e; 32],
            provers: &[],
            ..c
        };
        let m = sealed.encode(bumps, &mut out).unwrap();
        assert_eq!((out[1 + 2 + 32 + 4], &out[at + 1..at + 33]), (crate::account::request::ANSWER_SEALED, &[0x5e; 32][..]));
        assert_eq!(CreateRequest::parse(&out[1..m]), Some((sealed, bumps)));
        assert!(sealed.recipient_fits() && open.recipient_fits());
        assert!(!CreateRequest { recipient: [0; 32], ..sealed }.recipient_fits(), "a sealed request names its recipient");
        assert!(!CreateRequest { recipient: [1; 32], ..open }.recipient_fits(), "a public request names none");
    }

    /// A limit of 0 is the largest; one above the largest is refused; the rest are as declared.
    #[test]
    fn an_undeclared_limit_is_the_largest() {
        use crate::account::request::{LARGEST_RECORDS, MAX_BUFFER};
        let c = |records, bytes| CreateRequest {
            nonce: 0,
            prover_fee: 0,
            seat_fee: 0,
            deadline_slot: 0,
            mode: 1,
            prover_pay: 0,
            check: 0,
            engines: 0,
            answer: 0,
            suite: crate::account::request::SUITE_CHACHA20_POLY1305,
            recipient: [0; 32],
            n_requests: 1,
            max_response_records: records,
            max_response_bytes: bytes,
            provers: &[],
            spki_sha256: [0; 32],
            server_name: b"",
            template: [0; 32],
            url: b"",
            query: b"",
        };
        assert_eq!(c(0, 0).limits(), Some((LARGEST_RECORDS, MAX_BUFFER)));
        assert_eq!(c(5, 9_000).limits(), Some((5, 9_000)));
        assert_eq!(c(LARGEST_RECORDS, MAX_BUFFER).limits(), c(0, 0).limits());
        assert_eq!(c(LARGEST_RECORDS + 1, 0).limits(), None);
        assert_eq!(c(0, MAX_BUFFER + 1).limits(), None);
    }
}
