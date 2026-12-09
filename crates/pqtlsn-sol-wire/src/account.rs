//! The sol-pqtlsn program's accounts as other parties read them: fixed offsets, integers
//! little-endian, every account opening with an 8-byte magic. Only the fields a seat, a prover or a
//! consumer program needs are laid out here; the request account's opening state (past
//! [`request::HEAD_LEN`]) is the program's own, except the template's bytes at its end
//! ([`request::template_bytes`]).
//!
//! Every account is a PDA of the program (`seeds` below plus a trailing bump byte), so a reader
//! that checks the owner and the address knows the bytes came from the program.

/// Seeds `["seats", seats::digest]` of a seat set: its address is a function of its creator and
/// what it was created with, so one address only ever means one set.
pub const SEATS_SEED: &[u8] = b"seats";
/// Seeds `["vault", seat_set]` of a seat set's DREGG token account (the seats' earned fees).
pub const VAULT_SEED: &[u8] = b"vault";
/// Seeds `["request", requester, nonce (8, LE)]` of a request.
pub const REQUEST_SEED: &[u8] = b"request";
/// Seeds `["escrow", request]` of a request's DREGG token account (fee and bond).
pub const ESCROW_SEED: &[u8] = b"escrow";
/// Events the program logs (`sol_log_data`), each `[EVENT_TAG, kind, seat_set (32), seat u8,
/// epoch (4, LE), pk_seed || pk_root (40), expiry (8, LE)]`: the seat set's audit trail.
pub mod event {
    pub const TAG: &[u8] = b"pqtlsn/seat";
    pub const REGISTER: u8 = 1;
    pub const ROTATE: u8 = 2;
    pub const EXPIRE: u8 = 3;
}

#[inline]
fn arr<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at + N)?.try_into().ok()
}

#[inline]
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    arr::<8>(b, at).map(u64::from_le_bytes)
}

/// A seat set: up to [`seats::MAX`] seats, each with its own Jorts Everyday80 key.
///
/// Its address is the PDA of [`seats::digest`]: its creator, the cluster's genesis, the threshold
/// and every seat's owner, first key and first expiry. A consumer that pins a set's address pins
/// those. Later keys come only from the seats themselves (`RotateSeatRoot`, signed by the seat's
/// current key).
///
/// Its creator closes it (`CloseSeatSet`; the vault's rent and the set's, less a tombstone's, back
/// to the creator) once nothing refers to it: no request names it that has not settled
/// ([`seats::OPEN_REQUESTS`]) and no seat has unwithdrawn fees. What stays at the address is
/// [`seats::CLOSED_MAGIC`] alone, so the address cannot be created again, not even with the same
/// contents (which would bring back keys its seats had rotated away from). A seat holds no stake:
/// a Jorts leaf is kept from a second signature by the seat's journal and by [`seats::LEAVES`],
/// which the program checks on every release.
pub mod seats {
    pub const MAGIC: [u8; 8] = *b"PQSLSTS5";
    /// All a closed set's account holds, for good: its address is never a set again.
    pub const CLOSED_MAGIC: [u8; 8] = *b"PQSLSTSX";
    pub const CLOSED_LEN: usize = 8;
    /// Every seat computes with the prover and at most five parties compute, so a set has at most
    /// four seats ([`crate::statement::MAX_SEATS`]).
    pub const MAX: usize = crate::statement::MAX_SEATS as usize;
    pub const CREATOR: usize = 8; // 32
    /// [`digest`] of what the set was created with: the seed of its address.
    pub const DIGEST: usize = 40; // 32
    /// The cluster's genesis hash, which every statement must carry.
    pub const GENESIS: usize = 72; // 32
    pub const N: usize = 104; // u8
    pub const T: usize = 105; // u8
    pub const BUMP: usize = 106; // u8
    pub const VAULT_BUMP: usize = 107; // u8
    /// Requests created naming this set and not yet settled.
    pub const OPEN_REQUESTS: usize = 108; // u32
    pub const SEAT0: usize = 112;

    /// One seat's record, at `SEAT0 + k * SEAT_LEN`.
    pub const OWNER: usize = 0; // 32: the Solana key that withdraws the seat's fees
    pub const PK_SEED: usize = 32; // 20
    pub const PK_ROOT: usize = 52; // 20
    /// Bumped by every root rotation; part of the rotation message.
    pub const EPOCH: usize = 72; // u32
    pub const EARNED: usize = 76; // u64, fees owed to the seat, held in the vault
    /// One bit per leaf of the current root: set when the leaf signed on-chain.
    pub const LEAVES: usize = 84; // 128
    /// Last slot at which the seat's key may attest; set at registration and rotation, lowered by
    /// `ExpireSeat`.
    pub const EXPIRY: usize = 212; // u64
    pub const SEAT_LEN: usize = 220;

    pub const LEN: usize = SEAT0 + MAX * SEAT_LEN;

    #[must_use]
    pub const fn seat(k: usize) -> usize {
        SEAT0 + k * SEAT_LEN
    }

    /// Domain of [`digest`].
    pub const DIGEST_DOMAIN: &[u8] = b"sol-pqtlsn/seats/v1";
    /// One seat as `CreateSeatSet` carries it and [`digest`] hashes it: owner (32), pk_seed (20),
    /// pk_root (20), expiry slot (8, LE).
    pub const ROW_LEN: usize = 80;

    /// `Keccak-256(domain || creator || genesis || t || n || rows)`, `rows` being the `n` seats
    /// of [`ROW_LEN`] bytes each, in seat order: the seed of the set's address. `None` unless
    /// `rows` is whole rows.
    #[must_use]
    pub fn digest<H: crate::Keccak>(h: &H, creator: &[u8; 32], genesis: &[u8; 32], t: u8, rows: &[u8]) -> Option<[u8; 32]> {
        if !rows.len().is_multiple_of(ROW_LEN) || rows.len() / ROW_LEN > MAX {
            return None;
        }
        let n = (rows.len() / ROW_LEN) as u8;
        Some(h.hashv(&[DIGEST_DOMAIN, creator, genesis, &[t, n], rows]))
    }
}

/// A request. A seat reads [`request::STATE`], [`request::SEAT_SET`], [`request::SUBMITTER`],
/// [`request::TEMPLATE`], [`request::STATEMENT_DIGEST`], [`request::RESP_COMMIT`],
/// [`request::N_RECORDS`] and [`request::COMMIT_SLOT`]; a pool prover reads the terms and the
/// template's bytes ([`request::template_bytes`]); a consumer reads [`request::STATE`] and the
/// result.
///
/// The escrow holds [`request::PROVER_FEE`] plus [`request::SEAT_FEE`] for every seat of the set,
/// and the bond once a prover claims. No amount moves from one party to another unless the
/// outcome can be reached only by that party deviating; every other outcome returns each amount to
/// whoever posted it (see the states below).
pub mod request {
    pub const MAGIC: [u8; 8] = *b"PQSLREQ7";

    /// Mode B: any prover may claim the request by posting the bond.
    pub const MODE_POOL: u8 = 0;
    /// Mode A: the requester is its own prover. The request is [`CLAIMED`] by its creator at
    /// creation, with no bond and no claim window: only the requester commits, until the deadline.
    pub const MODE_SELF: u8 = 1;

    /// Created in [`MODE_POOL`], waiting for a prover's bond; also a pool request whose claim
    /// lapsed with nothing sealed (`Settle` reopens it and returns the bond).
    pub const OPEN: u8 = 0;
    /// The submitter is fixed: a prover that posted its bond, or the requester itself in
    /// [`MODE_SELF`]. Only it may commit. After `Commit` (the statement, the pad, a buffer of the
    /// declared [`BUFFER_LEN`]) it is still claimed while the submitter writes the response into
    /// the buffer, until `Seal`.
    pub const CLAIMED: u8 = 1;
    /// Sealed: the statement and the response commitment `R = Keccak-256(buffer)` are on-chain
    /// and the buffer can no longer change; each seat posts its release (its share and its
    /// signature over both).
    pub const COMMITTED: u8 = 2;
    /// `t` released shares reconstructed the traffic secret the statement commits to; anyone
    /// opens the sealed buffer (`Open`), from record 0.
    pub const RELEASED: u8 = 3;
    /// The response opened, framed and matched the query: the result is set. Prover fee to the
    /// prover, bond back.
    pub const FULFILLED: u8 = 4;
    /// The committed records carry a whole HTTP response that does not answer the query: status,
    /// framing, content type, size, extraction ([`RESULT_CODE`] says which). The server answered
    /// the requester's question as the requester posed it: prover fee to the prover, bond back.
    pub const UNANSWERED: u8 = 5;
    /// The committed records carry no HTTP response: a fatal server alert, records that stop
    /// before the message ends, a record that fails its tag, a malformed TLS layer
    /// ([`RESULT_CODE`]: `0x100 | fault` or `0x200 | level << 8 | description` for an alert).
    /// None of these can be attributed to the prover on-chain: prover fee back to the requester,
    /// bond back to the prover.
    pub const NO_ANSWER: u8 = 6;
    /// No outcome in time. Which one is in [`RESULT_CODE`]:
    /// * [`EXPIRED_UNCOMMITTED`]: the deadline passed with no commitment. Everything returns:
    ///   fees to the requester, the bond (if claimed) to the prover.
    /// * [`EXPIRED_SEATS_SILENT`]: committed, but fewer than `t` correct shares by
    ///   [`release_end`]: fees to the requester, bond to the prover, and the seats that did not
    ///   release in [`SILENT`].
    pub const EXPIRED: u8 = 7;

    pub const EXPIRED_UNCOMMITTED: u32 = 1;
    pub const EXPIRED_SEATS_SILENT: u32 = 2;
    // 3 retired (a released request not streamed in time: anyone opens the sealed buffer).

    /// Largest response buffer a `Commit` declares: a 16 KiB record and its overhead, four times.
    pub const MAX_BUFFER: u32 = 4 * (5 + (1 << 14) + 256);
    /// Slots after the commitment in which the seats may still release, if that is later than
    /// the deadline: a seat releases only after the commitment is finalized (about 32 slots) and,
    /// under the two-party engine, after the proof verifies, so a commitment just before the
    /// deadline must not make honest seats silent (sol-review-3 M1).
    pub const RELEASE_WINDOW_SLOTS: u64 = 150;
    /// Longest template ([`TEMPLATE_LEN`]) a request stores.
    pub const MAX_TEMPLATE: usize = 4096;
    /// Longest server name ([`crate::digest::server_id`]).
    pub const MAX_SERVER_NAME: usize = 255;

    /// The last slot a release (or a `Reconstruct`) can land for a commitment at `commit_slot`.
    /// Every correct release until then is paid [`SEAT_FEE`], before or after [`RELEASED`].
    #[must_use]
    pub const fn release_end(deadline: u64, commit_slot: u64) -> u64 {
        let w = commit_slot.saturating_add(RELEASE_WINDOW_SLOTS);
        if w > deadline {
            w
        } else {
            deadline
        }
    }

    pub const STATE: usize = 8; // u8
    pub const BUMP: usize = 9; // u8
    pub const ESCROW_BUMP: usize = 10; // u8
    /// [`MODE_POOL`] or [`MODE_SELF`].
    pub const MODE: usize = 11; // u8
    /// Bit `k`: seat `k`'s release is on-chain.
    pub const RELEASED_SEATS: usize = 12; // u32
    pub const NONCE: usize = 16; // u64
    pub const REQUESTER: usize = 24; // 32
    pub const SEAT_SET: usize = 56; // 32
    /// The SHA-256 of the key the server's certificate must certify, as the requester pinned it.
    pub const SPKI_SHA256: usize = 88; // 32
    /// [`crate::digest::server_id`] of the name and key the requester gave, computed by the program.
    pub const SERVER_ID: usize = 120; // 32
    /// [`crate::digest::template_digest`] of the request template the statement must carry; the
    /// program computed it from [`template_bytes`] when the request stores them.
    pub const TEMPLATE: usize = 152; // 32
    /// The key that alone may commit: zero until a pool prover claims; the requester in
    /// [`MODE_SELF`].
    pub const SUBMITTER: usize = 184; // 32
    /// `Statement::digest` (`D_C`), set at commit: what each seat signs.
    pub const STATEMENT_DIGEST: usize = 216; // 32
    /// The response records' commitment `R`, set at commit.
    pub const RESP_COMMIT: usize = 248; // 32
    pub const SATS_COMMIT: usize = 280; // 32
    pub const SID: usize = 312; // 32
    pub const N_RECORDS: usize = 344; // u32
    pub const THRESHOLD: usize = 348; // u8
    pub const ENGINE: usize = 349; // u8
    /// 1 once the escrow was paid out for the outcome in [`STATE`].
    pub const SETTLED: usize = 350; // u8
    pub const CREATED_SLOT: usize = 352; // u64
    /// The last slot for a commitment.
    pub const DEADLINE_SLOT: usize = 360; // u64
    /// The slot the submitter was fixed: the claim, or the creation in [`MODE_SELF`].
    pub const CLAIM_SLOT: usize = 368; // u64
    pub const COMMIT_SLOT: usize = 376; // u64
    /// DREGG base units paid to the prover on [`FULFILLED`] or [`UNANSWERED`].
    pub const PROVER_FEE: usize = 384; // u64
    /// DREGG base units a pool prover posts at claim (0 in [`MODE_SELF`]).
    pub const BOND: usize = 392; // u64
    pub const URL_LEN: usize = 400; // u16
    pub const URL: usize = 402; // up to MAX_URL
    pub const MAX_URL: usize = 238;
    /// The outcome's code: 0 in [`FULFILLED`]; in [`UNANSWERED`] the code of the first query that
    /// did not match ([`RESULT_QUERY`] says which); in [`NO_ANSWER`] / [`EXPIRED`] why.
    pub const RESULT_CODE: usize = 640; // u32
    /// Query 0's result (queries 1.. are in the rows at [`RESULTS`]): its JSON type, or 0 for a
    /// byte range, its length and its bytes; set when it matched, in [`FULFILLED`] and
    /// [`UNANSWERED`] alike.
    pub const RESULT_KIND: usize = 644; // u8
    pub const RESULT_LEN: usize = 645; // u8
    /// In [`UNANSWERED`], the first query that did not match.
    pub const RESULT_QUERY: usize = 646; // u8
    /// The server's `Date` header as unix seconds (0 without one), in [`FULFILLED`] and in
    /// [`UNANSWERED`]: there, an authenticated "as of this date the server returned no such
    /// value".
    pub const RESULT_DATE: usize = 648; // u64
    pub const RESULT_VALUE: usize = 656; // 128
    pub const RESULT_SLOT: usize = 784; // u64
    /// Slots after the claim within which the commitment must land; past it with no commitment a
    /// pool request reopens. In [`MODE_SELF`] the deadline less the creation slot.
    pub const CLAIM_WINDOW: usize = 792; // u64
    /// Bit `k`: seat `k` had not released when the request expired as [`EXPIRED_SEATS_SILENT`].
    pub const SILENT: usize = 800; // u32
    /// DREGG base units paid to each seat whose release is correct and lands by [`release_end`].
    pub const SEAT_FEE: usize = 804; // u64
    /// Bit `k`: seat `k`'s released share is not on the polynomial the reconstruction found; such
    /// a seat is not paid.
    pub const WRONG: usize = 812; // u32
    /// Length of the template's bytes, stored at the account's end ([`template_bytes`]); 0 when
    /// only the digest is stored ([`MODE_SELF`] may keep its template to itself).
    pub const TEMPLATE_LEN: usize = 816; // u16
    /// How many queries the request asks of the one response, 1 to [`MAX_QUERIES`]; their bytes
    /// are at [`QUERY`], [`QUERY_STRIDE`] apart.
    pub const N_QUERIES: usize = 818; // u8
    /// The request's POLICY, fixed at creation, returned by [`super::answer`], and the rule
    /// [`policy_allows`] that the program applies at `Commit` and a seat at its hello: how the
    /// request is sent ([`REQUEST_SHAPE`]) and what of the response is disclosed ([`DISCLOSURE`],
    /// with [`FACT_POLICY`] for a fact). The statement names the request account, so it is bound to
    /// this policy too; its `split` byte must be one the shape allows.
    pub const REQUEST_SHAPE: usize = 819; // u8
    pub const DISCLOSURE: usize = 820; // u8
    /// Under [`DISCLOSE_FACT`]: 0 until the submitter posts its fact, then 1 + the output.
    pub const FACT_POSTED: usize = 821; // u8
                                        // 822..824 unused.
    /// The slot at which the secret was reconstructed.
    /// The response buffer's declared length ([`BUFFER`]), set at `Commit`; zero before it and
    /// once `CloseBuffer` returned its rent to the submitter.
    pub const BUFFER_LEN: usize = 824; // u32
    /// 1 once the buffer is sealed (`Seal`: the request is then [`COMMITTED`]).
    pub const SEALED: usize = 828; // u8
    /// The `t` seats whose shares reconstructed the secret: a release after [`RELEASED`] is
    /// checked against the polynomial they define.
    pub const RECONSTRUCTED: usize = 832; // u32
    /// Where the result rows of queries 1.. begin ([`result`]): `N_QUERIES - 1` rows of
    /// [`RESULT_ROW_LEN`] bytes, a row's code at 0 (u32), its kind at 4, its length at 5, its
    /// value at 8.
    pub const RESULTS: usize = 836; // u32
                                    // 840..864 unused.
    /// Who paid the rent of the request and its escrow: `CloseRequest` returns it there.
    pub const PAYER: usize = 864; // 32
    /// The prover's pad on the released secret, set at commit once it opens the statement's pad
    /// commitment: the secret is the seats' shares combined, xor this.
    pub const PAD: usize = 896; // 32
    /// The response buffer: an account the submitter created for the program (in the transaction
    /// of `Commit`, its rent the submitter's) of [`BUFFER_HEAD`] + [`BUFFER_LEN`] bytes, at
    /// `create_with_seed(submitter, buffer_seed(request), program)`, whose head `Commit` sets to
    /// this request's address; the records follow it.
    pub const BUFFER: usize = 928; // 32
    /// Under [`DISCLOSE_FACT`], the predicate and its constant
    /// (`crate::fact::FactPolicy::to_bytes`); zero otherwise.
    pub const FACT_POLICY: usize = 960; // 34
    /// Under [`DISCLOSE_FACT`], the digest of the fact the submitter posted
    /// (`crate::fact::FactBody::digest`), which a seat's fact release must sign.
    pub const FACT_DIGEST: usize = 994; // 32
    pub const HEAD_LEN: usize = 1032;
    pub const FACT_POLICY_LEN: usize = 34;

    /// [`REQUEST_SHAPE`]: one request record made inside the computation (statement `split` 0).
    pub const SHAPE_JOINT: u8 = 0;
    /// A proved tail: after a client `KeyUpdate` the notary seals the rest of the request and
    /// proves its keystream to the prover before it is sent (`split` 3, or 4 with the server asked
    /// to update too; `crate::statement::SPLIT_PROVED_TAIL`).
    pub const SHAPE_PROVED_TAIL: u8 = 1;
    /// A prover-held tail: after the `KeyUpdate`, a private body the prover seals alone, attested
    /// only by its length (`split` 5 or 6; `crate::statement::SPLIT_PROVER_TAIL`).
    pub const SHAPE_PROVER_TAIL: u8 = 2;
    /// [`DISCLOSURE`]: the response is decrypted on-chain and the queries' values extracted.
    pub const DISCLOSE_FULL: u8 = 0;
    /// A fact: a predicate of one field, proved to the seats; no share is released and nothing is
    /// decrypted (`crate::fact`).
    pub const DISCLOSE_FACT: u8 = 1;

    /// Whether statement `split` is one a request of `shape` allows.
    #[must_use]
    pub const fn shape_allows(shape: u8, split: u8) -> bool {
        match shape {
            SHAPE_JOINT => split == 0,
            SHAPE_PROVED_TAIL => split == crate::statement::SPLIT_PROVED_TAIL || split == crate::statement::SPLIT_PROVED_TAIL_ASK,
            SHAPE_PROVER_TAIL => split == crate::statement::SPLIT_PROVER_TAIL || split == crate::statement::SPLIT_PROVER_TAIL_ASK,
            _ => false,
        }
    }

    /// The combinations that are implemented: a request's `shape` and `disclosure` with the
    /// statement's `engine` (`crate::statement::ENGINE_*`), its number of seats and its number of
    /// queries. The program refuses at `Commit`, and a seat at its hello, any other:
    /// * joint, full disclosure: either engine, up to four seats;
    /// * a proved tail: two parties under the asymmetric engine (the keystream is proved from the
    ///   notary's garbled labels; an authenticated-engine version is designed, not built);
    /// * a prover-held tail: either engine, up to four seats;
    /// * a fact: joint, two parties under the asymmetric engine, one query.
    #[must_use]
    pub const fn policy_allows(shape: u8, disclosure: u8, engine: u8, seats: u8, n_queries: u8) -> bool {
        use crate::statement::{ENGINE_ASYMMETRIC_SHARED, ENGINE_AUTHENTICATED_SHARED, MAX_SEATS};
        let engine_ok = engine == ENGINE_AUTHENTICATED_SHARED || engine == ENGINE_ASYMMETRIC_SHARED;
        let seats_ok = seats >= 1 && seats as u32 <= MAX_SEATS;
        let queries_ok = n_queries >= 1 && n_queries as usize <= MAX_QUERIES;
        if !engine_ok || !seats_ok || !queries_ok {
            return false;
        }
        match (shape, disclosure) {
            (SHAPE_JOINT | SHAPE_PROVER_TAIL, DISCLOSE_FULL) => true,
            (SHAPE_PROVED_TAIL, DISCLOSE_FULL) => seats == 1 && engine == ENGINE_ASYMMETRIC_SHARED,
            (SHAPE_JOINT, DISCLOSE_FACT) => seats == 1 && engine == ENGINE_ASYMMETRIC_SHARED && n_queries == 1,
            _ => false,
        }
    }
    /// The buffer's head: the request it belongs to.
    pub const BUFFER_HEAD: usize = 32;

    /// The seed of a request's buffer under its submitter: the request address's first 16 bytes
    /// as lowercase hex (32 ASCII bytes, the most a seed may have).
    #[must_use]
    pub fn buffer_seed(request: &[u8; 32]) -> [u8; 32] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = [0u8; 32];
        for (i, b) in request[..16].iter().enumerate() {
            s[2 * i] = HEX[usize::from(b >> 4)];
            s[2 * i + 1] = HEX[usize::from(b & 15)];
        }
        s
    }
    /// The queries the request was created with (`pqtlsn_sol_extract::Query` bytes, [`QUERY_SIZE`]
    /// each, [`QUERY_STRIDE`] apart), right after the head: a consumer compares them with the
    /// queries it asked, so an answer to another question is not taken for its own.
    pub const QUERY: usize = HEAD_LEN;
    pub const QUERY_SIZE: usize = 196;
    pub const QUERY_STRIDE: usize = 196;
    pub const MAX_QUERIES: usize = 8;
    pub const RESULT_ROW_LEN: usize = 136;

    /// The template's bytes ([`TEMPLATE_LEN`] of them, the account's last bytes; empty when only
    /// the digest is stored); `None` for a malformed account.
    #[must_use]
    pub fn template_bytes(data: &[u8]) -> Option<&[u8]> {
        if data.get(..8)? != MAGIC {
            return None;
        }
        let n = usize::from(u16::from_le_bytes(data.get(TEMPLATE_LEN..TEMPLATE_LEN + 2)?.try_into().ok()?));
        if n > MAX_TEMPLATE || data.len() < HEAD_LEN + n {
            return None;
        }
        data.get(data.len() - n..)
    }
}

/// What a consumer program reads from a request account it was handed, after checking the owner is
/// the sol-pqtlsn program and the address is the PDA of `(requester, nonce)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    pub server_id: [u8; 32],
    pub template: [u8; 32],
    /// The seat set whose seats released the secret, the threshold their statement named, and
    /// the engine byte it ran under: a consumer checks them against what it trusts (a request's
    /// creator chooses all three).
    pub seat_set: [u8; 32],
    pub threshold: u8,
    pub engine: u8,
    /// Who created (and paid for) the request.
    pub requester: [u8; 32],
    /// The request's policy ([`request::REQUEST_SHAPE`], [`request::DISCLOSURE`],
    /// [`request::FACT_POLICY`]): under [`request::DISCLOSE_FACT`] the value is the fact's one
    /// output byte, about the predicate in `fact_policy`.
    pub shape: u8,
    pub disclosure: u8,
    pub fact_policy: [u8; request::FACT_POLICY_LEN],
    /// The account from [`request::QUERY`] on: query 0's bytes first, then the others'
    /// ([`request::QUERY_STRIDE`] apart).
    pub query: &'a [u8],
    /// How many queries the request asked; every one matched. [`result`] reads each.
    pub n_queries: u8,
    pub date_unix: u64,
    pub kind: u8,
    pub value: &'a [u8],
    pub slot: u64,
}

/// The answer of a [`request::FULFILLED`] request (settled or not); `None` for any other state or a
/// malformed account.
#[must_use]
pub fn answer(data: &[u8]) -> Option<Answer<'_>> {
    use request::*;
    if data.get(..8)? != MAGIC {
        return None;
    }
    if *data.get(STATE)? != FULFILLED || data.len() < HEAD_LEN {
        return None;
    }
    let len = usize::from(*data.get(RESULT_LEN)?);
    Some(Answer {
        server_id: arr(data, SERVER_ID)?,
        template: arr(data, TEMPLATE)?,
        seat_set: arr(data, SEAT_SET)?,
        threshold: *data.get(THRESHOLD)?,
        engine: *data.get(ENGINE)?,
        requester: arr(data, REQUESTER)?,
        shape: *data.get(REQUEST_SHAPE)?,
        disclosure: *data.get(DISCLOSURE)?,
        fact_policy: arr(data, FACT_POLICY)?,
        query: data.get(QUERY..)?,
        n_queries: *data.get(N_QUERIES)?,
        date_unix: u64_at(data, RESULT_DATE)?,
        kind: *data.get(RESULT_KIND)?,
        value: data.get(RESULT_VALUE..RESULT_VALUE + len.min(128))?,
        slot: u64_at(data, RESULT_SLOT)?,
    })
}

/// One query's result in a [`request::FULFILLED`] or [`request::UNANSWERED`] request: its code
/// (0 when it matched), the value's kind and bytes (empty unless it matched).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryResult<'a> {
    pub code: u32,
    pub kind: u8,
    pub value: &'a [u8],
}

/// Query `k`'s result; `None` for a request in any other state, `k` past its queries, or a
/// malformed account. In [`request::UNANSWERED`], [`request::RESULT_DATE`] and
/// [`request::RESULT_QUERY`] say when the server answered and which query it did not.
#[must_use]
pub fn result(data: &[u8], k: usize) -> Option<QueryResult<'_>> {
    use request::*;
    if data.get(..8)? != MAGIC || !matches!(*data.get(STATE)?, FULFILLED | UNANSWERED) || k >= usize::from(*data.get(N_QUERIES)?) {
        return None;
    }
    let (code, kind, len, value) = if k == 0 {
        let code = if *data.get(STATE)? == UNANSWERED && *data.get(RESULT_QUERY)? == 0 { u32_at(data, RESULT_CODE)? } else { 0 };
        (code, *data.get(RESULT_KIND)?, *data.get(RESULT_LEN)?, RESULT_VALUE)
    } else {
        let at = usize::try_from(u32_at(data, RESULTS)?).ok()?.checked_add((k - 1) * RESULT_ROW_LEN)?;
        (u32_at(data, at)?, *data.get(at + 4)?, *data.get(at + 5)?, at + 8)
    };
    let len = usize::from(len).min(128);
    Some(QueryResult { code, kind, value: data.get(value..value + len)? })
}

#[inline]
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    arr::<4>(b, at).map(u32::from_le_bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_buffer_seed_is_the_requests_first_16_bytes_in_lowercase_hex() {
        let mut req = [0u8; 32];
        for (i, b) in req.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37) ^ 0xa5;
        }
        let want: [u8; 32] = core::array::from_fn(|i| b"0123456789abcdef"[usize::from(if i % 2 == 0 { req[i / 2] >> 4 } else { req[i / 2] & 15 })]);
        assert_eq!(super::request::buffer_seed(&req), want);
        assert_eq!(&super::request::buffer_seed(&[0xab; 32])[..4], b"abab");
    }
}
