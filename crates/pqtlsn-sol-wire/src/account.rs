//! The sol-pqtlsn program's accounts as other parties read them: fixed offsets, integers
//! little-endian, every account opening with an 8-byte magic. Only the fields a seat, a prover or a
//! consumer program needs are laid out here; the request account's opening state (past
//! [`request::HEAD_LEN`]) is the program's own.
//!
//! Every account is a PDA of the program (`seeds` below plus a trailing bump byte), so a reader
//! that checks the owner and the address knows the bytes came from the program.

/// Seeds of the program's singleton configuration.
pub const CONFIG_SEED: &[u8] = b"config";
/// Seeds `["server", server_id]` of a pinned server.
pub const SERVER_SEED: &[u8] = b"server";
/// Seeds `["seats", creator, set_id (8, LE)]` of a seat set.
pub const SEATS_SEED: &[u8] = b"seats";
/// Seeds `["vault", seat_set]` of a seat set's DREGG token account (stake and earned fees).
pub const VAULT_SEED: &[u8] = b"vault";
/// Seeds `["request", requester, nonce (8, LE)]` of a request.
pub const REQUEST_SEED: &[u8] = b"request";
/// Seeds `["escrow", request]` of a request's DREGG token account (fee and bond).
pub const ESCROW_SEED: &[u8] = b"escrow";
/// Seeds `["slash", challenger, seat_set]` of a double-signing challenge in progress.
pub const SLASH_SEED: &[u8] = b"slash";
/// Seeds `["seatkey", seat_set, seat u8, epoch (4, LE)]` of a seat's key as it was in `epoch`,
/// written when the key is rotated away, so a double signature under it stays slashable.
pub const SEAT_KEY_SEED: &[u8] = b"seatkey";

/// A seat's former key ([`SEAT_KEY_SEED`]). The seat's owner closes it once the seat's stake can
/// no longer be slashed (its key expired and [`seats::STAKE_CHALLENGE_SLOTS`] passed); the rent
/// goes back to [`seat_key::PAYER`], who posted the rotation.
pub mod seat_key {
    pub const MAGIC: [u8; 8] = *b"PQSLKEY2";
    pub const SEAT_SET: usize = 8; // 32
    pub const SEAT: usize = 40; // u8
    pub const EPOCH: usize = 44; // u32
    pub const PK: usize = 48; // 40: pk_seed || pk_root
    /// Who paid the rent.
    pub const PAYER: usize = 88; // 32
    pub const LEN: usize = 120;
}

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

/// The configuration: who may change it and the fee split. The fee goes to the parties that do
/// the work; nothing goes to the program's builders or to any treasury.
///
/// A fulfilled or unanswered request's fee pays, in order: the prover's fixed reward for
/// streaming ([`config::OPENER_REWARD`], at most [`config::MAX_OPENER_REWARD_BPS`] of the fee),
/// then of the rest [`config::SEATS_BPS`] to the releasing seats, [`config::BURN_BPS`] burned
/// (at most [`config::MAX_BURN_BPS`], a constant of the program), and the remainder to the
/// prover. Every one of these is copied into the request when it is created
/// ([`request::SEATS_BPS`] and on), so a change of configuration never reaches a request already
/// funded.
pub mod config {
    pub const MAGIC: [u8; 8] = *b"PQSLCFG3";
    pub const ADMIN: usize = 8; // 32
    pub const SEATS_BPS: usize = 40; // u16
    pub const BURN_BPS: usize = 42; // u16
    pub const BUMP: usize = 44; // u8
    /// DREGG base units paid to the prover for the transaction that concludes an opening.
    pub const OPENER_REWARD: usize = 48; // u64
    pub const LEN: usize = 56;
    /// Cap on the burn, in basis points.
    pub const MAX_BURN_BPS: u16 = 2_000;
    /// Cap on the opener's reward, in basis points of the request's fee.
    pub const MAX_OPENER_REWARD_BPS: u16 = 1_000;
}

/// A pinned server: the DNS name together with the SHA-256 of the key its certificate certifies.
/// Registration costs only the account's rent; whoever paid it ([`server::PAYER`]) may close the
/// pin and take the rent back. A pin is read only when a request is created (the request copies
/// its id), so closing one changes no request; anyone may register the same pin again.
pub mod server {
    pub const MAGIC: [u8; 8] = *b"PQSLSRV2";
    /// [`crate::digest::server_id`] of the name and key below.
    pub const SERVER_ID: usize = 8; // 32
    pub const SPKI_SHA256: usize = 40; // 32
    /// Who registered the pin and paid its rent.
    pub const PAYER: usize = 72; // 32
    pub const NAME_LEN: usize = 104; // u8
    pub const NAME: usize = 105; // up to 255
    pub const LEN: usize = 105 + 255 + 1;
    pub const BUMP: usize = LEN - 1;
}

/// A seat set: up to [`seats::MAX`] seats, each with its own Jorts Everyday80 key.
///
/// Its creator closes it (`CloseSeatSet`; the set's and the vault's rent back to the creator) once
/// nothing refers to it: no request names it that has not settled ([`seats::OPEN_REQUESTS`]), no
/// key log of a rotated-away key is open ([`seats::KEY_LOGS`]), no double-signing challenge is
/// staged against it ([`seats::SLASHES`]), and no seat holds stake or unwithdrawn fees. A set made
/// again at the same address then starts with none of the old one's history.
pub mod seats {
    pub const MAGIC: [u8; 8] = *b"PQSLSTS2";
    pub const MAX: usize = 16;
    pub const CREATOR: usize = 8; // 32
    pub const SET_ID: usize = 40; // u64
    /// The cluster's genesis hash, which every statement must carry.
    pub const GENESIS: usize = 48; // 32
    pub const N: usize = 80; // u8
    pub const T: usize = 81; // u8
    pub const BUMP: usize = 82; // u8
    pub const VAULT_BUMP: usize = 83; // u8
    /// Requests created naming this set and not yet settled.
    pub const OPEN_REQUESTS: usize = 84; // u32
    /// Key logs ([`super::seat_key`]) of this set not yet closed.
    pub const KEY_LOGS: usize = 88; // u32
    /// Double-signing challenges staged against this set and not yet finished or withdrawn.
    pub const SLASHES: usize = 92; // u32
    pub const SEAT0: usize = 96;

    /// One seat's record, at `SEAT0 + k * SEAT_LEN`.
    pub const OWNER: usize = 0; // 32: the Solana key that withdraws the seat's stake and fees
    pub const PK_SEED: usize = 32; // 20
    pub const PK_ROOT: usize = 52; // 20
    /// Bumped by every root rotation; part of the rotation message.
    pub const EPOCH: usize = 72; // u32
    pub const STAKE: usize = 80; // u64, DREGG base units held for the seat in the vault
    pub const EARNED: usize = 88; // u64, fees owed to the seat, held in the vault
    /// One bit per leaf of the current root: set when the leaf signed on-chain.
    pub const LEAVES: usize = 96; // 128
    /// Last slot at which the seat's key may attest; set at registration and rotation, lowered by
    /// `ExpireSeat`.
    pub const EXPIRY: usize = 224; // u64
    pub const SEAT_LEN: usize = 232;
    /// Slots after a seat's expiry before its owner may withdraw its stake: evidence of a double
    /// signature by any of its keys can still be brought until then (about two days).
    pub const STAKE_CHALLENGE_SLOTS: u64 = 432_000;

    pub const LEN: usize = SEAT0 + MAX * SEAT_LEN;

    #[must_use]
    pub const fn seat(k: usize) -> usize {
        SEAT0 + k * SEAT_LEN
    }
}

/// A request. A seat reads [`request::STATE`], [`request::SEAT_SET`], [`request::SUBMITTER`],
/// [`request::STATEMENT_DIGEST`], [`request::RESP_COMMIT`], [`request::N_RECORDS`] and
/// [`request::COMMIT_SLOT`] before it releases; a consumer reads [`request::STATE`] and the
/// result.
pub mod request {
    pub const MAGIC: [u8; 8] = *b"PQSLREQ2";

    /// Created, waiting for a prover's bond.
    pub const OPEN: u8 = 0;
    /// A prover posted its bond and is the only key that may commit.
    pub const CLAIMED: u8 = 1;
    /// The statement and the response commitment are on-chain; once this is finalized each seat
    /// posts its release (its share and its signature over both).
    pub const COMMITTED: u8 = 2;
    /// `t` released shares reconstructed the traffic secret the statement commits to; anyone may
    /// stream the committed records, each transaction checked against the commitment.
    pub const RELEASED: u8 = 3;
    /// The response opened, framed and matched the query: the result is set.
    pub const FULFILLED: u8 = 4;
    /// The committed records are the server's (every tag verifies), but they do not answer the
    /// query: status, framing, content type, size, extraction, a server alert. The prover ran an
    /// honest session and is paid as for [`FULFILLED`]; [`RESULT_CODE`] says why.
    pub const UNANSWERED: u8 = 5;
    /// A committed record does not open under the revealed key, or the committed records stop
    /// before the HTTP message ends: the prover is at fault and forfeits its bond.
    pub const FAULTED: u8 = 6;
    /// No outcome in time. Whose fault is in [`RESULT_CODE`]:
    /// * [`EXPIRED_UNCOMMITTED`]: the claim window or the deadline passed with no commitment; the
    ///   prover's: fee and bond to the requester.
    /// * [`EXPIRED_SEATS_SILENT`]: committed in time, but fewer than `t` seats released by the
    ///   deadline; the seats': fee to the requester, bond back to the prover, and the seats that
    ///   did not release in [`SILENT`].
    /// * [`EXPIRED_UNOPENED`]: released, but the stream did not conclude by the deadline plus
    ///   [`OPEN_GRACE_SLOTS`]; the prover's, who alone holds the committed ciphertext: fee and
    ///   bond to the requester.
    pub const EXPIRED: u8 = 7;

    pub const EXPIRED_UNCOMMITTED: u32 = 1;
    pub const EXPIRED_SEATS_SILENT: u32 = 2;
    pub const EXPIRED_UNOPENED: u32 = 3;

    /// Slots after the later of the deadline and the release in which a released request may
    /// still be streamed to its end, plus [`OPEN_SLOTS_PER_RECORD`] per committed record.
    pub const OPEN_GRACE_SLOTS: u64 = 1_500;
    /// Streaming time per committed record (a record is at most about 17 transactions).
    pub const OPEN_SLOTS_PER_RECORD: u64 = 40;
    /// Slots after the commitment in which the seats may still release, if that is later than
    /// the deadline: a seat releases only after the commitment is finalized (about 32 slots) and,
    /// under the two-party engine, after the proof verifies, so a commitment just before the
    /// deadline must not make honest seats silent (sol-review-3 M1).
    pub const RELEASE_WINDOW_SLOTS: u64 = 150;

    /// The last slot a release (or a `Reconstruct`) can land for a commitment at `commit_slot`.
    #[must_use]
    pub const fn release_end(deadline: u64, commit_slot: u64) -> u64 {
        let w = commit_slot.saturating_add(RELEASE_WINDOW_SLOTS);
        if w > deadline {
            w
        } else {
            deadline
        }
    }

    /// The last slot a stream of `n_records` released at `release_slot` can advance or conclude.
    #[must_use]
    pub const fn open_end(deadline: u64, release_slot: u64, n_records: u32) -> u64 {
        let from = if release_slot > deadline { release_slot } else { deadline };
        from.saturating_add(OPEN_GRACE_SLOTS).saturating_add(OPEN_SLOTS_PER_RECORD.saturating_mul(n_records as u64))
    }

    pub const STATE: usize = 8; // u8
    pub const BUMP: usize = 9; // u8
    pub const ESCROW_BUMP: usize = 10; // u8
    /// 1: only `Engine::Authenticated` statements; 0: also the two-party asymmetric engine.
    pub const REQUIRE_AUTHENTICATED: usize = 11; // u8
    /// Bit `k`: seat `k`'s release is on-chain.
    pub const RELEASED_SEATS: usize = 12; // u32
    pub const NONCE: usize = 16; // u64
    pub const REQUESTER: usize = 24; // 32
    pub const SEAT_SET: usize = 56; // 32
    pub const SERVER: usize = 88; // 32: the server account
    pub const SERVER_ID: usize = 120; // 32
    /// The request template digest the statement must carry.
    pub const TEMPLATE: usize = 152; // 32
    /// Zero until claimed.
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
    pub const DEADLINE_SLOT: usize = 360; // u64
    pub const CLAIM_SLOT: usize = 368; // u64
    pub const COMMIT_SLOT: usize = 376; // u64
    /// DREGG base units paid on fulfilment.
    pub const FEE: usize = 384; // u64
    /// DREGG base units the prover must post at claim (the requester's minimum bond).
    pub const BOND: usize = 392; // u64
    pub const URL_LEN: usize = 400; // u16
    pub const URL: usize = 402; // up to MAX_URL
    pub const MAX_URL: usize = 238;
    /// The result (valid in [`FULFILLED`]); its error code in [`UNANSWERED`] / [`FAULTED`] /
    /// [`EXPIRED`].
    pub const RESULT_CODE: usize = 640; // u32, 0 on success
    /// JSON type or 0 for a byte range.
    pub const RESULT_KIND: usize = 644; // u8
    pub const RESULT_LEN: usize = 645; // u8
    /// The server's `Date` header as unix seconds (0 if the query did not ask for it).
    pub const RESULT_DATE: usize = 648; // u64
    pub const RESULT_VALUE: usize = 656; // 128
    pub const RESULT_SLOT: usize = 784; // u64
    /// Slots after the claim within which the commitment must land; past it with no commitment
    /// the request expires and the bond goes to the requester.
    pub const CLAIM_WINDOW: usize = 792; // u64
    /// Bit `k`: seat `k` had not released when the request expired as [`EXPIRED_SEATS_SILENT`].
    pub const SILENT: usize = 800; // u32
    /// The fee split and the opener's reward as configured when the request was created.
    pub const SEATS_BPS: usize = 804; // u16
    pub const BURN_BPS: usize = 806; // u16
                                     // 808..812 unused (formerly a treasury's share).
    /// Bit `k`: seat `k`'s released share is not on the polynomial the reconstruction found (set
    /// when the request is released); such a seat is not paid.
    pub const WRONG: usize = 812; // u32
    pub const OPENER_REWARD: usize = 816; // u64
    /// The slot at which the secret was reconstructed.
    pub const RELEASE_SLOT: usize = 824; // u64
                                         // 832..864 unused (formerly the finisher, whose reward now goes to the prover).
    /// Who paid the rent of the request and its escrow: `CloseRequest` returns it there.
    pub const PAYER: usize = 864; // 32
    /// The prover's pad on the released secret, set at commit once it opens the statement's pad
    /// commitment: the secret is the seats' shares combined, xor this.
    pub const PAD: usize = 896; // 32
    pub const HEAD_LEN: usize = 928;
    /// The query the request was created with (`pqtlsn_sol_extract::Query` bytes), right after
    /// the head: a consumer compares it with the query it asked, so an answer to another question
    /// is not taken for its own.
    pub const QUERY: usize = HEAD_LEN;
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
    /// The account from [`request::QUERY`] on: the query's bytes first.
    pub query: &'a [u8],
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
        query: data.get(QUERY..)?,
        date_unix: u64_at(data, RESULT_DATE)?,
        kind: *data.get(RESULT_KIND)?,
        value: data.get(RESULT_VALUE..RESULT_VALUE + len.min(128))?,
        slot: u64_at(data, RESULT_SLOT)?,
    })
}
