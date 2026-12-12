//! The sol-pqtlsn program's accounts as other parties read them: fixed offsets, integers
//! little-endian, every account opening with an 8-byte magic. Only the fields a seat, a prover or a
//! consumer program needs are laid out here; the request account's opening state (past
//! [`request::HEAD_LEN`]) is the program's own. A pool request's template is in its own buffer
//! account ([`request::request_template`]).
//!
//! Every account is a PDA of the program (`seeds` below plus a trailing bump byte), so a reader
//! that checks the owner and the address knows the bytes came from the program.

/// Seeds `["seat", seat::digest]` of a seat: its address is a function of its owner and what it
/// was created with, so one address only ever means one seat.
pub const SEAT_SEED: &[u8] = b"seat";
/// Seeds `["request", requester, nonce (8, LE)]` of a request.
pub const REQUEST_SEED: &[u8] = b"request";
/// Seeds `["escrow", request]` of a request's DREGG token account (the fees).
pub const ESCROW_SEED: &[u8] = b"escrow";
/// Seeds `["jorts-key", pk_seed, pk_root]` of a Jorts key's record ([`key`]).
pub const KEY_SEED: &[u8] = b"jorts-key";

/// The record of a Jorts key the program has accepted: made when a seat is created with the key or
/// rotates to it, never closed. A key whose record exists is refused by `CreateSeat` and
/// `RotateSeatRoot`, so a key is a seat's at most once, on one seat, and the leaf bitmap
/// ([`seat::LEAVES`]) cleared at a rotation never belongs to a key that signed before: a rotation
/// back to a key the seat held (or to its current key) would make its spent leaves sign again
/// (review K1, 2026-12-10). An endorsement therefore need not name the key it was signed under: a
/// signature verifies only under the seat's current key, which no seat held before.
pub mod key {
    pub const MAGIC: [u8; 8] = *b"PQSLKEY1";
    pub const LEN: usize = 8;
}
/// Events the program logs (`sol_log_data`), each `[EVENT_TAG, kind, seat (32), epoch (4, LE),
/// pk_seed || pk_root (40), expiry (8, LE)]`: the seat's audit trail.
pub mod event {
    pub const TAG: &[u8] = b"pqtlsn/seat";
    pub const REGISTER: u8 = 1;
    pub const ROTATE: u8 = 2;
    pub const EXPIRE: u8 = 3;
    /// A request committed under the authenticated engine and never released by its release end
    /// logs `[SILENT_TAG, request (32), seat (32)]`, the serving seat whose silence it was: at
    /// `Reopen`, which strikes the seat from the request ([`super::request::STRUCK`]), or at the
    /// `Settle` that expires it ([`super::request::EXPIRED_SEAT_SILENT`]).
    pub const SILENT_TAG: &[u8] = b"pqtlsn/silent";
}

#[inline]
fn arr<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at + N)?.try_into().ok()
}

#[inline]
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    arr::<8>(b, at).map(u64::from_le_bytes)
}

/// A seat: one notary's Jorts Everyday80 key, which signs for each session it serves the statement
/// the prover commits ([`crate::release::Endorsement`], a leaf each).
/// A session on the chain path has one seat; several seats are read as independent sessions.
///
/// Its owner creates it (`CreateSeat`, signed by the owner) and is paid its seat fees directly at
/// settlement. Its address is the PDA of [`seat::digest`]: the owner, the cluster's genesis, the
/// first key, its first expiry and the seat's link key. A consumer that pins a seat's address pins
/// those, and the account holds all of them for good ([`seat::FIRST_PK_SEED`],
/// [`seat::FIRST_EXPIRY`] beside the rest), so it opens its own address from its own bytes after
/// any rotation or early expiry ([`seat::opening`]): a prover checks the link key it is given
/// against the address it was given, not against whoever served the bytes. Later keys come only from the seat itself (`RotateSeatRoot`, signed by its current key),
/// and each key, the first included, only once in the program's life ([`key`]). An attested seat
/// ([`seat::ATTESTED_UNTIL`]) keeps its first key for good.
///
/// The link key ([`seat::LINK_KEY`]) is how a prover knows the party at the other end of its link
/// is this seat: the seat's Jorts key signs only endorsements (a leaf each), so it cannot vouch for a
/// link, and the ML-DSA-87 key that authenticates the link is named here instead, by the owner's
/// signature on `CreateSeat`. It never changes: a seat with another link key is another seat.
///
/// Its owner closes it whenever it chooses (`CloseSeat`; its rent, less a tombstone's, back to the
/// owner): a request naming the seat holds nothing up, so nobody can keep a seat from retiring by
/// creating requests that name it (review 2.3). What stays at the address is the tombstone,
/// [`seat::CLOSED_MAGIC`] and the owner: the address cannot be created again, not even with the
/// same contents (which would bring back a key the seat had rotated away from), and a request whose
/// seat released before the close still settles, its seat fee to that owner. A request naming a
/// closed seat can never be released and expires as any unreleased request does. A seat holds no stake: a
/// Jorts leaf is kept from a second signature by the seat's journal and by [`seat::LEAVES`], which
/// the program checks at every `Commit` and clears only for a key no seat held before ([`key`]).
pub mod seat {
    pub const MAGIC: [u8; 8] = *b"PQSLSEA2";
    /// All a closed seat's account holds, for good: its address is never a seat again. The magic,
    /// then the owner ([`CLOSED_OWNER`]), who is still paid the seat fee of a request the seat
    /// released before it closed.
    pub const CLOSED_MAGIC: [u8; 8] = *b"PQSLSEAX";
    pub const CLOSED_OWNER: usize = 8; // 32
    pub const CLOSED_LEN: usize = 40;
    /// The Solana key that created the seat, is paid its fees, may expire its key and close it.
    pub const OWNER: usize = 8; // 32
    /// [`digest`] of what the seat was created with: the seed of its address.
    pub const DIGEST: usize = 40; // 32
    /// The genesis hash the owner declared at `CreateSeat`, which every statement's context must
    /// hash ([`crate::context::context`]). The
    /// program has no other source for the cluster's: that it is the cluster's own is the seat
    /// software's check (it refuses RPC endpoints that report another, `getGenesisHash`), and an
    /// owner that declares another is a seat, already inside any coalition that forges (review Q1).
    pub const GENESIS: usize = 72; // 32
    /// The current Jorts Everyday80 public key.
    pub const PK_SEED: usize = 104; // 20
    pub const PK_ROOT: usize = 124; // 20
    /// Bumped by every root rotation; part of the rotation message.
    pub const EPOCH: usize = 144; // u32

    /// Zero for a seat that was never attested. Otherwise the Unix time (seconds) until which the
    /// seat's last registered attestation counts (`crate::attest::attestation::VALID_UNTIL` of its
    /// record), set by `RegisterAttestedSeat`, which takes a seat for the first time only if it
    /// never rotated and no `Commit` took an endorsement of it ([`EPOCH`] zero, no bit of
    /// [`LEAVES`] set). From then on the seat never rotates (`RotateSeatRoot` refuses it) and is
    /// committed with only until that time (`Commit` refuses it afterwards, until it registers a
    /// fresh quote; a release of an endorsement taken in time lands after it too). So every
    /// endorsement a `Commit` takes of an
    /// attested seat is signed by the one key its record names, while a registration of it
    /// counted: what `crate::attest::attested_answer` rests on.
    pub const ATTESTED_UNTIL: usize = 148; // u32
    /// Last slot at which the seat's key may attest; set at creation and rotation, lowered by
    /// `ExpireSeat`.
    pub const EXPIRY: usize = 152; // u64
    /// One bit per leaf of the current root: set when a `Commit` took the leaf's endorsement. (A
    /// leaf whose endorsement no prover committed is spent all the same, in the seat's journal.)
    pub const LEAVES: usize = 160; // 128
    pub const BUMP: usize = 288; // u8
    /// Keccak-256 of the seat's ML-DSA-87 link key ([`link_key_hash`]), set by `CreateSeat` and
    /// never changed, a rotation included. A prover reads it from the seat its request names and
    /// refuses a link whose far end presents any other key, before it signs the session id or
    /// sends anything of the session; a seat serves only a seat account that names its own. An
    /// attested seat's quote binds the same hash, and `RegisterAttestedSeat` refuses another.
    pub const LINK_KEY: usize = 289; // 32
    /// The Jorts key the seat was created with ([`PK_SEED`] and [`PK_ROOT`] until the first
    /// rotation), as the address's [`digest`] holds it: never changed.
    pub const FIRST_PK_SEED: usize = 321; // 20
    pub const FIRST_PK_ROOT: usize = 341; // 20
    /// The expiry slot the seat was created with ([`EXPIRY`] until a rotation or `ExpireSeat`),
    /// as the address's [`digest`] holds it: never changed.
    pub const FIRST_EXPIRY: usize = 361; // u64
    pub const LEN: usize = 369;

    /// Domain of [`digest`].
    pub const DIGEST_DOMAIN: &[u8] = b"sol-pqtlsn/seat/v2";
    /// What `CreateSeat` carries after the tag and [`digest`] hashes after the owner
    /// ([`created`]): genesis (32), pk_seed (20), pk_root (20), expiry slot (8, LE), link key hash
    /// (32).
    pub const CREATE_LEN: usize = 112;
    /// Where each part of those bytes starts.
    pub const CREATE_PK: usize = 32; // 40
    pub const CREATE_EXPIRY: usize = 72; // u64
    pub const CREATE_LINK_KEY: usize = 80; // 32

    /// The [`CREATE_LEN`] bytes `CreateSeat` carries after its tag, for a seat on the cluster of
    /// `genesis` whose first Jorts key is `pk` (`pk_seed || pk_root`), expiring at slot `expiry`,
    /// and whose ML-DSA-87 link key hashes to `link_key` ([`link_key_hash`]). Every party that
    /// makes or derives a seat uses this one encoder.
    #[must_use]
    pub fn created(genesis: &[u8; 32], pk: &[u8; 40], expiry: u64, link_key: &[u8; 32]) -> [u8; CREATE_LEN] {
        let mut d = [0u8; CREATE_LEN];
        d[..CREATE_PK].copy_from_slice(genesis);
        d[CREATE_PK..CREATE_EXPIRY].copy_from_slice(pk);
        d[CREATE_EXPIRY..CREATE_LINK_KEY].copy_from_slice(&expiry.to_le_bytes());
        d[CREATE_LINK_KEY..].copy_from_slice(link_key);
        d
    }

    /// How the chain names an ML-DSA-87 link key: Keccak-256 of its encoding ([`LINK_KEY`], and
    /// `attest::attestation::LINK_KEY_HASH`).
    #[must_use]
    pub fn link_key_hash<H: pqtlsn_wire::Keccak>(h: &H, link_key: &[u8]) -> [u8; 32] {
        h.hash(link_key)
    }

    /// [`LINK_KEY`] of a live seat account's data; `None` for anything else (a closed seat, a
    /// retired one, another account).
    #[must_use]
    pub fn link_key(data: &[u8]) -> Option<[u8; 32]> {
        if data.len() != LEN || data[..8] != MAGIC {
            return None;
        }
        super::arr(data, LINK_KEY)
    }

    /// The owner of a seat account's data, live or closed (its tombstone keeps the owner,
    /// who is still paid for the releases it made); `None` for anything else.
    #[must_use]
    pub fn owner(data: &[u8]) -> Option<[u8; 32]> {
        match (data.get(..8)?, data.len()) {
            (m, LEN) if m == MAGIC => super::arr(data, OWNER),
            (m, CLOSED_LEN) if m == CLOSED_MAGIC => super::arr(data, CLOSED_OWNER),
            _ => None,
        }
    }

    /// The [`CREATE_LEN`] bytes the live seat account `data` was created with, from its own fields
    /// (genesis, first key, first expiry, link key): with its [`OWNER`], what its address's
    /// [`digest`] opens to. `None` for anything else.
    #[must_use]
    pub fn opening(data: &[u8]) -> Option<[u8; CREATE_LEN]> {
        if data.len() != LEN || data[..8] != MAGIC {
            return None;
        }
        let mut d = [0u8; CREATE_LEN];
        d[..CREATE_PK].copy_from_slice(&data[GENESIS..GENESIS + 32]);
        d[CREATE_PK..CREATE_EXPIRY].copy_from_slice(&data[FIRST_PK_SEED..FIRST_EXPIRY]);
        d[CREATE_EXPIRY..CREATE_LINK_KEY].copy_from_slice(&data[FIRST_EXPIRY..FIRST_EXPIRY + 8]);
        d[CREATE_LINK_KEY..].copy_from_slice(&data[LINK_KEY..LINK_KEY + 32]);
        Some(d)
    }

    /// `Keccak-256(domain || owner || genesis || pk_seed || pk_root || expiry (8, LE) || link key
    /// hash)`, `created` being the [`CREATE_LEN`] bytes after the owner ([`created`]): the seed of
    /// the seat's address. `None` unless `created` is that long.
    #[must_use]
    pub fn digest<H: pqtlsn_wire::Keccak>(h: &H, owner: &[u8; 32], created: &[u8]) -> Option<[u8; 32]> {
        (created.len() == CREATE_LEN).then(|| h.hashv(&[DIGEST_DOMAIN, owner, created]))
    }
}

/// A request. A seat reads [`request::STATE`], [`request::SEATS`], [`request::STRUCK`],
/// [`request::MODE`], [`request::PROVER`], [`request::TEMPLATE`] and the policy
/// ([`request::ENGINES`] included) before it serves a session, and [`request::SEAT`],
/// [`request::STATEMENT_DIGEST`] and [`request::COMMIT_SLOT`] before it releases; a pool prover
/// reads the terms and the template from its buffer ([`request::request_template`]); a consumer
/// reads [`request::STATE`] and the result.
///
/// The escrow holds [`request::PROVER_FEE`] plus [`request::SEAT_FEE`], and the builders' share of
/// each ([`request::BUILDER_ON_PROVER`], [`request::BUILDER_ON_SEAT`]: [`request::BUILDER_BPS`] of
/// the fee, floored), each share paid to the builders only with the fee it is a share of
/// ([`fees`]). No amount moves from one party to another unless the outcome can be reached only by
/// that party deviating; every other outcome returns each amount to whoever posted it (see the
/// states below).
pub mod request {
    pub const MAGIC: [u8; 8] = *b"PQSLREQD";

    /// Mode B: any prover may commit the request ([`PROVER`] zero), or only the one it names.
    /// Its template is public, in its template buffer ([`request_template`]).
    /// The request's shape is [`SHAPE_JOINT`]: a pool prover is a stranger, and a tail would let
    /// it choose the body of the question.
    pub const MODE_POOL: u8 = 0;
    /// Mode A: the requester is its own prover: only the requester commits.
    pub const MODE_SELF: u8 = 1;

    /// Created, waiting for a commitment. Nothing reserves it: any prover the request allows runs
    /// a session with one of its seats not struck ([`STRUCK`]), and the first whole commitment the
    /// program takes (`Commit`) is this attempt's ([`ATTEMPT`]) only one. (Value 1, a request
    /// claimed but not yet committed, is retired.)
    pub const OPEN: u8 = 0;
    /// Committed, by one instruction: the statement with the serving seat's endorsement
    /// ([`crate::release::Endorsement`]), the response commitment `R = Keccak-256(records)`, the
    /// record count and the prover's pad are on-chain, the buffer can no longer change, and a
    /// bonded request holds the prover's bond. None of it changes while the seat may release (its
    /// masked secret and the token that opens [`RELEASE_LOCK`]), until [`release_end`]. Unreleased
    /// then, and before the deadline, anyone reopens it (`Reopen`): the bond goes back to the
    /// prover, every committed field is zeroed, [`ATTEMPT`] counts one more and the request is
    /// [`OPEN`] again; under the authenticated engine the silence was the serving seat's, which is
    /// logged (`pqtlsn/silent`) and struck from the request ([`STRUCK`]). At or past the deadline
    /// `Settle` expires it instead, so at any slot exactly one of the two can act.
    pub const COMMITTED: u8 = 2;
    /// The seat's masked secret, xor the pad, is the traffic secret the statement commits to;
    /// anyone opens the sealed buffer (`Open`), from record 0. Settled unopened after
    /// [`OPEN_GRACE`] past [`release_end`]: the seat fee to the seat's owner, the prover fee back
    /// to the requester (no outcome was reached, and anyone could have opened it).
    pub const RELEASED: u8 = 3;
    /// The response opened, framed and matched the query: the result is set. Prover fee to the
    /// prover.
    pub const FULFILLED: u8 = 4;
    /// The committed records carry a whole HTTP response that does not answer the query: status,
    /// framing, content type, size, extraction ([`RESULT_CODE`] says which). The server answered
    /// the requester's question as the requester posed it: prover fee to the prover under
    /// [`PAY_ON_ANSWER`], back to the requester under [`PAY_ON_MATCH`] ([`PROVER_PAY`]). Only a few
    /// codes are evidence that the value is not there ([`super::negative`]).
    pub const UNANSWERED: u8 = 5;
    /// The committed records carry no HTTP response: a fatal server alert, records that stop
    /// before the message ends, a record that fails its tag, a malformed TLS layer
    /// ([`RESULT_CODE`]: `0x100 | fault` or `0x200 | level << 8 | description` for an alert).
    /// Without [`CHECK_TAGS`] none of these can be attributed to the prover on-chain (a flipped
    /// bit or a cut on the path looks the same): prover fee back to the requester. Under it, those
    /// the prover's commit rule refuses are [`FAULTED`]; what stays here is what the server itself
    /// sent behind valid tags (a malformed handshake message) and, without [`CHECK_CLOSE`], a
    /// stream that stops before its message ends.
    pub const NO_ANSWER: u8 = 6;
    /// No outcome in time. Which one is in [`RESULT_CODE`]; every one returns both fees to the
    /// requester and the bond to the prover:
    /// * [`EXPIRED_UNCOMMITTED`]: the deadline passed with no commitment.
    ///   So does a request whose listed seats are all struck ([`STRUCK`]), at once: nothing can
    ///   commit it.
    /// * [`EXPIRED_SEAT_SILENT`]: committed under the authenticated engine, no release by
    ///   [`release_end`], and the deadline passed (before it, `Reopen` acts). The seat signed the
    ///   statement and nothing more was needed from the prover, so the silence is the seat's: it
    ///   is logged against it (`pqtlsn/silent`).
    /// * [`EXPIRED_UNRELEASED`]: committed under the asymmetric engine, no release by
    ///   [`release_end`], and the deadline passed. There the seat endorses before the prover's
    ///   proof of its garbling, and releases only if the proof verifies: the chain cannot tell a
    ///   silent seat from a prover whose proof failed, and logs nobody.
    pub const EXPIRED: u8 = 7;
    /// Under [`CHECK_TAGS`]: the committed records hold one the submitter's own commit rule refuses,
    /// read on-chain under the released secret: a record failing its tag, a padded record (its last
    /// plaintext byte zero, which the check cannot see past), a content type other than handshake
    /// and application data, an alert other than a 3-byte `close_notify`, a record after the
    /// `close_notify`, or under [`CHECK_CLOSE`] no `close_notify` at the end ([`RESULT_CODE`]:
    /// `record << 8 | kind`, the kind one of `pqtlsn_wire::check`'s, [`pqtlsn_wire::check::BAD_TAG`]
    /// to [`pqtlsn_wire::check::NO_CLOSE`], by the response check's commit rule
    /// [`pqtlsn_wire::check::step`]). An honest prover saw each of these in the
    /// computation and did not commit; nobody but the submitter can commit its statement. Only records before the
    /// first `KeyUpdate` are judged: the check runs under the first application secret. Prover fee
    /// back to the requester; the seat's fee to its owner (its release was honest work); in
    /// [`MODE_POOL`] the prover's bond ([`bond`]) to the requester.
    pub const FAULTED: u8 = 8;

    /// A state's name as the clients print it (`"?"` for a byte no state has).
    #[must_use]
    pub const fn state_name(state: u8) -> &'static str {
        match state {
            OPEN => "OPEN",
            COMMITTED => "COMMITTED",
            RELEASED => "RELEASED",
            FULFILLED => "FULFILLED",
            UNANSWERED => "UNANSWERED",
            NO_ANSWER => "NO_ANSWER",
            EXPIRED => "EXPIRED",
            FAULTED => "FAULTED",
            _ => "?",
        }
    }

    pub const EXPIRED_UNCOMMITTED: u32 = 1;
    pub const EXPIRED_SEAT_SILENT: u32 = 2;
    pub const EXPIRED_UNRELEASED: u32 = 6;
    // 3 retired (a released request not streamed in time: anyone opens the sealed buffer).
    // 4 retired (a fact its submitter never posted), 5 retired (a request of a retired layout).

    /// Most bytes of response records a `Commit` takes: a 16 KiB record and its overhead, four
    /// times.
    pub const MAX_BUFFER: u32 = 4 * (5 + (1 << 14) + 256);
    /// Slots after the seat's commit-by slot ([`COMMIT_BY`]) in which it may still release. It is
    /// counted from the bound the seat signed, not from the slot the prover chose to commit at, so
    /// the prover cannot shorten it: the seat reads the commitment at finalized (about 32 slots
    /// behind), under the asymmetric engine verifies the prover's proof, and lands its release
    /// under load at its own priority fee.
    pub const RELEASE_WINDOW_SLOTS: u64 = 600;
    /// The longest commit window a seat signs: slots from its finalized read to the commit-by
    /// slot of an endorsement of [`MAX_BUFFER`] bytes of records (`pqtlsn_sol_seat::chain::
    /// commit_window`, whose test holds it to this).
    pub const MAX_COMMIT_WINDOW_SLOTS: u64 = 888;
    /// The longest a slot takes wherever a bound in slots is turned into seconds: 1.5 times the
    /// cluster's 400 ms target.
    pub const SLOT_TIME_MS: u64 = 600;
    /// How far, in seconds, a statement's `time_unix` may be from the cluster's clock at
    /// `Commit`: the seat's own skew ([`pqtlsn_wire::statement::STATEMENT_TIME_SKEW`]) at its
    /// endorsement, then the longest commit window at [`SLOT_TIME_MS`] a slot (653 s). Any
    /// commitment an honest seat waits for lands inside it while slots average at most
    /// [`SLOT_TIME_MS`].
    pub const STATEMENT_SKEW: u64 = pqtlsn_wire::statement::STATEMENT_TIME_SKEW + (MAX_COMMIT_WINDOW_SLOTS * SLOT_TIME_MS).div_ceil(1000);
    /// Slots after [`release_end`] in which anyone may open a [`RELEASED`] request before it may
    /// be settled unopened (about a day).
    pub const OPEN_GRACE: u64 = 216_000;
    /// Slots after `Settle` ([`SETTLE_SLOT`]) after which anyone may close the request (its rent
    /// to [`PAYER`] all the same); its requester may close it at once. The grace leaves time for
    /// readers that need the account (a consumer's `Record`, an escrow's `Submit`).
    pub const CLOSE_GRACE: u64 = 216_000;
    /// Latest deadline a `CreateRequest` sets, in slots after its creation (about a year): every
    /// slot a request waits for ([`release_end`], the [`OPEN_GRACE`] after it, the
    /// [`CLOSE_GRACE`] after `Settle`) is then a slot that comes, so every request becomes eligible
    /// to settle and close (review K7: a deadline of `u64::MAX` never passed, its escrow and rent
    /// locked). Eligible, not settled: `Settle` and the closes are transactions someone sends, and
    /// nobody is paid to send them (`docs/DESIGN.md` says who is expected to).
    pub const MAX_DEADLINE_SLOTS: u64 = 365 * 216_000;
    /// Longest template ([`TEMPLATE_LEN`]) a pool request's template buffer holds: the
    /// encoding (`u32 len || text || u32 count`, no private ranges) of one joint request record,
    /// [`pqtlsn_wire::records::MAX_REQUEST_RECORD`] bytes of text.
    pub const MAX_TEMPLATE: usize = pqtlsn_wire::records::MAX_REQUEST_RECORD + 8;
    /// Longest server name ([`pqtlsn_wire::digest::server_id`]).
    pub const MAX_SERVER_NAME: usize = 255;

    /// The last slot the seat's release can land for a commitment its endorsement bounded by
    /// `commit_by` ([`COMMIT_BY`]); a correct release until then is paid [`SEAT_FEE`].
    #[must_use]
    pub const fn release_end(commit_by: u64) -> u64 {
        commit_by.saturating_add(RELEASE_WINDOW_SLOTS)
    }

    /// [`release_end`] of a committed request account; `None` for anything else.
    #[must_use]
    pub fn release_end_of(data: &[u8]) -> Option<u64> {
        if !is_request(data) || data[STATE] < COMMITTED {
            return None;
        }
        Some(release_end(u64::from_le_bytes(data.get(COMMIT_BY..COMMIT_BY + 8)?.try_into().ok()?)))
    }

    pub const STATE: usize = 8; // u8
    pub const BUMP: usize = 9; // u8
    pub const ESCROW_BUMP: usize = 10; // u8
    /// [`MODE_POOL`] or [`MODE_SELF`].
    pub const MODE: usize = 11; // u8
    pub const ENGINE: usize = 12; // u8
    /// 1 once the escrow was paid out for the outcome in [`STATE`].
    pub const SETTLED: usize = 13; // u8
    /// How many seats the request lists ([`SEATS`]), 1 to [`MAX_SEATS`].
    pub const N_SEATS: usize = 14; // u8
    /// How many queries the request asks of the one response, 1 to [`MAX_QUERIES`]; their bytes
    /// are at [`QUERY`], [`QUERY_STRIDE`] apart.
    pub const N_QUERIES: usize = 15; // u8
    pub const NONCE: usize = 16; // u64
    pub const REQUESTER: usize = 24; // 32
    /// The serving seat ([`super::seat`]): zero until `Commit` records the one of [`SEATS`] whose
    /// endorsement it took. Its release the request takes, its owner is paid [`SEAT_FEE`], and an
    /// answer is its ([`super::answer`]).
    pub const SEAT: usize = 56; // 32
    /// The SHA-256 of the key the server's certificate must certify, as the requester pinned it.
    pub const SPKI_SHA256: usize = 88; // 32
    /// [`pqtlsn_wire::digest::server_id`] of the name and key the requester gave, computed by the program.
    pub const SERVER_ID: usize = 120; // 32
    /// [`pqtlsn_wire::digest::template_digest`] of the request template the statement must carry. In
    /// [`MODE_POOL`] `CreateRequest` checked it against the template buffer's bytes
    /// ([`request_template`]); in [`MODE_SELF`] the requester keeps its template to itself.
    pub const TEMPLATE: usize = 152; // 32
    /// The key that committed: zero until `Commit` (and again after `Reopen`). The statement's
    /// context names it ([`crate::context`]), so only it could commit that statement.
    pub const SUBMITTER: usize = 184; // 32
    /// Keccak-256 of the statement's 355 bytes ([`pqtlsn_wire::statement::Statement::digest`]), set
    /// at commit: what the seat's endorsement names ([`crate::release::Endorsement::statement_digest`]).
    pub const STATEMENT_DIGEST: usize = 216; // 32
    /// The response records' commitment `R`, set at commit.
    pub const RESP_COMMIT: usize = 248; // 32
    pub const SATS_COMMIT: usize = 280; // 32
    pub const SID: usize = 312; // 32
    /// Who paid the rent of the request and its escrow: `CloseRequest` returns it there, and a pool
    /// request's template buffer's with it.
    pub const PAYER: usize = 344; // 32
    /// The prover's pad on the released secret, set at `Commit` once it opens the statement's pad
    /// commitment: the secret is the seat's released masked secret xor this. It is public only
    /// with the response commitment, in the same instruction: with the pad, the seat's
    /// `SATS_0 xor pad` is the secret, and a seat holding it before `R` could seal records of its
    /// own for an on-path party.
    pub const PAD: usize = 376; // 32
    /// The response buffer: an account the submitter created for the program (its rent the
    /// submitter's) at `create_with_seed(submitter, buffer_seed(request), program)`, of
    /// [`BUFFER_RECORDS`] + [`BUFFER_LEN`] bytes: a head `Commit` sets to this request's address,
    /// the seat's endorsement ([`crate::release::ENDORSEMENT_LEN`] bytes), then the records.
    pub const BUFFER: usize = 408; // 32
    /// The slot of `CreateRequest`: which instance of the request at this address an endorsement
    /// is for ([`crate::release::Endorsement::instance`]). A request closed and created again at
    /// the same address has a later one, so an endorsement of the first never commits the second.
    /// ([`ATTEMPT`] does the same for the attempts of one instance.)
    pub const CREATED_SLOT: usize = 440; // u64
    /// A commitment lands strictly before this slot.
    pub const DEADLINE_SLOT: usize = 448; // u64
    /// The slot of the commitment; 0 before.
    pub const COMMIT_SLOT: usize = 456; // u64
    /// DREGG base units paid to the prover on [`FULFILLED`], and on [`UNANSWERED`] under
    /// [`PAY_ON_ANSWER`] ([`PROVER_PAY`]).
    pub const PROVER_FEE: usize = 464; // u64
    /// DREGG base units paid to the serving seat's owner when its release lands by
    /// [`release_end`].
    pub const SEAT_FEE: usize = 472; // u64
    /// The slot of `Settle` (0 before): [`CLOSE_GRACE`] runs from it.
    pub const SETTLE_SLOT: usize = 480; // u64
    pub const RESULT_SLOT: usize = 488; // u64
    /// The server's `Date` header as unix seconds (0 without one), in [`FULFILLED`] and in
    /// [`UNANSWERED`]: there, an authenticated "as of this date the server returned no such
    /// value".
    pub const RESULT_DATE: usize = 496; // u64
    /// DREGG base units paid to the builders ([`BUILDER_OWNER_MAINNET`]) when [`PROVER_FEE`] is
    /// paid to the prover: [`builder_share`] of it, computed and escrowed at `CreateRequest` and
    /// read from here at `Settle`, so a later program never changes what a funded request pays.
    pub const BUILDER_ON_PROVER: usize = 504; // u64
    /// The same for [`SEAT_FEE`], paid when the seat's owner is paid.
    pub const BUILDER_ON_SEAT: usize = 512; // u64
    pub const N_RECORDS: usize = 520; // u32
    /// The length of the response records in the buffer ([`BUFFER`]), set at `Commit`; zero
    /// before it and once `CloseBuffer` returned the buffer's rent to the submitter.
    pub const BUFFER_LEN: usize = 524; // u32
    /// The outcome's code: 0 in [`FULFILLED`]; in [`UNANSWERED`] the code of the first query that
    /// did not match ([`RESULT_QUERY`] says which); in [`NO_ANSWER`] / [`EXPIRED`] why.
    pub const RESULT_CODE: usize = 528; // u32
    /// Where the result rows of queries 1.. begin ([`result`]): `N_QUERIES - 1` rows of
    /// [`RESULT_ROW_LEN`] bytes, a row's code at 0 (u32), its kind at 4, its length at 5, its
    /// value at 8.
    pub const RESULTS: usize = 532; // u32
    /// Length of the template in the template buffer ([`request_template`]), 1 to
    /// [`MAX_TEMPLATE`] in [`MODE_POOL`]; 0 in [`MODE_SELF`], which stores none.
    pub const TEMPLATE_LEN: usize = 536; // u16
    pub const URL_LEN: usize = 538; // u16
    /// The request's POLICY, fixed at creation and returned by [`super::answer`]: how the request
    /// is sent ([`REQUEST_SHAPE`]), with [`MODE`], [`CHECK`], [`PROVER_PAY`] and [`ENGINES`]. Which policies
    /// exist, and which sessions serve each, is one table ([`crate::policy`]: `request` at
    /// `CreateRequest`, `serve` at the seat's hello and at `Commit`), not a rule kept here. The
    /// statement's context names the request account ([`crate::context`]), so it is bound to this
    /// policy too.
    pub const REQUEST_SHAPE: usize = 540; // u8
    /// Query 0's result (queries 1.. are in the rows at [`RESULTS`]): its JSON type, or 0 for a
    /// byte range, its length and its bytes; set when it matched, in [`FULFILLED`] and
    /// [`UNANSWERED`] alike.
    pub const RESULT_KIND: usize = 541; // u8
    pub const RESULT_LEN: usize = 542; // u8
    /// In [`UNANSWERED`], the first query that did not match.
    pub const RESULT_QUERY: usize = 543; // u8
    /// When the prover is paid, part of the request's policy (returned by [`super::answer`]):
    /// [`PAY_ON_ANSWER`] or [`PAY_ON_MATCH`]. The requester chooses it at creation; it decides only
    /// [`UNANSWERED`] (a [`FULFILLED`] request always pays the prover, any other outcome never
    /// does). [`PAY_ON_ANSWER`] in [`MODE_SELF`], which has no prover fee.
    pub const PROVER_PAY: usize = 544; // u8
    /// The response check the request demands, part of its policy (returned by [`super::answer`]),
    /// fixed at creation: 0, [`CHECK_TAGS`], or [`CHECK_TAGS`] | [`CHECK_CLOSE`] ([`crate::policy::Check`]).
    /// Under [`CHECK_TAGS`] the prover and the seat check every response record's tag inside the
    /// computation before the prover commits (`pqtlsn_mpc::respcheck`), and the prover commits only
    /// what its commit rule admits ([`pqtlsn_wire::check`]); `Open` applies the same rule to what
    /// was committed, so a committed record the rule refuses is the submitter's doing:
    /// [`FAULTED`]. In [`MODE_POOL`] the prover posts a bond with its `Commit` ([`bond`]). The
    /// statement's context names the request account, so the seat's signature is over a request
    /// with this policy.
    pub const CHECK: usize = 545; // u8
    /// [`CHECK`] bit: the response's records are checked in the computation, and a committed record
    /// that fails the commit rule on-chain is [`FAULTED`].
    pub const CHECK_TAGS: u8 = 1;
    /// [`CHECK`] bit, only with [`CHECK_TAGS`]: the committed records must end in the server's
    /// authenticated `close_notify` (a stream that stops without one is [`FAULTED`]), so a path
    /// that cuts the stream after a whole record gets no outcome but expiry.
    pub const CHECK_CLOSE: u8 = 2;
    pub const RESULT_VALUE: usize = 546; // 128
    /// In [`MODE_POOL`], the only key that may commit, or zero for any; zero in [`MODE_SELF`]
    /// (where it is the requester).
    pub const PROVER: usize = 674; // 32
    /// The serving seat's release lock ([`crate::release::lock`] of its release token), as its
    /// endorsement signed it, set at `Commit`; `Release` takes the token that opens it.
    pub const RELEASE_LOCK: usize = 706; // 32
    /// The builders' wallet whose associated DREGG account `CreateRequest` checked and escrowed
    /// the builders' shares for (the build's wallet then); `Settle` pays those shares to that
    /// wallet's associated account and nowhere else, so a later build with another wallet never
    /// redirects them (review F3).
    pub const BUILDER_WALLET: usize = 738; // 32
    /// The seats the requester accepts, [`N_SEATS`] addresses then zeros, fixed at creation: any
    /// one of them serves the request, and `Commit` records which ([`SEAT`]). One seat is the
    /// usual request. With several, a seat that refuses or stalls costs one session attempt
    /// (another serves), and an answer is as good as the weakest of them: any listed seat can
    /// forge one with a prover ([`crate::policy::TRUST`]). A consumer that trusts fewer reads
    /// [`SEAT`].
    pub const SEATS: usize = 770; // MAX_SEATS * 32
    /// Most seats a request lists.
    pub const MAX_SEATS: usize = 4;
    pub const URL: usize = 898; // up to MAX_URL
    pub const MAX_URL: usize = 180;
    /// The engines whose sessions may commit the request, part of its policy, fixed at creation:
    /// [`ENGINES_ANY`] or [`ENGINES_AUTHENTICATED_ONLY`] ([`crate::policy::Engines`]); a pool
    /// request is always the latter ([`crate::policy::Rule::PoolAnyEngine`]). A seat refuses a
    /// session under another at its hello; `Commit` refuses its statement. Which engine the
    /// committed session ran is [`ENGINE`].
    pub const ENGINES: usize = 1078; // u8
    /// [`ENGINES`]: a session of either engine (a self-proving request only).
    pub const ENGINES_ANY: u8 = 0;
    /// [`ENGINES`]: only the authenticated engine, under which a release missing after the
    /// commitment is the seat's alone.
    pub const ENGINES_AUTHENTICATED_ONLY: u8 = 1;
    /// Bit `i` set: [`SEATS`]`[i]` is struck from the request. `Reopen` sets the serving seat's bit
    /// when its silence ended an attempt under the authenticated engine; `Commit` refuses a struck
    /// seat, and a request whose seats are all struck expires at the next `Settle`.
    pub const STRUCK: usize = 1079; // u8
    /// The serving seat's commit-by slot, as its endorsement signed it, set at `Commit` (which
    /// lands strictly before it): [`release_end`] runs from it.
    pub const COMMIT_BY: usize = 1080; // u64
    /// Which attempt the request is open for or committed in: 0 at creation, one more at each
    /// `Reopen`. An endorsement names it ([`crate::release::Endorsement::attempt`]), so a session
    /// of one attempt never commits a later one.
    pub const ATTEMPT: usize = 1088; // u32
                                     // Bytes 1092 to 1095 are zero.
    /// The head is a multiple of 8 bytes, so the tail's opening state (`Extractor`) is 8-byte
    /// aligned in account data.
    pub const HEAD_LEN: usize = 1096;

    /// The seats a request account lists ([`SEATS`]); `None` unless `data` is a request account's
    /// with 1 to [`MAX_SEATS`] of them.
    #[must_use]
    pub fn seats(data: &[u8]) -> Option<&[[u8; 32]]> {
        let n = usize::from(*data.get(N_SEATS)?);
        if !is_request(data) || !(1..=MAX_SEATS).contains(&n) {
            return None;
        }
        Some(data[SEATS..SEATS + 32 * n].as_chunks::<32>().0)
    }

    /// Whether the request account `data` lists `seat`.
    #[must_use]
    pub fn lists(data: &[u8], seat: &[u8; 32]) -> bool {
        seats(data).is_some_and(|s| s.contains(seat))
    }

    /// Whether the listed seat `seat` is struck from the request account `data` ([`STRUCK`]);
    /// false for a seat it does not list.
    #[must_use]
    pub fn struck(data: &[u8], seat: &[u8; 32]) -> bool {
        seats(data).and_then(|s| s.iter().position(|x| x == seat)).is_some_and(|i| data[STRUCK] & (1 << i) != 0)
    }

    /// Whether every seat the request account `data` lists is struck ([`STRUCK`]): nothing can
    /// commit it any more.
    #[must_use]
    pub fn all_struck(data: &[u8]) -> bool {
        seats(data).is_some_and(|s| s.iter().enumerate().all(|(i, _)| data[STRUCK] & (1 << i) != 0))
    }

    /// Whether `submitter` may commit the request account `data`: the requester in
    /// [`MODE_SELF`]; in [`MODE_POOL`] the prover it names, or anyone if it names none. The rule
    /// `Commit` applies and a seat applies before it serves a session.
    #[must_use]
    pub fn may_commit(data: &[u8], submitter: &[u8; 32]) -> bool {
        if !is_request(data) {
            return false;
        }
        let named = &data[PROVER..PROVER + 32];
        match data[MODE] {
            MODE_SELF => data[REQUESTER..REQUESTER + 32] == *submitter,
            MODE_POOL => named == [0; 32] || named == submitter,
            _ => false,
        }
    }

    /// Whether `data` is a request account's: its magic, and at least its head.
    #[must_use]
    pub fn is_request(data: &[u8]) -> bool {
        data.len() >= HEAD_LEN && data[..8] == MAGIC
    }

    /// [`PROVER_PAY`]; `None` unless `data` is a request account's.
    #[must_use]
    pub fn prover_pay(data: &[u8]) -> Option<u8> {
        is_request(data).then(|| data[PROVER_PAY])
    }

    /// [`CHECK`]; `None` unless `data` is a request account's.
    #[must_use]
    pub fn check(data: &[u8]) -> Option<u8> {
        is_request(data).then(|| data[CHECK])
    }

    /// The bond a pool prover posts with its `Commit` of a request under [`CHECK_TAGS`]: what a
    /// [`FAULTED`] outcome costs the requester, the seat fee and its builders' share (both paid out
    /// for the seat's honest release). 0 for a request that takes none ([`MODE_SELF`], or no
    /// check); `None` unless `data` is a request account's. It sits in the request's escrow from
    /// the commitment, and `Settle` returns it on every outcome but [`FAULTED`], where it goes to
    /// the requester.
    #[must_use]
    pub fn bond(data: &[u8]) -> Option<u64> {
        if *data.get(MODE)? != MODE_POOL || check(data)? & CHECK_TAGS == 0 {
            return Some(0);
        }
        let seat_fee = u64::from_le_bytes(data.get(SEAT_FEE..SEAT_FEE + 8)?.try_into().ok()?);
        // `CreateRequest` refused fees whose escrow overflows, which bounds this sum.
        Some(seat_fee.saturating_add(u64::from_le_bytes(data.get(BUILDER_ON_SEAT..BUILDER_ON_SEAT + 8)?.try_into().ok()?)))
    }

    /// Whether the escrow holds a prover's bond now: a request that takes one ([`bond`] of a pool
    /// request under [`CHECK_TAGS`]), committed (it has a submitter), not yet settled.
    #[must_use]
    pub fn bond_posted(data: &[u8]) -> Option<bool> {
        let takes = *data.get(MODE)? == MODE_POOL && check(data)? & CHECK_TAGS != 0;
        Some(takes && data.get(SUBMITTER..SUBMITTER + 32)? != [0; 32] && *data.get(SETTLED)? == 0)
    }

    /// [`PROVER_PAY`]: the prover is paid for any authentic answer, [`UNANSWERED`] included (a
    /// whole HTTP response that does not match: a 404, a 403, a 429, a 5xx, a dated absence). For
    /// a requester whose negative is meaningful, or who accepts paying for the server's errors.
    pub const PAY_ON_ANSWER: u8 = 0;
    /// [`PROVER_PAY`]: the prover is paid only when every query matched ([`FULFILLED`]); on
    /// [`UNANSWERED`] the prover fee returns to the requester. The prover then carries the risk of
    /// the server's errors and prices it (it can refuse brittle endpoints); the seat is paid for its
    /// release either way.
    pub const PAY_ON_MATCH: u8 = 1;

    /// The builders' fee, in basis points of each fee actually paid to a worker (the prover fee
    /// when the prover is paid, the seat fee when the seat's owner is paid): 5%. A constant of the
    /// program, not a setting; a request stores the amounts it was funded with
    /// ([`BUILDER_ON_PROVER`], [`BUILDER_ON_SEAT`]).
    pub const BUILDER_BPS: u64 = 500;
    /// The wallet whose associated Token-2022 account for the pinned mint receives the builders'
    /// fee in the mainnet build. A build sets another with `SOL_PQTLSN_BUILDER` (devnet and local
    /// builds set the deployer's; a fork sets its own).
    pub const BUILDER_OWNER_MAINNET: &str = "J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G";

    /// The builders' share of a fee of `fee` base units: [`BUILDER_BPS`] of it, floored (a fee
    /// below 20 base units has none). Never overflows: the share is at most `fee / 20`.
    #[must_use]
    pub const fn builder_share(fee: u64) -> u64 {
        (fee as u128 * BUILDER_BPS as u128 / 10_000) as u64
    }

    /// What `CreateRequest` escrows for these fees: both fees and both builders' shares; `None`
    /// on overflow (the program refuses the request).
    #[must_use]
    pub const fn escrow_total(prover_fee: u64, seat_fee: u64) -> Option<u64> {
        let fees = match prover_fee.checked_add(seat_fee) {
            Some(f) => f,
            None => return None,
        };
        match fees.checked_add(builder_share(prover_fee)) {
            Some(f) => f.checked_add(builder_share(seat_fee)),
            None => None,
        }
    }

    /// [`REQUEST_SHAPE`]: one request record made inside the computation (statement `split` 0).
    pub const SHAPE_JOINT: u8 = 0;
    // 1 retired (the proved tail).
    /// A prover-held tail: after the `KeyUpdate`, a private body the prover seals alone, attested
    /// only by its length (`split` 5 or 6: [`pqtlsn_wire::table::Split::ProverTail`] and its ask).
    pub const SHAPE_PROVER_TAIL: u8 = 2;

    /// The head of a buffer (a response buffer or a template buffer): zero while its maker writes
    /// it, the request it belongs to once `Commit` (or for a template buffer, `CreateRequest`) took
    /// it. It never changes afterwards, and `Write` refuses a buffer whose head is set.
    pub const BUFFER_HEAD: usize = 32;
    /// Where the buffer's records begin: after the head and the seat's endorsement.
    pub const BUFFER_RECORDS: usize = BUFFER_HEAD + crate::release::ENDORSEMENT_LEN;

    /// The seed of a request's response buffer under its submitter: the request address's first
    /// 16 bytes as lowercase hex (32 ASCII bytes, the most a seed may have).
    #[must_use]
    pub fn buffer_seed(request: &[u8; 32]) -> [u8; 32] {
        let mut s = [0u8; 32];
        hex_into(&mut s, request);
        s
    }

    /// The seed of a pool request's template buffer under its requester: `t`, then the request
    /// address's first 31 hex digits (lowercase). No buffer seed starts with `t`, so a template
    /// buffer is never a response buffer.
    #[must_use]
    pub fn template_seed(request: &[u8; 32]) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = b't';
        hex_into(&mut s[1..], request);
        s
    }

    /// Lowercase hex of `bytes`' leading nibbles into every byte of `out`.
    fn hex_into(out: &mut [u8], bytes: &[u8; 32]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, o) in out.iter_mut().enumerate() {
            let b = bytes[i / 2];
            *o = HEX[usize::from(if i % 2 == 0 { b >> 4 } else { b & 15 })];
        }
    }

    /// A pool request's template from its template buffer: the account at
    /// `create_with_seed(requester, template_seed(request), program)`, the requester's upload of
    /// `head (32) || template`, whose head `CreateRequest` set to the request and whose bytes it
    /// checked against [`TEMPLATE`]. `buffer` is that account's data, `request` the request's
    /// address and `data` its account's. `None` unless the head names `request`, the length is
    /// [`TEMPLATE_LEN`] and [`pqtlsn_wire::digest::template_digest`] of the bytes is [`TEMPLATE`].
    #[must_use]
    pub fn request_template<'b, H: pqtlsn_wire::Keccak>(h: &H, request: &[u8; 32], data: &[u8], buffer: &'b [u8]) -> Option<&'b [u8]> {
        if !is_request(data) {
            return None;
        }
        let n = usize::from(u16::from_le_bytes(data.get(TEMPLATE_LEN..TEMPLATE_LEN + 2)?.try_into().ok()?));
        if !(1..=MAX_TEMPLATE).contains(&n) || buffer.len() != BUFFER_HEAD + n || buffer[..BUFFER_HEAD] != *request {
            return None;
        }
        let t = &buffer[BUFFER_HEAD..];
        (pqtlsn_wire::digest::template_digest(h, t) == data[TEMPLATE..TEMPLATE + 32]).then_some(t)
    }
    /// The queries the request was created with (`pqtlsn_sol_extract::Query` bytes, [`QUERY_SIZE`]
    /// each, [`QUERY_STRIDE`] apart), right after the head: a consumer compares them with the
    /// queries it asked, so an answer to another question is not taken for its own.
    pub const QUERY: usize = HEAD_LEN;
    pub const QUERY_SIZE: usize = 196;
    pub const QUERY_STRIDE: usize = 196;
    pub const MAX_QUERIES: usize = 8;
    pub const RESULT_ROW_LEN: usize = 136;
}

/// What `Settle` pays out of a request's escrow, by recipient (`sol/program/src/process.rs`
/// `settle` pays exactly this). The builders' shares go to the builders only if their account takes
/// a plain transfer at settlement; otherwise `Settle` adds them to the requester's part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payout {
    /// To the submitter's DREGG account: the prover fee if the prover is paid, and its bond back
    /// on every outcome but [`request::FAULTED`].
    pub prover: u64,
    /// To the serving seat's owner: the seat fee, whenever its release landed (but NO_ANSWER
    /// without the response check).
    pub seat: u64,
    /// To the builders: the share of each fee paid to its worker.
    pub builders: u64,
    /// To the requester: everything else the escrow was funded with, a FAULTED request's bond
    /// included.
    pub requester: u64,
}

impl Payout {
    /// Everything the escrow pays out: what it was funded with.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.prover.saturating_add(self.seat).saturating_add(self.builders).saturating_add(self.requester)
    }
}

/// [`Payout`] of the request account `data`, not yet settled, when it settles in `state`: its state
/// then, [`request::EXPIRED`] for one that expires at that `Settle` (an [`request::OPEN`] one past
/// its deadline, a [`request::COMMITTED`] one past its release end and its deadline). `None` unless `data` is an
/// unsettled request account, or for amounts that overflow (`CreateRequest` refuses those).
///
/// | outcome | prover fee | seat fee | prover's bond |
/// |---|---|---|---|
/// | [`request::FULFILLED`] | prover | seat | prover |
/// | [`request::UNANSWERED`] under [`request::PAY_ON_ANSWER`] | prover | seat | prover |
/// | [`request::UNANSWERED`] under [`request::PAY_ON_MATCH`] | requester | seat | prover |
/// | [`request::NO_ANSWER`] under [`request::CHECK_TAGS`] | requester | seat | prover |
/// | [`request::NO_ANSWER`] without it | requester | requester | prover |
/// | [`request::FAULTED`] | requester | seat | requester |
/// | [`request::RELEASED`], settled unopened | requester | seat | prover |
/// | [`request::EXPIRED`] | requester | requester | prover |
///
/// Each fee's builders' share goes with the fee: to the builders when the fee goes to its worker,
/// to the requester otherwise. The bond is [`request::bond`] of a request a pool prover committed
/// under the check ([`request::bond_posted`]), zero otherwise.
#[must_use]
pub fn payout(data: &[u8], state: u8) -> Option<Payout> {
    use request::*;
    if *data.get(SETTLED)? != 0 {
        return None;
    }
    let f = fees(data)?;
    let bond = if bond_posted(data)? { bond(data)? } else { 0 };
    let prover_paid = state == FULFILLED || (state == UNANSWERED && prover_pay(data)? == PAY_ON_ANSWER);
    // Every outcome but expiry was reached by the seat's release; NO_ANSWER without the check is
    // the one the chain cannot attribute, so it pays nobody.
    let seat_paid = state != EXPIRED && state != OPEN && state != COMMITTED && (state != NO_ANSWER || check(data)? & CHECK_TAGS != 0);
    let bond_back = if state == FAULTED { 0 } else { bond };
    let prover = (if prover_paid { f.prover } else { 0 }).checked_add(bond_back)?;
    let seat = if seat_paid { f.seat } else { 0 };
    let builders = (if prover_paid { f.builder_on_prover } else { 0 }).checked_add(if seat_paid { f.builder_on_seat } else { 0 })?;
    let funded = f.prover.checked_add(f.seat)?.checked_add(f.builder_on_prover)?.checked_add(f.builder_on_seat)?.checked_add(bond)?;
    // Each part is at most its own terms of `funded`.
    let requester = funded.checked_sub(prover)?.checked_sub(seat)?.checked_sub(builders)?;
    Some(Payout { prover, seat, builders, requester })
}

/// A request's fees as funded at `CreateRequest`: what a requester, an explorer or a consumer shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fees {
    pub prover: u64,
    pub seat: u64,
    /// The builders' share of [`Fees::prover`], paid only with it.
    pub builder_on_prover: u64,
    /// The builders' share of [`Fees::seat`], paid only with it.
    pub builder_on_seat: u64,
}

impl Fees {
    /// Everything the escrow was funded with.
    #[must_use]
    pub const fn total(&self) -> u64 {
        // The program refused a request whose sum overflows.
        self.prover.saturating_add(self.seat).saturating_add(self.builder_on_prover).saturating_add(self.builder_on_seat)
    }
    /// The builders' most: what they are paid if both workers are.
    #[must_use]
    pub const fn builder(&self) -> u64 {
        self.builder_on_prover.saturating_add(self.builder_on_seat)
    }
}

/// The fees of a request account in any state; `None` for anything else.
#[must_use]
pub fn fees(data: &[u8]) -> Option<Fees> {
    use request::*;
    if !is_request(data) {
        return None;
    }
    Some(Fees {
        prover: u64_at(data, PROVER_FEE)?,
        seat: u64_at(data, SEAT_FEE)?,
        builder_on_prover: u64_at(data, BUILDER_ON_PROVER)?,
        builder_on_seat: u64_at(data, BUILDER_ON_SEAT)?,
    })
}

/// What a consumer program reads from a request account it was handed, after checking the owner is
/// the sol-pqtlsn program and the address is the PDA of `(requester, nonce)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    /// [`request::MODE_SELF`] (the requester proved it) or [`request::MODE_POOL`].
    pub mode: u8,
    pub server_id: [u8; 32],
    pub template: [u8; 32],
    /// The seat that served and released ([`request::SEAT`]: of the seats the request listed, the
    /// one whose endorsement its commitment carried) and the engine byte the session ran under: a
    /// consumer checks them against what it trusts (a request's creator chooses both).
    pub seat: [u8; 32],
    pub engine: u8,
    /// Who created (and paid for) the request.
    pub requester: [u8; 32],
    /// The request's policy: how it was sent ([`request::REQUEST_SHAPE`]).
    pub shape: u8,
    /// [`request::PROVER_PAY`]: whether the requester would have paid the prover for an
    /// unmatched answer ([`request::PAY_ON_ANSWER`]) or only for this, a matched one
    /// ([`request::PAY_ON_MATCH`]).
    pub prover_pay: u8,
    /// [`request::CHECK`]: whether the response was checked in the computation before it was
    /// committed (and with [`request::CHECK_CLOSE`], ended in the server's `close_notify`).
    pub check: u8,
    /// The account from its head's end ([`request::QUERY`]) on: query 0's bytes first, then the others'
    /// ([`request::QUERY_STRIDE`] apart).
    pub query: &'a [u8],
    /// How many queries the request asked; every one matched. [`result`] reads each.
    pub n_queries: u8,
    pub date_unix: u64,
    pub kind: u8,
    pub value: &'a [u8],
    pub slot: u64,
}

/// The answer of a [`request::FULFILLED`] request (settled or not); `None` for any other state or
/// a malformed account.
///
/// # Seam contract: program to consumer
///
/// *The program guarantees* of a FULFILLED request: the value is what the request's query
/// extracts from the response its submitter sealed and its seat's release opened; and the policy fields are the ones fixed at `CreateRequest`, a policy the table of
/// combinations takes ([`crate::policy::request`]), committed by a session that serves it
/// ([`crate::policy::serve`]).
///
/// *It decides nothing for the consumer*, which checks for itself: that the account is the
/// program's; the seat and the engine it trusts; the server and template it expects; the policy
/// it accepts (the shape, the check); how old an answer may be
/// (`slot`, `date_unix`). What each policy means for whoever relies on the answer is
/// [`crate::policy::TRUST`].
///
/// *A breach is caught by* `sol/client/tests/matrix.rs` `run`, which reads the answer of every
/// supported policy through this function after a real session: the value and its kind, the policy read back
/// ([`crate::policy::Request::read`]) equal to the one asked, the seat, the requester, and the
/// engine byte of the session that ran.
#[must_use]
pub fn answer(data: &[u8]) -> Option<Answer<'_>> {
    use request::*;
    if !is_request(data) || *data.get(STATE)? != FULFILLED {
        return None;
    }
    let len = usize::from(*data.get(RESULT_LEN)?);
    Some(Answer {
        mode: *data.get(MODE)?,
        server_id: arr(data, SERVER_ID)?,
        template: arr(data, TEMPLATE)?,
        seat: arr(data, SEAT)?,
        engine: *data.get(ENGINE)?,
        requester: arr(data, REQUESTER)?,
        shape: *data.get(REQUEST_SHAPE)?,
        prover_pay: prover_pay(data)?,
        check: check(data)?,
        query: data.get(QUERY..)?,
        n_queries: *data.get(N_QUERIES)?,
        date_unix: u64_at(data, RESULT_DATE)?,
        kind: *data.get(RESULT_KIND)?,
        value: data.get(RESULT_VALUE..RESULT_VALUE + len.min(128))?,
        slot: u64_at(data, RESULT_SLOT)?,
    })
}

/// One query's result in a [`request::FULFILLED`] request: its code (0), the value's kind and
/// bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryResult<'a> {
    pub code: u32,
    pub kind: u8,
    pub value: &'a [u8],
}

/// Query `k`'s result in a [`request::FULFILLED`] request; `None` in any other state (the rows of
/// an [`request::UNANSWERED`] request are not answers: a negative is read with [`negative`]), for
/// `k` past its queries, or a malformed account.
#[must_use]
pub fn result(data: &[u8], k: usize) -> Option<QueryResult<'_>> {
    use request::*;
    if !is_request(data) || *data.get(STATE)? != FULFILLED || k >= usize::from(*data.get(N_QUERIES)?) {
        return None;
    }
    let (code, kind, len, value) = if k == 0 {
        (0, *data.get(RESULT_KIND)?, *data.get(RESULT_LEN)?, RESULT_VALUE)
    } else {
        let at = usize::try_from(u32_at(data, RESULTS)?).ok()?.checked_add((k - 1) * RESULT_ROW_LEN)?;
        (u32_at(data, at)?, *data.get(at + 4)?, *data.get(at + 5)?, at + 8)
    };
    let len = usize::from(len).min(128);
    Some(QueryResult { code, kind, value: data.get(value..value + len)? })
}

/// Why the server's response is evidence that a value is not there: the extractor's code for
/// query [`Negative::query`] (`pqtlsn_sol_extract::Error`), after a status 200 (any other status
/// fails earlier, with another code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum NegativeKind {
    /// The path's target is an object or an array (`TargetNotScalar`).
    NotScalar = 45,
    /// The target's JSON type, `null` included, is not the query's (`TargetTypeMismatch`).
    OtherType = 46,
    /// The path selects nothing (`TargetNotFound`).
    Absent = 48,
}

/// A usable negative: an [`request::UNANSWERED`] request whose server answered status 200 on the
/// date it says, with the query's path absent, or its value `null` or of another type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Negative {
    pub query: u8,
    pub kind: NegativeKind,
    /// The response's `Date` (unix seconds): as of then, the server had no such value.
    pub date_unix: u64,
    pub slot: u64,
}

/// The negative an [`request::UNANSWERED`] request is evidence of, if any. Only
/// [`NegativeKind`]'s codes with a server `Date` are: every other code (a status other than 200,
/// such as 403, 429 or 5xx, a challenge page with another content type, a framing or JSON fault)
/// says something about the response, not about the value, and a prover at a bad vantage point can
/// produce it. `None` for any other state or code, or a malformed account.
#[must_use]
pub fn negative(data: &[u8]) -> Option<Negative> {
    use request::*;
    if !is_request(data) || *data.get(STATE)? != UNANSWERED {
        return None;
    }
    let kind = match u32_at(data, RESULT_CODE)? {
        45 => NegativeKind::NotScalar,
        46 => NegativeKind::OtherType,
        48 => NegativeKind::Absent,
        _ => return None,
    };
    let date_unix = u64_at(data, RESULT_DATE)?;
    (date_unix != 0).then_some(Negative { query: *data.get(RESULT_QUERY)?, kind, date_unix, slot: u64_at(data, RESULT_SLOT)? })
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
        // A template seed is `t` and the first 31 of those digits: never a buffer seed.
        let t = super::request::template_seed(&req);
        assert_eq!((t[0], &t[1..]), (b't', &want[..31]));
    }

    /// A template buffer gives its template only with its head naming the request, its length the
    /// request's, and its bytes hashing to the request's template digest.
    #[test]
    fn a_template_buffer_opens_only_to_its_request_and_digest() {
        use super::request::*;
        use crate::test_hash::H;
        let (addr, tpl) = ([5u8; 32], b"\0\0\0\x12GET / HTTP/1.1\r\n\r\n\0\0\0\0");
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        d[TEMPLATE_LEN..TEMPLATE_LEN + 2].copy_from_slice(&(tpl.len() as u16).to_le_bytes());
        d[TEMPLATE..TEMPLATE + 32].copy_from_slice(&pqtlsn_wire::digest::template_digest(&H, tpl));
        let mut b = [addr.as_slice(), tpl].concat();
        assert_eq!(request_template(&H, &addr, &d, &b), Some(&tpl[..]));
        assert_eq!(request_template(&H, &[6; 32], &d, &b), None, "another request's buffer");
        assert_eq!(request_template(&H, &addr, &d, &b[..b.len() - 1]), None, "short");
        b.push(0);
        assert_eq!(request_template(&H, &addr, &d, &b), None, "long");
        b.pop();
        b[BUFFER_HEAD] ^= 1;
        assert_eq!(request_template(&H, &addr, &d, &b), None, "other bytes");
        b[BUFFER_HEAD] ^= 1;
        b[..32].fill(0);
        assert_eq!(request_template(&H, &addr, &d, &b), None, "a head not yet set");
        d[TEMPLATE_LEN..TEMPLATE_LEN + 2].fill(0);
        assert_eq!(request_template(&H, &addr, &d, &[0u8; 32]), None, "a self request stores none");
        const { assert!(MAX_TEMPLATE == (1 << 14) - 1 + 8 && MAX_TEMPLATE <= u16::MAX as usize) };
    }

    /// Struck seats by position, and a request whose seats are all struck.
    #[test]
    fn struck_seats_read_by_their_position_in_the_list() {
        use super::request::*;
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        d[N_SEATS] = 2;
        d[SEATS..SEATS + 32].copy_from_slice(&[7; 32]);
        d[SEATS + 32..SEATS + 64].copy_from_slice(&[8; 32]);
        assert!(!struck(&d, &[7; 32]) && !all_struck(&d));
        d[STRUCK] = 0b10;
        assert!(!struck(&d, &[7; 32]) && struck(&d, &[8; 32]) && !struck(&d, &[9; 32]) && !all_struck(&d));
        d[STRUCK] = 0b11;
        assert!(all_struck(&d));
        d[N_SEATS] = 3;
        d[SEATS + 64..SEATS + 96].copy_from_slice(&[9; 32]);
        assert!(!all_struck(&d), "a third seat, not struck");
        const {
            assert!(
                URL + MAX_URL == ENGINES && ENGINES + 1 == STRUCK && STRUCK + 1 == COMMIT_BY && COMMIT_BY + 8 == ATTEMPT && ATTEMPT + 4 <= HEAD_LEN
            )
        };
    }

    /// An account in `state` whose first failing query is 1 with `code` and the server's `date`.
    fn concluded(state: u8, code: u32, date: u64) -> [u8; super::request::HEAD_LEN] {
        use super::request::*;
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        d[STATE] = state;
        d[N_QUERIES] = 2;
        d[RESULT_QUERY] = 1;
        d[RESULT_CODE..RESULT_CODE + 4].copy_from_slice(&code.to_le_bytes());
        d[RESULT_DATE..RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[RESULT_SLOT..RESULT_SLOT + 8].copy_from_slice(&7u64.to_le_bytes());
        d
    }

    /// Only an UNANSWERED request with codes 45, 46 or 48 and a server date is a negative; its
    /// rows are never read as answers.
    #[test]
    fn only_a_dated_absent_null_or_other_typed_value_is_a_negative() {
        use super::request::*;
        use super::{negative, result, Negative, NegativeKind};
        for (code, kind) in [(45, NegativeKind::NotScalar), (46, NegativeKind::OtherType), (48, NegativeKind::Absent)] {
            let d = concluded(UNANSWERED, code, 1_700_000_000);
            assert_eq!(negative(&d), Some(Negative { query: 1, kind, date_unix: 1_700_000_000, slot: 7 }));
            assert_eq!(result(&d, 0), None, "an UNANSWERED request has no results");
            assert_eq!(negative(&concluded(UNANSWERED, code, 0)), None, "no server date");
            assert_eq!(negative(&concluded(FULFILLED, code, 1_700_000_000)), None);
            assert_eq!(negative(&concluded(NO_ANSWER, code, 1_700_000_000)), None);
        }
        // A status other than 200 (5), a challenge page's content type (22), a JSON fault (34).
        for code in [5, 22, 34, 47, 49] {
            assert_eq!(negative(&concluded(UNANSWERED, code, 1_700_000_000)), None, "code {code}");
        }
        assert!(result(&concluded(FULFILLED, 0, 1), 0).is_some());
    }

    /// Floored per fee, never more than 5%, never overflowing, and the total is the sum exactly.
    #[test]
    fn the_builders_share_is_five_percent_floored_and_the_total_never_overflows() {
        use super::request::*;
        assert_eq!(BUILDER_BPS, 500);
        for (fee, share) in [(0, 0), (1, 0), (19, 0), (20, 1), (39, 1), (40, 2), (1_000_000, 50_000), (100_000, 5_000), (u64::MAX, u64::MAX / 20)] {
            assert_eq!(builder_share(fee), share, "fee {fee}");
        }
        assert_eq!(escrow_total(1_000_000, 100_000), Some(1_155_000));
        assert_eq!(escrow_total(u64::MAX, 0), None);
        assert_eq!(escrow_total(u64::MAX / 2, u64::MAX / 2), None);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..10_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let (p, s) = (x >> (x % 64), x.rotate_left(17) >> (x % 61));
            let share = builder_share(p);
            assert!(u128::from(share) * 10_000 <= u128::from(p) * 500 && u128::from(p) * 500 < (u128::from(share) + 1) * 10_000);
            let want = u128::from(p) + u128::from(s) + u128::from(builder_share(p)) + u128::from(builder_share(s));
            assert_eq!(escrow_total(p, s).map(u128::from), (want <= u128::from(u64::MAX)).then_some(want));
        }
    }

    /// The requester's choice of when the prover is paid is part of the answer a consumer reads.
    #[test]
    fn the_answer_carries_when_the_prover_was_to_be_paid() {
        use super::request::*;
        for pay in [PAY_ON_ANSWER, PAY_ON_MATCH] {
            let mut d = concluded(FULFILLED, 0, 1);
            d[PROVER_PAY] = pay;
            assert_eq!(super::answer(&d).unwrap().prover_pay, pay);
        }
        const { assert!(URL + MAX_URL <= HEAD_LEN && HEAD_LEN.is_multiple_of(8)) };
    }

    /// The check policy and the bond: a bond only for a pool request under the check, the seat fee
    /// and its builders' share, posted from the commitment until settlement.
    #[test]
    fn the_check_and_the_bond_read_from_the_head() {
        use super::request::*;
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        d[MODE] = MODE_POOL;
        d[SEAT_FEE..SEAT_FEE + 8].copy_from_slice(&1_000u64.to_le_bytes());
        d[BUILDER_ON_SEAT..BUILDER_ON_SEAT + 8].copy_from_slice(&50u64.to_le_bytes());
        assert_eq!((check(&d), bond(&d), bond_posted(&d)), (Some(0), Some(0), Some(false)), "no check, no bond");
        d[CHECK] = CHECK_TAGS | CHECK_CLOSE;
        assert_eq!((check(&d), bond(&d), bond_posted(&d)), (Some(3), Some(1_050), Some(false)), "open: not yet posted");
        d[SUBMITTER] = 1;
        assert_eq!(bond_posted(&d), Some(true), "committed");
        d[SETTLED] = 1;
        assert_eq!(bond_posted(&d), Some(false), "settled: paid out");
        d[MODE] = MODE_SELF;
        assert_eq!((bond(&d), bond_posted(&d)), (Some(0), Some(false)), "a self-proving requester posts nothing");
        // Which check bytes exist is the table's (`crate::policy::request`).
        use crate::policy::{request, Request};
        for (c, verdict) in [(0, Some(Ok(()))), (1, Some(Ok(()))), (3, Some(Ok(()))), (2, None), (4, None)] {
            assert_eq!(Request::of(MODE_SELF, SHAPE_JOINT, c, PAY_ON_ANSWER, ENGINES_ANY).map(|r| request(&r)), verdict, "check {c}");
        }
        // A new state, after every state a reader knew.
        const { assert!(FAULTED > EXPIRED) };
    }

    /// The commit rule over a stream, record by record, under the request's check byte: what the
    /// prover commits and what `Open` faults.
    #[test]
    fn the_commit_rule_closes_at_close_notify_and_refuses_the_rest() {
        use super::request::*;
        use pqtlsn_wire::check as faulted;
        assert_eq!((CHECK_TAGS, CHECK_CLOSE), (faulted::TAGS, faulted::CLOSE));
        // (tag_ok, last, close_notify)
        let run = |recs: &[(bool, u8, bool)], check: u8| {
            let rule = recs.iter().enumerate().fold(0, |r, (i, &(ok, last, c))| faulted::step(r, i as u32, ok, last, c));
            faulted::verdict(rule, recs.len() as u32, check)
        };
        let (hs, data, close, fatal) = ((true, 22, false), (true, 23, false), (true, 21, true), (true, 21, false));
        let both = CHECK_TAGS | CHECK_CLOSE;
        assert_eq!(run(&[hs, data, close], both), None);
        assert_eq!(run(&[hs, data], CHECK_TAGS), None);
        assert_eq!(run(&[hs, data], both), Some(1 << 8 | faulted::NO_CLOSE));
        assert_eq!(run(&[hs, (false, 23, false), close], CHECK_TAGS), Some(1 << 8 | faulted::BAD_TAG));
        assert_eq!(run(&[hs, (true, 0, false), close], CHECK_TAGS), Some(1 << 8 | faulted::PADDED));
        assert_eq!(run(&[hs, (true, 24, false), close], CHECK_TAGS), Some(1 << 8 | faulted::CONTENT_TYPE));
        assert_eq!(run(&[hs, data, fatal], CHECK_TAGS), Some(2 << 8 | faulted::ALERT));
        assert_eq!(run(&[hs, close, data], both), Some(2 << 8 | faulted::AFTER_CLOSE));
        // The first refusal stands, whatever follows; without the check nothing is judged.
        assert_eq!(run(&[(false, 23, false), (true, 0, false), close], both), Some(faulted::BAD_TAG));
        assert_eq!(run(&[(false, 23, false)], 0), None);
    }

    /// Who may commit, and which seats serve: the rules `Commit` and a seat's admission share.
    #[test]
    fn the_listed_seats_and_the_keys_that_may_commit() {
        use super::request::*;
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        assert_eq!(seats(&d), None, "a request lists at least one seat");
        d[N_SEATS] = 2;
        d[SEATS..SEATS + 32].copy_from_slice(&[7; 32]);
        d[SEATS + 32..SEATS + 64].copy_from_slice(&[8; 32]);
        assert_eq!(seats(&d), Some(&[[7u8; 32], [8; 32]][..]));
        assert!(lists(&d, &[8; 32]) && !lists(&d, &[9; 32]) && !lists(&d, &[0; 32]));
        d[N_SEATS] = MAX_SEATS as u8 + 1;
        assert_eq!(seats(&d), None);
        const { assert!(SEATS + 32 * MAX_SEATS == URL && RELEASE_LOCK + 32 == BUILDER_WALLET && PROVER + 32 == RELEASE_LOCK) };
        const { assert!(RESULT_VALUE + 128 == PROVER && BUFFER_LEN + 4 == RESULT_CODE && COMMIT_SLOT + 8 == PROVER_FEE) };

        d[N_SEATS] = 1;
        d[REQUESTER..REQUESTER + 32].copy_from_slice(&[1; 32]);
        d[MODE] = MODE_POOL;
        assert!(may_commit(&d, &[2; 32]) && may_commit(&d, &[1; 32]), "an unnamed pool request: anyone");
        d[PROVER..PROVER + 32].copy_from_slice(&[3; 32]);
        assert!(may_commit(&d, &[3; 32]) && !may_commit(&d, &[2; 32]) && !may_commit(&d, &[1; 32]), "the named prover only");
        d[PROVER..PROVER + 32].copy_from_slice(&[0; 32]);
        d[MODE] = MODE_SELF;
        assert!(may_commit(&d, &[1; 32]) && !may_commit(&d, &[2; 32]), "self: the requester only");
        d[MODE] = 2;
        assert!(!may_commit(&d, &[1; 32]));
    }

    #[test]
    fn a_seats_owner_reads_from_the_seat_and_from_its_tombstone() {
        use super::seat::*;
        let mut live = [0u8; LEN];
        live[..8].copy_from_slice(&MAGIC);
        live[OWNER..OWNER + 32].copy_from_slice(&[7; 32]);
        assert_eq!(owner(&live), Some([7; 32]));
        let mut closed = [0u8; CLOSED_LEN];
        closed[..8].copy_from_slice(&CLOSED_MAGIC);
        closed[CLOSED_OWNER..].copy_from_slice(&[9; 32]);
        assert_eq!(owner(&closed), Some([9; 32]));
        assert_eq!(owner(&closed[..8]), None, "an 8-byte tombstone names nobody");
        assert_eq!(owner(&live[..LEN - 1]), None);
        live[0] ^= 1;
        assert_eq!(owner(&live), None);
    }

    /// Settlement pays the escrow out whole, by the table of [`super::payout`]: the bond back on
    /// every outcome but FAULTED, the seat paid whenever its release landed but for NO_ANSWER
    /// unchecked, nobody but the requester on expiry.
    #[test]
    fn the_payout_pays_the_escrow_out_by_the_outcome() {
        use super::request::*;
        use super::{payout, Payout};
        let (pf, sf, bp, bs) = (1_000_000u64, 100_000u64, 50_000u64, 5_000u64);
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        for (at, v) in [(PROVER_FEE, pf), (SEAT_FEE, sf), (BUILDER_ON_PROVER, bp), (BUILDER_ON_SEAT, bs)] {
            d[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        d[MODE] = MODE_POOL;
        d[CHECK] = CHECK_TAGS;
        d[SUBMITTER] = 1;
        let bond = sf + bs;
        let all = pf + sf + bp + bs + bond;
        let p = |prover, seat, builders, requester| Some(Payout { prover, seat, builders, requester });
        assert_eq!(payout(&d, FULFILLED), p(pf + bond, sf, bp + bs, 0));
        assert_eq!(payout(&d, FAULTED), p(0, sf, bs, pf + bp + bond));
        assert_eq!(payout(&d, NO_ANSWER), p(bond, sf, bs, pf + bp));
        assert_eq!(payout(&d, RELEASED), p(bond, sf, bs, pf + bp));
        assert_eq!(payout(&d, EXPIRED), p(bond, 0, 0, pf + sf + bp + bs));
        d[PROVER_PAY] = PAY_ON_MATCH;
        assert_eq!(payout(&d, UNANSWERED), p(bond, sf, bs, pf + bp));
        d[PROVER_PAY] = PAY_ON_ANSWER;
        assert_eq!(payout(&d, UNANSWERED), p(pf + bond, sf, bp + bs, 0));
        for state in [FULFILLED, FAULTED, NO_ANSWER, RELEASED, EXPIRED, UNANSWERED] {
            assert_eq!(payout(&d, state).map(|x| x.total()), Some(all), "state {state}: every unit paid out");
        }
        // Unchecked: NO_ANSWER pays the seat nothing, and there is no bond.
        d[CHECK] = 0;
        assert_eq!(payout(&d, NO_ANSWER), p(0, 0, 0, pf + sf + bp + bs));
        // Never committed: no bond, and everything to the requester.
        d[CHECK] = CHECK_TAGS;
        d[SUBMITTER] = 0;
        assert_eq!(payout(&d, EXPIRED), p(0, 0, 0, pf + sf + bp + bs));
        d[SETTLED] = 1;
        assert_eq!(payout(&d, EXPIRED), None, "settled: paid out already");
    }

    #[test]
    fn the_fees_read_back_as_stored() {
        use super::request::*;
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        for (at, v) in [(PROVER_FEE, 7u64), (SEAT_FEE, 8), (BUILDER_ON_PROVER, 9), (BUILDER_ON_SEAT, 10)] {
            d[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        let f = super::fees(&d).unwrap();
        assert_eq!((f.prover, f.seat, f.builder_on_prover, f.builder_on_seat, f.total(), f.builder()), (7, 8, 9, 10, 34, 19));
        assert_eq!(super::fees(&d[..HEAD_LEN - 1]), None);
        // Not a request's magic.
        d[0] ^= 1;
        assert_eq!(super::fees(&d), None);
    }
}
