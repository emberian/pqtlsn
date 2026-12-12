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
    /// A request committed under the authenticated engine and not released by its release end
    /// logs `[UNRELEASED_TAG, request (32), seat (32)]`, the serving seat that did not release: at
    /// `Reopen`, which strikes the seat from the request ([`super::request::STRUCK`]), or at the
    /// `Settle` that expires it ([`super::request::EXPIRED_UNRELEASED_BY_SEAT`]).
    pub const UNRELEASED_TAG: &[u8] = b"pqtlsn/unreleased";

    /// A request's conclusion (the `Open` that reaches its outcome) and its settlement (`Settle`)
    /// each log `[REQUEST_TAG, body]`, the body as [`request`] lays it out ([`request_event`]): an
    /// explorer that starts after `CloseRequest` finds every request's outcome, serving seat,
    /// submitter and first value in the program's transaction logs alone.
    pub const REQUEST_TAG: &[u8] = b"pqtlsn/request";
    /// The body's `KIND`: the `Open` that concluded the request.
    pub const CONCLUDED: u8 = 1;
    /// The body's `KIND`: the `Settle` that paid it out (after a conclusion, or expiring it, or a
    /// released request settled unopened).
    pub const SETTLED: u8 = 2;

    /// The body of a [`REQUEST_TAG`] event: fixed fields, then the first value.
    pub mod request {
        /// [`super::CONCLUDED`] or [`super::SETTLED`].
        pub const KIND: usize = 0; // u8
        /// The request's state after the instruction (`account::request::STATE`).
        pub const STATE: usize = 1; // u8
        /// Its result code (`account::request::RESULT_CODE`: 0 for FULFILLED, the reason otherwise,
        /// an `EXPIRED_*` code for an expiry).
        pub const CODE: usize = 2; // u32
        /// Responses read whole (`account::request::RESPONSES`).
        pub const RESPONSES: usize = 6; // u8
        pub const REQUEST: usize = 7; // 32
        /// The serving seat (zero for a request nothing committed).
        pub const SEAT: usize = 39; // 32
        /// The key that committed it (zero likewise).
        pub const SUBMITTER: usize = 71; // 32
        /// The slot of the instruction.
        pub const SLOT: usize = 103; // u64
        /// What the commitment recorded (zero for a request nothing committed): the statement's
        /// digest, the records' `R` and the serving seat's link-key hash
        /// (`account::request::{STATEMENT_DIGEST, RESP_COMMIT, SEAT_LINK_KEY}`), so a receipt of a
        /// closed request is checked against the event as against its account.
        pub const STATEMENT_DIGEST: usize = 111; // 32
        pub const RESP_COMMIT: usize = 143; // 32
        pub const SEAT_LINK_KEY: usize = 175; // 32
        /// The response check the request demanded (`account::request::CHECK`): with the
        /// commitment, how a receipt of a closed request reads its disclosed response
        /// (`pqtlsn_mpc::notarize::open_response`), as `Open` read it.
        pub const CHECK: usize = 207; // u8
        /// 1 when the committed records cross the request's limit at their last record
        /// (`account::request::OVER`): with the check, whether the commit rule demanded a
        /// `close_notify` of them (`pqtlsn_wire::check::verdict`), as `Open` judged it.
        pub const OVER: usize = 208; // u8
        /// Response 0's query 0: its kind, its length (at most 128) and its bytes.
        pub const RESULT_KIND: usize = 209; // u8
        pub const RESULT_LEN: usize = 210; // u8
        pub const VALUE: usize = 211;
        /// The longest body.
        pub const MAX_LEN: usize = VALUE + 128;
    }

    /// The body of the [`REQUEST_TAG`] event of `kind` for request account `r` (its data, after the
    /// instruction wrote it) at `address`, at `slot`, and its length; `None` for data shorter than
    /// a request's head.
    #[must_use]
    pub fn request_event(r: &[u8], kind: u8, address: &[u8; 32], slot: u64) -> Option<([u8; request::MAX_LEN], usize)> {
        use super::request as rq;
        let head = r.get(..rq::HEAD_LEN)?;
        let len = usize::from(head[rq::RESULT_LEN]).min(128);
        let mut b = [0u8; request::MAX_LEN];
        b[request::KIND] = kind;
        b[request::STATE] = head[rq::STATE];
        b[request::CODE..request::CODE + 4].copy_from_slice(&head[rq::RESULT_CODE..rq::RESULT_CODE + 4]);
        b[request::RESPONSES] = head[rq::RESPONSES];
        b[request::REQUEST..request::REQUEST + 32].copy_from_slice(address);
        b[request::SEAT..request::SEAT + 32].copy_from_slice(&head[rq::SEAT..rq::SEAT + 32]);
        b[request::SUBMITTER..request::SUBMITTER + 32].copy_from_slice(&head[rq::SUBMITTER..rq::SUBMITTER + 32]);
        b[request::SLOT..request::SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        for (to, from) in
            [(request::STATEMENT_DIGEST, rq::STATEMENT_DIGEST), (request::RESP_COMMIT, rq::RESP_COMMIT), (request::SEAT_LINK_KEY, rq::SEAT_LINK_KEY)]
        {
            b[to..to + 32].copy_from_slice(&head[from..from + 32]);
        }
        b[request::CHECK] = head[rq::CHECK];
        b[request::OVER] = head[rq::OVER];
        b[request::RESULT_KIND] = head[rq::RESULT_KIND];
        b[request::RESULT_LEN] = len as u8;
        b[request::VALUE..request::VALUE + len].copy_from_slice(&head[rq::RESULT_VALUE..rq::RESULT_VALUE + len]);
        Some((b, request::VALUE + len))
    }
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
/// Its owner closes it whenever it chooses (`CloseSeat`: the account closes and its whole rent goes
/// back to the owner): a request naming the seat holds nothing up, so nobody can keep a seat from
/// retiring by creating requests that name it (review 2.3). The address is never a seat again: only
/// the same owner and contents give it, and those carry the seat's first key, whose record
/// ([`key`]) stays, so `CreateSeat` refuses them (`KEY_USED`). A request the seat served keeps its
/// owner ([`request::SEAT_OWNER`], set at `Commit`), so one the seat released before the close
/// still settles, its seat fee to that owner. A request naming a closed seat can never be released
/// and expires as any unreleased request does. A seat holds no stake: a
/// Jorts leaf is kept from a second signature by the seat's journal and by [`seat::LEAVES`], which
/// the program checks at every `Commit` and clears only for a key no seat held before ([`key`]).
pub mod seat {
    pub const MAGIC: [u8; 8] = *b"PQSLSEA3";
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
    pub const BUMP: usize = 160; // u8
    /// Keccak-256 of the seat's ML-DSA-87 link key ([`link_key_hash`]), set by `CreateSeat` and
    /// never changed, a rotation included. A prover reads it from the seat its request names and
    /// refuses a link whose far end presents any other key, before it signs the session id or
    /// sends anything of the session; a seat serves only a seat account that names its own. An
    /// attested seat's quote binds the same hash, and `RegisterAttestedSeat` refuses another.
    pub const LINK_KEY: usize = 161; // 32
    /// The Jorts key the seat was created with ([`PK_SEED`] and [`PK_ROOT`] until the first
    /// rotation), as the address's [`digest`] holds it: never changed.
    pub const FIRST_PK_SEED: usize = 193; // 20
    pub const FIRST_PK_ROOT: usize = 213; // 20
    /// The expiry slot the seat was created with ([`EXPIRY`] until a rotation or `ExpireSeat`),
    /// as the address's [`digest`] holds it: never changed.
    pub const FIRST_EXPIRY: usize = 233; // u64
    /// The height of the seat's Jorts keys (`crate::jorts`: `2^HEIGHT` leaves, 1 to
    /// `jorts::MAX_HEIGHT`), set by `CreateSeat` from what the address's [`digest`] holds and never
    /// changed: a rotation's key has it too, and the program verifies every signature of the seat
    /// at it. A seat process's key has `jorts::SEAT_HEIGHT` (16); a browser tab's a shorter one.
    pub const HEIGHT: usize = 241; // u8
    /// One bit per leaf of the current key ([`len`] sizes it by [`HEIGHT`]: 8,192 bytes at 16),
    /// leaf `i` at bit `i % 8` of byte `i / 8`: set when a `Commit` took the leaf's endorsement. (A
    /// leaf whose endorsement no prover committed is spent all the same, in the seat's journal.)
    /// In the seat account itself rather than an account beside it: `Commit` already writes the
    /// seat, so it takes no other account, and the bitmap's rent is the seat's, paid by its owner
    /// at `CreateSeat` and returned at `CloseSeat` (22,047,150 lamports for the whole account at height 16 and
    /// mainnet's 2,575 lamports a byte, against 1,282,350 at height 10). The whole
    /// account at height 16 ([`MAX_LEN`]) stays inside the 10,240 bytes one instruction may
    /// allocate.
    pub const LEAVES: usize = 242;

    /// Bytes of a seat whose keys have `height`: the fields, then the leaf bitmap.
    #[must_use]
    pub const fn len(height: usize) -> usize {
        LEAVES + crate::jorts::leaves(height).div_ceil(8)
    }

    /// The longest seat: keys of `jorts::MAX_HEIGHT`.
    pub const MAX_LEN: usize = len(crate::jorts::MAX_HEIGHT);

    /// The key height of a seat account's data ([`HEIGHT`]), if it is one: its magic, a height
    /// from 1 to `jorts::MAX_HEIGHT` and exactly [`len`] of it bytes. `None` for anything else (a
    /// retired layout, another account). Every reader of a seat account checks it so.
    #[must_use]
    pub fn height_of(data: &[u8]) -> Option<usize> {
        let h = usize::from(*data.get(HEIGHT)?);
        (data[..8] == MAGIC && crate::jorts::valid_height(h) && data.len() == len(h)).then_some(h)
    }

    /// Whether `leaf` of the current key is marked in the seat account `data` ([`LEAVES`]); `None`
    /// for data that is no seat or a leaf past its key.
    #[must_use]
    pub fn leaf_used(data: &[u8], leaf: u32) -> Option<bool> {
        let h = height_of(data)?;
        let leaf = leaf as usize;
        (leaf < crate::jorts::leaves(h)).then(|| data[LEAVES + leaf / 8] & (1 << (leaf % 8)) != 0)
    }

    /// Leaves of the current key a `Commit` took, of the seat account `data`; `None` for data
    /// that is no seat.
    #[must_use]
    pub fn leaves_used(data: &[u8]) -> Option<u32> {
        height_of(data)?;
        Some(data[LEAVES..].iter().map(|b| b.count_ones()).sum())
    }

    /// Domain of [`digest`].
    pub const DIGEST_DOMAIN: &[u8] = b"sol-pqtlsn/seat/v3";
    /// What `CreateSeat` carries after the tag and [`digest`] hashes after the owner
    /// ([`created`]): genesis (32), pk_seed (20), pk_root (20), expiry slot (8, LE), link key hash
    /// (32), the keys' height (1).
    pub const CREATE_LEN: usize = 113;
    /// Where each part of those bytes starts.
    pub const CREATE_PK: usize = 32; // 40
    pub const CREATE_EXPIRY: usize = 72; // u64
    pub const CREATE_LINK_KEY: usize = 80; // 32
    pub const CREATE_HEIGHT: usize = 112; // u8

    /// The [`CREATE_LEN`] bytes `CreateSeat` carries after its tag, for a seat on the cluster of
    /// `genesis` whose first Jorts key is `pk` (`pk_seed || pk_root`) of `height`, expiring at slot
    /// `expiry`, and whose ML-DSA-87 link key hashes to `link_key` ([`link_key_hash`]). Every party
    /// that makes or derives a seat uses this one encoder.
    #[must_use]
    pub fn created(genesis: &[u8; 32], pk: &[u8; 40], height: u8, expiry: u64, link_key: &[u8; 32]) -> [u8; CREATE_LEN] {
        let mut d = [0u8; CREATE_LEN];
        d[..CREATE_PK].copy_from_slice(genesis);
        d[CREATE_PK..CREATE_EXPIRY].copy_from_slice(pk);
        d[CREATE_EXPIRY..CREATE_LINK_KEY].copy_from_slice(&expiry.to_le_bytes());
        d[CREATE_LINK_KEY..CREATE_HEIGHT].copy_from_slice(link_key);
        d[CREATE_HEIGHT] = height;
        d
    }

    /// How the chain names an ML-DSA-87 link key: Keccak-256 of its encoding ([`LINK_KEY`], and
    /// `attest::attestation::LINK_KEY_HASH`).
    #[must_use]
    pub fn link_key_hash<H: pqtlsn_wire::Keccak>(h: &H, link_key: &[u8]) -> [u8; 32] {
        h.hash(link_key)
    }

    /// [`LINK_KEY`] of a live seat account's data; `None` for anything else (a retired layout,
    /// another account).
    #[must_use]
    pub fn link_key(data: &[u8]) -> Option<[u8; 32]> {
        height_of(data)?;
        super::arr(data, LINK_KEY)
    }

    /// The [`CREATE_LEN`] bytes the live seat account `data` was created with, from its own fields
    /// (genesis, first key, first expiry, link key, height): with its [`OWNER`], what its address's
    /// [`digest`] opens to. `None` for anything else.
    #[must_use]
    pub fn opening(data: &[u8]) -> Option<[u8; CREATE_LEN]> {
        let height = height_of(data)?;
        let mut d = [0u8; CREATE_LEN];
        d[..CREATE_PK].copy_from_slice(&data[GENESIS..GENESIS + 32]);
        d[CREATE_PK..CREATE_EXPIRY].copy_from_slice(&data[FIRST_PK_SEED..FIRST_EXPIRY]);
        d[CREATE_EXPIRY..CREATE_LINK_KEY].copy_from_slice(&data[FIRST_EXPIRY..FIRST_EXPIRY + 8]);
        d[CREATE_LINK_KEY..CREATE_HEIGHT].copy_from_slice(&data[LINK_KEY..LINK_KEY + 32]);
        d[CREATE_HEIGHT] = height as u8;
        Some(d)
    }

    /// `Keccak-256(domain || owner || genesis || pk_seed || pk_root || expiry (8, LE) || link key
    /// hash || height)`, `created` being the [`CREATE_LEN`] bytes after the owner ([`created`]): the seed of
    /// the seat's address. `None` unless `created` is that long.
    #[must_use]
    pub fn digest<H: pqtlsn_wire::Keccak>(h: &H, owner: &[u8; 32], created: &[u8]) -> Option<[u8; 32]> {
        (created.len() == CREATE_LEN).then(|| h.hashv(&[DIGEST_DOMAIN, owner, created]))
    }
}

/// A request. A seat reads [`request::STATE`], [`request::SEATS`], [`request::STRUCK`],
/// [`request::MODE`], the provers it lists ([`request::PROVERS`], from [`request::OPENED_SLOT`]),
/// [`request::TEMPLATE`] and the policy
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
    pub const MAGIC: [u8; 8] = *b"PQSLREQF";

    /// Mode B: any prover may commit the request ([`N_PROVERS`] zero), or only the provers it
    /// lists, the first at once and the others once its window has passed ([`may_commit`]).
    /// Its template is public, in its template buffer ([`request_template`]).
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
    /// [`OPEN`] again; under the authenticated engine the serving seat, which did not release, is
    /// logged (`pqtlsn/unreleased`) and struck from the request ([`STRUCK`]). At or past the deadline
    /// `Settle` expires it instead, so at any slot exactly one of the two can act.
    pub const COMMITTED: u8 = 2;
    /// The seat's masked secret, xor the pad, is the traffic secret the statement commits to;
    /// anyone opens the sealed buffer (`Open`), from record 0. Settled unopened after
    /// [`OPEN_GRACE`] past [`release_end`]: both fees back to the requester and the bond to the
    /// prover. Nobody is paid for an outcome the chain never computed; the seat, which can always
    /// open (its release carries the first `Open`, and nothing anyone does closes the buffer before
    /// settlement) and is paid for every concluded outcome but those that pay nobody, opens what pays
    /// it.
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
    /// * [`EXPIRED_UNRELEASED_BY_SEAT`]: committed under the authenticated engine, no release by
    ///   [`release_end`], and the deadline passed (before it, `Reopen` acts). The seat signed the
    ///   statement and nothing more was needed from the prover, so the missing release is the
    ///   seat's: it is logged against it (`pqtlsn/unreleased`).
    /// * [`EXPIRED_UNRELEASED`]: committed under the asymmetric engine, no release by
    ///   [`release_end`], and the deadline passed. There the seat endorses before the prover's
    ///   proof of its garbling, and releases only if the proof verifies: the chain cannot tell a
    ///   seat that did not release from a prover whose proof failed, and logs nobody.
    pub const EXPIRED: u8 = 7;
    /// Under [`CHECK_TAGS`]: the committed records hold one the submitter's own commit rule refuses,
    /// read on-chain under the released secret: a record failing its tag, a padded record (its last
    /// plaintext byte zero, which the check cannot see past), a content type other than handshake
    /// and application data, an alert other than a 3-byte `close_notify`, a record after the
    /// `close_notify`, or under [`CHECK_CLOSE`] no `close_notify` at the end ([`RESULT_CODE`]:
    /// `record << 8 | kind`, the kind one of `pqtlsn_wire::check`'s, [`pqtlsn_wire::check::BAD_TAG`]
    /// to [`pqtlsn_wire::check::NO_CLOSE`], by the response check's commit rule
    /// [`pqtlsn_wire::check::step`]). An honest prover saw each of these in the
    /// computation and did not commit; nobody but the submitter can commit its statement. Every
    /// record is judged under the key the check read it under: the first application secret, and
    /// the next one after each record that is one server `KeyUpdate` alone
    /// ([`pqtlsn_wire::check::updates`]). Prover fee
    /// back to the requester; the seat's fee to its owner (its release was honest work); in
    /// [`MODE_POOL`] the prover's bond ([`bond`]) to the requester.
    pub const FAULTED: u8 = 8;
    /// A sealed answer ([`ANSWER_SEALED`]), concluded by the seat's release: its masked secret
    /// opened the computation's commitment to it ([`MASKED_COMMIT`]) and is kept at [`MASKED`].
    /// The program never reads the response: the prover sealed its pad to [`RECIPIENT`]
    /// ([`SEALED_PAD`]), and only the recipient (or whoever it hands the pad to) opens the
    /// committed records, off-chain, against [`SATS_COMMIT`]. Settles at once: the seat fee to the
    /// seat's owner (its release was verified), the rest to the requester (a sealed answer is
    /// self-proving: no prover fee, no bond). No consumer reads an answer from it
    /// ([`super::answer`] is `None`).
    pub const SEALED: u8 = 9;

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
            SEALED => "SEALED",
            _ => "?",
        }
    }

    pub const EXPIRED_UNCOMMITTED: u32 = 1;
    pub const EXPIRED_UNRELEASED_BY_SEAT: u32 = 2;
    pub const EXPIRED_UNRELEASED: u32 = 6;
    // 3 retired (a released request not streamed in time: anyone opens the sealed buffer).
    // 4 retired (a fact its submitter never posted), 5 retired (a request of a retired layout).

    /// The largest response limit in bytes ([`MAX_RESPONSE_BYTES`]): a 16 KiB record and its
    /// overhead, four times.
    pub const MAX_BUFFER: u32 = 4 * (5 + (1 << 14) + 256);
    /// Most bytes of response records a `Commit` takes: the largest limit and the record that
    /// crosses it.
    pub const MAX_COMMITTED: u32 = MAX_BUFFER + MAX_RECORD;
    /// Slots after the seat's commit-by slot ([`COMMIT_BY`]) in which it may still release. It is
    /// counted from the bound the seat signed, not from the slot the prover chose to commit at, so
    /// the prover cannot shorten it: the seat reads the commitment at finalized (at most
    /// [`crate::timing::FINALITY_SLOTS`] behind), under the asymmetric engine verifies the prover's
    /// proof, and lands its release under load at its own priority fee
    /// ([`crate::timing::RELEASE_MS`]): `FINALITY_SLOTS + lasting(RELEASE_MS)`, 1,632 slots, at
    /// least 244 s (350 s at the 215 ms measured on mainnet-beta).
    pub const RELEASE_WINDOW_SLOTS: u64 = 1_632;
    /// Slots from [`OPENED_SLOT`] in which only a pool request's first listed prover may commit
    /// it ([`may_commit`]); its other listed provers may from then on. What the first needs to
    /// answer before anyone else may: to see the request at finalized
    /// ([`crate::timing::FINALITY_SLOTS`]), its discovery ([`crate::timing::DISCOVERY_MS`]), a
    /// cold session ([`crate::timing::SESSION_MS`]) and its `Commit` landing
    /// ([`crate::timing::RESEND_MS`]): `FINALITY_SLOTS + lasting(DISCOVERY_MS + SESSION_MS +
    /// RESEND_MS)`, 619 slots, at least 92 s (133 s at 215 ms). A first prover that never shows
    /// costs the request this much, not its deadline; a request listing one prover is that
    /// prover's to its deadline.
    pub const PROVER_WINDOW_SLOTS: u64 = 619;
    /// The longest commit window a seat signs: slots from its finalized read to the commit-by
    /// slot of an endorsement of [`MAX_COMMITTED`] bytes of records (`pqtlsn_sol_seat::chain::
    /// commit_window`, whose test holds it to this: the seat's base and 14 upload waves, each
    /// counted at the fastest slot, [`crate::timing`]).
    pub const MAX_COMMIT_WINDOW_SLOTS: u64 = 1_587;
    /// How far, in seconds, a statement's `time_unix` may be from the cluster's clock at
    /// `Commit`: the seat's own skew ([`pqtlsn_wire::statement::STATEMENT_TIME_SKEW`]) at its
    /// endorsement, then the longest commit window at the slowest slot
    /// ([`crate::timing::at_most_ms`]). Any commitment an honest seat waits for lands inside it
    /// while slots average at most [`crate::timing::SLOWEST_SLOT_MS`].
    pub const STATEMENT_SKEW: u64 = pqtlsn_wire::statement::STATEMENT_TIME_SKEW + crate::timing::at_most_ms(MAX_COMMIT_WINDOW_SLOTS).div_ceil(1000);
    /// Slots after [`release_end`] in which anyone may open a [`RELEASED`] request before it may
    /// be settled unopened, paying nobody: at least a day ([`crate::timing::DAY_SLOTS`]).
    pub const OPEN_GRACE: u64 = 576_000;
    /// Slots after `Settle` ([`SETTLE_SLOT`]) after which anyone may close the request (its rent
    /// to [`PAYER`] all the same); its requester may close it at once. The grace leaves time for
    /// readers that need the account (a consumer's `Record`, an escrow's `Submit`): at least a day
    /// ([`crate::timing::DAY_SLOTS`]).
    pub const CLOSE_GRACE: u64 = 576_000;
    /// Latest deadline a `CreateRequest` sets, in slots after its creation: a year at most, at the
    /// slowest slot (`365 days / SLOWEST_SLOT_MS`, 52,560,000 slots; 131 days at 215 ms): every
    /// slot a request waits for ([`release_end`], the [`OPEN_GRACE`] after it, the
    /// [`CLOSE_GRACE`] after `Settle`) is then a slot that comes, so every request becomes eligible
    /// to settle and close, its escrow locked a year at most (review K7: a deadline of `u64::MAX`
    /// never passed, its escrow and rent locked). Eligible, not settled: `Settle` and the closes
    /// are transactions someone sends, and nobody is paid to send them (`docs/DESIGN.md` says who
    /// is expected to).
    pub const MAX_DEADLINE_SLOTS: u64 = 52_560_000;
    /// Longest template list ([`TEMPLATE_LEN`]) a pool request's template buffer holds: the
    /// encodings (`u32 len || text || u32 count`, no private ranges, [`templates`]) of its
    /// [`N_REQUESTS`] requests one after another, each one joint request record of at most
    /// [`pqtlsn_wire::records::MAX_REQUEST_RECORD`] bytes of text, together at most what
    /// [`TEMPLATE_LEN`] counts.
    pub const MAX_TEMPLATE: usize = u16::MAX as usize;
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
    /// [`MODE_POOL`] or [`MODE_SELF`]: with [`CHECK`], [`PROVER_PAY`], [`ENGINES`] and [`ANSWER`]
    /// the request's POLICY, fixed at creation and returned by [`super::answer`]. Which policies
    /// exist, and which sessions serve each, is one table ([`crate::policy`]: `request` at
    /// `CreateRequest`, `serve` at the seat's hello and at `Commit`), not a rule kept here. The
    /// statement's context names the request account ([`crate::context`]), so it is bound to this
    /// policy too. Every request is sent jointly: one record per request, made inside the
    /// computation ([`crate::policy::Rule::ChainSplit`]).
    pub const MODE: usize = 11; // u8
    pub const ENGINE: usize = 12; // u8
    /// 1 once the escrow was paid out for the outcome in [`STATE`].
    pub const SETTLED: usize = 13; // u8
    /// How many seats the request lists ([`SEATS`]), 1 to [`MAX_SEATS`].
    pub const N_SEATS: usize = 14; // u8
    /// How many queries the request asks of each response, 1 to [`MAX_QUERIES`]; their bytes
    /// are at [`QUERY`], [`QUERY_STRIDE`] apart.
    pub const N_QUERIES: usize = 15; // u8
    pub const NONCE: usize = 16; // u64
    pub const REQUESTER: usize = 24; // 32
    /// The serving seat ([`super::seat`]): zero until `Commit` records the one of [`SEATS`] whose
    /// endorsement it took. Its release the request takes, its owner ([`SEAT_OWNER`]) is paid
    /// [`SEAT_FEE`], and an answer is its ([`super::answer`]).
    pub const SEAT: usize = 56; // 32
    /// The SHA-256 of the key the server's certificate must certify, as the requester pinned it.
    pub const SPKI_SHA256: usize = 88; // 32
    /// [`pqtlsn_wire::digest::server_id`] of the name and key the requester gave, computed by the program.
    pub const SERVER_ID: usize = 120; // 32
    /// [`pqtlsn_wire::digest::requests_digest`] of the [`N_REQUESTS`] requests' template digests
    /// ([`pqtlsn_wire::digest::template_digest`]; for one request, its own) that the statement must
    /// carry. In [`MODE_POOL`] `CreateRequest` checked it against the template buffer's bytes
    /// ([`request_template`]); in [`MODE_SELF`] the requester keeps its templates to itself.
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
    /// The serving seat's owner ([`super::seat::OWNER`] of [`SEAT`]), set at `Commit` with
    /// [`SEAT`] (zero before, and again after `Reopen`): `Settle` pays [`SEAT_FEE`] to a token
    /// account of this key, whether the seat is still open or its owner has closed it since.
    pub const SEAT_OWNER: usize = 312; // 32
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
    pub const URL_LEN: usize = 538; // u16, then byte 540, zero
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
    /// The slot the request was last opened for a commitment: its creation's
    /// ([`CREATED_SLOT`]), then each `Reopen`'s. A pool request's first listed prover has the
    /// [`PROVER_WINDOW_SLOTS`] from here to itself ([`may_commit`]).
    pub const OPENED_SLOT: usize = 674; // u64
    /// How many provers a pool request lists ([`PROVERS`]), 0 to [`MAX_PROVERS`]; 0 in
    /// [`MODE_SELF`] (its requester commits).
    pub const N_PROVERS: usize = 682; // u8
    /// Who can read the answer, part of the request's policy, fixed at creation:
    /// [`ANSWER_PUBLIC`] or [`ANSWER_SEALED`] ([`crate::policy::Answer`]).
    pub const ANSWER: usize = 683; // u8
    /// [`ANSWER`]: the prover posts its pad at `Commit`, and the program opens the response.
    pub const ANSWER_PUBLIC: u8 = 0;
    /// [`ANSWER`]: the prover seals its pad to [`RECIPIENT`] at `Commit` ([`SEALED_PAD`]); the
    /// release is checked against [`MASKED_COMMIT`] and concludes [`SEALED`]. Self-proving only
    /// ([`crate::policy::Rule::PoolSealed`]).
    pub const ANSWER_SEALED: u8 = 1;
    /// 1 when the conclusion took a value at its first occurrence: in a response read whole (one
    /// of the first [`RESPONSES`]), a query that does not read the whole body
    /// (`pqtlsn_sol_extract::Query::whole` 0) had its value before the body ended, and `Open` parsed
    /// nothing of the body after it but its framing (the entry's [`ENTRY_FIRST_MATCH`]). Its
    /// meaning: "the first occurrence; the rest not parsed": a body with a second occurrence of the
    /// selected key, or one that is not a single JSON value after the value, reads the same as one
    /// without. Set at the conclusion; 0 before it, and for a request whose queries each read the
    /// whole body.
    pub const FIRST_MATCH: usize = 684; // u8, then bytes 685 to 705, zero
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
    /// when it did not release an attempt by its release end under the authenticated engine;
    /// `Commit` refuses a struck seat, and a request whose seats are all struck expires at the
    /// next `Settle`.
    pub const STRUCK: usize = 1079; // u8
    /// The serving seat's commit-by slot, as its endorsement signed it, set at `Commit` (which
    /// lands strictly before it): [`release_end`] runs from it.
    pub const COMMIT_BY: usize = 1080; // u64
    /// Which attempt the request is open for or committed in: 0 at creation, one more at each
    /// `Reopen`. An endorsement names it ([`crate::release::Endorsement::attempt`]), so a session
    /// of one attempt never commits a later one.
    pub const ATTEMPT: usize = 1088; // u32
    /// The response limit in records, fixed at creation: the server's response is the committed
    /// records through the first one past this count or [`MAX_RESPONSE_BYTES`]
    /// ([`pqtlsn_wire::records::over_limit`]). 1 to [`LARGEST_RECORDS`]; 0 in `CreateRequest` is
    /// stored as [`LARGEST_RECORDS`].
    pub const MAX_RESPONSE_RECORDS: usize = 1092; // u16
    /// How many requests the session sends, each one request record, 1 to [`MAX_REQUESTS`]: the
    /// server answers each with one response, and
    /// the program reads each into its own entry ([`super::response`]).
    pub const N_REQUESTS: usize = 1094; // u8
    /// 1 when `Commit` took records that cross a limit ([`pqtlsn_wire::records::Over::Crossed`]):
    /// the server sent more than the request allowed, which the program reads as
    /// [`OVER_LIMIT`] if fewer than [`N_REQUESTS`] whole responses precede the crossing. Zeroed by
    /// `Reopen` with the other committed fields.
    pub const OVER: usize = 1095; // u8
    /// The response limit in bytes of records as the buffer holds them (5-byte headers and tags
    /// included), fixed at creation: 1 to [`MAX_BUFFER`]; 0 in `CreateRequest` is stored as
    /// [`MAX_BUFFER`]. `Commit` takes at most this plus one record of [`MAX_RECORD`] bytes.
    pub const MAX_RESPONSE_BYTES: usize = 1096; // u32
    /// How many whole responses `Open` read (0 to [`N_REQUESTS`]), set at the conclusion: the
    /// entries ([`super::response`]) of responses before it were read to their end.
    pub const RESPONSES: usize = 1100; // u8
    /// In [`UNANSWERED`], the response whose query [`RESULT_QUERY`] did not match ([`N_REQUESTS`]
    /// for bytes after the last response).
    pub const RESULT_RESPONSE: usize = 1101; // u8
    /// The cipher suite the request declares, the low byte of its code point
    /// (`pqtlsn_wire::table::Suite`: [`SUITE_AES_128_GCM`] or [`SUITE_CHACHA20_POLY1305`]), written
    /// at `CreateRequest` and kept at `Reopen`: the suite a session for it runs
    /// (`crate::policy::Rule::DeclaredSuite`, which `Commit` holds the statement to), the one its
    /// fees are priced by (`crate::fees`) and the record opener `Open` runs.
    pub const SUITE: usize = 1102; // u8
    /// `TLS_AES_128_GCM_SHA256`.
    pub const SUITE_AES_128_GCM: u8 = 0x01;
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    pub const SUITE_CHACHA20_POLY1305: u8 = 0x03;
    // Byte 1103 is zero.
    /// The serving seat's link-key hash (`seat::LINK_KEY`: Keccak-256 of its ML-DSA-87 key, the key
    /// that signs its receipts), copied from its account at `Commit` and zeroed at `Reopen`: a
    /// verifier pins a receipt to it after the seat has closed (`CloseSeat`), its answers still
    /// accepted.
    pub const SEAT_LINK_KEY: usize = 1104; // 32
    /// The provers a pool request lists, [`N_PROVERS`] keys then zeros, fixed at creation, no two
    /// the same and none zero: the first may commit at any slot before the deadline, each other
    /// one from [`OPENED_SLOT`] + [`PROVER_WINDOW_SLOTS`] on, and no other key ever
    /// ([`may_commit`]). None listed: any key, at any slot. An application that accepts answers
    /// only from provers it lists (`crate::accept`) checks the submitter against its own list, so a
    /// request made for it lists only provers the application takes, and every commitment the
    /// window lets through is one the application accepts.
    pub const PROVERS: usize = 1136; // MAX_PROVERS * 32
    /// Most provers a request lists.
    pub const MAX_PROVERS: usize = 4;
    /// The serving seat's appraisal (`crate::attest::appraisal`, [`crate::attest::appraisal::LEN`]
    /// bytes), copied verbatim by `Commit` from the seat's attestation record when the seat is
    /// attested, all zero when it is not, and zeroed at `Reopen`: the appraisal the commitment was
    /// taken under, which a consumer reads (`crate::attest::attested_answer`) with no record, so
    /// the record closes once its seat is dead (`crate::attest::CLOSE_ATTESTATION`) and the
    /// request's answer stays accepted.
    pub const APPRAISAL: usize = 1264; // crate::attest::appraisal::LEN
    /// A sealed request's recipient ([`ANSWER_SEALED`]), fixed at creation: an Ed25519 public key
    /// (an ordinary Solana address), to whose Curve25519 form the prover seals its pad
    /// ([`SEALED_PAD`]); zero for a public request.
    pub const RECIPIENT: usize = APPRAISAL + crate::attest::appraisal::LEN; // 32
    /// A sealed request's `Keccak-256("pqtlsn/masked" || masked)` from the statement
    /// ([`pqtlsn_wire::statement::Release::Sealed`]), set at `Commit` (zeroed at `Reopen`):
    /// `Release` takes the seat's masked secret only if it opens this.
    pub const MASKED_COMMIT: usize = RECIPIENT + 32; // 32
    /// A sealed request's released masked secret `SATS_0 xor pad`, set by `Release`: with the pad
    /// from [`SEALED_PAD`] the recipient has `SATS_0`, and nobody else does.
    pub const MASKED: usize = MASKED_COMMIT + 32; // 32
    /// A sealed request's pad, sealed by the prover at `Commit` to [`RECIPIENT`]
    /// ([`crate::release::sealed_pad_info`]; [`SEALED_PAD_LEN`] bytes: the ephemeral X25519 key,
    /// the ciphertext and its tag); zeroed at `Reopen`. The program does not read it.
    pub const SEALED_PAD: usize = MASKED + 32; // SEALED_PAD_LEN
    /// Bytes of [`SEALED_PAD`]: HPKE's encapsulated key (32), the 32-byte pad and its tag (16).
    pub const SEALED_PAD_LEN: usize = 80;
    /// The head is a multiple of 8 bytes, so the tail's opening state (`Extractor`) is 8-byte
    /// aligned in account data.
    pub const HEAD_LEN: usize = SEALED_PAD + SEALED_PAD_LEN;

    /// Most requests one session sends ([`N_REQUESTS`]).
    pub const MAX_REQUESTS: usize = pqtlsn_wire::records::MAX_REQUESTS;
    /// The largest record limit ([`MAX_RESPONSE_RECORDS`]), and what a request that declares none
    /// gets. A caller asks for it by declaring it; no client of ours declares none.
    pub const LARGEST_RECORDS: u16 = 256;

    /// The response records a request declares for each of its requests when its client measured
    /// nothing of its server ([`default_limits`]): every record of an answer of
    /// [`DEFAULT_RESPONSE_BYTES`] from the server measured to cut its answers finest, with its
    /// `close_notify` the record that crosses the limit (which `Commit` takes). crates.io (via
    /// its CDN, 2026-12-12) frames its answers in records of at most 1,400 bytes: a ticket of 223, the
    /// head in one of about 1,023, then the body; an answer of 8,192 bytes is the ticket, the head,
    /// five body records and `close_notify` (24), seven records and the one that crosses
    /// (pqtlsn-research `batch-measure-2026-12-12/crates-io.log`: 22 answers in 68 records). The
    /// other hosts measured answer in fewer: api.weather.gov, data.sec.gov and www.wikipedia.org
    /// two tickets, the answer in one record and `close_notify` (an observation: 4 records, 5,738
    /// bytes), api.coingecko.com, api.kraken.com and api.anthropic.com a ticket, the answer,
    /// the chunked body's end and `close_notify` (pqtlsn-research `reach-studies-2026-12-12/tickets`).
    pub const DEFAULT_RESPONSE_RECORDS: u16 = 7;
    /// The response bytes (records as a buffer holds them) a request declares for each of its
    /// requests when its client measured nothing of its server ([`default_limits`]): 8 KiB, the
    /// owner's choice (2026-12-12), which an api.weather.gov observation (5,738 bytes) fits.
    pub const DEFAULT_RESPONSE_BYTES: u32 = 8 * 1024;

    /// The response limits `(records, bytes)` a request of `n_requests` requests declares when its
    /// client measured nothing of its server (a client that probed declares from what the server
    /// sent): [`DEFAULT_RESPONSE_RECORDS`] and [`DEFAULT_RESPONSE_BYTES`] for each request, within
    /// the largest. The limits the session fee covers for one request
    /// ([`crate::fees::ALLOWANCE_RECORDS`], [`crate::fees::ALLOWANCE_KIB`]); a seat books the check's
    /// material for each record past the expected response
    /// ([`pqtlsn_wire::records::EXPECTED_RESPONSE`], `pqtlsn_mpc::daemon::session_memory`).
    #[must_use]
    pub const fn default_limits(n_requests: u8) -> (u16, u32) {
        let n = if n_requests == 0 { 1 } else { n_requests as usize };
        let records = n * DEFAULT_RESPONSE_RECORDS as usize;
        let bytes = n * DEFAULT_RESPONSE_BYTES as usize;
        (
            if records > LARGEST_RECORDS as usize { LARGEST_RECORDS } else { records as u16 },
            if bytes > MAX_BUFFER as usize { MAX_BUFFER } else { bytes as u32 },
        )
    }
    /// One record as the buffer holds it, at its largest: what `Commit` takes past the byte limit
    /// (the record that crosses it).
    pub const MAX_RECORD: u32 = (5 + pqtlsn_wire::records::MAX_PAYLOAD) as u32;
    /// [`UNANSWERED`]'s code when the committed records crossed the request's limit
    /// ([`OVER`]) before [`N_REQUESTS`] whole responses: the server answered with more than the
    /// requester allowed. Outside the extractor's codes (`pqtlsn_sol_extract::Error`, 1 to 255).
    pub const OVER_LIMIT: u32 = 0x400;
    /// [`NO_ANSWER`]'s code when fewer than [`N_REQUESTS`] whole responses came, the stream ending
    /// cleanly after the last of them: the prover sent fewer requests than the list, or the server
    /// closed early, and the chain cannot tell which. Pays nobody ([`super::payout`]).
    pub const INCOMPLETE: u32 = 0x100 | 9;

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

    /// The provers a pool request account lists ([`PROVERS`]), in its order; empty for a request
    /// that lists none (and in [`MODE_SELF`]); `None` unless `data` is a request account's with at
    /// most [`MAX_PROVERS`].
    #[must_use]
    pub fn provers(data: &[u8]) -> Option<&[[u8; 32]]> {
        let n = usize::from(*data.get(N_PROVERS)?);
        if !is_request(data) || n > MAX_PROVERS {
            return None;
        }
        Some(data[PROVERS..PROVERS + 32 * n].as_chunks::<32>().0)
    }

    /// The first slot at which `submitter` may commit the request account `data`, or `None` if it
    /// never may: in [`MODE_SELF`] the requester, at once (0); in [`MODE_POOL`] anyone at once if
    /// the request lists no prover, else its first listed prover at once, each other listed one
    /// from [`OPENED_SLOT`] + [`PROVER_WINDOW_SLOTS`] on, and no other key. The deadline
    /// ([`DEADLINE_SLOT`]) bounds every key alike and is not read here.
    #[must_use]
    pub fn commit_from(data: &[u8], submitter: &[u8; 32]) -> Option<u64> {
        if !is_request(data) {
            return None;
        }
        match data[MODE] {
            MODE_SELF => (data[REQUESTER..REQUESTER + 32] == *submitter).then_some(0),
            MODE_POOL => match provers(data)? {
                [] => Some(0),
                [first, ..] if first == submitter => Some(0),
                [_, fallbacks @ ..] if fallbacks.contains(submitter) => {
                    let opened = u64::from_le_bytes(data[OPENED_SLOT..OPENED_SLOT + 8].try_into().ok()?);
                    Some(opened.saturating_add(PROVER_WINDOW_SLOTS))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether `submitter` may commit the request account `data` at `slot` ([`commit_from`]): the
    /// rule `Commit` applies at its slot and a seat applies at its finalized slot before it serves
    /// a session and again before it endorses.
    #[must_use]
    pub fn may_commit(data: &[u8], submitter: &[u8; 32], slot: u64) -> bool {
        commit_from(data, submitter).is_some_and(|from| slot >= from)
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

    /// [`bond`] of the checked pool request a `CreateRequest` offering `seat_fee` makes: the seat
    /// fee and its builders' share ([`BUILDER_ON_SEAT`], which `CreateRequest` writes as
    /// [`builder_share`] of it). What a client compares with a prover's `max_bond` before the
    /// request exists, by the prover's own measure.
    #[must_use]
    pub const fn bond_of_seat_fee(seat_fee: u64) -> u64 {
        seat_fee.saturating_add(builder_share(seat_fee))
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

    /// The seed of a request's results account under its requester: `r`, then the request
    /// address's first 31 hex digits (lowercase). A request of more than one request
    /// ([`N_REQUESTS`]) keeps there the rows of responses `1..` ([`super::response`]); no buffer or
    /// template seed starts with `r`.
    #[must_use]
    pub fn results_seed(request: &[u8; 32]) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = b'r';
        hex_into(&mut s[1..], request);
        s
    }

    /// The address of the results account of the request at `request` whose requester is
    /// `requester`, under the program `program`: `create_with_seed(requester, results_seed(request),
    /// program)`, `SHA-256(requester || seed || program)`. The only account `CreateRequest` takes
    /// and `Open` writes for it, and so the only one a reader takes for it ([`super::response`]):
    /// head and length alone do not identify it, since the request's response buffer carries the
    /// same head at a length its submitter chose (review F1).
    #[must_use]
    pub fn results_address<H: super::Sha256>(h: &H, program: &[u8; 32], requester: &[u8; 32], request: &[u8; 32]) -> [u8; 32] {
        h.hashv(&[requester, &results_seed(request), program])
    }

    /// The first request of a template list and the rest: an encoding `u32 len || text || u32
    /// count || count x (u32, u32)` (big-endian, `pqtlsn_tls::request::encode_template`) whose text
    /// is at most one joint request record; `None` for a list that does not start with one.
    #[must_use]
    pub fn split_template(list: &[u8]) -> Option<(&[u8], &[u8])> {
        let len = usize::try_from(u32::from_be_bytes(list.get(..4)?.try_into().ok()?)).ok()?;
        if len > pqtlsn_wire::records::MAX_REQUEST_RECORD {
            return None;
        }
        let at = 4 + len;
        let count = usize::try_from(u32::from_be_bytes(list.get(at..at + 4)?.try_into().ok()?)).ok()?;
        let end = count.checked_mul(8)?.checked_add(at + 4)?;
        (end <= list.len()).then(|| list.split_at(end))
    }

    /// The text of one request's encoding ([`split_template`]).
    #[must_use]
    pub fn template_text(one: &[u8]) -> &[u8] {
        let len = one.get(..4).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize);
        one.get(4..4 + len).unwrap_or(&[])
    }

    /// The digest of a template list ([`pqtlsn_wire::digest::requests_digest`] of each request's
    /// [`pqtlsn_wire::digest::template_digest`]) and how many requests it holds; `None` unless the
    /// list is 1 to [`MAX_REQUESTS`] encodings ([`split_template`]) with nothing after them.
    #[must_use]
    pub fn list_digest<H: pqtlsn_wire::Keccak>(h: &H, mut list: &[u8]) -> Option<([u8; 32], usize)> {
        let mut digests = [[0u8; 32]; MAX_REQUESTS];
        let mut n = 0;
        while !list.is_empty() {
            let (one, rest) = split_template(list)?;
            *digests.get_mut(n)? = pqtlsn_wire::digest::template_digest(h, one);
            n += 1;
            list = rest;
        }
        Some((pqtlsn_wire::digest::requests_digest(h, &digests[..n])?, n))
    }

    /// A pool request's template list from its template buffer: the account at
    /// `create_with_seed(requester, template_seed(request), program)`, the requester's upload of
    /// `head (32) || templates`, whose head `CreateRequest` set to the request and whose bytes it
    /// checked against [`TEMPLATE`] and [`N_REQUESTS`]. `buffer` is that account's data, `request`
    /// the request's address and `data` its account's. `None` unless the head names `request`, the
    /// length is [`TEMPLATE_LEN`] and the bytes are a list of [`N_REQUESTS`] templates whose
    /// [`list_digest`] is [`TEMPLATE`].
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
        let (digest, count) = list_digest(h, t)?;
        (digest == data[TEMPLATE..TEMPLATE + 32] && count == usize::from(data[N_REQUESTS])).then_some(t)
    }
    /// The queries the request was created with (`pqtlsn_sol_extract::Query` bytes, [`QUERY_SIZE`]
    /// each, [`QUERY_STRIDE`] apart), right after the head: a consumer compares them with the
    /// queries it asked, so an answer to another question is not taken for its own.
    pub const QUERY: usize = HEAD_LEN;
    pub const QUERY_SIZE: usize = 196;
    pub const QUERY_STRIDE: usize = 196;
    pub const MAX_QUERIES: usize = 8;
    pub const RESULT_ROW_LEN: usize = 136;

    /// Each response's entry in the request account, [`N_REQUESTS`] of them right after the result
    /// rows ([`RESULTS`] + `(N_QUERIES - 1) x RESULT_ROW_LEN`), [`ENTRY_LEN`] bytes each: the code
    /// of its first query that did not match (0 when every one did) at [`ENTRY_CODE`], that
    /// query at [`ENTRY_QUERY`], [`ENTRY_FLAGS`], the server's `Date` (unix seconds, 0 without
    /// one) at [`ENTRY_DATE`]. Zero for a response not read to its end.
    pub const ENTRY_LEN: usize = 16;
    pub const ENTRY_CODE: usize = 0; // u32
    pub const ENTRY_QUERY: usize = 4; // u8
    pub const ENTRY_FLAGS: usize = 5; // u8
    pub const ENTRY_DATE: usize = 8; // u64
    /// [`ENTRY_FLAGS`] bit: the response was read to its end, a whole HTTP message.
    pub const ENTRY_WHOLE: u8 = 1;
    /// [`ENTRY_FLAGS`] bit: a query took its value at its first occurrence in this response and
    /// parsed nothing of the body after it but its framing ([`FIRST_MATCH`]).
    pub const ENTRY_FIRST_MATCH: u8 = 2;

    /// Where the result rows of response 0 are: its query 0 in the head ([`RESULT_KIND`],
    /// [`RESULT_LEN`], [`RESULT_VALUE`]), its queries `1..` in the rows at [`RESULTS`]. Those of
    /// responses `1..` are in the results account ([`results_seed`]): [`RESULTS_HEAD`] bytes naming
    /// the request, then for each response `i >= 1` its [`N_QUERIES`] rows of [`RESULT_ROW_LEN`]
    /// bytes (code u32 at 0, kind at 4, length at 5, value at 8), response by response.
    pub const RESULTS_HEAD: usize = 32;

    /// The length of the results account of a request of `n_requests` requests and `n_queries`
    /// queries; 0 for a single request, which has none.
    #[must_use]
    pub const fn results_len(n_requests: usize, n_queries: usize) -> usize {
        if n_requests <= 1 {
            0
        } else {
            RESULTS_HEAD + (n_requests - 1) * n_queries * RESULT_ROW_LEN
        }
    }
}

/// What `Settle` pays out of a request's escrow, by recipient (`sol/program/src/process.rs`
/// `settle` pays exactly this). The builders' shares go to the builders only if their account takes
/// a plain transfer at settlement; otherwise `Settle` adds them to the requester's part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payout {
    /// To the submitter's DREGG account: the prover fee if the prover is paid, and its bond back
    /// on every outcome but [`request::FAULTED`].
    pub prover: u64,
    /// To the serving seat's owner: the seat fee, when its release landed and the request
    /// concluded (but NO_ANSWER without the response check, and INCOMPLETE); never for a released
    /// request settled unopened.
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
/// | [`request::NO_ANSWER`] [`request::INCOMPLETE`] | requester | requester | prover |
/// | [`request::NO_ANSWER`] otherwise under [`request::CHECK_TAGS`] | requester | seat | prover |
/// | [`request::NO_ANSWER`] without it | requester | requester | prover |
/// | [`request::FAULTED`] | requester | seat | requester |
/// | [`request::RELEASED`], settled unopened | requester | requester | prover |
/// | [`request::SEALED`] | requester | seat | prover |
/// | [`request::EXPIRED`] | requester | requester | prover |
///
/// [`request::OVER_LIMIT`] is an [`request::UNANSWERED`] outcome and pays as one. Each fee's
/// builders' share goes with the fee: to the builders when the fee goes to its worker, to the
/// requester otherwise. The bond is [`request::bond`] of a request a pool prover committed under
/// the check ([`request::bond_posted`]), zero otherwise.
#[must_use]
pub fn payout(data: &[u8], state: u8) -> Option<Payout> {
    use request::*;
    if *data.get(SETTLED)? != 0 {
        return None;
    }
    let f = fees(data)?;
    let bond = if bond_posted(data)? { bond(data)? } else { 0 };
    let prover_paid = state == FULFILLED || (state == UNANSWERED && prover_pay(data)? == PAY_ON_ANSWER);
    let seat_paid = pays_seat(data, state)?;
    let bond_back = if state == FAULTED { 0 } else { bond };
    let prover = (if prover_paid { f.prover } else { 0 }).checked_add(bond_back)?;
    let seat = if seat_paid { f.seat } else { 0 };
    let builders = (if prover_paid { f.builder_on_prover } else { 0 }).checked_add(if seat_paid { f.builder_on_seat } else { 0 })?;
    let funded = f.prover.checked_add(f.seat)?.checked_add(f.builder_on_prover)?.checked_add(f.builder_on_seat)?.checked_add(bond)?;
    // Each part is at most its own terms of `funded`.
    let requester = funded.checked_sub(prover)?.checked_sub(seat)?.checked_sub(builders)?;
    Some(Payout { prover, seat, builders, requester })
}

/// Whether `Settle` of the request account `data` in `state` pays the serving seat its fee: the
/// seat's part of [`payout`], and the rule the seat's own daemon follows before it volunteers a
/// `Settle` (`sol/client/src/finish.rs`, `chore`). Every outcome but expiry was reached by the
/// seat's release; NO_ANSWER without the check is the one the chain cannot attribute, so it pays
/// nobody. Nor does INCOMPLETE under it: the missing responses may be the prover's withheld
/// requests, and paying the seat would charge the requester for that. Nor does a released request
/// settled unopened: no outcome was computed, and the seat, which can always open, opens what pays
/// it. `None` when the fields it reads do not.
#[must_use]
pub fn pays_seat(data: &[u8], state: u8) -> Option<bool> {
    use request::*;
    let incomplete = state == NO_ANSWER && u32_at(data, RESULT_CODE)? == INCOMPLETE;
    let concluded = !matches!(state, EXPIRED | OPEN | COMMITTED | RELEASED);
    Some(concluded && !incomplete && (state != NO_ANSWER || check(data)? & CHECK_TAGS != 0))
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
    /// How many requests the session sent ([`request::N_REQUESTS`]); every response matched every
    /// query. The value, the date and [`result`] are response 0's; [`response`] reads each.
    pub n_requests: u8,
    /// [`request::FIRST_MATCH`]: a value was taken at its first occurrence, the rest of its body
    /// not parsed. A consumer that needs a duplicated key, or a body that is not one JSON value
    /// after the value, refused asks queries that read the whole body
    /// (`pqtlsn_sol_extract::Query::whole`), which it finds in [`Answer::query`]: then this is false.
    pub first_match: bool,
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
/// it accepts (the mode, the check); how old an answer may be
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
        prover_pay: prover_pay(data)?,
        check: check(data)?,
        query: data.get(QUERY..)?,
        n_queries: *data.get(N_QUERIES)?,
        n_requests: *data.get(N_REQUESTS)?,
        first_match: *data.get(FIRST_MATCH)? != 0,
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
/// produce it. `None` for any other state or code, for a request of more than one request
/// ([`request::N_REQUESTS`]: its responses are read one by one, [`response`]), or a malformed
/// account.
#[must_use]
pub fn negative(data: &[u8]) -> Option<Negative> {
    use request::*;
    if !is_request(data) || *data.get(STATE)? != UNANSWERED || *data.get(N_REQUESTS)? != 1 {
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

/// SHA-256, which a reader supplies to derive a results account's address
/// ([`request::results_address`]): `sol_sha256` on-chain, a software hash on the host.
pub use pqtlsn_sbf_crypto::hkdf::Sha256;

/// A request's results account as a reader holds it ([`response`]): the address it read it at and
/// its data. [`Results::NONE`] for a request of one request, which has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Results<'a> {
    pub address: [u8; 32],
    pub data: &'a [u8],
}

impl Results<'_> {
    /// No results account: what a reader of a single request passes.
    pub const NONE: Results<'static> = Results { address: [0; 32], data: &[] };
}

/// One response of a request ([`response`]): read to its end, every query matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response<'a> {
    /// Which response, 0 to [`request::N_REQUESTS`] - 1: the answer to the request at that
    /// position of the list whose digest is [`request::TEMPLATE`].
    pub index: u8,
    /// The server's `Date` on this response (unix seconds), 0 without one.
    pub date_unix: u64,
    /// The slot at which the request concluded.
    pub slot: u64,
    /// A query took its value at its first occurrence in this response, the rest of the body not
    /// parsed ([`request::ENTRY_FIRST_MATCH`]).
    pub first_match: bool,
    data: &'a [u8],
    results: &'a [u8],
}

impl<'a> Response<'a> {
    /// How many queries each response was read with.
    #[must_use]
    pub fn n_queries(&self) -> usize {
        usize::from(self.data[request::N_QUERIES])
    }

    /// Query `k`'s value in this response; `None` for `k` past the request's queries.
    #[must_use]
    pub fn value(&self, k: usize) -> Option<QueryResult<'a>> {
        use request::*;
        let q = self.n_queries();
        if k >= q {
            return None;
        }
        let (b, at) = match (self.index, k) {
            (0, 0) => {
                let len = usize::from(*self.data.get(RESULT_LEN)?).min(128);
                return Some(QueryResult { code: 0, kind: *self.data.get(RESULT_KIND)?, value: self.data.get(RESULT_VALUE..RESULT_VALUE + len)? });
            }
            (0, k) => (self.data, usize::try_from(u32_at(self.data, RESULTS)?).ok()?.checked_add((k - 1) * RESULT_ROW_LEN)?),
            (i, k) => (self.results, RESULTS_HEAD + ((usize::from(i) - 1) * q + k) * RESULT_ROW_LEN),
        };
        let len = usize::from(*b.get(at + 5)?).min(128);
        Some(QueryResult { code: u32_at(b, at)?, kind: *b.get(at + 4)?, value: b.get(at + 8..at + 8 + len)? })
    }
}

/// Response `i` of the request account `data` at address `request` of the program `program`: when
/// the request concluded [`request::FULFILLED`], [`request::UNANSWERED`] or
/// [`request::NO_ANSWER`] (not [`request::FAULTED`], whose records the submitter's own rule
/// refused, nor expired), response `i` was read to its end ([`request::RESPONSES`] past it, its
/// entry whole) and every query matched it. `results` is the request's results account for a
/// request of more than one request, taken only at the address [`request::results_address`]
/// derives for this program, requester and request, of the length the counts give and its head the
/// request (the caller checks the account's owner is `program`); it is not read for one request.
/// `None` otherwise.
///
/// Each response stands on its own: records are authenticated in order, so a whole response at
/// position `i` is the server's answer to request `i` of the list, whatever came after it. A
/// consumer binding response `i` checks [`request::TEMPLATE`] against the list's digests
/// ([`pqtlsn_wire::digest::requests_digest`]) and its own request's digest at position `i`.
/// [`answer`] and [`result`] keep their meaning: the request's all-or-nothing outcome.
#[must_use]
pub fn response<'a, H: Sha256>(
    h: &H,
    program: &[u8; 32],
    data: &'a [u8],
    request: &[u8; 32],
    results: Results<'a>,
    i: usize,
) -> Option<Response<'a>> {
    use request::*;
    if !is_request(data) || !matches!(*data.get(STATE)?, FULFILLED | UNANSWERED | NO_ANSWER) {
        return None;
    }
    let (n, q) = (usize::from(*data.get(N_REQUESTS)?), usize::from(*data.get(N_QUERIES)?));
    if i >= n || i >= usize::from(*data.get(RESPONSES)?) || !(1..=MAX_QUERIES).contains(&q) {
        return None;
    }
    let results = if n > 1 {
        if results.address != results_address(h, program, &arr(data, REQUESTER)?, request)
            || results.data.len() != results_len(n, q)
            || results.data.get(..RESULTS_HEAD)? != request
        {
            return None;
        }
        results.data
    } else {
        &[]
    };
    let at = usize::try_from(u32_at(data, RESULTS)?).ok()?.checked_add((q - 1) * RESULT_ROW_LEN + i * ENTRY_LEN)?;
    let entry = data.get(at..at + ENTRY_LEN)?;
    if entry[ENTRY_FLAGS] & ENTRY_WHOLE == 0 || u32_at(entry, ENTRY_CODE)? != 0 {
        return None;
    }
    Some(Response {
        index: u8::try_from(i).ok()?,
        date_unix: u64_at(entry, ENTRY_DATE)?,
        slot: u64_at(data, RESULT_SLOT)?,
        first_match: entry[ENTRY_FLAGS] & ENTRY_FIRST_MATCH != 0,
        data,
        results,
    })
}

#[inline]
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    arr::<4>(b, at).map(u32::from_le_bytes)
}

#[cfg(test)]
mod tests {

    /// A request event's body is the request's state, code, response count, serving seat,
    /// submitter, check, limit crossing and first value as the account holds them, beside the address, kind and slot it
    /// is given: its length the fixed fields and the value's, the value cut at 128 bytes.
    #[test]
    fn a_request_event_carries_the_outcome_as_the_account_holds_it() {
        use super::{event, event::request as ev, request};
        let mut r = [0u8; request::HEAD_LEN];
        r[request::STATE] = request::FULFILLED;
        r[request::RESULT_CODE..request::RESULT_CODE + 4].copy_from_slice(&7u32.to_le_bytes());
        r[request::RESPONSES] = 3;
        r[request::SEAT..request::SEAT + 32].copy_from_slice(&[5; 32]);
        r[request::SUBMITTER..request::SUBMITTER + 32].copy_from_slice(&[6; 32]);
        r[request::RESULT_KIND] = 2;
        r[request::RESULT_LEN] = 4;
        r[request::RESULT_VALUE..request::RESULT_VALUE + 4].copy_from_slice(b"1234");
        r[request::CHECK] = request::CHECK_TAGS | request::CHECK_CLOSE;
        r[request::OVER] = 1;
        let (b, len) = event::request_event(&r, event::CONCLUDED, &[9; 32], 77).unwrap();
        assert_eq!(len, ev::VALUE + 4);
        assert_eq!(
            (b[ev::KIND], b[ev::STATE], &b[ev::CODE..ev::CODE + 4], b[ev::RESPONSES]),
            (event::CONCLUDED, request::FULFILLED, &7u32.to_le_bytes()[..], 3)
        );
        assert_eq!(
            (&b[ev::REQUEST..ev::REQUEST + 32], &b[ev::SEAT..ev::SEAT + 32], &b[ev::SUBMITTER..ev::SUBMITTER + 32]),
            (&[9u8; 32][..], &[5u8; 32][..], &[6u8; 32][..])
        );
        assert_eq!(
            (&b[ev::SLOT..ev::SLOT + 8], b[ev::RESULT_KIND], b[ev::RESULT_LEN], &b[ev::VALUE..len]),
            (&77u64.to_le_bytes()[..], 2, 4, &b"1234"[..])
        );
        assert_eq!((b[ev::CHECK], b[ev::OVER]), (request::CHECK_TAGS | request::CHECK_CLOSE, 1));
        r[request::RESULT_LEN] = 200;
        assert_eq!(event::request_event(&r, event::SETTLED, &[9; 32], 78).unwrap().1, ev::MAX_LEN, "a value is at most 128 bytes");
        assert!(event::request_event(&r[..request::HEAD_LEN - 1], event::SETTLED, &[9; 32], 78).is_none());
    }
    extern crate std;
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
        d[N_REQUESTS] = 1;
        let mut b = [addr.as_slice(), tpl].concat();
        assert_eq!(request_template(&H, &addr, &d, &b), Some(&tpl[..]));
        d[N_REQUESTS] = 2;
        assert_eq!(request_template(&H, &addr, &d, &b), None, "a list of one for a request of two");
        d[N_REQUESTS] = 1;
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
        // A list of the most requests of 1 KiB each fits.
        const { assert!(MAX_TEMPLATE == u16::MAX as usize && MAX_TEMPLATE >= MAX_REQUESTS * (1024 + 8)) };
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
        const {
            assert!(
                ATTEMPT + 4 == MAX_RESPONSE_RECORDS
                    && MAX_RESPONSE_RECORDS + 2 == N_REQUESTS
                    && N_REQUESTS + 1 == OVER
                    && OVER + 1 == MAX_RESPONSE_BYTES
                    && MAX_RESPONSE_BYTES + 4 == RESPONSES
                    && RESPONSES + 1 == RESULT_RESPONSE
                    && RESULT_RESPONSE + 1 == SUITE
                    && SUITE + 2 == SEAT_LINK_KEY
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
        d[N_REQUESTS] = 1;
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
            assert_eq!(
                Request::of(MODE_SELF, c, PAY_ON_ANSWER, ENGINES_ANY, ANSWER_PUBLIC, SUITE_CHACHA20_POLY1305).map(|r| request(&r)),
                verdict,
                "check {c}"
            );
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
            let rule = recs.iter().enumerate().fold(0, |r, (i, &(ok, last, c))| faulted::step(r, i as u32, ok, last, c, false));
            faulted::verdict(rule, recs.len() as u32, check, false)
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
        const { assert!(SEATS + 32 * MAX_SEATS == URL && RELEASE_LOCK + 32 == BUILDER_WALLET && OPENED_SLOT + 8 == N_PROVERS) };
        const {
            assert!(
                RESULT_VALUE + 128 == OPENED_SLOT && N_PROVERS + 24 == RELEASE_LOCK && BUFFER_LEN + 4 == RESULT_CODE && COMMIT_SLOT + 8 == PROVER_FEE
            )
        };
        const { assert!(SEAT_LINK_KEY + 32 == PROVERS && PROVERS + 32 * MAX_PROVERS == APPRAISAL) };
        const {
            assert!(
                MASKED_COMMIT == RECIPIENT + 32
                    && MASKED == MASKED_COMMIT + 32
                    && SEALED_PAD + SEALED_PAD_LEN == HEAD_LEN
                    && HEAD_LEN.is_multiple_of(8)
            )
        };
        const { assert!(SEALED_PAD_LEN == crate::release::MASKED_LEN + 48 && ANSWER == N_PROVERS + 1) };
    }

    /// Who may commit a request, at which slot ([`super::request::may_commit`]): the rule `Commit`
    /// applies at its slot and a seat at its finalized slot. The table runs over the mode, the
    /// list, the key and the slot, the window's edge slots and a reopened request among them.
    #[test]
    fn who_may_commit_at_which_slot() {
        use super::request::*;
        let (requester, a, b, c, stranger) = ([1u8; 32], [3u8; 32], [4u8; 32], [5u8; 32], [6u8; 32]);
        let request = |mode: u8, listed: &[[u8; 32]], opened: u64| {
            let mut d = [0u8; HEAD_LEN];
            d[..8].copy_from_slice(&MAGIC);
            d[MODE] = mode;
            d[REQUESTER..REQUESTER + 32].copy_from_slice(&requester);
            d[N_PROVERS] = listed.len() as u8;
            for (i, p) in listed.iter().enumerate() {
                d[PROVERS + 32 * i..PROVERS + 32 * (i + 1)].copy_from_slice(p);
            }
            d[OPENED_SLOT..OPENED_SLOT + 8].copy_from_slice(&opened.to_le_bytes());
            d
        };
        let w = PROVER_WINDOW_SLOTS;
        let opened = 1_000;
        let edge = opened + w;
        // (mode, list, key, slot, may commit)
        let rows: &[(u8, &[[u8; 32]], [u8; 32], u64, bool)] = &[
            // Self: the requester at any slot, nobody else.
            (MODE_SELF, &[], requester, 0, true),
            (MODE_SELF, &[], requester, edge, true),
            (MODE_SELF, &[], a, edge, false),
            // A pool request listing nobody: any key, the requester too, at any slot.
            (MODE_POOL, &[], stranger, opened, true),
            (MODE_POOL, &[], requester, 0, true),
            // One listed prover: it alone, to the deadline.
            (MODE_POOL, &[a], a, opened, true),
            (MODE_POOL, &[a], a, edge + 1_000_000, true),
            (MODE_POOL, &[a], stranger, edge, false),
            (MODE_POOL, &[a], stranger, u64::MAX, false),
            (MODE_POOL, &[a], requester, edge, false),
            // Fallbacks: the first at once; the others from the window's end on, not a slot before.
            (MODE_POOL, &[a, b, c], a, opened, true),
            (MODE_POOL, &[a, b, c], a, 0, true),
            (MODE_POOL, &[a, b, c], b, opened, false),
            (MODE_POOL, &[a, b, c], b, edge - 1, false),
            (MODE_POOL, &[a, b, c], b, edge, true),
            (MODE_POOL, &[a, b, c], c, edge - 1, false),
            (MODE_POOL, &[a, b, c], c, edge, true),
            (MODE_POOL, &[a, b, c], stranger, edge, false),
            (MODE_POOL, &[a, b, c], stranger, u64::MAX, false),
            // An unknown mode: nobody.
            (2, &[], requester, edge, false),
        ];
        for (i, &(mode, listed, key, slot, want)) in rows.iter().enumerate() {
            assert_eq!(may_commit(&request(mode, listed, opened), &key, slot), want, "row {i}");
        }
        // The first slot each key may commit at.
        let d = request(MODE_POOL, &[a, b], opened);
        assert_eq!((commit_from(&d, &a), commit_from(&d, &b), commit_from(&d, &stranger)), (Some(0), Some(edge), None));
        assert_eq!(provers(&d), Some(&[a, b][..]));
        // A reopened request (OPENED_SLOT moved to the Reopen's slot): the window starts again, so a
        // fallback that could commit before the reopen waits once more.
        let reopened = edge + 500;
        let d = request(MODE_POOL, &[a, b], reopened);
        assert!(!may_commit(&d, &b, edge + 600) && may_commit(&d, &a, edge + 600));
        assert!(!may_commit(&d, &b, reopened + w - 1) && may_commit(&d, &b, reopened + w));
        // A window that would pass u64::MAX saturates: never earlier than its start.
        let d = request(MODE_POOL, &[a, b], u64::MAX - 1);
        assert_eq!(commit_from(&d, &b), Some(u64::MAX));
        // A count past MAX_PROVERS is no list: nobody may commit, the first listed included.
        let mut d = request(MODE_POOL, &[a], opened);
        d[N_PROVERS] = MAX_PROVERS as u8 + 1;
        assert_eq!((provers(&d), may_commit(&d, &a, edge), may_commit(&d, &stranger, edge)), (None, false, false));
        // Not a request account: nobody.
        let d = request(MODE_POOL, &[], opened);
        assert!(!may_commit(&d[..HEAD_LEN - 1], &stranger, edge));
    }

    /// Settlement pays the escrow out whole, by the table of [`super::payout`]: the bond back on
    /// every outcome but FAULTED, the seat paid when its release landed and the request concluded
    /// but for NO_ANSWER unchecked, nobody but the requester on expiry or for a release settled
    /// unopened.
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
        // Released and never opened: nothing was computed, so nobody is paid; the bond back.
        assert_eq!(payout(&d, RELEASED), p(bond, 0, 0, pf + sf + bp + bs));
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

    /// INCOMPLETE pays nobody, the bond back, checked or not; every other NO_ANSWER under the
    /// check pays the seat (the control); OVER_LIMIT is an UNANSWERED outcome and pays as one.
    #[test]
    fn incomplete_pays_nobody_and_over_limit_pays_as_unanswered() {
        use super::request::*;
        use super::{payout, Payout};
        let (pf, sf, bp, bs) = (1_000_000u64, 100_000u64, 50_000u64, 5_000u64);
        let mut d = [0u8; HEAD_LEN];
        d[..8].copy_from_slice(&MAGIC);
        for (at, v) in [(PROVER_FEE, pf), (SEAT_FEE, sf), (BUILDER_ON_PROVER, bp), (BUILDER_ON_SEAT, bs)] {
            d[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        d[MODE] = MODE_POOL;
        d[CHECK] = CHECK_TAGS | CHECK_CLOSE;
        d[SUBMITTER] = 1;
        let bond = sf + bs;
        let p = |prover, seat, builders, requester| Some(Payout { prover, seat, builders, requester });
        let code = |d: &mut [u8; HEAD_LEN], c: u32| d[RESULT_CODE..RESULT_CODE + 4].copy_from_slice(&c.to_le_bytes());
        code(&mut d, INCOMPLETE);
        assert_eq!(payout(&d, NO_ANSWER), p(bond, 0, 0, pf + sf + bp + bs), "nobody is paid; the bond goes back");
        code(&mut d, 0x100 | 7);
        assert_eq!(payout(&d, NO_ANSWER), p(bond, sf, bs, pf + bp), "a cut message under the check: the seat");
        d[CHECK] = 0;
        code(&mut d, INCOMPLETE);
        assert_eq!(payout(&d, NO_ANSWER), p(0, 0, 0, pf + sf + bp + bs), "unchecked: no bond, nobody paid");
        d[CHECK] = CHECK_TAGS | CHECK_CLOSE;
        code(&mut d, OVER_LIMIT);
        assert_eq!(payout(&d, UNANSWERED), p(pf + bond, sf, bp + bs, 0), "over the limit under PAY_ON_ANSWER: both workers");
        d[PROVER_PAY] = PAY_ON_MATCH;
        assert_eq!(payout(&d, UNANSWERED), p(bond, sf, bs, pf + bp), "under PAY_ON_MATCH: the seat");
        assert_ne!(OVER_LIMIT & 0xff00, 0, "outside every extractor code");
        assert_eq!(INCOMPLETE & 0xff, 9);
    }

    /// The host's SHA-256, for the results account's address.
    struct Sha;
    impl pqtlsn_sbf_crypto::hkdf::Sha256 for Sha {
        fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
            pqtlsn_crypto::sha2::sha256(&parts.concat())
        }
    }
    /// The program and requester of [`batch`]'s requests.
    const PROGRAM: [u8; 32] = [0x9d; 32];
    const REQUESTER_KEY: [u8; 32] = [0x51; 32];

    /// A request of `n` requests and 2 queries concluded in `state` after `whole` whole responses,
    /// its results account for the request at `addr`; entry `i` matched unless `i` is in `failed`.
    fn batch(n: usize, state: u8, whole: u8, failed: &[usize], addr: &[u8; 32]) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        use super::request::*;
        let q = 2;
        let rows = 2_000;
        let mut d = std::vec![0u8; rows + RESULT_ROW_LEN + n * ENTRY_LEN];
        d[..8].copy_from_slice(&MAGIC);
        d[REQUESTER..REQUESTER + 32].copy_from_slice(&REQUESTER_KEY);
        d[STATE] = state;
        d[N_QUERIES] = q as u8;
        d[N_REQUESTS] = n as u8;
        d[RESPONSES] = whole;
        d[RESULTS..RESULTS + 4].copy_from_slice(&(rows as u32).to_le_bytes());
        d[RESULT_SLOT..RESULT_SLOT + 8].copy_from_slice(&9u64.to_le_bytes());
        // Response 0: query 0 in the head, query 1 in the row.
        d[RESULT_KIND] = 2;
        d[RESULT_LEN] = 3;
        d[RESULT_VALUE..RESULT_VALUE + 3].copy_from_slice(b"r00");
        d[rows + 4] = 2;
        d[rows + 5] = 3;
        d[rows + 8..rows + 11].copy_from_slice(b"r01");
        for i in 0..usize::from(whole) {
            let e = rows + RESULT_ROW_LEN + i * ENTRY_LEN;
            d[e + ENTRY_FLAGS] = ENTRY_WHOLE;
            d[e + ENTRY_DATE..e + ENTRY_DATE + 8].copy_from_slice(&(1_000 + i as u64).to_le_bytes());
            if failed.contains(&i) {
                d[e + ENTRY_CODE..e + ENTRY_CODE + 4].copy_from_slice(&5u32.to_le_bytes());
            }
        }
        let mut r = std::vec![0u8; results_len(n, q)];
        if n > 1 {
            r[..32].copy_from_slice(addr);
            for i in 1..n {
                for k in 0..q {
                    let at = RESULTS_HEAD + ((i - 1) * q + k) * RESULT_ROW_LEN;
                    r[at + 4] = 2;
                    r[at + 5] = 3;
                    r[at + 8..at + 11].copy_from_slice(&[b'r', b'0' + i as u8, b'0' + k as u8]);
                }
            }
        }
        (d, r)
    }

    /// Each whole, matched response reads on its own, in FULFILLED, UNANSWERED and NO_ANSWER
    /// alike; not past the responses read, not one that did not match, not in FAULTED, not with
    /// another request's results account, nor with an account of the right head and length at any
    /// address but the one derived for the request (its response buffer carries the same head).
    #[test]
    fn a_response_reads_on_its_own_when_whole_and_matched() {
        use super::request::*;
        use super::{response, Results};
        let addr = [3u8; 32];
        let at = results_address(&Sha, &PROGRAM, &REQUESTER_KEY, &addr);
        let read = |d: &[u8], r: &[u8], i: usize| response(&Sha, &PROGRAM, d, &addr, Results { address: at, data: r }, i).map(|x| x.date_unix);
        let (d, r) = batch(4, FULFILLED, 4, &[], &addr);
        for i in 0..4 {
            let x = response(&Sha, &PROGRAM, &d, &addr, Results { address: at, data: &r }, i).unwrap();
            assert_eq!((x.index as usize, x.date_unix, x.slot, x.n_queries()), (i, 1_000 + i as u64, 9, 2));
            for k in 0..2 {
                assert_eq!(x.value(k).unwrap().value, &[b'r', b'0' + i as u8, b'0' + k as u8], "response {i} query {k}");
            }
            assert_eq!(x.value(2), None);
        }
        assert_eq!(read(&d, &r, 4), None, "past the list");
        assert_eq!(response(&Sha, &PROGRAM, &d, &[4; 32], Results { address: at, data: &r }, 1), None, "another request's results");
        assert_eq!(read(&d, &r[..r.len() - 1], 1), None, "a short results account");
        // The same bytes at any other address: the request's response buffer, say, whose head
        // `Commit` sets to the request and whose length its submitter chose.
        let buffer = super::request::results_address(&Sha, &PROGRAM, &[0x77; 32], &addr);
        assert_eq!(response(&Sha, &PROGRAM, &d, &addr, Results { address: buffer, data: &r }, 1), None, "not the derived address");
        assert_eq!(response(&Sha, &[0x9e; 32], &d, &addr, Results { address: at, data: &r }, 1), None, "derived under another program");
        // A 429 at response 2: the others stand.
        let (d, r) = batch(4, UNANSWERED, 4, &[2], &addr);
        assert!(read(&d, &r, 1).is_some() && read(&d, &r, 3).is_some());
        assert_eq!(read(&d, &r, 2), None);
        // Two whole of four, then the stream ended: entries 0 and 1.
        let (d, r) = batch(4, NO_ANSWER, 2, &[], &addr);
        assert!(read(&d, &r, 0).is_some() && read(&d, &r, 1).is_some());
        assert_eq!(read(&d, &r, 2), None);
        for state in [FAULTED, EXPIRED, RELEASED, OPEN] {
            let (d, r) = batch(4, state, 4, &[], &addr);
            assert_eq!(read(&d, &r, 0), None, "state {state}");
        }
        // One request: no results account, and response 0 is the head's.
        let (d, _) = batch(1, FULFILLED, 1, &[], &addr);
        assert_eq!(response(&Sha, &PROGRAM, &d, &addr, Results::NONE, 0).unwrap().value(1).unwrap().value, b"r01");
    }

    /// A template list: one encoding is its own digest; several are the list digest of theirs; a
    /// list that is cut, has trailing bytes or holds a request longer than one record is none.
    #[test]
    fn a_template_list_digests_as_the_list_of_its_requests() {
        use super::request::*;
        use crate::test_hash::H;
        use pqtlsn_wire::digest::{requests_digest, template_digest};
        let one = |t: &[u8]| [&(t.len() as u32).to_be_bytes()[..], t, &0u32.to_be_bytes()].concat();
        let (a, b) = (one(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n"), one(b"GET /b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"));
        assert_eq!(list_digest(&H, &a), Some((template_digest(&H, &a), 1)));
        let ab = [a.clone(), b.clone()].concat();
        let want = requests_digest(&H, &[template_digest(&H, &a), template_digest(&H, &b)]).unwrap();
        assert_eq!(list_digest(&H, &ab), Some((want, 2)));
        assert_eq!(template_text(split_template(&ab).unwrap().1), &b[4..b.len() - 4]);
        assert_eq!(list_digest(&H, &ab[..ab.len() - 1]), None, "cut");
        assert_eq!(list_digest(&H, &[ab.as_slice(), &[0]].concat()), None, "trailing byte");
        assert_eq!(list_digest(&H, &[]), None, "empty");
        assert_eq!(list_digest(&H, &a.repeat(MAX_REQUESTS)).map(|x| x.1), Some(MAX_REQUESTS));
        assert_eq!(list_digest(&H, &a.repeat(MAX_REQUESTS + 1)), None, "more than the most");
        let long = one(&std::vec![b'x'; pqtlsn_wire::records::MAX_REQUEST_RECORD + 1]);
        assert_eq!(list_digest(&H, &long), None, "longer than one record");
        // With private ranges (a self request's encoding): skipped as the encoding says.
        let holes = [&4u32.to_be_bytes()[..], b"abcd", &1u32.to_be_bytes(), &0u32.to_be_bytes(), &2u32.to_be_bytes()].concat();
        assert_eq!(split_template(&holes), Some((&holes[..], &[][..])));
        let mut seeds = [results_seed(&[0xab; 32]), template_seed(&[0xab; 32]), buffer_seed(&[0xab; 32])];
        seeds.sort();
        assert!(seeds.windows(2).all(|w| w[0] != w[1]) && results_seed(&[0xab; 32])[0] == b'r');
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
