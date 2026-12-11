//! The sol-pqtlsn program's accounts as other parties read them: fixed offsets, integers
//! little-endian, every account opening with an 8-byte magic. Only the fields a seat, a prover or a
//! consumer program needs are laid out here; the request account's opening state (past
//! [`request::HEAD_LEN`]) is the program's own, except the template's bytes at its end
//! ([`request::template_bytes`]).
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
/// (review K1, 2026-12-10). A release therefore need not name the key it was signed under: a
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
}

#[inline]
fn arr<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at + N)?.try_into().ok()
}

#[inline]
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    arr::<8>(b, at).map(u64::from_le_bytes)
}

/// A seat: one notary's Jorts Everyday80 key, which signs the releases of the sessions it serves.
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
/// is this seat: the seat's Jorts key signs only releases (a leaf each), so it cannot vouch for a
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
/// the program checks on every release and clears only for a key no seat held before ([`key`]).
pub mod seat {
    pub const MAGIC: [u8; 8] = *b"PQSLSEA2";
    /// A seat made before the link key was in the account ([`RETIRED_LEN`] bytes, the same fields
    /// up to [`BUMP`]). No prover can tell who answers for it, so nothing takes it as a seat: no
    /// request is created or released under it and it is not attested. Its owner is still read
    /// ([`owner`]), for the fee of a release it made before, and still closes it.
    pub const RETIRED_MAGIC: [u8; 8] = *b"PQSLSEA1";
    pub const RETIRED_LEN: usize = 289;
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
    /// The genesis hash the owner declared at `CreateSeat`, which every statement must carry. The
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
    /// never rotated and never released ([`EPOCH`] zero, no bit of [`LEAVES`] set). From then on
    /// the seat never rotates (`RotateSeatRoot` refuses it) and releases only until that time
    /// (`Release` and `FactRelease` refuse it afterwards, until it registers a fresh quote). So
    /// every release an attested seat lands is signed by the one key its record names, while a
    /// registration of it counted: what `crate::attest::attested_answer` rests on.
    ///
    /// These bytes held a count of unsettled requests before any seat of this layout existed, and
    /// nothing wrote them since: every seat created before this field reads zero.
    pub const ATTESTED_UNTIL: usize = 148; // u32
    /// Last slot at which the seat's key may attest; set at creation and rotation, lowered by
    /// `ExpireSeat`.
    pub const EXPIRY: usize = 152; // u64
    /// One bit per leaf of the current root: set when the leaf signed on-chain.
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
    pub fn link_key_hash<H: crate::Keccak>(h: &H, link_key: &[u8]) -> [u8; 32] {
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

    /// The owner of a seat account's data, live, retired or closed (its tombstone keeps the owner,
    /// who is still paid for the releases it made); `None` for anything else.
    #[must_use]
    pub fn owner(data: &[u8]) -> Option<[u8; 32]> {
        match (data.get(..8)?, data.len()) {
            (m, LEN) if m == MAGIC => super::arr(data, OWNER),
            (m, RETIRED_LEN) if m == RETIRED_MAGIC => super::arr(data, OWNER),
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
    pub fn digest<H: crate::Keccak>(h: &H, owner: &[u8; 32], created: &[u8]) -> Option<[u8; 32]> {
        (created.len() == CREATE_LEN).then(|| h.hashv(&[DIGEST_DOMAIN, owner, created]))
    }
}

/// A request. Its seat reads [`request::STATE`], [`request::SEAT`], [`request::SUBMITTER`],
/// [`request::TEMPLATE`], [`request::STATEMENT_DIGEST`], [`request::RESP_COMMIT`],
/// [`request::N_RECORDS`] and [`request::COMMIT_SLOT`]; a pool prover reads the terms and the
/// template's bytes ([`request::template_bytes`]); a consumer reads [`request::STATE`] and the
/// result.
///
/// The escrow holds [`request::PROVER_FEE`] plus [`request::SEAT_FEE`], and the builders' share of
/// each ([`request::BUILDER_ON_PROVER`], [`request::BUILDER_ON_SEAT`]: [`request::BUILDER_BPS`] of
/// the fee, floored), each share paid to the builders only with the fee it is a share of
/// ([`fees`]). No amount moves from one party to another unless the outcome can be reached only by
/// that party deviating; every other outcome returns each amount to whoever posted it (see the
/// states below).
pub mod request {
    pub const MAGIC: [u8; 8] = *b"PQSLREQC";

    /// Mode B: any prover may claim the request ([`PROVER`] zero), or only the one it names.
    /// The request's shape is [`SHAPE_JOINT`]: a pool prover is a stranger, and a tail would let
    /// it (or under a proved tail the seat) choose the body of the question.
    pub const MODE_POOL: u8 = 0;
    /// Mode A: the requester is its own prover. The request is [`CLAIMED`] by its creator at
    /// creation, with no claim window: only the requester commits, until the deadline.
    pub const MODE_SELF: u8 = 1;

    /// Created in [`MODE_POOL`], waiting for a prover; also a pool request whose claim lapsed with
    /// nothing sealed (`Settle` reopens it; a `Claim` on such a request reopens and claims it at
    /// once, so a lapsed claim needs nobody's separate transaction).
    pub const OPEN: u8 = 0;
    /// The submitter is fixed: the prover that claimed it, or the requester itself in
    /// [`MODE_SELF`]. Only it may commit. After `Commit` (the statement, a buffer of the declared
    /// [`BUFFER_LEN`]) it is still claimed while the submitter writes the response into the
    /// buffer, until `Seal` posts the pad and fixes the response.
    pub const CLAIMED: u8 = 1;
    /// Sealed: the statement, the response commitment `R = Keccak-256(buffer)` and the pad are
    /// on-chain and the buffer can no longer change; the seat posts its release (its masked secret
    /// and its signature over both).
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
    /// No outcome in time. Which one is in [`RESULT_CODE`]:
    /// * [`EXPIRED_UNCOMMITTED`]: the deadline passed with nothing sealed. Both fees return to
    ///   the requester.
    /// * [`EXPIRED_SEAT_SILENT`]: committed, but no release by [`release_end`]: fees to the
    ///   requester, and the seat logged as silent (`pqtlsn/silent`).
    /// * [`EXPIRED_FACT_UNPOSTED`]: under [`DISCLOSE_FACT`], committed, but the submitter posted no
    ///   fact by [`release_end`], so the seat had nothing to sign: the same payments, nobody
    ///   logged.
    /// * [`EXPIRED_RETIRED_LAYOUT`]: a request of a [`RETIRED`] layout that had not concluded when
    ///   the program was upgraded past its layout, settled at once (no instruction but `Settle`
    ///   and the closes serves it any more): both fees to the requester, nobody logged.
    pub const EXPIRED: u8 = 7;
    /// Under [`CHECK_TAGS`]: the committed records hold one the submitter's own commit rule refuses,
    /// read on-chain under the released secret: a record failing its tag, a padded record (its last
    /// plaintext byte zero, which the check cannot see past), a content type other than handshake
    /// and application data, an alert other than a 3-byte `close_notify`, a record after the
    /// `close_notify`, or under [`CHECK_CLOSE`] no `close_notify` at the end ([`RESULT_CODE`]:
    /// `record << 8 | kind`, the kind in [`faulted`]). An honest prover saw each of these in the
    /// computation and did not commit; nobody but the submitter can commit. Only records before the
    /// first `KeyUpdate` are judged: the check runs under the first application secret. Prover fee
    /// back to the requester; the seat's fee to its owner (its release was honest work); in
    /// [`MODE_POOL`] the prover's bond ([`bond`]) to the requester.
    pub const FAULTED: u8 = 8;

    pub const EXPIRED_UNCOMMITTED: u32 = 1;
    pub const EXPIRED_SEAT_SILENT: u32 = 2;
    // 3 retired (a released request not streamed in time: anyone opens the sealed buffer).
    pub const EXPIRED_FACT_UNPOSTED: u32 = 4;
    pub const EXPIRED_RETIRED_LAYOUT: u32 = 5;

    /// The kinds of a [`FAULTED`] outcome (the low byte of [`RESULT_CODE`]; the record's index
    /// above it). Each is a refusal of `pqtlsn_mpc::respcheck::commit_rule`.
    pub mod faulted {
        /// A committed record fails its tag.
        pub const BAD_TAG: u32 = 1;
        /// A committed record's last plaintext byte is zero (padding hides its type from the check).
        pub const PADDED: u32 = 2;
        /// A content type other than handshake, application data and a `close_notify`.
        pub const CONTENT_TYPE: u32 = 3;
        /// An alert record that is not a 3-byte `close_notify` (a fatal alert, or malformed).
        pub const ALERT: u32 = 4;
        /// A record committed after the `close_notify`.
        pub const AFTER_CLOSE: u32 = 5;
        /// Under [`super::CHECK_CLOSE`], the committed records do not end in a `close_notify`.
        pub const NO_CLOSE: u32 = 6;
    }

    /// The response check's commit rule, one record at a time: the rule the prover applies to the
    /// check's verdicts before it commits (`pqtlsn_mpc::respcheck::commit_rule`) and the one `Open`
    /// applies to what was committed, so both judge by this code. `rule` starts at 0; a record is
    /// `index` with its tag valid or not, its last inner-plaintext byte `last` (the content type
    /// unless it was padded), and `close_notify` whether its inner plaintext is the three bytes of
    /// an alert with description 0. Handshake and application data pass; a `close_notify` closes
    /// ([`RULE_CLOSED`]); anything after it, or anything else, is refused: `index << 8 | kind`
    /// ([`faulted`]), which stays.
    #[must_use]
    pub const fn rule_step(rule: u32, index: u32, tag_ok: bool, last: u8, close_notify: bool) -> u32 {
        if rule_refusal(rule) != 0 {
            return rule;
        }
        let kind = if !tag_ok {
            faulted::BAD_TAG
        } else if rule & RULE_CLOSED != 0 {
            faulted::AFTER_CLOSE
        } else {
            match last {
                22 | 23 => 0,
                21 if close_notify => return rule | RULE_CLOSED,
                21 => faulted::ALERT,
                0 => faulted::PADDED,
                _ => faulted::CONTENT_TYPE,
            }
        };
        if kind == 0 {
            rule
        } else {
            rule | kind | (if index < 0x7f_ffff { index } else { 0x7f_ffff }) << 8
        }
    }

    /// [`rule_step`]'s state bit: a `close_notify` passed.
    pub const RULE_CLOSED: u32 = 1 << 31;

    /// The refusal's kind in a [`rule_step`] state (0 none).
    #[must_use]
    pub const fn rule_refusal(rule: u32) -> u32 {
        rule & 0xff
    }

    /// The rule's verdict on all `records` (at least one) judged into `rule` under the request's
    /// [`CHECK`]: `Some(index << 8 | kind)` for the first refusal, or under [`CHECK_CLOSE`]
    /// `Some(last << 8 | NO_CLOSE)` for records that do not end in a `close_notify`; `None` when the
    /// rule admits them (or there is no check).
    #[must_use]
    pub const fn rule_verdict(rule: u32, records: u32, check: u8) -> Option<u32> {
        if check & CHECK_TAGS == 0 {
            return None;
        }
        if rule_refusal(rule) != 0 {
            return Some(rule & !RULE_CLOSED);
        }
        if check & CHECK_CLOSE != 0 && rule & RULE_CLOSED == 0 {
            let last = records.saturating_sub(1);
            return Some(faulted::NO_CLOSE | (if last < 0x7f_ffff { last } else { 0x7f_ffff }) << 8);
        }
        None
    }

    /// Largest response buffer a `Commit` declares: a 16 KiB record and its overhead, four times.
    pub const MAX_BUFFER: u32 = 4 * (5 + (1 << 14) + 256);
    /// Slots after the commitment in which the seat may still release, if that is later than
    /// the deadline: it releases only after it reads the commitment (at finalized commitment
    /// about 32 slots, if its operator waits for that) and, under the asymmetric engine, after the
    /// proof verifies, so a commitment just before the deadline must not make an honest seat
    /// silent (sol-review-3 M1).
    pub const RELEASE_WINDOW_SLOTS: u64 = 150;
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
    /// Longest template ([`TEMPLATE_LEN`]) a request stores.
    pub const MAX_TEMPLATE: usize = 4096;
    /// Longest server name ([`crate::digest::server_id`]).
    pub const MAX_SERVER_NAME: usize = 255;

    /// The last slot the seat's release can land for a commitment at `commit_slot`; a correct
    /// release until then is paid [`SEAT_FEE`].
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
    pub const ENGINE: usize = 12; // u8
    /// 1 once the escrow was paid out for the outcome in [`STATE`].
    pub const SETTLED: usize = 13; // u8
    /// 1 once the buffer is sealed (`Seal`: the request is then [`COMMITTED`]).
    pub const SEALED: usize = 14; // u8
    /// How many queries the request asks of the one response, 1 to [`MAX_QUERIES`]; their bytes
    /// are at [`QUERY`], [`QUERY_STRIDE`] apart.
    pub const N_QUERIES: usize = 15; // u8
    pub const NONCE: usize = 16; // u64
    pub const REQUESTER: usize = 24; // 32
    /// The seat ([`super::seat`]) whose release the request takes, and who is paid
    /// [`SEAT_FEE`].
    pub const SEAT: usize = 56; // 32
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
    /// `Statement::digest` (`D_C`), set at commit: what the seat signs.
    pub const STATEMENT_DIGEST: usize = 216; // 32
    /// The response records' commitment `R`, set at commit.
    pub const RESP_COMMIT: usize = 248; // 32
    pub const SATS_COMMIT: usize = 280; // 32
    pub const SID: usize = 312; // 32
    /// Who paid the rent of the request and its escrow: `CloseRequest` returns it there.
    pub const PAYER: usize = 344; // 32
    /// The prover's pad on the released secret, set at `Seal` once it opens [`PAD_COMMIT`]: the
    /// secret is the seat's released masked secret xor this. Not before the response is fixed:
    /// with the pad, the seat's `SATS_0 xor pad` is the secret, and a seat holding it before `R`
    /// could seal records of its own for an on-path party.
    pub const PAD: usize = 376; // 32
    /// The response buffer: an account the submitter created for the program (in the transaction
    /// of `Commit`, its rent the submitter's) of [`BUFFER_HEAD`] + [`BUFFER_LEN`] bytes, at
    /// `create_with_seed(submitter, buffer_seed(request), program)`, whose head `Commit` sets to
    /// this request's address; the records follow it.
    pub const BUFFER: usize = 408; // 32
    /// Under [`DISCLOSE_FACT`], the digest of the fact the submitter posted
    /// (`crate::fact::FactBody::digest`), which the seat's fact release must sign.
    pub const FACT_DIGEST: usize = 440; // 32
    pub const CREATED_SLOT: usize = 472; // u64
    /// The last slot for a commitment.
    pub const DEADLINE_SLOT: usize = 480; // u64
    /// The slot the submitter was fixed: the claim, or the creation in [`MODE_SELF`].
    pub const CLAIM_SLOT: usize = 488; // u64
    pub const COMMIT_SLOT: usize = 496; // u64
    /// Slots after the claim within which the commitment must land; past it with no commitment a
    /// pool request reopens. In [`MODE_SELF`] the deadline less the creation slot.
    pub const CLAIM_WINDOW: usize = 504; // u64
    /// DREGG base units paid to the prover on [`FULFILLED`], and on [`UNANSWERED`] under
    /// [`PAY_ON_ANSWER`] ([`PROVER_PAY`]).
    pub const PROVER_FEE: usize = 512; // u64
    /// DREGG base units paid to the seat's owner when its release lands by [`release_end`].
    pub const SEAT_FEE: usize = 520; // u64
    /// The slot of `Settle` (0 before): [`CLOSE_GRACE`] runs from it.
    pub const SETTLE_SLOT: usize = 528; // u64
    pub const RESULT_SLOT: usize = 536; // u64
    /// The server's `Date` header as unix seconds (0 without one), in [`FULFILLED`] and in
    /// [`UNANSWERED`]: there, an authenticated "as of this date the server returned no such
    /// value".
    pub const RESULT_DATE: usize = 544; // u64
    pub const N_RECORDS: usize = 552; // u32
    /// The response buffer's declared length ([`BUFFER`]), set at `Commit`; zero before it and
    /// once `CloseBuffer` returned its rent to the submitter.
    pub const BUFFER_LEN: usize = 556; // u32
    /// The outcome's code: 0 in [`FULFILLED`]; in [`UNANSWERED`] the code of the first query that
    /// did not match ([`RESULT_QUERY`] says which); in [`NO_ANSWER`] / [`EXPIRED`] why.
    pub const RESULT_CODE: usize = 560; // u32
    /// Where the result rows of queries 1.. begin ([`result`]): `N_QUERIES - 1` rows of
    /// [`RESULT_ROW_LEN`] bytes, a row's code at 0 (u32), its kind at 4, its length at 5, its
    /// value at 8.
    pub const RESULTS: usize = 564; // u32
    /// Length of the template's bytes, stored at the account's end ([`template_bytes`]); 0 when
    /// only the digest is stored ([`MODE_SELF`] may keep its template to itself).
    pub const TEMPLATE_LEN: usize = 568; // u16
    pub const URL_LEN: usize = 570; // u16
    /// The request's POLICY, fixed at creation and returned by [`super::answer`]: how the request
    /// is sent ([`REQUEST_SHAPE`]) and what of the response is disclosed ([`DISCLOSURE`], with
    /// [`FACT_POLICY`] for a fact), with [`MODE`], [`CHECK`] and [`PROVER_PAY`]. Which policies
    /// exist, and which sessions serve each, is one table (`crate::combos`: `request` at
    /// `CreateRequest`, `serve` at the seat's hello and at `Commit`), not a rule kept here. The
    /// statement names the request account, so it is bound to this policy too.
    pub const REQUEST_SHAPE: usize = 572; // u8
    pub const DISCLOSURE: usize = 573; // u8
    /// Under [`DISCLOSE_FACT`]: 0 until the submitter posts its fact, then 1 + the output.
    pub const FACT_POSTED: usize = 574; // u8
    /// Query 0's result (queries 1.. are in the rows at [`RESULTS`]): its JSON type, or 0 for a
    /// byte range, its length and its bytes; set when it matched, in [`FULFILLED`] and
    /// [`UNANSWERED`] alike.
    pub const RESULT_KIND: usize = 575; // u8
    pub const RESULT_LEN: usize = 576; // u8
    /// In [`UNANSWERED`], the first query that did not match.
    pub const RESULT_QUERY: usize = 577; // u8
    /// Under [`DISCLOSE_FACT`], the predicate and its constant
    /// (`crate::fact::FactPolicy::to_bytes`); zero otherwise.
    pub const FACT_POLICY: usize = 578; // 34
    pub const RESULT_VALUE: usize = 612; // 128
    /// In [`MODE_POOL`], the only key that may claim, or zero for any; zero in [`MODE_SELF`].
    pub const PROVER: usize = 740; // 32
    /// The statement's pad commitment (`crate::digest::pad_commitment`), set at `Commit`; `Seal`
    /// takes the pad and salt that open it ([`PAD`]). Under [`DISCLOSE_FACT`] it is never opened:
    /// the seat releases no secret, only its signature on the posted fact, so `Seal` takes a zero
    /// pad and salt and the commitment stays the session's, read by nothing on-chain (review Q2).
    pub const PAD_COMMIT: usize = 772; // 32
    pub const URL: usize = 804; // up to MAX_URL
    pub const MAX_URL: usize = 180;
    /// DREGG base units paid to the builders ([`BUILDER_OWNER_MAINNET`]) when [`PROVER_FEE`] is
    /// paid to the prover: [`builder_share`] of it, computed and escrowed at `CreateRequest` and
    /// read from here at `Settle`, so a later program never changes what a funded request pays.
    pub const BUILDER_ON_PROVER: usize = 984; // u64
    /// The same for [`SEAT_FEE`], paid when the seat's owner is paid.
    pub const BUILDER_ON_SEAT: usize = 992; // u64
    /// When the prover is paid, part of the request's policy (returned by [`super::answer`]):
    /// [`PAY_ON_ANSWER`] or [`PAY_ON_MATCH`]. The requester chooses it at creation; it decides only
    /// [`UNANSWERED`] (a [`FULFILLED`] request always pays the prover, any other outcome never
    /// does). [`PAY_ON_ANSWER`] in [`MODE_SELF`], which has no prover fee. Absent from
    /// [`RETIRED`] layouts before v11: [`prover_pay`] reads [`PAY_ON_ANSWER`], which those layouts
    /// applied.
    pub const PROVER_PAY: usize = 1000; // u8
    /// The response check the request demands, part of its policy (returned by [`super::answer`]),
    /// fixed at creation: 0, [`CHECK_TAGS`], or [`CHECK_TAGS`] | [`CHECK_CLOSE`] (`crate::combos::Check`).
    /// Under [`CHECK_TAGS`] the prover and the seat check every response record's tag inside the
    /// computation before the prover commits (`pqtlsn_mpc::respcheck`), and the prover commits only
    /// what its commit rule admits (`respcheck::commit_rule`); `Open` applies the same rule to what
    /// was committed, so a committed record the rule refuses is the submitter's doing:
    /// [`FAULTED`]. In [`MODE_POOL`] the prover posts a bond at `Claim` ([`bond`]). The statement
    /// names the request account, so the seat's signature is over a request with this policy. Zero
    /// in requests written before it (v12 kept the byte zero), and absent before v11: [`check`]
    /// reads 0. Bytes 1002 to 1007 are zero.
    pub const CHECK: usize = 1001; // u8
    /// [`CHECK`] bit: the response's records are checked in the computation, and a committed record
    /// that fails the commit rule on-chain is [`FAULTED`].
    pub const CHECK_TAGS: u8 = 1;
    /// [`CHECK`] bit, only with [`CHECK_TAGS`]: the committed records must end in the server's
    /// authenticated `close_notify` (a stream that stops without one is [`FAULTED`]), so a path
    /// that cuts the stream after a whole record gets no outcome but expiry.
    pub const CHECK_CLOSE: u8 = 2;
    /// The builders' wallet whose associated DREGG account `CreateRequest` checked and escrowed
    /// the builders' shares for (the build's wallet then); `Settle` pays those shares to that
    /// wallet's associated account and nowhere else, so a later build with another wallet never
    /// redirects them (review F3). Absent from [`RETIRED`] layouts before v12: [`builder_wallet`]
    /// reads `None`, and `Settle` pays the running build's wallet, as those layouts did.
    pub const BUILDER_WALLET: usize = 1008; // 32
    pub const HEAD_LEN: usize = 1040;

    /// A layout of the request account: its magic and the length of its head. The head is
    /// append-only: a new layout keeps every field of the one before at its offset and only adds
    /// fields after its head, and the tail (the queries at the head's end, the opening state, the
    /// result rows, the template's bytes) follows the head as it always did. So a field `at` of
    /// `width` bytes is in a layout iff `at + width <= head_len` ([`Layout::has`]), and an account
    /// of a [`RETIRED`] layout reads with this module's offsets, each field it lacks at its
    /// documented default. A layout change that moved a field could not be described this way:
    /// make it append-only, or give [`Layout`] the moved offset.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Layout {
        pub magic: [u8; 8],
        pub head_len: usize,
    }

    impl Layout {
        /// Whether `width` bytes at `at` are in this layout's head.
        #[must_use]
        pub const fn has(&self, at: usize, width: usize) -> bool {
            at + width <= self.head_len
        }
        /// This program's own layout, the one every instruction serves.
        #[must_use]
        pub const fn is_current(&self) -> bool {
            self.head_len == HEAD_LEN && u64::from_le_bytes(self.magic) == u64::from_le_bytes(MAGIC)
        }
        /// Where the queries begin (the head's end).
        #[must_use]
        pub const fn query(&self) -> usize {
            self.head_len
        }
        /// How much longer the current layout's head is: a tail offset of the current layout less
        /// this is the same tail offset in this layout.
        #[must_use]
        pub const fn shift(&self) -> usize {
            HEAD_LEN - self.head_len
        }
    }

    /// The layout `CreateRequest` writes.
    pub const CURRENT: Layout = Layout { magic: MAGIC, head_len: HEAD_LEN };

    /// The layouts of earlier builds whose requests this build still settles and closes, newest
    /// first: a request funded before an in-place upgrade keeps a way out (review F2). `Settle`,
    /// `CloseBuffer` and `CloseRequest` take them; every other instruction only [`CURRENT`], so a
    /// retired request that had not concluded settles at once ([`EXPIRED_RETIRED_LAYOUT`]), and a
    /// concluded one settles by its outcome as its own build would have. A layout leaves this list
    /// only when no cluster the program runs on can hold a request of it (`sol/DEPLOY.md`,
    /// "Upgrading").
    /// * v11 `PQSLREQB` (head 1008): no [`BUILDER_WALLET`].
    /// * v10 `PQSLREQA` (head 1000): no [`PROVER_PAY`] either.
    /// * v9 `PQSLREQ9` (head 984): no builders' shares ([`BUILDER_ON_PROVER`], [`BUILDER_ON_SEAT`]
    ///   read 0: none was escrowed).
    pub const RETIRED: [Layout; 3] = [
        Layout { magic: *b"PQSLREQB", head_len: 1008 },
        Layout { magic: *b"PQSLREQA", head_len: 1000 },
        Layout { magic: *b"PQSLREQ9", head_len: 984 },
    ];

    /// The layout of a request account, current or [`RETIRED`], by its magic; `None` for anything
    /// else or an account shorter than its head.
    #[must_use]
    pub fn layout(data: &[u8]) -> Option<Layout> {
        let magic = data.get(..8)?;
        let l = core::iter::once(CURRENT).chain(RETIRED).find(|l| l.magic == magic)?;
        (data.len() >= l.head_len).then_some(l)
    }

    /// [`PROVER_PAY`], or [`PAY_ON_ANSWER`] in a layout without it; `None` unless [`layout`] knows
    /// the account.
    #[must_use]
    pub fn prover_pay(data: &[u8]) -> Option<u8> {
        let l = layout(data)?;
        Some(if l.has(PROVER_PAY, 1) { data[PROVER_PAY] } else { PAY_ON_ANSWER })
    }

    /// A little-endian `u64` field, or 0 in a layout without it (the builders' shares of v9).
    #[must_use]
    pub fn u64_or_zero(data: &[u8], at: usize) -> Option<u64> {
        let l = layout(data)?;
        if !l.has(at, 8) {
            return Some(0);
        }
        Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
    }

    /// [`CHECK`], or 0 in a layout without it; `None` unless [`layout`] knows the account.
    #[must_use]
    pub fn check(data: &[u8]) -> Option<u8> {
        let l = layout(data)?;
        Some(if l.has(CHECK, 1) { data[CHECK] } else { 0 })
    }

    /// The bond a pool prover posts at `Claim` of a request under [`CHECK_TAGS`]: what a
    /// [`FAULTED`] outcome costs the requester, the seat fee and its builders' share (both paid out
    /// for the seat's honest release). 0 for a request that takes none ([`MODE_SELF`], or no
    /// check); `None` unless [`layout`] knows the account. It sits in the request's escrow from the
    /// claim; a lapsed claim's is returned when the request reopens, and `Settle` returns it on
    /// every outcome but [`FAULTED`], where it goes to the requester.
    #[must_use]
    pub fn bond(data: &[u8]) -> Option<u64> {
        if *data.get(MODE)? != MODE_POOL || check(data)? & CHECK_TAGS == 0 {
            return Some(0);
        }
        let seat_fee = u64::from_le_bytes(data.get(SEAT_FEE..SEAT_FEE + 8)?.try_into().ok()?);
        // `CreateRequest` refused fees whose escrow overflows, which bounds this sum.
        Some(seat_fee.saturating_add(u64_or_zero(data, BUILDER_ON_SEAT)?))
    }

    /// Whether the escrow holds a claimant's bond now: a request that takes one ([`bond`] of a
    /// pool request under [`CHECK_TAGS`]), with a submitter (a pool request has one only from its
    /// claim on, until it reopens), not yet settled.
    #[must_use]
    pub fn bond_posted(data: &[u8]) -> Option<bool> {
        let takes = *data.get(MODE)? == MODE_POOL && check(data)? & CHECK_TAGS != 0;
        Some(takes && data.get(SUBMITTER..SUBMITTER + 32)? != [0; 32] && *data.get(SETTLED)? == 0)
    }

    /// [`BUILDER_WALLET`]: `Some(wallet)` in a layout that stores it, `Some(None)` in one that
    /// does not (`Settle` then pays the running build's wallet), `None` unless [`layout`] knows
    /// the account.
    #[must_use]
    pub fn builder_wallet(data: &[u8]) -> Option<Option<[u8; 32]>> {
        let l = layout(data)?;
        Some(if l.has(BUILDER_WALLET, 32) { Some(data.get(BUILDER_WALLET..BUILDER_WALLET + 32)?.try_into().ok()?) } else { None })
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
    /// A fact: a predicate of one field, proved to the seat; no secret is released and nothing is
    /// decrypted (`crate::fact`).
    pub const DISCLOSE_FACT: u8 = 1;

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
    /// the digest is stored), in any layout [`layout`] knows; `None` for a malformed account.
    #[must_use]
    pub fn template_bytes(data: &[u8]) -> Option<&[u8]> {
        let l = layout(data)?;
        let n = usize::from(u16::from_le_bytes(data.get(TEMPLATE_LEN..TEMPLATE_LEN + 2)?.try_into().ok()?));
        if n > MAX_TEMPLATE || data.len() < l.head_len + n {
            return None;
        }
        data.get(data.len() - n..)
    }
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

/// The fees of a request account in any state and any layout [`request::layout`] knows; `None`
/// for a malformed account.
#[must_use]
pub fn fees(data: &[u8]) -> Option<Fees> {
    use request::*;
    layout(data)?;
    Some(Fees {
        prover: u64_at(data, PROVER_FEE)?,
        seat: u64_at(data, SEAT_FEE)?,
        builder_on_prover: u64_or_zero(data, BUILDER_ON_PROVER)?,
        builder_on_seat: u64_or_zero(data, BUILDER_ON_SEAT)?,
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
    /// The seat that released the secret and the engine byte the session ran under: a consumer
    /// checks them against what it trusts (a request's creator chooses both).
    pub seat: [u8; 32],
    pub engine: u8,
    /// Who created (and paid for) the request.
    pub requester: [u8; 32],
    /// The request's policy ([`request::REQUEST_SHAPE`], [`request::DISCLOSURE`],
    /// [`request::FACT_POLICY`]): under [`request::DISCLOSE_FACT`] the value is the fact's one
    /// output byte, about the predicate in `fact_policy`.
    pub shape: u8,
    pub disclosure: u8,
    pub fact_policy: [u8; request::FACT_POLICY_LEN],
    /// [`request::PROVER_PAY`]: whether the requester would have paid the prover for an
    /// unmatched answer ([`request::PAY_ON_ANSWER`]) or only for this, a matched one
    /// ([`request::PAY_ON_MATCH`]).
    pub prover_pay: u8,
    /// [`request::CHECK`]: whether the response was checked in the computation before it was
    /// committed (and with [`request::CHECK_CLOSE`], ended in the server's `close_notify`).
    pub check: u8,
    /// The account from its head's end ([`request::Layout::query`]) on: query 0's bytes first, then the others'
    /// ([`request::QUERY_STRIDE`] apart).
    pub query: &'a [u8],
    /// How many queries the request asked; every one matched. [`result`] reads each.
    pub n_queries: u8,
    pub date_unix: u64,
    pub kind: u8,
    pub value: &'a [u8],
    pub slot: u64,
}

/// The answer of a [`request::FULFILLED`] request (settled or not), in any layout
/// [`request::layout`] knows (a request answered before an upgrade is still an answer); `None` for
/// any other state or a malformed account.
///
/// # Seam contract: program to consumer
///
/// *The program guarantees* of a FULFILLED request: the value is what the request's query
/// extracts from the response its submitter sealed and its seat's release opened (under a fact:
/// the output of the request's predicate, released by the seat over the fact the submitter
/// posted); and the policy fields are the ones fixed at `CreateRequest`, a policy the table of
/// combinations takes ([`crate::combos::request`]), committed by a session that serves it
/// ([`crate::combos::serve`]).
///
/// *It decides nothing for the consumer*, which checks for itself: that the account is the
/// program's; the seat and the engine it trusts; the server and template it expects; the policy
/// it accepts (the shape, the check, a fact's predicate and subject); how old an answer may be
/// (`slot`, `date_unix`). What each policy means for whoever relies on the answer is
/// [`crate::combos::TRUST`].
///
/// *A breach is caught by* `sol/client/tests/matrix.rs` `run`, which reads the answer of every
/// supported policy through this function after a real session: the value and its kind (under a
/// fact the output, the predicate, the date and the subject row), the policy read back
/// ([`crate::combos::Request::read`]) equal to the one asked, the seat, the requester, and the
/// engine byte of the session that ran.
#[must_use]
pub fn answer(data: &[u8]) -> Option<Answer<'_>> {
    use request::*;
    let l = layout(data)?;
    if *data.get(STATE)? != FULFILLED {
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
        disclosure: *data.get(DISCLOSURE)?,
        fact_policy: arr(data, FACT_POLICY)?,
        prover_pay: prover_pay(data)?,
        check: check(data)?,
        query: data.get(l.query()..)?,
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
    if layout(data).is_none() || *data.get(STATE)? != FULFILLED || k >= usize::from(*data.get(N_QUERIES)?) {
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
    if layout(data).is_none() || *data.get(STATE)? != UNANSWERED {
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
        const { assert!(PROVER_PAY >= BUILDER_ON_SEAT + 8 && PROVER_PAY < HEAD_LEN && HEAD_LEN.is_multiple_of(8)) };
    }

    /// The head is append-only: every field a retired layout has is at the offset that layout
    /// wrote it, so these numbers, copied from each layout's commit (v9 251d806, v10 0582ec2, v11
    /// 3542a9f), never change; a field past a layout's head reads its default there.
    #[test]
    fn retired_layouts_read_with_todays_offsets_and_defaults() {
        use super::request::*;
        let fixed = [
            (STATE, 8),
            (BUMP, 9),
            (ESCROW_BUMP, 10),
            (MODE, 11),
            (SETTLED, 13),
            (N_QUERIES, 15),
            (NONCE, 16),
            (REQUESTER, 24),
            (SEAT, 56),
            (SUBMITTER, 184),
            (PAYER, 344),
            (BUFFER, 408),
            (DEADLINE_SLOT, 480),
            (CLAIM_SLOT, 488),
            (COMMIT_SLOT, 496),
            (CLAIM_WINDOW, 504),
            (PROVER_FEE, 512),
            (SEAT_FEE, 520),
            (SETTLE_SLOT, 528),
            (RESULT_SLOT, 536),
            (RESULT_DATE, 544),
            (BUFFER_LEN, 556),
            (RESULT_CODE, 560),
            (RESULTS, 564),
            (TEMPLATE_LEN, 568),
            (DISCLOSURE, 573),
            (FACT_POSTED, 574),
            (RESULT_KIND, 575),
            (RESULT_LEN, 576),
            (RESULT_QUERY, 577),
            (RESULT_VALUE, 612),
            (BUILDER_ON_PROVER, 984),
            (BUILDER_ON_SEAT, 992),
            (PROVER_PAY, 1000),
            (CHECK, 1001),
            (BUILDER_WALLET, 1008),
        ];
        for (now, then) in fixed {
            assert_eq!(now, then);
        }
        let heads: [usize; 3] = RETIRED.map(|l| l.head_len);
        assert_eq!(heads, [1008, 1000, 984]);
        assert!(CURRENT.is_current() && RETIRED.iter().all(|l| !l.is_current() && l.head_len < HEAD_LEN && l.query() + l.shift() == QUERY));
        assert_eq!(RETIRED.map(|l| l.magic), [*b"PQSLREQB", *b"PQSLREQA", *b"PQSLREQ9"]);
        for l in core::iter::once(CURRENT).chain(RETIRED) {
            let mut d = [0u8; HEAD_LEN + 2];
            d[..8].copy_from_slice(&l.magic);
            d[PROVER_PAY] = PAY_ON_MATCH;
            d[BUILDER_WALLET..BUILDER_WALLET + 32].copy_from_slice(&[0xbb; 32]);
            d[BUILDER_ON_SEAT..BUILDER_ON_SEAT + 8].copy_from_slice(&5u64.to_le_bytes());
            let d = &d[..l.head_len];
            assert_eq!(layout(d), Some(l));
            assert_eq!(layout(&d[..l.head_len - 1]), None, "shorter than its head");
            assert_eq!(prover_pay(d), Some(if l.head_len > PROVER_PAY { PAY_ON_MATCH } else { PAY_ON_ANSWER }));
            assert_eq!(builder_wallet(d), Some((l.head_len > BUILDER_WALLET).then_some([0xbb; 32])));
            assert_eq!(super::fees(d).map(|f| f.builder_on_seat), Some(if l.head_len > BUILDER_ON_SEAT { 5 } else { 0 }));
        }
        let mut other = [0u8; HEAD_LEN];
        other[..8].copy_from_slice(b"PQSLREQ8");
        assert_eq!((layout(&other), prover_pay(&other), builder_wallet(&other)), (None, None, None));
    }

    /// The check policy and the bond: read from byte 1001 (0 in layouts without it, which v11's
    /// head has but never wrote); a bond only for a pool request under the check, the seat fee and
    /// its builders' share, posted from the claim until settlement.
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
        assert_eq!(bond_posted(&d), Some(true), "claimed");
        d[SETTLED] = 1;
        assert_eq!(bond_posted(&d), Some(false), "settled: paid out");
        d[MODE] = MODE_SELF;
        assert_eq!((bond(&d), bond_posted(&d)), (Some(0), Some(false)), "a self-proving requester posts nothing");
        let mut v10 = [0u8; 1000];
        v10[..8].copy_from_slice(b"PQSLREQA");
        assert_eq!(check(&v10), Some(0));
        // Which checks go with which disclosure is the table's (`crate::combos::request`).
        use crate::combos::{request, Request, Rule};
        for (c, disclosure, verdict) in [
            (0, DISCLOSE_FACT, Some(Ok(()))),
            (1, DISCLOSE_FULL, Some(Ok(()))),
            (3, DISCLOSE_FULL, Some(Ok(()))),
            (2, DISCLOSE_FULL, None),
            (4, DISCLOSE_FULL, None),
            (1, DISCLOSE_FACT, Some(Err(Rule::CheckedFact))),
        ] {
            assert_eq!(
                Request::of(MODE_SELF, disclosure, false, SHAPE_JOINT, c, PAY_ON_ANSWER).map(|r| request(&r)),
                verdict,
                "check {c} disclosure {disclosure}"
            );
        }
        // A new state, after every state a reader knew.
        const { assert!(FAULTED > EXPIRED) };
    }

    /// The commit rule over a stream, record by record: what the prover commits and what `Open`
    /// faults.
    #[test]
    fn the_commit_rule_closes_at_close_notify_and_refuses_the_rest() {
        use super::request::*;
        // (tag_ok, last, close_notify)
        let run = |recs: &[(bool, u8, bool)], check: u8| {
            let rule = recs.iter().enumerate().fold(0, |r, (i, &(ok, last, c))| rule_step(r, i as u32, ok, last, c));
            rule_verdict(rule, recs.len() as u32, check)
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

    /// A consumer reads an answer of a retired layout: its queries at that head's end.
    #[test]
    fn an_answer_of_a_retired_layout_reads_its_queries_at_its_heads_end() {
        use super::request::*;
        let l = RETIRED[1];
        let mut d = [0u8; HEAD_LEN + 4];
        d[..8].copy_from_slice(&l.magic);
        d[STATE] = FULFILLED;
        d[l.query()..l.query() + 4].copy_from_slice(b"qry0");
        let d = &d[..l.head_len + 4];
        let a = super::answer(d).unwrap();
        assert_eq!((a.query, a.prover_pay), (&b"qry0"[..], PAY_ON_ANSWER));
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
        // Not another known layout's magic (`PQSLREQB` is v11's: it reads as that).
        d[0] ^= 1;
        assert_eq!(super::fees(&d), None);
    }
}
