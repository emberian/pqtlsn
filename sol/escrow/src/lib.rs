//! Conditional payments on a web value read through sol-pqtlsn (`docs/ESCROW.md`).
//!
//! The payer locks DREGG for a payee. It is **released** to the payee if a web resource says what
//! the condition asks (a value a server returns, under its name and pinned keys, for the request
//! template and the query, compared with a target) in a reading whose server `Date` lies between
//! `not_before` and `deadline`; it is **refunded** to the payer otherwise. The payee may lock a
//! deposit of its own (zero for a pure bounty or refund): released with the payment, forfeited to the
//! payer on a refund. Every outcome is one of the two, the whole vault to one party.
//!
//! **Evidence.** A reading is a FULFILLED sol-pqtlsn request answering the payment's question, read
//! from the request account the base program wrote, and it counts only if its value meets the
//! condition: a payment says "released if the resource says X by the deadline", and no reading of
//! not-X refutes a reading of X (the resource may have said X at another moment), so the refund is
//! the absence of a release by the deadline and nobody proves it. A reading counts once per seat, and
//! only from a seat the payment takes: the payer's own seat (if the terms name one), or a neutral
//! seat by `pqtlsn_sol_wire::accept`'s rule (listed by address and owned by neither party, or any
//! attested seat of a listed image on a listed platform meeting the floors, counted as its machine,
//! its PPID hash; through a listed prover if the terms list any). The payee's own seat never counts.
//!
//! **Whose readings release.** The payee proving through the payer's own seat is the base case and
//! takes no prover list: that seat's operator is the one party with every reason not to help forge a
//! release, so one such reading releases ([`settlement`] row 1). A neutral seat is one both parties
//! signed for, so `q` of them release (row 2); a forgery through a neutral seat takes that seat and
//! (with a prover list) a listed prover, or for an attested seat a break of the TEE. The payer writes
//! the neutral terms, so they are its defence; the payee reads them before it accepts, and they are
//! its way to a release when the payer's seat stays silent (Propose refuses terms with no neutral seat
//! and no image).
//!
//! **Times** (Unix seconds, the chain clock): the payee accepts by `accept_by`; a reading counts if its
//! `Date` is in `[not_before, deadline]` and it is submitted within `max_skew_s` of that `Date`; the
//! refund comes after `deadline + max_skew_s`, when no reading dated by the deadline can still be
//! submitted, so a refund never races a release. A release comes as soon as the evidence holds.
//!
//! The base program is the one sol-pqtlsn deployment this build reads
//! ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`], fixed at build): a payment does not name one, so
//! no party can propose terms whose "requests" and "seats" are accounts of a program it wrote.
//!
//! Instructions (`tag u8` first; the account lists are fixed, the seats last where they appear):
//! * 0 `Propose` [`Propose`] `[payer s w, payment w, vault w, payer_token w, mint, token_program,
//!   system, (payer's seat), neutral x n]`: the payment `["payment", payer, payee, id]` and its vault
//!   `["pvault", payment]`; deposits `amount`.
//! * 1 `Accept {terms_hash (32)}` `[payee s, payment w, vault w, payee_token w, mint, token_program]`:
//!   deposits `payee_deposit` (nothing moves when it is zero), by `accept_by`.
//! * 2 `Cancel {}` `[any s, payment w, vault w, payer_token w, mint, token_program, payer w]`, anyone
//!   after `accept_by` while unaccepted: the amount back, both accounts closed, their rent to the payer.
//! * 3 `Submit {}` `[any s, payment w, request]`, anyone: one reading meeting the condition
//!   ([`evidence`], [`take`]); a seat the terms do not list counts by the appraisal `Commit` copied
//!   into the request.
//! * 4 `Concede {}` `[party s, payment w, vault w, to_token w, mint, token_program]`: the payer
//!   releases now (`to_token` the payee's), the payee refunds now (`to_token` the payer's).
//! * 5 `Settle {}` `[any s, payment w, vault w, to_token w, mint, token_program]`, anyone:
//!   [`settlement`]; `to_token` is a DREGG account of whoever it pays.
//! * 6 `Close {}` `[any s, payment w, vault w, payer_token w, mint, token_program, payer w]`, anyone
//!   once settled: rent to the payer (and anything sent to the vault after settlement, which is
//!   nobody's deposit, to the payer's token account).
#![cfg_attr(target_os = "solana", no_std)]

use pqtlsn_sol_extract::{Query, EXTRACT_EACH, EXTRACT_JSON, TYPE_LIST, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};
use pqtlsn_sol_wire::accept::{Accept, Appraisal, Floors, Refusal, MAX_LISTED};
use pqtlsn_sol_wire::account::{self, request as rq};
use pqtlsn_wire::{digest, Keccak};

/// A reading's `Date` at most this far ahead of the chain clock (FEEDS.md §0.1, R10).
pub const FUTURE_S: u64 = 60;
/// Neutral seats listed by address (`pqtlsn_sol_wire::accept::MAX_SEATS`: bits 1 to 8 of the
/// evidence map), and attested neutral seats counted. The neutral lists hold at most
/// `pqtlsn_sol_wire::accept::MAX_LISTED` entries over seats, images, platforms and provers.
pub const MAX_NEUTRAL: usize = pqtlsn_sol_wire::accept::MAX_SEATS;
pub const MAX_KEYS: usize = 4;
pub const MAX_TARGET: usize = 128;
pub const MAX_NAME: usize = rq::MAX_SERVER_NAME;
/// Seat indices: 0 is the payer's own seat, `1 + k` the neutral seat `k`.
pub const PAYER_SEAT: usize = 0;
/// The bits of the neutral seats in the evidence map.
pub const NEUTRAL_BITS: u16 = 0b1_1111_1110;

/// Domain of [`topic_id`]: the feeds program's (FEEDS.md §1.1), so a payment's question and a feeds
/// topic of the same terms have one identifier.
pub const TOPIC_DOMAIN: &[u8] = b"pqtlsn-feeds/topic/v1";
/// Domain of a payment's [`terms_hash`].
pub const TERMS_DOMAIN: &[u8] = b"pqtlsn-escrow/payment/v1";

/// How the condition compares the value with the target. A decimal condition reads both by
/// [`decimal_e18`].
pub mod condition {
    pub const GE: u8 = 1;
    pub const GT: u8 = 2;
    pub const LE: u8 = 3;
    pub const LT: u8 = 4;
    /// The value's bytes equal the target's (and its kind the payment's).
    pub const EQ: u8 = 5;
}

/// A payment's state.
pub mod state {
    /// Proposed by the payer, its amount deposited; the payee has not accepted.
    pub const PROPOSED: u8 = 0;
    /// Accepted: readings are taken until it is settled.
    pub const ACTIVE: u8 = 1;
    /// The vault paid to the payee.
    pub const RELEASED: u8 = 2;
    /// The vault paid to the payer.
    pub const REFUNDED: u8 = 3;
}

/// How a settled payment was settled ([`layout::payment::ROW`]).
pub mod row {
    /// A party conceded: the payer released, or the payee refunded.
    pub const CONCEDED: u8 = 0;
    /// The payer's own seat read the condition met: released.
    pub const PAYER_SEAT: u8 = 1;
    /// `q` neutral seats read the condition met: released.
    pub const NEUTRAL: u8 = 2;
    /// No release by `deadline + max_skew_s`: refunded.
    pub const DEADLINE: u8 = 3;
}

/// Account layouts. Every account opens with an 8-byte magic whose last byte is its version.
pub mod layout {
    /// A payment, sized to its terms. Its head ([`payment::TERMS`] bytes) and its attested evidence
    /// (from the end of the terms) change; the terms between never do, and [`payment::TERMS_HASH`] is
    /// [`crate::terms_hash`] of them, which `Accept` must name. The terms are the fixed fields from
    /// [`payment::TERMS`] to [`payment::KEYS`], then the server keys (`32 x N_KEYS`), the target
    /// (`TARGET_LEN` bytes), the server name (`NAME_LEN` bytes) and the neutral lists in
    /// `pqtlsn_sol_wire::accept`'s wire form (the neutral seats listed by address, the images,
    /// platforms and floors an attested neutral seat is taken by, the provers neutral evidence must
    /// come from), which end them. A payment that lists an image then holds the machines of the
    /// attested neutral seats counted ([`payment::ATT_LEN`]); one that lists none ends with its
    /// terms. [`crate::Payment::read`] finds every part.
    pub mod payment {
        pub const MAGIC: [u8; 8] = *b"PQESPAY1";
        pub const SEED: &[u8] = b"payment";
        pub const BUMP: usize = 8; // u8
        pub const VAULT_BUMP: usize = 9; // u8
        /// [`crate::state`].
        pub const STATE: usize = 10; // u8
        /// [`crate::row`]: how it was settled, 0xff before.
        pub const ROW: usize = 11; // u8
        /// Attested neutral seats counted ([`crate::Payment::attested`]).
        pub const N_ATT: usize = 12; // u8
        /// One bit per listed seat index ([`crate::PAYER_SEAT`], neutral `1 + k`) that read the
        /// condition met (attested neutral seats are counted apart).
        pub const EVIDENCE: usize = 16; // u16
        /// The chain clock (Unix seconds) at settlement.
        pub const SETTLED_AT: usize = 24; // u64
        pub const TERMS_HASH: usize = 32; // 32
        /// Where the terms begin.
        pub const TERMS: usize = 64;
        pub const PAYER: usize = 64; // 32
        pub const PAYEE: usize = 96; // 32
        pub const ID: usize = 128; // u64
        /// The payer's deposit: what is paid.
        pub const AMOUNT: usize = 136; // u64
        /// The payee's deposit: released with the amount, forfeited on a refund.
        pub const PAYEE_DEPOSIT: usize = 144; // u64
        /// Unix seconds: a reading's server `Date` must be at least this,
        pub const NOT_BEFORE: usize = 152; // u64
        /// and at most this.
        pub const DEADLINE: usize = 160; // u64
        /// Unix seconds: the payee accepts by this.
        pub const ACCEPT_BY: usize = 168; // u64
        /// A reading's `Date` at most this many seconds before the chain clock at `Submit`.
        pub const MAX_SKEW_S: usize = 176; // u32
        /// [`crate::condition`].
        pub const CONDITION: usize = 180; // u8
        /// Neutral seats whose readings release ([`crate::settlement`]).
        pub const Q: usize = 181; // u8
        pub const N_KEYS: usize = 182; // u8
        /// 1: any server key (the name alone); 0: the key must be one of the payment's keys.
        pub const NAME_ONLY: usize = 183; // u8
        /// The value's JSON kind (`pqtlsn_sol_extract::TYPE_*`) the condition reads.
        pub const VALUE_KIND: usize = 184; // u8
        pub const TARGET_LEN: usize = 185; // u8
        /// Which of the request's queries is the question's.
        pub const QUERY_INDEX: usize = 186; // u8
        pub const NAME_LEN: usize = 187; // u8
        /// 1: [`SEAT`] is the payer's own seat; 0: the terms name none ([`SEAT`] zero). Then 3
        /// bytes zero.
        pub const OWN_SEAT: usize = 188; // u8
        /// [`crate::topic_id`] of the question under the base program
        /// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]), for display and for a feeds topic of
        /// the same terms.
        pub const TOPIC_ID: usize = 192; // 32
        /// `pqtlsn_wire::digest::template_digest` of the request the server is sent.
        pub const TEMPLATE: usize = 224; // 32
        /// The payer's own seat (with [`OWN_SEAT`]).
        pub const SEAT: usize = 256; // 32
        /// The query's bytes (`pqtlsn_sol_extract::Query`), as a request stores them.
        pub const QUERY: usize = 288; // QUERY_SIZE
        /// Where the terms of variable length begin: SHA-256 of the server keys'
        /// SubjectPublicKeyInfo (`32 x N_KEYS`), then the target, the name and the lists.
        pub const KEYS: usize = QUERY + pqtlsn_sol_wire::account::request::QUERY_SIZE;
        /// The attested evidence after the terms of a payment that lists an image: the machines
        /// (PPID hashes) of the attested neutral seats counted ([`N_ATT`] used),
        /// [`crate::MAX_NEUTRAL`] x 32.
        pub const ATT_LEN: usize = 32 * crate::MAX_NEUTRAL;
        const _: () = assert!(KEYS == 484);
    }

    /// The payment's DREGG account (Token-2022, the payment its authority).
    pub mod vault {
        pub const SEED: &[u8] = b"pvault";
    }
}

/// Refusals, as `ProgramError::Custom` codes.
pub mod refuse {
    /// Malformed instruction data or terms.
    pub const TERMS: u32 = 1;
    /// An account is not what the instruction names (owner, magic, address, payment).
    pub const ACCOUNT: u32 = 2;
    /// The payment is not in a state that takes this instruction, or its time has not come or passed.
    pub const STATE: u32 = 3;
    /// A seat is not a seat of the base program
    /// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]), or not owned by whom the terms say.
    pub const SEAT: u32 = 4;
    /// `Accept` named other terms than the payment's.
    pub const TERMS_HASH: u32 = 5;
    /// The signer is not the party the instruction needs.
    pub const PARTY: u32 = 6;
    /// The request account is not a request of the base program
    /// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]) at its own address.
    pub const NOT_REQUEST: u32 = 10;
    pub const NOT_FULFILLED: u32 = 11;
    /// Not a joint request (R8).
    pub const POLICY: u32 = 12;
    /// Another server name, or a key the payment does not pin (R3, keys).
    pub const SERVER: u32 = 13;
    pub const TEMPLATE: u32 = 14;
    /// Another query, or another query index (R5).
    pub const QUERY: u32 = 15;
    /// The request's seat is none of the payment's (R6).
    pub const NOT_PINNED: u32 = 16;
    /// No `Date`, one older than `max_skew_s`, one more than [`crate::FUTURE_S`] ahead (R9, R10).
    pub const DATE: u32 = 17;
    /// A `Date` before the payment's `not_before`.
    pub const PREMATURE: u32 = 18;
    /// A value of another kind than the payment's, or one the condition cannot read.
    pub const VALUE: u32 = 19;
    /// A value that does not meet the condition: no evidence of anything.
    pub const NOT_MET: u32 = 20;
    /// This seat (or attested machine) is already recorded.
    pub const DUPLICATE: u32 = 21;
    /// A `Date` after the payment's deadline.
    pub const LATE: u32 = 22;
    /// An attested seat whose image the payment does not list for its neutral seats.
    pub const IMAGE: u32 = 23;
    /// An attested seat of a listed image on a platform the payment does not list.
    pub const PLATFORM: u32 = 27;
    /// An attested seat of a listed image on a listed platform, appraised below the payment's floors.
    pub const FLOOR: u32 = 24;
    /// Neutral evidence whose prover (its request's submitter) the payment does not list.
    pub const PROVER: u32 = 25;
    /// As many attested neutral seats are counted as the payment holds.
    pub const FULL: u32 = 26;
}

/// The refusal code of a neutral evidence's [`Refusal`].
#[must_use]
pub const fn refusal(r: Refusal) -> u32 {
    match r {
        Refusal::Seat => refuse::NOT_PINNED,
        Refusal::Image => refuse::IMAGE,
        Refusal::Platform => refuse::PLATFORM,
        Refusal::Floor => refuse::FLOOR,
        Refusal::Prover => refuse::PROVER,
    }
}

/// The value at scale 18 (`value * 10^18`) of a decimal written as JSON writes a number without an
/// exponent: an optional `-`, an integer part with no leading zero (at most 20 digits), and at
/// most 18 fraction digits. Anything else (`1e3`, `+1`, `.5`, `01`, `1.`, a 19th fraction digit) is
/// `None`, so two values compare exactly or not at all. A JSON string holding such a number (as
/// many APIs send) reads the same.
#[must_use]
pub fn decimal_e18(v: &[u8]) -> Option<i128> {
    let (neg, rest) = match v {
        [b'-', r @ ..] => (true, r),
        _ => (false, v),
    };
    let (int, frac) = match rest.iter().position(|&b| b == b'.') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    if int.is_empty() || int.len() > 20 || !int.iter().all(u8::is_ascii_digit) || (int.len() > 1 && int[0] == b'0') {
        return None;
    }
    let frac = match frac {
        None => &[][..],
        Some(f) if !f.is_empty() && f.len() <= 18 && f.iter().all(u8::is_ascii_digit) => f,
        Some(_) => return None,
    };
    let mut x: i128 = 0;
    for &d in int {
        x = x * 10 + i128::from(d - b'0');
    }
    for i in 0..18 {
        x = x * 10 + i128::from(frac.get(i).map_or(0, |d| d - b'0'));
    }
    Some(if neg { -x } else { x })
}

/// Whether condition `c` reads values of `value_kind` against `target`: a decimal condition takes a
/// JSON number or string and a target [`decimal_e18`] reads; [`condition::EQ`] any kind and any
/// target.
#[must_use]
pub fn condition_valid(c: u8, value_kind: u8, target: &[u8]) -> bool {
    match c {
        condition::GE | condition::GT | condition::LE | condition::LT => {
            (value_kind == TYPE_NUMBER || value_kind == TYPE_STRING) && decimal_e18(target).is_some()
        }
        condition::EQ => target.len() <= MAX_TARGET && value_kind <= pqtlsn_sol_extract::TYPE_NULL,
        _ => false,
    }
}

/// Whether a value of `kind` meets condition `c` against `target`; `None` for a value of another
/// kind than the payment's or one a decimal condition cannot read (such a reading is evidence of
/// nothing).
#[must_use]
pub fn meets(c: u8, value_kind: u8, target: &[u8], kind: u8, value: &[u8]) -> Option<bool> {
    if kind != value_kind {
        return None;
    }
    Some(match c {
        condition::EQ => value == target,
        c => {
            let (v, t) = (decimal_e18(value)?, decimal_e18(target)?);
            match c {
                condition::GE => v >= t,
                condition::GT => v > t,
                condition::LE => v <= t,
                condition::LT => v < t,
                _ => return None,
            }
        }
    })
}

/// `Keccak(TOPIC_DOMAIN || base_program || name_len u8 || name || template || query_index u8 ||
/// query || max_skew_s u32)`: FEEDS.md §1.1's `topic_id` of the question.
#[must_use]
pub fn topic_id<H: Keccak>(
    h: &H,
    base_program: &[u8; 32],
    name: &[u8],
    template: &[u8; 32],
    query_index: u8,
    query: &[u8],
    max_skew_s: u32,
) -> [u8; 32] {
    let n = [name.len() as u8];
    let qi = [query_index];
    let skew = max_skew_s.to_le_bytes();
    h.hashv(&[TOPIC_DOMAIN, base_program, &n, name, template, &qi, query, &skew])
}

/// The kind of value a FULFILLED request's result row holds for query `q`: its JSON type, or
/// [`TYPE_RAW`] for a byte range, [`TYPE_LIST`] for a list (`pqtlsn_sol_extract`).
#[must_use]
pub fn result_kind(q: &Query) -> u8 {
    match q.extract_kind {
        EXTRACT_JSON => q.expected_type,
        EXTRACT_EACH => TYPE_LIST,
        _ => TYPE_RAW,
    }
}

/// `Keccak(TERMS_DOMAIN || terms)` ([`Payment::terms`]): what the payee's `Accept` names, so its
/// signature is on every term, and on no other payment that might later stand at the same address.
#[must_use]
pub fn terms_hash<H: Keccak>(h: &H, p: &Payment<'_>) -> [u8; 32] {
    h.hashv(&[TERMS_DOMAIN, p.terms()])
}

/// The row that releases on this evidence, if any: [`row::PAYER_SEAT`] when the payer's own seat
/// read the condition met (bit [`PAYER_SEAT`] of `evidence`), else [`row::NEUTRAL`] when at least
/// `q` neutral seats did (the neutral bits and the attested machines `n_att`, each seat once).
#[must_use]
pub fn released(evidence: u16, n_att: u8, q: u8) -> Option<u8> {
    let neutral = (evidence & NEUTRAL_BITS).count_ones() + u32::from(n_att);
    if evidence & (1 << PAYER_SEAT) != 0 {
        Some(row::PAYER_SEAT)
    } else if q >= 1 && neutral >= u32::from(q) {
        Some(row::NEUTRAL)
    } else {
        None
    }
}

/// How an ACTIVE payment settles at chain time `now`: `(row, true)` for a release (its evidence
/// holds, whenever), `(row::DEADLINE, false)` for a refund (no release, and `now` is past
/// `deadline + max_skew_s`, when no reading dated by the deadline can still be submitted); `None`
/// while neither holds, or for a payment that is not ACTIVE.
#[must_use]
pub fn settlement(p: &Payment<'_>, now: u64) -> Option<(u8, bool)> {
    use layout::payment as P;
    let d = p.bytes();
    if d[P::STATE] != state::ACTIVE {
        return None;
    }
    if let Some(r) = released(p.evidence(), d[P::N_ATT], d[P::Q]) {
        return Some((r, true));
    }
    (now > p.refund_after()).then_some((row::DEADLINE, false))
}

#[inline]
fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).and_then(|s| s.try_into().ok()).map_or(0, u64::from_le_bytes)
}

#[inline]
fn u16_at(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).and_then(|s| s.try_into().ok()).map_or(0, u16::from_le_bytes)
}

/// A payment's fields, read from its bytes ([`Payment::read`]).
#[derive(Clone, Copy, Debug)]
pub struct Payment<'a> {
    d: &'a [u8],
    neutral: Accept<'a>,
    /// Where the terms end (the lists' last byte, plus one).
    terms_end: usize,
}

/// How a payment's lists are read from the bytes after its name: the lists, and the bytes after them.
type Lists<'a> = fn(&'a [u8]) -> Option<(Accept<'a>, &'a [u8])>;

impl<'a> Payment<'a> {
    /// The payment in `d`: its magic, terms within their limits, valid neutral lists after them
    /// (`pqtlsn_sol_wire::accept::Accept::parse`), then exactly the attested evidence those lists
    /// call for ([`layout::payment::ATT_LEN`] with an image listed, nothing without). `None` for
    /// any other bytes.
    #[must_use]
    pub fn read(d: &'a [u8]) -> Option<Self> {
        Self::shaped(d, Accept::parse)
    }

    /// [`Self::read`] as the escrow program reads a payment it wrote: the lists split by their
    /// counts, the rules `Propose` applied to them not checked again (`Accept::split`).
    #[must_use]
    pub fn kept(d: &'a [u8]) -> Option<Self> {
        Self::shaped(d, Accept::split)
    }

    fn shaped(d: &'a [u8], lists: Lists<'a>) -> Option<Self> {
        use layout::payment as P;
        if d.get(..8)? != P::MAGIC || d.len() < P::KEYS {
            return None;
        }
        let (n_keys, target, name) = (usize::from(d[P::N_KEYS]), usize::from(d[P::TARGET_LEN]), usize::from(d[P::NAME_LEN]));
        if n_keys > MAX_KEYS || target > MAX_TARGET || d[P::OWN_SEAT] > 1 {
            return None;
        }
        let (neutral, rest) = lists(d.get(P::KEYS + 32 * n_keys + target + name..)?)?;
        (rest.len() == att_len(&neutral)).then_some(Self { d, neutral, terms_end: d.len() - rest.len() })
    }
    /// The payment's bytes.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.d
    }
    /// The terms, [`layout::payment::TERMS`] to their end: what [`terms_hash`] covers.
    #[must_use]
    pub fn terms(&self) -> &'a [u8] {
        &self.d[layout::payment::TERMS..self.terms_end]
    }
    #[must_use]
    pub fn state(&self) -> u8 {
        self.d[layout::payment::STATE]
    }
    #[must_use]
    pub fn u64(&self, at: usize) -> u64 {
        u64_at(self.d, at)
    }
    #[must_use]
    pub fn key(&self, at: usize) -> [u8; 32] {
        self.d[at..at + 32].try_into().unwrap_or([0; 32])
    }
    #[must_use]
    pub fn max_skew_s(&self) -> u32 {
        let at = layout::payment::MAX_SKEW_S;
        u32::from_le_bytes(self.d[at..at + 4].try_into().unwrap_or([0; 4]))
    }
    /// The chain time after which an unreleased payment refunds: `deadline + max_skew_s`.
    #[must_use]
    pub fn refund_after(&self) -> u64 {
        self.u64(layout::payment::DEADLINE).saturating_add(u64::from(self.max_skew_s()))
    }
    /// The bits of the listed seats that read the condition met.
    #[must_use]
    pub fn evidence(&self) -> u16 {
        u16_at(self.d, layout::payment::EVIDENCE)
    }
    /// Whether the terms name the payer's own seat.
    #[must_use]
    pub fn has_seat(&self) -> bool {
        self.d[layout::payment::OWN_SEAT] == 1
    }
    /// Neutral seats listed by address.
    #[must_use]
    pub fn n_neutral(&self) -> usize {
        self.neutral.seats.len() / 32
    }
    /// The seat at index `j` ([`PAYER_SEAT`] if the terms name it, then the neutral ones).
    #[must_use]
    pub fn seat(&self, j: usize) -> Option<[u8; 32]> {
        match j {
            PAYER_SEAT => self.has_seat().then(|| self.key(layout::payment::SEAT)),
            k => self.neutral.seats.chunks_exact(32).nth(k - 1).and_then(|s| s.try_into().ok()),
        }
    }
    /// The index of `seat` among the payment's seats.
    #[must_use]
    pub fn seat_index(&self, seat: &[u8; 32]) -> Option<usize> {
        (0..1 + self.n_neutral()).find(|&j| self.seat(j).as_ref() == Some(seat))
    }
    /// SHA-256 of the server keys a reading may be under, 32 bytes each.
    #[must_use]
    pub fn keys(&self) -> &'a [u8] {
        use layout::payment as P;
        &self.d[P::KEYS..P::KEYS + 32 * usize::from(self.d[P::N_KEYS])]
    }
    #[must_use]
    pub fn target(&self) -> &'a [u8] {
        let at = layout::payment::KEYS + self.keys().len();
        &self.d[at..at + usize::from(self.d[layout::payment::TARGET_LEN])]
    }
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        let at = layout::payment::KEYS + self.keys().len() + self.target().len();
        &self.d[at..at + usize::from(self.d[layout::payment::NAME_LEN])]
    }
    #[must_use]
    pub fn query(&self) -> &'a [u8] {
        use layout::payment as P;
        &self.d[P::QUERY..P::KEYS]
    }
    /// The neutral side's lists: the neutral seats listed by address, the images, platforms and
    /// floors an attested neutral seat is taken by, the provers neutral evidence must come from.
    #[must_use]
    pub fn neutral(&self) -> Accept<'a> {
        self.neutral
    }
    /// Where the attested neutral seats counted are kept (a payment that lists no image keeps none:
    /// `None`).
    #[must_use]
    pub fn attested_at(&self) -> Option<usize> {
        (!self.neutral.images.is_empty()).then_some(self.terms_end)
    }
    /// The machines (PPID hashes) of the attested neutral seats counted, 32 bytes each.
    #[must_use]
    pub fn attested(&self) -> &'a [u8] {
        let n = usize::from(self.d[layout::payment::N_ATT]).min(MAX_NEUTRAL);
        self.attested_at().map_or(&[], |at| &self.d[at..at + 32 * n])
    }
    /// Whether `spki` is a key the payment takes.
    #[must_use]
    pub fn key_pinned(&self, spki: &[u8; 32]) -> bool {
        self.d[layout::payment::NAME_ONLY] != 0 || pqtlsn_sol_wire::accept::listed(self.keys(), spki)
    }
}

/// The attested evidence a payment with `neutral` lists holds after its terms.
#[must_use]
pub const fn att_len(neutral: &Accept<'_>) -> usize {
    if neutral.images.is_empty() {
        0
    } else {
        layout::payment::ATT_LEN
    }
}

/// Which seat a reading is from, as the payment counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// A seat the payment lists: its index ([`PAYER_SEAT`], neutral `1 + k`).
    Seat(usize),
    /// An attested neutral seat nobody listed, accepted by its image and platform: its machine
    /// (PPID hash), which every seat identity of one TDX host shares.
    Attested([u8; 32]),
}

/// What one reading is evidence of: which seat read the condition met, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub who: Who,
    pub date: u64,
}

/// Whether request account bytes `req` are a reading of the payment's question that meets its
/// condition (FEEDS.md §0.1, with the payment's terms), and from which seat. The caller checked R1:
/// the account is [`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]'s, at the request address of the
/// requester and nonce it records. An attested seat's appraisal is the one `Commit` copied into the
/// request, read under `root`. A seat the payment lists is identified by its address alone: the
/// payment pinned it, after checking it was a seat of the base program owned by whom the terms say,
/// and a seat's address never names another seat, so a seat closed since cannot void what it signed.
/// Any other seat counts only as an attested neutral seat of a listed image on a listed platform
/// over the floors, and as its machine. Neutral evidence (listed or attested) takes a listed prover
/// if the payment lists any; the payer's own seat takes no prover list (module docs).
///
/// # Errors
/// The [`refuse`] code of the first check that fails.
pub fn evidence<H: Keccak>(h: &H, p: &Payment<'_>, req: &[u8], root: &[u8; 32], now: u64) -> Result<Evidence, u32> {
    use layout::payment as P;
    let ans = account::answer(req).ok_or(refuse::NOT_FULFILLED)?;
    if ans.shape != rq::SHAPE_JOINT {
        return Err(refuse::POLICY);
    }
    let spki: [u8; 32] = req.get(rq::SPKI_SHA256..rq::SPKI_SHA256 + 32).and_then(|s| s.try_into().ok()).ok_or(refuse::NOT_REQUEST)?;
    if digest::server_id(h, p.name(), &spki) != Some(ans.server_id) || !p.key_pinned(&spki) {
        return Err(refuse::SERVER);
    }
    if ans.template != p.key(P::TEMPLATE) {
        return Err(refuse::TEMPLATE);
    }
    let d = p.bytes();
    let qi = usize::from(d[P::QUERY_INDEX]);
    if qi >= usize::from(ans.n_queries) || ans.query.get(qi * rq::QUERY_STRIDE..qi * rq::QUERY_STRIDE + rq::QUERY_SIZE) != Some(p.query()) {
        return Err(refuse::QUERY);
    }
    let submitter: [u8; 32] = req.get(rq::SUBMITTER..rq::SUBMITTER + 32).and_then(|s| s.try_into().ok()).ok_or(refuse::NOT_REQUEST)?;
    let who = match p.seat_index(&ans.seat) {
        Some(PAYER_SEAT) => Who::Seat(PAYER_SEAT),
        Some(j) => {
            p.neutral().prover(&submitter).map_err(refusal)?;
            Who::Seat(j)
        }
        None => {
            let appraisal = Appraisal::of_answer(req, root);
            Who::Attested(p.neutral().answer(&ans.seat, &submitter, appraisal.as_ref()).map_err(refusal)?)
        }
    };
    let date = ans.date_unix;
    if date == 0 || date > now.saturating_add(FUTURE_S) || now.saturating_sub(date) > u64::from(p.max_skew_s()) {
        return Err(refuse::DATE);
    }
    if date < p.u64(P::NOT_BEFORE) {
        return Err(refuse::PREMATURE);
    }
    if date > p.u64(P::DEADLINE) {
        return Err(refuse::LATE);
    }
    let r = account::result(req, qi).filter(|r| r.code == 0).ok_or(refuse::NOT_FULFILLED)?;
    if !meets(d[P::CONDITION], d[P::VALUE_KIND], p.target(), r.kind, r.value).ok_or(refuse::VALUE)? {
        return Err(refuse::NOT_MET);
    }
    Ok(Evidence { who, date })
}

/// Record evidence `e` in payment bytes `pay`: the payment is ACTIVE and the seat new (a listed
/// seat's bit, or an attested seat's machine in the list, which holds [`MAX_NEUTRAL`]).
///
/// # Errors
/// [`refuse::STATE`], [`refuse::DUPLICATE`] or [`refuse::FULL`].
pub fn take(pay: &mut [u8], e: &Evidence) -> Result<(), u32> {
    use layout::payment as P;
    // Where an attested seat would go, and whether it is there already.
    let att = match e.who {
        Who::Attested(machine) => {
            let k = Payment::kept(pay).ok_or(refuse::ACCOUNT)?;
            Some((k.attested_at().ok_or(refuse::FULL)?, pqtlsn_sol_wire::accept::listed(k.attested(), &machine)))
        }
        Who::Seat(_) => None,
    };
    if pay[P::STATE] != state::ACTIVE {
        return Err(refuse::STATE);
    }
    match e.who {
        Who::Seat(index) => {
            let bits = u16_at(pay, P::EVIDENCE);
            let bit = 1u16 << index;
            if bits & bit != 0 {
                return Err(refuse::DUPLICATE);
            }
            pay[P::EVIDENCE..P::EVIDENCE + 2].copy_from_slice(&(bits | bit).to_le_bytes());
        }
        Who::Attested(machine) => {
            let (list, seen) = att.ok_or(refuse::FULL)?;
            if seen {
                return Err(refuse::DUPLICATE);
            }
            let n = usize::from(pay[P::N_ATT]);
            if n >= MAX_NEUTRAL {
                return Err(refuse::FULL);
            }
            pay[list + 32 * n..list + 32 * n + 32].copy_from_slice(&machine);
            pay[P::N_ATT] = (n + 1) as u8;
        }
    }
    Ok(())
}

/// `Propose`'s data after the tag. The seats are the instruction's last accounts (the payer's own
/// first, if `own_seat`), and the payer is its signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Propose<'a> {
    pub payee: [u8; 32],
    pub id: u64,
    /// What the payer deposits and the payee is paid.
    pub amount: u64,
    /// What the payee deposits at `Accept` (zero: nothing).
    pub payee_deposit: u64,
    pub not_before: u64,
    pub deadline: u64,
    pub accept_by: u64,
    pub max_skew_s: u32,
    pub condition: u8,
    pub q: u8,
    pub n_neutral: u8,
    /// The first seat account is the payer's own seat.
    pub own_seat: bool,
    pub name_only: bool,
    /// `n_keys x 32` bytes.
    pub keys: &'a [u8],
    pub value_kind: u8,
    pub target: &'a [u8],
    pub query_index: u8,
    pub template: [u8; 32],
    pub name: &'a [u8],
    /// [`rq::QUERY_SIZE`] bytes.
    pub query: &'a [u8],
    /// Images an attested neutral seat is accepted by, and the platforms it is accepted on (`n x 32`
    /// bytes each), at least the floors.
    pub images: &'a [u8],
    pub platforms: &'a [u8],
    pub floors: Floors,
    /// Provers neutral evidence must come from (`n x 32` bytes; none: anyone).
    pub provers: &'a [u8],
}

/// Instruction data, read front to back.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (h, t) = self.0.split_at_checked(n)?;
        self.0 = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn key(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
}

impl<'a> Propose<'a> {
    /// The most bytes [`Propose::encode`] writes.
    pub const MAX_LEN: usize =
        32 + 8 * 6 + 4 + 6 + 32 * MAX_KEYS + 2 + MAX_TARGET + 1 + 32 + 1 + MAX_NAME + rq::QUERY_SIZE + 3 + Floors::LEN + 32 * MAX_LISTED;

    /// Parse; `None` for malformed data or bytes left over.
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let mut c = Cursor(d);
        let payee = c.key()?;
        let (id, amount, payee_deposit) = (c.u64()?, c.u64()?, c.u64()?);
        let (not_before, deadline, accept_by) = (c.u64()?, c.u64()?, c.u64()?);
        let max_skew_s = c.u32()?;
        let (condition, q, n_neutral, own_seat, name_only, n_keys) = (c.u8()?, c.u8()?, c.u8()?, c.u8()?, c.u8()?, c.u8()?);
        if own_seat > 1 || name_only > 1 || usize::from(n_keys) > MAX_KEYS {
            return None;
        }
        let keys = c.take(32 * usize::from(n_keys))?;
        let value_kind = c.u8()?;
        let n = usize::from(c.u8()?);
        let target = c.take(n)?;
        let query_index = c.u8()?;
        let template = c.key()?;
        let n = usize::from(c.u8()?);
        let name = c.take(n)?;
        let query = c.take(rq::QUERY_SIZE)?;
        let n = usize::from(c.u8()?);
        let images = c.take(32 * n)?;
        let n = usize::from(c.u8()?);
        let platforms = c.take(32 * n)?;
        let floors = Floors::from_bytes(c.take(Floors::LEN)?)?;
        let n = usize::from(c.u8()?);
        let provers = c.take(32 * n)?;
        if !c.0.is_empty() {
            return None;
        }
        Some(Self {
            payee,
            id,
            amount,
            payee_deposit,
            not_before,
            deadline,
            accept_by,
            max_skew_s,
            condition,
            q,
            n_neutral,
            own_seat: own_seat == 1,
            name_only: name_only == 1,
            keys,
            value_kind,
            target,
            query_index,
            template,
            name,
            query,
            images,
            platforms,
            floors,
            provers,
        })
    }

    /// Write the data after the tag into `out`; its length, or `None` if a field is too long.
    #[must_use]
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if !self.keys.len().is_multiple_of(32)
            || self.keys.len() > 32 * MAX_KEYS
            || self.target.len() > MAX_TARGET
            || self.name.len() > MAX_NAME
            || !self.images.len().is_multiple_of(32)
            || !self.platforms.len().is_multiple_of(32)
            || !self.provers.len().is_multiple_of(32)
            || self.images.len() + self.platforms.len() + self.provers.len() > 32 * MAX_LISTED
        {
            return None;
        }
        let mut at = 0;
        let mut put = |b: &[u8]| -> Option<()> {
            out.get_mut(at..at + b.len())?.copy_from_slice(b);
            at += b.len();
            Some(())
        };
        put(&self.payee)?;
        for v in [self.id, self.amount, self.payee_deposit, self.not_before, self.deadline, self.accept_by] {
            put(&v.to_le_bytes())?;
        }
        put(&self.max_skew_s.to_le_bytes())?;
        put(&[self.condition, self.q, self.n_neutral, u8::from(self.own_seat), u8::from(self.name_only), (self.keys.len() / 32) as u8])?;
        put(self.keys)?;
        put(&[self.value_kind, self.target.len() as u8])?;
        put(self.target)?;
        put(&[self.query_index])?;
        put(&self.template)?;
        put(&[self.name.len() as u8])?;
        put(self.name)?;
        put(self.query)?;
        put(&[(self.images.len() / 32) as u8])?;
        put(self.images)?;
        put(&[(self.platforms.len() / 32) as u8])?;
        put(self.platforms)?;
        put(&self.floors.to_bytes())?;
        put(&[(self.provers.len() / 32) as u8])?;
        put(self.provers)?;
        Some(at)
    }

    /// The seat accounts `Propose` takes: the payer's own seat if the terms name one, then the
    /// neutral seats.
    #[must_use]
    pub fn n_seats(&self) -> usize {
        usize::from(self.own_seat) + usize::from(self.n_neutral)
    }

    /// The checks on the terms alone (the seats are checked against their accounts by the program):
    /// two parties and an amount; a condition the target fits; the neutral lists as
    /// `pqtlsn_sol_wire::accept` takes them (at most [`MAX_NEUTRAL`] neutral seats and `MAX_LISTED`
    /// entries over the neutral seats, images, platforms and provers, none twice, images and
    /// platforms both listed or neither, at least one neutral seat or image: the payee's way to a
    /// release when the payer's seat stays silent) and `1 <= q <=` the neutral seats listed, or
    /// [`MAX_NEUTRAL`] with an image listed (attested seats are any number); key pins or
    /// `name_only`, a server name, a query index a request can have, a query the base program would
    /// take in a request (its own validator, [`Query::decode`]) whose result is of the payment's kind;
    /// `not_before <= deadline`, `accept_by <= deadline`, and a refund time that does not overflow.
    /// A payment no request can ever release is refused before it takes the amount.
    #[must_use]
    pub fn valid(&self, payer: &[u8; 32]) -> bool {
        let n_keys = self.keys.len() / 32;
        let (n_i, n_p) = (self.images.len() / 32, self.platforms.len() / 32);
        let reach = if n_i == 0 { usize::from(self.n_neutral) } else { MAX_NEUTRAL };
        let n_lists = usize::from(self.n_neutral) + n_i + n_p + self.provers.len() / 32;
        *payer != self.payee
            && self.amount >= 1
            && condition_valid(self.condition, self.value_kind, self.target)
            && Query::decode(self.query).is_ok_and(|q| result_kind(&q) == self.value_kind)
            && self.q >= 1
            && usize::from(self.q) <= reach
            && usize::from(self.n_neutral) + n_i >= 1
            && usize::from(self.n_neutral) <= MAX_NEUTRAL
            && (n_i == 0) == (n_p == 0)
            && n_lists <= MAX_LISTED
            && pqtlsn_sol_wire::accept::distinct(self.images)
            && pqtlsn_sol_wire::accept::distinct(self.platforms)
            && pqtlsn_sol_wire::accept::distinct(self.provers)
            && (self.name_only || n_keys >= 1)
            && !self.name.is_empty()
            && usize::from(self.query_index) < rq::MAX_QUERIES
            && self.not_before <= self.deadline
            && self.accept_by <= self.deadline
            && self.deadline.checked_add(u64::from(self.max_skew_s)).is_some()
    }

    /// The neutral seats `neutral` (32 bytes each) and the lists the terms carry, as the payment keeps
    /// them.
    #[must_use]
    pub fn lists(&self, neutral: &'a [u8]) -> Accept<'a> {
        Accept { seats: neutral, images: self.images, platforms: self.platforms, floors: self.floors, provers: self.provers }
    }

    /// The bytes of the payment these terms make with `n_neutral` neutral seats ([`Payment::read`]).
    #[must_use]
    pub fn payment_len(&self) -> usize {
        let lists = self.lists(&[]).encoded_len() + 32 * usize::from(self.n_neutral);
        layout::payment::KEYS + self.keys.len() + self.target.len() + self.name.len() + lists + att_len(&self.lists(&[]))
    }

    /// Write the terms into a new payment's bytes, [`Self::payment_len`] of them (the head is the
    /// program's): `seats` are the payer's own seat (if `own_seat`), then the neutral ones; `base` is
    /// the base program the payment's topic is read from. Then the terms hash, of the terms as written.
    pub fn write<H: Keccak>(&self, h: &H, base: &[u8; 32], payer: &[u8; 32], seats: &[[u8; 32]], pay: &mut [u8]) -> Option<()> {
        use layout::payment as P;
        let put = |b: &mut [u8], at: usize, v: &[u8]| -> Option<()> {
            b.get_mut(at..at + v.len())?.copy_from_slice(v);
            Some(())
        };
        if pay.len() != self.payment_len() || seats.len() != self.n_seats() {
            return None;
        }
        put(pay, P::PAYER, payer)?;
        put(pay, P::PAYEE, &self.payee)?;
        for (at, v) in [
            (P::ID, self.id),
            (P::AMOUNT, self.amount),
            (P::PAYEE_DEPOSIT, self.payee_deposit),
            (P::NOT_BEFORE, self.not_before),
            (P::DEADLINE, self.deadline),
            (P::ACCEPT_BY, self.accept_by),
        ] {
            put(pay, at, &v.to_le_bytes())?;
        }
        put(pay, P::MAX_SKEW_S, &self.max_skew_s.to_le_bytes())?;
        put(
            pay,
            P::CONDITION,
            &[
                self.condition,
                self.q,
                (self.keys.len() / 32) as u8,
                u8::from(self.name_only),
                self.value_kind,
                self.target.len() as u8,
                self.query_index,
                self.name.len() as u8,
                u8::from(self.own_seat),
            ],
        )?;
        put(pay, P::TOPIC_ID, &topic_id(h, base, self.name, &self.template, self.query_index, self.query, self.max_skew_s))?;
        put(pay, P::TEMPLATE, &self.template)?;
        let neutral = if self.own_seat {
            put(pay, P::SEAT, &seats[0])?;
            &seats[1..]
        } else {
            seats
        };
        put(pay, P::QUERY, self.query)?;
        let mut at = P::KEYS;
        for v in [self.keys, self.target, self.name] {
            put(pay, at, v)?;
            at += v.len();
        }
        self.lists(neutral.as_flattened()).write(pay.get_mut(at..)?)?;
        let th = terms_hash(h, &Payment::kept(pay)?);
        put(pay, P::TERMS_HASH, &th)?;
        pay[P::ROW] = 0xff;
        Some(())
    }
}

#[cfg(target_os = "solana")]
mod program;

#[cfg(test)]
mod tests;
