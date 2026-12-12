//! A two-sided escrow on a web value read through sol-pqtlsn (`docs/ESCROW.md`).
//!
//! Two named parties stake DREGG on one question: a value a server returns (its name and pinned
//! keys, the request template, the query, and the earliest server `Date` that counts), and a rule
//! that maps the value to a winner. Evidence is a FULFILLED sol-pqtlsn request answering that
//! question, read from the request account the base program wrote; it counts once per (seat,
//! side), and only from a seat the bet accepts: each party's own seat, and neutral seats by
//! `pqtlsn_sol_wire::accept`'s rule (listed by address, owned by neither party, or any attested
//! seat of a listed image on a listed platform meeting the floors; through a listed prover if the
//! bet lists any). A listed seat counts as its address; an attested neutral seat as its machine
//! (its PPID hash), so several seat identities on one TDX host are one neutral seat. A party's own seat never counts for that party, and the
//! opponent's own seat outranks the neutral seats ([`outcome`]).
//!
//! **Provers.** A party proving for itself through the opponent's own seat is the base case and
//! takes no list: that seat's operator is the one party with every reason not to help forge a
//! reading for the other, so a forgery takes both parties. The only evidence a prover changes is
//! a neutral seat's, where both sides face the same question (a neutral seat with a colluding
//! prover), so the bet holds one prover list for neutral evidence, signed by both: empty, a party
//! proves its own neutral evidence (the reading is as good as the neutral seat); listed, a forgery
//! through a neutral seat also takes a listed prover (with an attested neutral seat: a break of the
//! TEE and a listed prover). Lists per side would add nothing: a party never proves for the other.
//!
//! The base program is the one sol-pqtlsn deployment this build reads
//! ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`], fixed at build): a bet does not name one, so
//! no party can propose a bet whose "requests" and "seats" are accounts of a program it wrote
//! itself.
//!
//! Nothing here holds authority over the base program, and nothing moves but the two stakes, under
//! the terms both parties signed (party A by `Propose`, party B by `Accept`, which names the hash
//! of those terms). An outcome the chain cannot attribute returns each party its stake.
//!
//! Instructions (`tag u8` first; the account lists are fixed, the neutral seats last where they
//! appear):
//! * 0 `Propose` [`Propose`] `[party_a s w, bet w, vault w, a_token w, mint, token_program,
//!   system, seat_a, seat_b, neutral x n]`: the bet `["bet", party_a, party_b, id]` and its vault
//!   `["bvault", bet]`; deposits `stake_a`.
//! * 1 `Accept {terms_hash (32)}` `[party_b s, bet w, vault w, b_token w, mint, token_program]`:
//!   deposits `stake_b`, before the accept deadline.
//! * 2 `CancelUnaccepted {}` `[payer s, bet w, vault w, a_token w, mint, token_program, party_a w]`,
//!   anyone after the accept deadline: A's stake back, both accounts closed, their rent to A.
//! * 3 `Submit {}` `[payer s, bet w, request, seat_record]`, anyone: one reading as evidence
//!   ([`evidence`], [`take`]); `seat_record` is the base program's attestation account of the
//!   request's seat (`["attest", seat]`), read only for a seat the bet does not list (any account
//!   stands in for a listed seat's).
//! * 4 `Concede {}` `[loser s, bet w, vault w, winner_token w, mint, token_program]`: both stakes to
//!   the other party at once.
//! * 5 `Settle {}` `[payer s, bet w, vault w, a_token w, b_token w, mint, token_program]`, anyone
//!   after the window (or the expiry with no evidence): [`outcome`].
//! * 6 `Close {}` `[payer s, bet w, vault w, a_token w, mint, token_program, party_a w]`, anyone once
//!   settled: rent to A (and anything sent to the vault after settlement, which is nobody's stake,
//!   to A's token account).
#![cfg_attr(target_os = "solana", no_std)]

use pqtlsn_sol_extract::{Query, EXTRACT_EACH, EXTRACT_JSON, TYPE_LIST, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};
use pqtlsn_sol_wire::accept::{Accept, Appraisal, Floors, Refusal, MAX_LISTED};
use pqtlsn_sol_wire::account::{self, request as rq};
use pqtlsn_wire::{digest, Keccak};

/// A reading's `Date` at most this far ahead of the chain clock (FEEDS.md §0.1, R10).
pub const FUTURE_S: u64 = 60;
/// Neutral seats listed by address (`pqtlsn_sol_wire::accept::MAX_SEATS`: bits 2 to 9 of a side's
/// map), and attested neutral seats counted per side. The neutral lists hold at most
/// `pqtlsn_sol_wire::accept::MAX_LISTED` entries over seats, images, platforms and provers.
pub const MAX_NEUTRAL: usize = pqtlsn_sol_wire::accept::MAX_SEATS;
pub const MAX_KEYS: usize = 4;
pub const MAX_STRIKE: usize = 128;
pub const MAX_NAME: usize = rq::MAX_SERVER_NAME;
/// Seat indices: 0 is A's own seat, 1 is B's own seat, 2.. the neutral seats.
pub const SEAT_A: usize = 0;
pub const SEAT_B: usize = 1;
/// The bits of the neutral seats in a side's bitmap.
pub const NEUTRAL_BITS: u16 = 0b11_1111_1100;

/// Domain of [`topic_id`]: the feeds program's (FEEDS.md §1.1), so a bet's question and a feeds
/// topic of the same terms have one identifier.
pub const TOPIC_DOMAIN: &[u8] = b"pqtlsn-feeds/topic/v1";
/// Domain of a bet's [`terms_hash`].
pub const TERMS_DOMAIN: &[u8] = b"pqtlsn-escrow/terms/v1";

/// The rule that maps a value to a side. A decimal rule compares the value with the strike, both
/// read by [`decimal_e18`]; true favours A.
pub mod rule {
    pub const GE: u8 = 1;
    pub const GT: u8 = 2;
    pub const LE: u8 = 3;
    pub const LT: u8 = 4;
    /// The value's bytes equal the strike's (and its kind the strike's): A; any other value: B.
    pub const EQ: u8 = 5;
}

/// A bet's state.
pub mod state {
    /// Proposed by A, its stake deposited; B has not accepted.
    pub const PROPOSED: u8 = 0;
    /// Both stakes deposited, no evidence yet.
    pub const ACTIVE: u8 = 1;
    /// Some evidence: the window runs to `WINDOW_END_SLOT`, and every new bit extends it.
    pub const WINDOW: u8 = 2;
    /// Paid to the winner.
    pub const SETTLED: u8 = 3;
    /// Each party's stake returned.
    pub const REFUNDED: u8 = 4;
}

/// Who a settlement paid ([`layout::bet::WINNER`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Winner {
    A = 1,
    B = 2,
    /// Each party its own stake.
    Refund = 3,
}

/// Which party a value favours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

/// Account layouts. Every account opens with an 8-byte magic whose last byte is its version.
pub mod layout {
    /// A bet, sized to its terms. Its head ([`bet::TERMS`] bytes) and its attested evidence (from
    /// the end of the terms) change; the terms between never do, and [`bet::TERMS_HASH`] is
    /// [`crate::terms_hash`] of them, which `Accept` must name. The terms are the fixed fields from
    /// [`bet::TERMS`] to [`bet::KEYS`], then the server keys (`32 x N_KEYS`), the strike
    /// (`STRIKE_LEN` bytes), the server name (`NAME_LEN` bytes) and the neutral side's lists in
    /// `pqtlsn_sol_wire::accept`'s wire form (the neutral seats listed by address, the images,
    /// platforms and floors an attested neutral seat is taken by, the provers neutral evidence must
    /// come from), which end them. A bet that lists an image then holds the attested neutral seats
    /// counted for A and for B ([`bet::ATT_LEN`]); one that lists none ends with its terms.
    /// [`crate::Bet::read`] finds every part.
    pub mod bet {
        pub const MAGIC: [u8; 8] = *b"PQESBET4";
        pub const SEED: &[u8] = b"bet";
        pub const BUMP: usize = 8; // u8
        pub const VAULT_BUMP: usize = 9; // u8
        /// [`crate::state`].
        pub const STATE: usize = 10; // u8
        /// The row of the settlement table that settled it ([`crate::Outcome::row`]; 0 for a
        /// concession), 0xff before.
        pub const ROW: usize = 11; // u8
        /// [`crate::Winner`] as a byte, 0 before.
        pub const WINNER: usize = 12; // u8
        /// Attested neutral seats counted for A and for B ([`crate::Bet::attested`]).
        pub const N_ATT_A: usize = 13; // u8
        pub const N_ATT_B: usize = 14; // u8
        /// One bit per listed seat index ([`crate::SEAT_A`], [`crate::SEAT_B`], neutral `2 + k`):
        /// evidence for A, and for B (attested neutral seats are counted apart).
        pub const FOR_A: usize = 16; // u16
        pub const FOR_B: usize = 18; // u16
        /// How many readings were taken (each sets one new bit).
        pub const N_EVIDENCE: usize = 20; // u16
        pub const WINDOW_END_SLOT: usize = 24; // u64
        pub const SETTLE_SLOT: usize = 32; // u64
        pub const TERMS_HASH: usize = 40; // 32
        /// Where the terms begin.
        pub const TERMS: usize = 72;
        pub const PARTY_A: usize = 72; // 32
        pub const PARTY_B: usize = 104; // 32
        pub const ID: usize = 136; // u64
        pub const STAKE_A: usize = 144; // u64
        pub const STAKE_B: usize = 152; // u64
        /// Unix seconds: a reading's server `Date` must be at least this.
        pub const NOT_BEFORE: usize = 160; // u64
        pub const ACCEPT_DEADLINE_SLOT: usize = 168; // u64
        pub const WINDOW_SLOTS: usize = 176; // u64
        pub const EXPIRY_SLOT: usize = 184; // u64
        /// A reading's `Date` at most this many seconds before the chain clock at `Submit`.
        pub const MAX_SKEW_S: usize = 192; // u32
        pub const RULE: usize = 196; // u8
        /// Neutral seats needed for a side with no contradiction ([`crate::outcome`]).
        pub const Q: usize = 197; // u8
        pub const N_KEYS: usize = 198; // u8
        /// 1: any server key (the name alone); 0: the key must be one of the bet's keys.
        pub const NAME_ONLY: usize = 199; // u8
        /// The value's JSON kind (`pqtlsn_sol_extract::TYPE_*`) the rule reads.
        pub const STRIKE_KIND: usize = 200; // u8
        pub const STRIKE_LEN: usize = 201; // u8
        /// Which of the request's queries is the question's.
        pub const QUERY_INDEX: usize = 202; // u8
        pub const NAME_LEN: usize = 203; // u8, then 4 bytes zero
        /// [`crate::topic_id`] of the question under the base program
        /// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]), for display and for a feeds topic of
        /// the same terms.
        pub const TOPIC_ID: usize = 208; // 32
        /// `pqtlsn_wire::digest::template_digest` of the request the server is sent.
        pub const TEMPLATE: usize = 240; // 32
        pub const SEAT_A: usize = 272; // 32
        pub const SEAT_B: usize = 304; // 32
        /// The query's bytes (`pqtlsn_sol_extract::Query`), as a request stores them.
        pub const QUERY: usize = 336; // QUERY_SIZE
        /// Where the terms of variable length begin: SHA-256 of the server keys'
        /// SubjectPublicKeyInfo (`32 x N_KEYS`), then the strike, the name and the lists.
        pub const KEYS: usize = QUERY + pqtlsn_sol_wire::account::request::QUERY_SIZE;
        /// The attested evidence after the terms of a bet that lists an image: the machines (PPID
        /// hashes) of the attested neutral seats counted for A ([`N_ATT_A`] used), then for B,
        /// [`crate::MAX_NEUTRAL`] x 32 each.
        pub const ATT_LEN: usize = 2 * 32 * crate::MAX_NEUTRAL;
        const _: () = assert!(KEYS == 532);
    }

    /// The bet's DREGG account (Token-2022, the bet its authority).
    pub mod vault {
        pub const SEED: &[u8] = b"bvault";
    }
}

/// Refusals, as `ProgramError::Custom` codes.
pub mod refuse {
    /// Malformed instruction data or terms.
    pub const TERMS: u32 = 1;
    /// An account is not what the instruction names (owner, magic, address, bet).
    pub const ACCOUNT: u32 = 2;
    /// The bet is not in a state that takes this instruction, or its time has not come or passed.
    pub const STATE: u32 = 3;
    /// A seat is not a seat of the base program
    /// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]), or not owned by whom the bet says.
    pub const SEAT: u32 = 4;
    /// `Accept` named other terms than the bet's.
    pub const TERMS_HASH: u32 = 5;
    /// The signer is not the party the instruction needs.
    pub const PARTY: u32 = 6;
    /// The request account is not a request of the base program
    /// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]) at its own address.
    pub const NOT_REQUEST: u32 = 10;
    pub const NOT_FULFILLED: u32 = 11;
    /// Not a joint request (R8).
    pub const POLICY: u32 = 12;
    /// Another server name, or a key the bet does not pin (R3, keys).
    pub const SERVER: u32 = 13;
    pub const TEMPLATE: u32 = 14;
    /// Another query, or another query index (R5).
    pub const QUERY: u32 = 15;
    /// The request's seat is none of the bet's (R6).
    pub const NOT_PINNED: u32 = 16;
    /// No `Date`, one older than `max_skew_s`, one more than [`crate::FUTURE_S`] ahead (R9, R10).
    pub const DATE: u32 = 17;
    /// A `Date` before the bet's `not_before`.
    pub const PREMATURE: u32 = 18;
    /// A value of another kind than the strike's, or one the rule cannot read.
    pub const VALUE: u32 = 19;
    /// A party's own seat vouching for that party: worth nothing.
    pub const OWN_SEAT: u32 = 20;
    /// This (seat, side) is already recorded.
    pub const DUPLICATE: u32 = 21;
    /// Evidence too late for a full window before expiry.
    pub const LATE: u32 = 22;
    /// An attested seat whose image the bet does not list for its neutral seats.
    pub const IMAGE: u32 = 23;
    /// An attested seat of a listed image on a platform the bet does not list.
    pub const PLATFORM: u32 = 27;
    /// An attested seat of a listed image on a listed platform, appraised below the bet's floors.
    pub const FLOOR: u32 = 24;
    /// Neutral evidence whose prover (its request's submitter) the bet does not list.
    pub const PROVER: u32 = 25;
    /// A side already counts as many attested neutral seats as it holds.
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
/// many price APIs send) reads the same.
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

/// Whether `rule` reads values of `strike_kind` against `strike`: a decimal rule takes a JSON
/// number or string and a strike [`decimal_e18`] reads; [`rule::EQ`] any kind and any strike.
#[must_use]
pub fn rule_valid(rule: u8, strike_kind: u8, strike: &[u8]) -> bool {
    match rule {
        rule::GE | rule::GT | rule::LE | rule::LT => (strike_kind == TYPE_NUMBER || strike_kind == TYPE_STRING) && decimal_e18(strike).is_some(),
        rule::EQ => strike.len() <= MAX_STRIKE && strike_kind <= pqtlsn_sol_extract::TYPE_NULL,
        _ => false,
    }
}

/// The side a value of `kind` favours under the rule; `None` for a value of another kind than the
/// strike's or one a decimal rule cannot read (such a reading is evidence of nothing).
#[must_use]
pub fn side(rule: u8, strike_kind: u8, strike: &[u8], kind: u8, value: &[u8]) -> Option<Side> {
    if kind != strike_kind {
        return None;
    }
    let a = match rule {
        rule::EQ => value == strike,
        r => {
            let (v, s) = (decimal_e18(value)?, decimal_e18(strike)?);
            match r {
                rule::GE => v >= s,
                rule::GT => v > s,
                rule::LE => v <= s,
                rule::LT => v < s,
                _ => return None,
            }
        }
    };
    Some(if a { Side::A } else { Side::B })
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

/// `Keccak(TERMS_DOMAIN || terms)` ([`Bet::terms`]): what B's `Accept` names, so B's signature is
/// on every term, and on no other bet that might later stand at the same address.
#[must_use]
pub fn terms_hash<H: Keccak>(h: &H, bet: &Bet<'_>) -> [u8; 32] {
    h.hashv(&[TERMS_DOMAIN, bet.terms()])
}

/// The row of the settlement table and who is paid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub row: u8,
    pub winner: Winner,
}

/// The settlement table (docs/ESCROW.md) over the evidence when the window closes or the bet
/// expires. `O(A)` is B's own seat favouring A (bit 1 of `for_a`), `O(B)` A's own seat favouring B
/// (bit 0 of `for_b`); `N(X)` counts the neutral seats favouring X: the neutral bits in X's bitmap
/// and the attested neutral seats counted for X (`att_a`, `att_b`), each seat once.
/// * 1: `O(X)` and not `O(Y)`: X, whatever the neutral seats say;
/// * 2: `O(A)` and `O(B)`: refund;
/// * 3: neither `O`, `N(X) >= q`, `N(Y) = 0`: X;
/// * 4: neither `O`, `N(A) > 0` and `N(B) > 0`: refund;
/// * 5: neither `O`, `0 < N(X) < q`, `N(Y) = 0`: refund;
/// * 6: no evidence: refund.
///
/// (Row 0 is a concession, which never reaches here.)
#[must_use]
pub fn outcome(for_a: u16, for_b: u16, att_a: u8, att_b: u8, q: u8) -> Outcome {
    let o_a = for_a & (1 << SEAT_B) != 0;
    let o_b = for_b & (1 << SEAT_A) != 0;
    let n_a = (for_a & NEUTRAL_BITS).count_ones() + u32::from(att_a);
    let n_b = (for_b & NEUTRAL_BITS).count_ones() + u32::from(att_b);
    let q = u32::from(q);
    let (row, winner) = match (o_a, o_b) {
        (true, false) => (1, Winner::A),
        (false, true) => (1, Winner::B),
        (true, true) => (2, Winner::Refund),
        (false, false) if n_a > 0 && n_b > 0 => (4, Winner::Refund),
        (false, false) if n_a >= q && n_a > 0 => (3, Winner::A),
        (false, false) if n_b >= q && n_b > 0 => (3, Winner::B),
        (false, false) if n_a > 0 || n_b > 0 => (5, Winner::Refund),
        (false, false) => (6, Winner::Refund),
    };
    Outcome { row, winner }
}

#[inline]
fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).and_then(|s| s.try_into().ok()).map_or(0, u64::from_le_bytes)
}

#[inline]
fn u16_at(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).and_then(|s| s.try_into().ok()).map_or(0, u16::from_le_bytes)
}

/// A bet's fields, read from its bytes ([`Bet::read`]).
#[derive(Clone, Copy, Debug)]
pub struct Bet<'a> {
    d: &'a [u8],
    neutral: Accept<'a>,
    /// Where the terms end (the lists' last byte, plus one).
    terms_end: usize,
}

impl<'a> Bet<'a> {
    /// The bet in `d`: its magic, terms within their limits, valid neutral lists after them
    /// (`pqtlsn_sol_wire::accept::Accept::parse`), then exactly the attested evidence those lists
    /// call for ([`layout::bet::ATT_LEN`] with an image listed, nothing without). `None` for
    /// any other bytes.
    #[must_use]
    pub fn read(d: &'a [u8]) -> Option<Self> {
        Self::shaped(d, Accept::parse)
    }

    /// [`Self::read`] as the escrow program reads a bet it wrote: the lists split by their counts,
    /// the rules `Propose` applied to them not checked again (`Accept::split`).
    #[must_use]
    pub fn kept(d: &'a [u8]) -> Option<Self> {
        Self::shaped(d, Accept::split)
    }

    fn shaped(d: &'a [u8], lists: fn(&'a [u8]) -> Option<(Accept<'a>, &'a [u8])>) -> Option<Self> {
        use layout::bet as B;
        if d.get(..8)? != B::MAGIC || d.len() < B::KEYS {
            return None;
        }
        let (n_keys, strike, name) = (usize::from(d[B::N_KEYS]), usize::from(d[B::STRIKE_LEN]), usize::from(d[B::NAME_LEN]));
        if n_keys > MAX_KEYS || strike > MAX_STRIKE {
            return None;
        }
        let (neutral, rest) = lists(d.get(B::KEYS + 32 * n_keys + strike + name..)?)?;
        (rest.len() == att_len(&neutral)).then_some(Self { d, neutral, terms_end: d.len() - rest.len() })
    }
    /// The bet's bytes.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.d
    }
    /// The terms, [`layout::bet::TERMS`] to their end: what [`terms_hash`] covers.
    #[must_use]
    pub fn terms(&self) -> &'a [u8] {
        &self.d[layout::bet::TERMS..self.terms_end]
    }
    #[must_use]
    pub fn state(&self) -> u8 {
        self.d[layout::bet::STATE]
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
    pub fn for_a(&self) -> u16 {
        u16_at(self.d, layout::bet::FOR_A)
    }
    #[must_use]
    pub fn for_b(&self) -> u16 {
        u16_at(self.d, layout::bet::FOR_B)
    }
    /// Neutral seats listed by address.
    #[must_use]
    pub fn n_neutral(&self) -> usize {
        self.neutral.seats.len() / 32
    }
    /// The seat at index `j` ([`SEAT_A`], [`SEAT_B`], then the neutral ones).
    #[must_use]
    pub fn seat(&self, j: usize) -> Option<[u8; 32]> {
        use layout::bet as B;
        match j {
            SEAT_A => Some(self.key(B::SEAT_A)),
            SEAT_B => Some(self.key(B::SEAT_B)),
            k => self.neutral.seats.chunks_exact(32).nth(k - 2).and_then(|s| s.try_into().ok()),
        }
    }
    /// The index of `seat` among the bet's seats.
    #[must_use]
    pub fn seat_index(&self, seat: &[u8; 32]) -> Option<usize> {
        (0..2 + self.n_neutral()).find(|&j| self.seat(j).as_ref() == Some(seat))
    }
    /// SHA-256 of the server keys a reading may be under, 32 bytes each.
    #[must_use]
    pub fn keys(&self) -> &'a [u8] {
        use layout::bet as B;
        &self.d[B::KEYS..B::KEYS + 32 * usize::from(self.d[B::N_KEYS])]
    }
    #[must_use]
    pub fn strike(&self) -> &'a [u8] {
        let at = layout::bet::KEYS + self.keys().len();
        &self.d[at..at + usize::from(self.d[layout::bet::STRIKE_LEN])]
    }
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        let at = layout::bet::KEYS + self.keys().len() + self.strike().len();
        &self.d[at..at + usize::from(self.d[layout::bet::NAME_LEN])]
    }
    #[must_use]
    pub fn query(&self) -> &'a [u8] {
        use layout::bet as B;
        &self.d[B::QUERY..B::KEYS]
    }
    /// The neutral side's lists: the neutral seats listed by address, the images, platforms and
    /// floors an attested neutral seat is taken by, the provers neutral evidence must come from.
    #[must_use]
    pub fn neutral(&self) -> Accept<'a> {
        self.neutral
    }
    /// Where the attested neutral seats counted for `side` are kept (a bet that lists no image
    /// keeps none: `None`).
    #[must_use]
    pub fn attested_at(&self, side: Side) -> Option<usize> {
        (!self.neutral.images.is_empty()).then(|| self.terms_end + if side == Side::A { 0 } else { 32 * MAX_NEUTRAL })
    }
    /// The machines (PPID hashes) of the attested neutral seats counted for `side`, 32 bytes each.
    #[must_use]
    pub fn attested(&self, side: Side) -> &'a [u8] {
        use layout::bet as B;
        let n = usize::from(self.d[if side == Side::A { B::N_ATT_A } else { B::N_ATT_B }]).min(MAX_NEUTRAL);
        self.attested_at(side).map_or(&[], |at| &self.d[at..at + 32 * n])
    }
    /// Whether `spki` is a key the bet takes.
    #[must_use]
    pub fn key_pinned(&self, spki: &[u8; 32]) -> bool {
        self.d[layout::bet::NAME_ONLY] != 0 || pqtlsn_sol_wire::accept::listed(self.keys(), spki)
    }
}

/// The attested evidence a bet with `neutral` lists holds after its terms.
#[must_use]
pub const fn att_len(neutral: &Accept<'_>) -> usize {
    if neutral.images.is_empty() {
        0
    } else {
        layout::bet::ATT_LEN
    }
}

/// Which seat a reading is from, as the bet counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// A seat the bet lists: its index ([`SEAT_A`], [`SEAT_B`], neutral `2 + k`).
    Seat(usize),
    /// An attested neutral seat nobody listed, accepted by its image and platform: its machine
    /// (PPID hash), which every seat identity of one TDX host shares.
    Attested([u8; 32]),
}

/// What one reading is evidence of: which seat, and the side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub who: Who,
    pub side: Side,
    pub date: u64,
}

/// Whether request account bytes `req` are a reading of the bet's question (FEEDS.md §0.1, with the
/// bet's terms), and what it is evidence of. The caller checked R1: the account is
/// [`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]'s, at the request address of the requester and
/// nonce it records. An attested seat's appraisal is the one `Commit` copied into the request,
/// read under `root` (`record` is not read). A seat the bet lists is
/// identified by its address alone: the bet pinned it, after checking it was a seat of the base
/// program owned by whom the bet says, and a seat's address never names another seat, so a seat
/// closed since cannot void what it signed. Any other seat counts only as an attested neutral seat
/// of a listed image on a listed platform over the floors, and as its machine: one machine counts
/// once. Neutral evidence (listed or attested) takes a listed
/// prover if the bet lists any; a party's own seat takes no prover list (module docs).
///
/// # Errors
/// The [`refuse`] code of the first check that fails.
pub fn evidence<H: Keccak>(h: &H, bet: &Bet<'_>, req: &[u8], _record: Option<&[u8]>, root: &[u8; 32], now: u64) -> Result<Evidence, u32> {
    use layout::bet as B;
    let ans = account::answer(req).ok_or(refuse::NOT_FULFILLED)?;
    if ans.shape != rq::SHAPE_JOINT {
        return Err(refuse::POLICY);
    }
    let spki: [u8; 32] = req.get(rq::SPKI_SHA256..rq::SPKI_SHA256 + 32).and_then(|s| s.try_into().ok()).ok_or(refuse::NOT_REQUEST)?;
    if digest::server_id(h, bet.name(), &spki) != Some(ans.server_id) || !bet.key_pinned(&spki) {
        return Err(refuse::SERVER);
    }
    if ans.template != bet.key(B::TEMPLATE) {
        return Err(refuse::TEMPLATE);
    }
    let qi = usize::from(bet.bytes()[B::QUERY_INDEX]);
    if qi >= usize::from(ans.n_queries) || ans.query.get(qi * rq::QUERY_STRIDE..qi * rq::QUERY_STRIDE + rq::QUERY_SIZE) != Some(bet.query()) {
        return Err(refuse::QUERY);
    }
    let submitter: [u8; 32] = req.get(rq::SUBMITTER..rq::SUBMITTER + 32).and_then(|s| s.try_into().ok()).ok_or(refuse::NOT_REQUEST)?;
    let who = match bet.seat_index(&ans.seat) {
        Some(j @ (SEAT_A | SEAT_B)) => Who::Seat(j),
        Some(j) => {
            bet.neutral().prover(&submitter).map_err(refusal)?;
            Who::Seat(j)
        }
        None => {
            let appraisal = Appraisal::of_answer(req, root);
            Who::Attested(bet.neutral().answer(&ans.seat, &submitter, appraisal.as_ref()).map_err(refusal)?)
        }
    };
    let date = ans.date_unix;
    let max_skew = u64::from(u32::from_le_bytes(bet.bytes()[B::MAX_SKEW_S..B::MAX_SKEW_S + 4].try_into().unwrap_or([0; 4])));
    if date == 0 || date > now.saturating_add(FUTURE_S) || now.saturating_sub(date) > max_skew {
        return Err(refuse::DATE);
    }
    if date < bet.u64(B::NOT_BEFORE) {
        return Err(refuse::PREMATURE);
    }
    let r = account::result(req, qi).filter(|r| r.code == 0).ok_or(refuse::NOT_FULFILLED)?;
    let side = side(bet.bytes()[B::RULE], bet.bytes()[B::STRIKE_KIND], bet.strike(), r.kind, r.value).ok_or(refuse::VALUE)?;
    if (who == Who::Seat(SEAT_A) && side == Side::A) || (who == Who::Seat(SEAT_B) && side == Side::B) {
        return Err(refuse::OWN_SEAT);
    }
    Ok(Evidence { who, side, date })
}

/// Record evidence `e` in bet bytes `bet` at `slot`: the bet is ACTIVE or in its WINDOW, a full
/// window still fits before expiry, and the (seat, side) is new (a listed seat's bit, or an
/// attested seat's machine in the side's list, which holds [`MAX_NEUTRAL`]). The first evidence
/// opens the window; every later one extends it to a full window from now.
///
/// # Errors
/// [`refuse::STATE`], [`refuse::LATE`], [`refuse::DUPLICATE`] or [`refuse::FULL`].
pub fn take(bet: &mut [u8], e: &Evidence, slot: u64) -> Result<(), u32> {
    use layout::bet as B;
    // Where an attested seat would go, and whether it is there already.
    let att = match e.who {
        Who::Attested(machine) => {
            let k = Bet::kept(bet).ok_or(refuse::ACCOUNT)?;
            Some((k.attested_at(e.side).ok_or(refuse::FULL)?, pqtlsn_sol_wire::accept::listed(k.attested(e.side), &machine)))
        }
        Who::Seat(_) => None,
    };
    let st = bet[B::STATE];
    if st != state::ACTIVE && st != state::WINDOW {
        return Err(refuse::STATE);
    }
    let window = u64_at(bet, B::WINDOW_SLOTS);
    if slot.checked_add(window).is_none_or(|end| end > u64_at(bet, B::EXPIRY_SLOT)) {
        return Err(refuse::LATE);
    }
    match e.who {
        Who::Seat(index) => {
            let at = if e.side == Side::A { B::FOR_A } else { B::FOR_B };
            let bits = u16_at(bet, at);
            let bit = 1u16 << index;
            if bits & bit != 0 {
                return Err(refuse::DUPLICATE);
            }
            bet[at..at + 2].copy_from_slice(&(bits | bit).to_le_bytes());
        }
        Who::Attested(machine) => {
            let (list, seen) = att.ok_or(refuse::FULL)?;
            if seen {
                return Err(refuse::DUPLICATE);
            }
            let n_at = if e.side == Side::A { B::N_ATT_A } else { B::N_ATT_B };
            let n = usize::from(bet[n_at]);
            if n >= MAX_NEUTRAL {
                return Err(refuse::FULL);
            }
            bet[list + 32 * n..list + 32 * n + 32].copy_from_slice(&machine);
            bet[n_at] = (n + 1) as u8;
        }
    }
    let n = u16_at(bet, B::N_EVIDENCE).saturating_add(1);
    bet[B::N_EVIDENCE..B::N_EVIDENCE + 2].copy_from_slice(&n.to_le_bytes());
    let end = slot + window;
    let old = if st == state::WINDOW { u64_at(bet, B::WINDOW_END_SLOT) } else { 0 };
    bet[B::WINDOW_END_SLOT..B::WINDOW_END_SLOT + 8].copy_from_slice(&end.max(old).to_le_bytes());
    bet[B::STATE] = state::WINDOW;
    Ok(())
}

/// Whether a bet in `st` may be settled at `slot`: in its window once the window is over, or
/// ACTIVE (no evidence) once it expired.
#[must_use]
pub fn settleable(bet: &[u8], slot: u64) -> bool {
    use layout::bet as B;
    match bet[B::STATE] {
        state::WINDOW => slot > u64_at(bet, B::WINDOW_END_SLOT),
        state::ACTIVE => slot > u64_at(bet, B::EXPIRY_SLOT),
        _ => false,
    }
}

/// `Propose`'s data after the tag. The neutral seats are the instruction's last accounts, and
/// party A is its signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Propose<'a> {
    pub party_b: [u8; 32],
    pub id: u64,
    pub stake_a: u64,
    pub stake_b: u64,
    pub not_before: u64,
    pub accept_deadline_slot: u64,
    pub window_slots: u64,
    pub expiry_slot: u64,
    pub max_skew_s: u32,
    pub rule: u8,
    pub q: u8,
    pub n_neutral: u8,
    pub name_only: bool,
    /// `n_keys x 32` bytes.
    pub keys: &'a [u8],
    pub strike_kind: u8,
    pub strike: &'a [u8],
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
        32 + 8 * 7 + 4 + 5 + 32 * MAX_KEYS + 2 + MAX_STRIKE + 1 + 32 + 1 + MAX_NAME + rq::QUERY_SIZE + 3 + Floors::LEN + 32 * MAX_LISTED;

    /// Parse; `None` for malformed data or bytes left over.
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let mut c = Cursor(d);
        let party_b = c.key()?;
        let (id, stake_a, stake_b, not_before) = (c.u64()?, c.u64()?, c.u64()?, c.u64()?);
        let (accept_deadline_slot, window_slots, expiry_slot) = (c.u64()?, c.u64()?, c.u64()?);
        let max_skew_s = c.u32()?;
        let (rule, q, n_neutral, name_only, n_keys) = (c.u8()?, c.u8()?, c.u8()?, c.u8()?, c.u8()?);
        if name_only > 1 || usize::from(n_keys) > MAX_KEYS {
            return None;
        }
        let keys = c.take(32 * usize::from(n_keys))?;
        let strike_kind = c.u8()?;
        let n = usize::from(c.u8()?);
        let strike = c.take(n)?;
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
            party_b,
            id,
            stake_a,
            stake_b,
            not_before,
            accept_deadline_slot,
            window_slots,
            expiry_slot,
            max_skew_s,
            rule,
            q,
            n_neutral,
            name_only: name_only == 1,
            keys,
            strike_kind,
            strike,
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
            || self.strike.len() > MAX_STRIKE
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
        put(&self.party_b)?;
        for v in [self.id, self.stake_a, self.stake_b, self.not_before, self.accept_deadline_slot, self.window_slots, self.expiry_slot] {
            put(&v.to_le_bytes())?;
        }
        put(&self.max_skew_s.to_le_bytes())?;
        put(&[self.rule, self.q, self.n_neutral, u8::from(self.name_only), (self.keys.len() / 32) as u8])?;
        put(self.keys)?;
        put(&[self.strike_kind, self.strike.len() as u8])?;
        put(self.strike)?;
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

    /// The checks on the terms alone (the seats are checked against their accounts by the
    /// program): two parties, a rule the strike fits; the neutral lists as
    /// `pqtlsn_sol_wire::accept` takes them (at most [`MAX_NEUTRAL`] neutral seats and
    /// `MAX_LISTED` entries over the neutral seats, images, platforms and provers, none twice,
    /// images and platforms both listed or neither, at least one neutral seat or image) and `1 <= q
    /// <=` the neutral seats listed, or [`MAX_NEUTRAL`] with an image listed (attested seats are any
    /// number);
    /// key pins or `name_only`, a server name, a query index a request can have, a query the base
    /// program would take in a request (its own validator, [`Query::decode`]) whose result is of
    /// the strike's kind, a window, and an expiry after the accept deadline and a full window. A bet
    /// no request can ever answer is refused before it takes a stake.
    #[must_use]
    pub fn valid(&self, party_a: &[u8; 32]) -> bool {
        let n_keys = self.keys.len() / 32;
        let (n_i, n_p) = (self.images.len() / 32, self.platforms.len() / 32);
        let reach = if n_i == 0 { usize::from(self.n_neutral) } else { MAX_NEUTRAL };
        let n_lists = usize::from(self.n_neutral) + n_i + n_p + self.provers.len() / 32;
        *party_a != self.party_b
            && rule_valid(self.rule, self.strike_kind, self.strike)
            && Query::decode(self.query).is_ok_and(|q| result_kind(&q) == self.strike_kind)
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
            && self.window_slots >= 1
            && self.accept_deadline_slot.checked_add(self.window_slots).is_some_and(|t| self.expiry_slot > t)
    }

    /// The neutral seats `neutral` (32 bytes each) and the lists the terms carry, as the bet keeps
    /// them.
    #[must_use]
    pub fn lists(&self, neutral: &'a [u8]) -> Accept<'a> {
        Accept { seats: neutral, images: self.images, platforms: self.platforms, floors: self.floors, provers: self.provers }
    }

    /// The bytes of the bet these terms make with `n_neutral` neutral seats ([`Bet::read`]).
    #[must_use]
    pub fn bet_len(&self) -> usize {
        let lists = self.lists(&[]).encoded_len() + 32 * usize::from(self.n_neutral);
        layout::bet::KEYS + self.keys.len() + self.strike.len() + self.name.len() + lists + att_len(&self.lists(&[]))
    }

    /// Write the terms into a new bet's bytes, [`Self::bet_len`] of them (the head is the
    /// program's): `seats` are A's own seat, B's own seat, then the neutral ones; `base` is the base
    /// program the bet's topic is read from. Then the terms hash, of the terms as written.
    pub fn write<H: Keccak>(&self, h: &H, base: &[u8; 32], party_a: &[u8; 32], seats: &[[u8; 32]], bet: &mut [u8]) -> Option<()> {
        use layout::bet as B;
        let put = |b: &mut [u8], at: usize, v: &[u8]| -> Option<()> {
            b.get_mut(at..at + v.len())?.copy_from_slice(v);
            Some(())
        };
        if bet.len() != self.bet_len() || seats.len() != 2 + usize::from(self.n_neutral) {
            return None;
        }
        put(bet, B::PARTY_A, party_a)?;
        put(bet, B::PARTY_B, &self.party_b)?;
        for (at, v) in [
            (B::ID, self.id),
            (B::STAKE_A, self.stake_a),
            (B::STAKE_B, self.stake_b),
            (B::NOT_BEFORE, self.not_before),
            (B::ACCEPT_DEADLINE_SLOT, self.accept_deadline_slot),
            (B::WINDOW_SLOTS, self.window_slots),
            (B::EXPIRY_SLOT, self.expiry_slot),
        ] {
            put(bet, at, &v.to_le_bytes())?;
        }
        put(bet, B::MAX_SKEW_S, &self.max_skew_s.to_le_bytes())?;
        put(
            bet,
            B::RULE,
            &[
                self.rule,
                self.q,
                (self.keys.len() / 32) as u8,
                u8::from(self.name_only),
                self.strike_kind,
                self.strike.len() as u8,
                self.query_index,
                self.name.len() as u8,
            ],
        )?;
        put(bet, B::TOPIC_ID, &topic_id(h, base, self.name, &self.template, self.query_index, self.query, self.max_skew_s))?;
        put(bet, B::TEMPLATE, &self.template)?;
        put(bet, B::SEAT_A, &seats[0])?;
        put(bet, B::SEAT_B, &seats[1])?;
        put(bet, B::QUERY, self.query)?;
        let mut at = B::KEYS;
        for v in [self.keys, self.strike, self.name] {
            put(bet, at, v)?;
            at += v.len();
        }
        self.lists(seats[2..].as_flattened()).write(bet.get_mut(at..)?)?;
        let th = terms_hash(h, &Bet::kept(bet)?);
        put(bet, B::TERMS_HASH, &th)?;
        bet[B::ROW] = 0xff;
        Some(())
    }
}

#[cfg(target_os = "solana")]
mod program;

#[cfg(test)]
mod tests;
