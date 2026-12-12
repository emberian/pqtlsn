//! The feeds program's instructions: a one-byte tag, then the data parsed here. A retired tag is
//! never reused. Account lists are in `docs/FEEDS.md` §2.

pub const CREATE_TOPIC: u8 = 0;
pub const RECORD: u8 = 1;
pub const SPONSOR: u8 = 2;
pub const TOP_UP: u8 = 3;
pub const SET_TERMS: u8 = 4;
pub const REQUEST_WITHDRAW: u8 = 5;
pub const WITHDRAW: u8 = 6;
pub const CLOSE_SPONSORSHIP: u8 = 7;
pub const CLOSE_LATEST: u8 = 8;
pub const CLOSE_TOPIC: u8 = 9;
pub const CREATE_TALLY: u8 = 10;
pub const ATTEST: u8 = 11;
pub const FINALIZE_TALLY: u8 = 12;
pub const CLOSE_TALLY: u8 = 13;
pub const POST_SIGNED: u8 = 14;
pub const CLOSE_SIGNED_VALUE: u8 = 15;
pub const CLOSE_SOURCE_KEY: u8 = 16;

/// Custom error codes (`ProgramError::Custom`).
pub mod err {
    pub const NOT_OWNER: u32 = 1;
    pub const BAD_MAGIC: u32 = 2;
    pub const BAD_ADDRESS: u32 = 3;
    pub const BAD_DATA: u32 = 4;
    pub const NOT_NEWER: u32 = 5;
    pub const NOT_LISTED: u32 = 6;
    pub const NOT_PINNED: u32 = 7;
    pub const TOO_EARLY: u32 = 8;
    pub const WRONG_STATE: u32 = 9;
    pub const IN_USE: u32 = 10;
    pub const NOT_SIGNER: u32 = 11;
    pub const LEAF_USED: u32 = 12;
    pub const SIGNATURE: u32 = 13;
    /// A key topic's Latest does not carry the root, or the Latests disagree.
    pub const KEY: u32 = 14;
    /// The seats behind a signed value's Latests declared different clusters (genesis hashes), or
    /// one is no live seat (a closed seat has no account, and declares none).
    pub const GENESIS: u32 = 15;
    /// An attested seat whose image the lists do not name (a seat with no attestation, not listed
    /// by address, is [`NOT_LISTED`]).
    pub const IMAGE: u32 = 16;
    /// An attested seat of a listed image on a platform the lists do not name.
    pub const PLATFORM: u32 = 20;
    /// An attested seat of a listed image on a listed platform, appraised below the floors.
    pub const FLOOR: u32 = 17;
    /// The reading's prover (its request's submitter) is not one the lists name.
    pub const PROVER: u32 = 18;
    /// A tally that counted as many seats as its terms allow.
    pub const FULL: u32 = 19;

    /// The code of an acceptance refusal.
    #[must_use]
    pub const fn refusal(r: pqtlsn_sol_wire::accept::Refusal) -> u32 {
        use pqtlsn_sol_wire::accept::Refusal;
        match r {
            Refusal::Seat => NOT_LISTED,
            Refusal::Image => IMAGE,
            Refusal::Platform => PLATFORM,
            Refusal::Floor => FLOOR,
            Refusal::Prover => PROVER,
        }
    }
    /// `NotReading(Rn)`: check `n` of the reading rule failed.
    pub const NOT_READING: u32 = 100;
    #[must_use]
    pub const fn not_reading(n: u8) -> u32 {
        NOT_READING + n as u32
    }
}

use pqtlsn_sol_wire::accept::Accept;

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    crate::u64_at(d, at)
}

/// `CreateTopic`: `name_len u8, name, template_digest (32), query_index u8, query (QUERY_SIZE),
/// max_skew_s u32, template_len u16, template`, nothing after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateTopic<'a> {
    pub terms: crate::Terms<'a>,
    pub template: &'a [u8],
}

impl<'a> CreateTopic<'a> {
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let n = usize::from(*d.first()?);
        let name = d.get(1..1 + n)?;
        let mut at = 1 + n;
        let template_digest = crate::arr(d, at)?;
        at += 32;
        let query_index = *d.get(at)?;
        at += 1;
        let query = d.get(at..at + crate::QUERY_SIZE)?;
        at += crate::QUERY_SIZE;
        let max_skew_s = crate::u32_at(d, at)?;
        at += 4;
        let tl = usize::from(u16::from_le_bytes(crate::arr(d, at)?));
        at += 2;
        let template = d.get(at..at + tl)?;
        (d.len() == at + tl).then_some(Self { terms: crate::Terms { name, template_digest, query_index, query, max_skew_s }, template })
    }
}

/// `Sponsor`: `id u64, rate u64, cap u64, n_slots u8, pins u8, accept (pqtlsn_sol_wire::accept's
/// wire form: the seats, images, platforms, floors and provers whose refreshes it pays), amount u64`.
/// `pins` is a bitmap over the listed seats: bit `i` pins a slot to seat `i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sponsor<'a> {
    pub id: u64,
    pub rate: u64,
    pub cap: u64,
    pub n_slots: u8,
    pub pins: u8,
    pub accept: Accept<'a>,
    pub amount: u64,
}

impl<'a> Sponsor<'a> {
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let (accept, rest) = Accept::parse(d.get(26..)?)?;
        (rest.len() == 8).then_some(Self {
            id: u64_at(d, 0)?,
            rate: u64_at(d, 8)?,
            cap: u64_at(d, 16)?,
            n_slots: d[24],
            pins: d[25],
            accept,
            amount: u64_at(rest, 0)?,
        })
    }

    /// The slot rule: `1 <= n_slots <= MAX_SLOTS`; pins only over listed seats, at most `n_slots`
    /// of them; with no image listed, `n_slots` at most the seats listed (no other seat can
    /// hold a slot); `rate` and `cap` above 0.
    #[must_use]
    pub fn slots_ok(&self) -> bool {
        let (n, seats) = (usize::from(self.n_slots), self.accept.seats.len() / 32);
        (1..=crate::MAX_SLOTS).contains(&n)
            && (seats >= 8 || self.pins >> seats == 0)
            && self.pins.count_ones() as usize <= n
            && (!self.accept.images.is_empty() || n <= seats)
            && self.rate > 0
            && self.cap > 0
    }
}

/// `CreateTally`'s data, which is also what its address commits to
/// ([`crate::layout::tally::terms_digest`]): `not_before i64, window_slots u64, expiry_slot u64,
/// retain_slots u64, slots u8, k u8, q u8, accept (pqtlsn_sol_wire::accept's wire form), name_only
/// u8, n_keys u8, keys (n_keys × 32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TallyTerms<'a> {
    pub not_before: i64,
    pub window_slots: u64,
    pub expiry_slot: u64,
    pub retain_slots: u64,
    /// The most seats counted.
    pub slots: u8,
    pub k: u8,
    pub q: u8,
    pub accept: Accept<'a>,
    pub name_only: u8,
    pub keys: &'a [u8],
}

impl<'a> TallyTerms<'a> {
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let (accept, rest) = Accept::parse(d.get(35..)?)?;
        let (&name_only, rest) = rest.split_first()?;
        let (&nk, keys) = rest.split_first()?;
        (keys.len() == 32 * usize::from(nk)).then_some(Self {
            not_before: crate::i64_at(d, 0)?,
            window_slots: u64_at(d, 8)?,
            expiry_slot: u64_at(d, 16)?,
            retain_slots: u64_at(d, 24)?,
            slots: d[32],
            k: d[33],
            q: d[34],
            accept,
            name_only,
            keys,
        })
    }

    /// The counting rule: `1 <= k <= q <= slots <= MAX_SEATS` and `2q > slots`, so two values can
    /// never both reach `q`; with no image listed, `slots` at most the seats listed (no other
    /// seat can count).
    #[must_use]
    pub fn counts(&self) -> bool {
        let (k, q, n) = (usize::from(self.k), usize::from(self.q), usize::from(self.slots));
        1 <= k
            && k <= q
            && q <= n
            && n <= crate::MAX_SEATS
            && 2 * q > n
            && (!self.accept.images.is_empty() || n <= self.accept.seats.len() / 32)
    }
}

/// `PostSigned`: `label (32), timestamp i64, len u8, value (len), key_index u8, pubkey (40), path
/// (6 × 32), signature (868)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostSigned<'a> {
    pub label: [u8; 32],
    pub timestamp: i64,
    pub value: &'a [u8],
    pub key_index: u8,
    pub pubkey: [u8; pqtlsn_sol_wire::jorts::PK_LEN],
    pub path: [[u8; 32]; crate::k::DEPTH],
    pub signature: &'a [u8; crate::k::SIG_LEN],
}

impl<'a> PostSigned<'a> {
    pub const FIXED: usize = 32 + 8 + 1 + 1 + pqtlsn_sol_wire::jorts::PK_LEN + 32 * crate::k::DEPTH + crate::k::SIG_LEN;

    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let len = usize::from(*d.get(40)?);
        if len > crate::MAX_VALUE || d.len() != Self::FIXED + len {
            return None;
        }
        let value = &d[41..41 + len];
        let at = 41 + len;
        let mut path = [[0u8; 32]; crate::k::DEPTH];
        for (i, p) in path.iter_mut().enumerate() {
            *p = crate::arr(d, at + 41 + 32 * i)?;
        }
        let sig_at = at + 41 + 32 * crate::k::DEPTH;
        Some(Self {
            label: crate::arr(d, 0)?,
            timestamp: crate::i64_at(d, 32)?,
            value,
            key_index: d[at],
            pubkey: crate::arr(d, at + 1)?,
            path,
            signature: d.get(sig_at..)?.try_into().ok()?,
        })
    }
}
