//! The feeds program's accounts. Every account opens with an 8-byte magic whose last two
//! characters are a version, is created at its PDA (the seeds below plus a trailing bump byte,
//! stored at offset 8), and is refused unless its owner is the feeds program, its length is exact
//! (at least the head for a Topic) and its magic matches. Integers are little-endian.

use crate::QUERY_SIZE;
use pqtlsn_wire::Keccak;

/// A question: a server name, a request template, one query of it and the oldest a reading may
/// be. Seeds `["topic", topic_id]` ([`topic::id`]); its length is [`topic::HEAD`] plus the
/// template's bytes.
pub mod topic {
    use super::*;
    pub const SEED: &[u8] = b"topic";
    pub const MAGIC: [u8; 8] = *b"PQFTOP01";
    pub const BUMP: usize = 8;
    pub const NAME_LEN: usize = 9; // u8, 1..=255
    pub const QUERY_INDEX: usize = 10; // u8, < MAX_QUERIES
    pub const MAX_SKEW: usize = 12; // u32, MIN_SKEW_S..=MAX_SKEW_S
    /// Latest accounts of this topic.
    pub const LATEST_COUNT: usize = 16; // u32
    /// Sponsorships, Tallies and SignedValues naming it.
    pub const REF_COUNT: usize = 20; // u32
    pub const QUERY_LEN: usize = 24; // u16, = QUERY_SIZE
    pub const TEMPLATE_LEN: usize = 26; // u16, 1..=MAX_TEMPLATE
    pub const BASE_PROGRAM: usize = 32;
    /// `pqtlsn_wire::digest::template_digest` of the template's bytes.
    pub const TEMPLATE_DIGEST: usize = 64;
    pub const TOPIC_ID: usize = 96;
    /// Who paid the rent, and gets it back.
    pub const PAYER: usize = 128;
    pub const NAME: usize = 160; // 255, zero-padded
    pub const QUERY: usize = 416; // QUERY_SIZE
    /// The encoded template (`pqtlsn_tls::request::encode_template`) from here to the end.
    pub const HEAD: usize = QUERY + QUERY_SIZE;
    pub const ID_DOMAIN: &[u8] = b"pqtlsn-feeds/topic/v1";

    /// `Keccak(domain ‖ base_program ‖ name_len u8 ‖ name ‖ template_digest ‖ query_index u8 ‖
    /// query ‖ max_skew_s u32)`; `None` for a name outside 1..=255 bytes.
    #[must_use]
    pub fn id<H: Keccak>(h: &H, base_program: &[u8; 32], t: &crate::Terms<'_>) -> Option<[u8; 32]> {
        let n = u8::try_from(t.name.len()).ok().filter(|n| *n > 0)?;
        Some(h.hashv(&[ID_DOMAIN, base_program, &[n], t.name, &t.template_digest, &[t.query_index], t.query, &t.max_skew_s.to_le_bytes()]))
    }

    /// A Topic account's terms (`None` unless the head is whole).
    #[must_use]
    pub fn terms(d: &[u8]) -> Option<crate::Terms<'_>> {
        if d.len() < HEAD || d[..8] != MAGIC {
            return None;
        }
        let n = usize::from(d[NAME_LEN]);
        Some(crate::Terms {
            name: d.get(NAME..NAME + n)?,
            template_digest: crate::arr(d, TEMPLATE_DIGEST)?,
            query_index: d[QUERY_INDEX],
            query: d.get(QUERY..QUERY + QUERY_SIZE)?,
            max_skew_s: crate::u32_at(d, MAX_SKEW)?,
        })
    }

    /// The template's bytes.
    #[must_use]
    pub fn template(d: &[u8]) -> Option<&[u8]> {
        let n = usize::from(u16::from_le_bytes(crate::arr(d, TEMPLATE_LEN)?));
        d.get(HEAD..HEAD + n)
    }
}

/// The newest reading of a topic from one seat, with the history of the server keys it was read
/// under, its prover and, for an attested seat, its appraisal. Seeds `["latest", topic, seat]`: a
/// TD seat is a new address at every boot, so its payer closes it when it is no longer wanted.
pub mod latest {
    pub const SEED: &[u8] = b"latest";
    pub const MAGIC: [u8; 8] = *b"PQFLAT02";
    pub const BUMP: usize = 8;
    /// The extractor's type code (`pqtlsn_sol_extract::TYPE_*`; 0 for a byte range).
    pub const KIND: usize = 9;
    pub const VALUE_LEN: usize = 10; // u8, 0..=128
    pub const N_KEYS: usize = 11; // u8, 0..=MAX_KEYS
    /// Readings recorded.
    pub const COUNT: usize = 12; // u32
    pub const TOPIC: usize = 16;
    pub const SEAT: usize = 48;
    /// The newest reading's prover: its request's submitter.
    pub const SUBMITTER: usize = 80;
    /// The server's `Date`, unix seconds.
    pub const DATE: usize = 112; // u64
    /// The chain clock at `Record`.
    pub const RECORD_UNIX: usize = 120; // i64
    pub const COMMIT_SLOT: usize = 128; // u64
    /// The key the reading's session saw (the request's `SPKI_SHA256`).
    pub const SPKI: usize = 136;
    /// The request account the reading came from.
    pub const REQUEST: usize = 168;
    /// That request's `REQUESTER`: who was paid the bounty.
    pub const KEEPER: usize = 200;
    pub const PAYER: usize = 232;
    pub const VALUE: usize = 264; // 128, zero-padded
    /// `MAX_KEYS` entries of [`KEY_LEN`] bytes: `spki (32), first_unix i64, last_unix i64, count
    /// u32, reserved (4)`. Every time is the chain clock at `Record`, never the server's `Date`.
    pub const KEYS: usize = 392;
    pub const KEY_LEN: usize = 56;
    pub const KEY_FIRST: usize = 32;
    pub const KEY_LAST: usize = 40;
    pub const KEY_COUNT: usize = 48;
    /// The seat's attestation as its record said when the newest reading was recorded
    /// (`pqtlsn_sol_wire::accept::Appraisal::keep`; all zero for a seat with no attestation).
    pub const APPRAISAL: usize = KEYS + crate::MAX_KEYS * KEY_LEN;
    pub const LEN: usize = APPRAISAL + pqtlsn_sol_wire::accept::Appraisal::KEPT_LEN;
    const _: () = assert!(LEN == 664);
}

/// Money pointed at a topic, paid to whoever's request refreshes the Latest of a seat it accepts
/// (`pqtlsn_sol_wire::accept`: a seat listed by address, or an attested seat whose record names a
/// listed measurement meeting the floors; through a listed prover, or anyone's if none is). Each
/// listed seat and each listed measurement is one **slot** with its own accrual: a listed seat's
/// slot pays its refreshes, a measurement's slot the refreshes of any attested seat running it
/// (each seat is still its own seat everywhere else, and earns its own seat fee). Seeds
/// `["sponsor", topic, funder, id (8, LE)]`; its vault, a Token-2022 account of the pinned mint
/// whose authority is the sponsorship, at seeds `["svault", sponsorship]`.
pub mod sponsorship {
    pub const SEED: &[u8] = b"sponsor";
    pub const VAULT_SEED: &[u8] = b"svault";
    pub const MAGIC: [u8; 8] = *b"PQFSPN02";
    pub const BUMP: usize = 8;
    pub const VAULT_BUMP: usize = 9;
    /// Seats listed by address (their slots first), 0..=MAX_SEATS.
    pub const N_SEATS: usize = 10;
    /// Measurements listed (their slots after the seats').
    pub const N_MEASUREMENTS: usize = 11;
    pub const N_PROVERS: usize = 12;
    pub const TOPIC: usize = 16;
    pub const FUNDER: usize = 48;
    pub const ID: usize = 80; // u64
    /// Base units a second, > 0.
    pub const RATE: usize = 88; // u64
    /// The most one refresh is paid, > 0.
    pub const CAP: usize = 96; // u64
    pub const CREATED_UNIX: usize = 104; // i64
    pub const PENDING_RATE: usize = 112; // u64
    pub const PENDING_CAP: usize = 120; // u64
    /// When the pending terms apply (0: none).
    pub const PENDING_TERMS_AT: usize = 128; // i64
    pub const PENDING_WITHDRAW: usize = 136; // u64
    /// When the pending withdrawal may be taken (0: none).
    pub const PENDING_WITHDRAW_AT: usize = 144; // i64
    pub const SEATS: usize = 152; // MAX_SEATS × 32, unused zero
    /// Per slot, the unix second its accrual was last settled.
    pub const LAST_PAID: usize = 408; // MAX_SEATS × i64
    /// Per slot, accrued and unpaid, base units.
    pub const BANKED: usize = 472; // MAX_SEATS × u64
    /// Per slot, the server `Date` of the reading last paid: a reading is paid at most once per
    /// slot, however often it is recorded (review F1).
    pub const PAID_DATE: usize = 536; // MAX_SEATS × u64
    /// The floors (`pqtlsn_sol_wire::accept::Floors`, its wire form) an attested seat must meet.
    pub const FLOORS: usize = 600; // 13
    pub const MEASUREMENTS: usize = 616; // MAX_SEATS × 32
    /// Provers accepted; none listed: anyone.
    pub const PROVERS: usize = 872; // MAX_SEATS × 32
    pub const LEN: usize = 1128;
    const _: () = assert!(PROVERS + crate::MAX_SEATS * 32 == LEN);

    /// The lists of a sponsorship's bytes (length and magic checked by the caller).
    #[must_use]
    pub fn accept(d: &[u8]) -> Option<pqtlsn_sol_wire::accept::Accept<'_>> {
        let list = |at: usize, n_at: usize| d.get(at..at + 32 * usize::from(*d.get(n_at)?).min(crate::MAX_SEATS));
        Some(pqtlsn_sol_wire::accept::Accept {
            seats: list(SEATS, N_SEATS)?,
            measurements: list(MEASUREMENTS, N_MEASUREMENTS)?,
            floors: pqtlsn_sol_wire::accept::Floors::from_bytes(d.get(FLOORS..)?)?,
            provers: list(PROVERS, N_PROVERS)?,
        })
    }

    /// The slot that pays a reading of `seat` (its kept `appraisal`) proved by `submitter`: the
    /// seat's own if it is listed, else its measurement's; `None` if the lists refuse it.
    #[must_use]
    pub fn slot(d: &[u8], seat: &[u8; 32], submitter: &[u8; 32], appraisal: Option<&pqtlsn_sol_wire::accept::Appraisal>) -> Option<usize> {
        let a = accept(d)?;
        a.answer(seat, submitter, appraisal).ok()?;
        if let Some(i) = a.seats.chunks_exact(32).position(|s| s == seat) {
            return Some(i);
        }
        let m = appraisal?.measurement;
        a.measurements.chunks_exact(32).position(|x| x == m).map(|j| a.seats.len() / 32 + j)
    }

    /// How many slots: the seats and measurements listed.
    #[must_use]
    pub fn n_slots(d: &[u8]) -> usize {
        (usize::from(d[N_SEATS]) + usize::from(d[N_MEASUREMENTS])).min(crate::MAX_SEATS)
    }
}

/// A value settled by counting seats: `k` readings to propose, `q` to settle a contest, each from a
/// seat the tally accepts (`pqtlsn_sol_wire::accept`: listed by address, or attested under a listed
/// measurement over the floors; proved by a listed prover, if any is), each counted once by its
/// address, at most `slots` of them (`2q > slots`, so two values can never both reach `q`). Seeds
/// `["tally", terms_digest]` ([`tally::terms_digest`]): its address is its terms. Closed, it
/// shrinks to [`tally::TOMBSTONE`] for good.
pub mod tally {
    use super::*;
    pub const SEED: &[u8] = b"tally";
    pub const MAGIC: [u8; 8] = *b"PQFTAL02";
    pub const TOMBSTONE: [u8; 8] = *b"PQFTALXX";
    pub const TOMBSTONE_LEN: usize = 8;
    pub const OPEN: u8 = 0;
    pub const PROPOSED: u8 = 1;
    pub const CONTESTED: u8 = 2;
    pub const FINAL: u8 = 3;
    pub const VOID: u8 = 4;
    pub const BUMP: usize = 8;
    pub const STATE: usize = 9;
    /// Seats listed by address.
    pub const N_SEATS: usize = 10;
    pub const K: usize = 11;
    pub const Q: usize = 12;
    pub const N_VALUES: usize = 13;
    /// Valid in [`FINAL`].
    pub const FINAL_INDEX: usize = 14;
    /// Seats counted so far ([`COUNTED_SEATS`] lists them).
    pub const N_COUNTED: usize = 15;
    pub const TOPIC: usize = 16;
    /// Who created it, and gets the rent back.
    pub const CREATOR: usize = 48;
    pub const TERMS_DIGEST: usize = 80;
    /// Unix seconds: a reading's `Date` must be at least this.
    pub const NOT_BEFORE: usize = 112; // i64
    pub const WINDOW_SLOTS: usize = 120;
    pub const EXPIRY_SLOT: usize = 128;
    pub const PROPOSED_SLOT: usize = 136;
    pub const LAST_ATTEST_SLOT: usize = 144;
    /// How long after expiry it must stay readable.
    pub const RETAIN_SLOTS: usize = 152;
    /// 0: readings must be under a pinned key; 1: any key for the name (an explicit opt-in).
    pub const NAME_ONLY: usize = 160;
    pub const N_KEYS: usize = 161;
    /// The most seats counted, 1..=MAX_SEATS.
    pub const SLOTS: usize = 162;
    pub const N_MEASUREMENTS: usize = 163;
    pub const N_PROVERS: usize = 164;
    pub const SEATS: usize = 168; // MAX_SEATS × 32
    pub const KEYS: usize = 424; // MAX_KEYS × 32
    /// `MAX_SEATS` entries of [`VALUE_LEN`] bytes: `kind, len, seats (bitmap over
    /// [`COUNTED_SEATS`]), reserved (5), earliest_date u64, first_request (32), value (128)`.
    pub const VALUES: usize = 552;
    pub const VALUE_LEN: usize = 176;
    pub const V_KIND: usize = 0;
    pub const V_LEN: usize = 1;
    pub const V_SEATS: usize = 2;
    pub const V_EARLIEST: usize = 8;
    pub const V_FIRST_REQUEST: usize = 16;
    pub const V_VALUE: usize = 48;
    /// The floors (`pqtlsn_sol_wire::accept::Floors`, its wire form).
    pub const FLOORS: usize = VALUES + crate::MAX_SEATS * VALUE_LEN; // 13
    pub const MEASUREMENTS: usize = FLOORS + 16; // MAX_SEATS × 32
    pub const PROVERS: usize = MEASUREMENTS + crate::MAX_SEATS * 32; // MAX_SEATS × 32
    /// The seats counted, in the order they attested: [`N_COUNTED`] x 32.
    pub const COUNTED_SEATS: usize = PROVERS + crate::MAX_SEATS * 32; // MAX_SEATS × 32
    pub const LEN: usize = COUNTED_SEATS + crate::MAX_SEATS * 32;
    const _: () = assert!(FLOORS == 1960 && LEN == 2744);
    pub const DIGEST_DOMAIN: &[u8] = b"pqtlsn-feeds/tally/v2";

    /// `Keccak(domain ‖ creator ‖ topic ‖ terms)`, `terms` being `CreateTally`'s data exactly
    /// ([`crate::ix::TallyTerms`]), which has one encoding.
    #[must_use]
    pub fn terms_digest<H: Keccak>(h: &H, creator: &[u8; 32], topic: &[u8; 32], terms: &[u8]) -> [u8; 32] {
        h.hashv(&[DIGEST_DOMAIN, creator, topic, terms])
    }

    /// The lists of a tally's bytes (length and magic checked by the caller).
    #[must_use]
    pub fn accept(d: &[u8]) -> Option<pqtlsn_sol_wire::accept::Accept<'_>> {
        let list = |at: usize, n_at: usize| d.get(at..at + 32 * usize::from(*d.get(n_at)?).min(crate::MAX_SEATS));
        Some(pqtlsn_sol_wire::accept::Accept {
            seats: list(SEATS, N_SEATS)?,
            measurements: list(MEASUREMENTS, N_MEASUREMENTS)?,
            floors: pqtlsn_sol_wire::accept::Floors::from_bytes(d.get(FLOORS..)?)?,
            provers: list(PROVERS, N_PROVERS)?,
        })
    }

    /// The seats counted, 32 bytes each, in the order they attested.
    #[must_use]
    pub fn counted(d: &[u8]) -> &[u8] {
        let n = usize::from(d.get(N_COUNTED).copied().unwrap_or(0)).min(crate::MAX_SEATS);
        d.get(COUNTED_SEATS..COUNTED_SEATS + 32 * n).unwrap_or(&[])
    }

    /// The final value of a Tally account (owner and address checked by the caller): `(kind,
    /// value)` in [`FINAL`], `None` otherwise.
    #[must_use]
    pub fn final_value(d: &[u8]) -> Option<(u8, &[u8])> {
        if d.len() != LEN || d[..8] != MAGIC || d[STATE] != FINAL {
            return None;
        }
        let at = VALUES + usize::from(d[FINAL_INDEX]) * VALUE_LEN;
        let len = usize::from(*d.get(at + V_LEN)?).min(crate::MAX_VALUE);
        Some((d[at + V_KIND], d.get(at + V_VALUE..at + V_VALUE + len)?))
    }
}

/// Idea K: the leaves a source's key tree used on-chain. Seeds `["skey", key_topic, root]`, `root`
/// the Merkle root of the source's 64 Jorts keys ([`crate::k`]).
pub mod source_key {
    pub const SEED: &[u8] = b"skey";
    pub const MAGIC: [u8; 8] = *b"PQFSKY01";
    pub const BUMP: usize = 8;
    pub const KEY_TOPIC: usize = 16;
    pub const ROOT: usize = 48;
    /// The clock at the last `PostSigned` under this root.
    pub const LAST_UNIX: usize = 80; // i64
    pub const PAYER: usize = 88;
    /// One bit per (key, leaf): bit `key_index × 1024 + leaf`, set once the leaf signed on-chain.
    pub const LEAVES: usize = 128;
    pub const LEAVES_LEN: usize = crate::k::KEYS * pqtlsn_sol_wire::jorts::LEAVES / 8;
    pub const LEN: usize = LEAVES + LEAVES_LEN;
    const _: () = assert!(LEN == 8_320);
}

/// Idea K: the newest value a source signed for one of its series. Seeds `["signed", key_topic,
/// label]`.
pub mod signed {
    pub const SEED: &[u8] = b"signed";
    pub const MAGIC: [u8; 8] = *b"PQFSIG01";
    pub const BUMP: usize = 8;
    pub const VALUE_LEN: usize = 9; // u8, 0..=128
    /// Latests that vouched for the root, 1..=MAX_SEATS.
    pub const N_SEATS: usize = 10;
    /// The signing key's position in the tree, 0..64.
    pub const KEY_INDEX: usize = 11;
    pub const KEY_TOPIC: usize = 16;
    /// The source's name for the series.
    pub const LABEL: usize = 48;
    /// The key tree's root the vouching Latests carried.
    pub const ROOT: usize = 80;
    /// The Jorts key that signed it.
    pub const PUBKEY: usize = 112; // 40
    /// The source's timestamp, unix seconds.
    pub const TIMESTAMP: usize = 152; // i64
    pub const POST_SLOT: usize = 160; // u64
    pub const POST_UNIX: usize = 168; // i64
    /// The server key every vouching Latest was read under.
    pub const SPKI: usize = 176;
    pub const PAYER: usize = 208;
    pub const VALUE: usize = 240; // 128
    /// The seats of the vouching Latests.
    pub const SEATS: usize = 368; // MAX_SEATS × 32
    pub const LEN: usize = SEATS + crate::MAX_SEATS * 32;
    const _: () = assert!(LEN == 624);
}
