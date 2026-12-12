//! The feeds program's accounts. Every account opens with an 8-byte magic whose last two
//! characters are a version, is created at its PDA (the seeds below plus a trailing bump byte,
//! stored at offset 8), and is refused unless its owner is the feeds program, its length is exact
//! (at least the head for a Topic; a Sponsorship and a Tally end with their lists, which must read
//! back whole) and its magic matches. Integers are little-endian.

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
    pub const MAGIC: [u8; 8] = *b"PQFLAT03";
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
    /// The appraisal the newest reading's answer was committed under, its machine (PPID hash)
    /// included: what a seat accepted by image and platform counts as
    /// (`pqtlsn_sol_wire::accept::Appraisal::keep`; all zero for a seat with no attestation).
    pub const APPRAISAL: usize = KEYS + crate::MAX_KEYS * KEY_LEN;
    pub const LEN: usize = APPRAISAL + pqtlsn_sol_wire::accept::Appraisal::KEPT_LEN;
    const _: () = assert!(LEN == 728);
}

/// Money pointed at a topic, paid to whoever's request refreshes the Latest of a seat it accepts
/// (`pqtlsn_sol_wire::accept`: a seat listed by address, or an attested seat whose record names a
/// listed image on a listed platform meeting the floors; through a listed prover, or anyone's if
/// none is). It has
/// `n_slots` **slots**, the sponsor's choice, each with its own accrual and each held by one
/// machine at a time, no machine holding two: a machine is what its lists say a seat counts as
/// (`pqtlsn_sol_wire::accept::Accept::seat`: a seat listed by address, its address; a seat
/// accepted by its image, its machine, which every seat identity of one TDX host shares); a slot
/// may be pinned to a listed seat, which alone refreshes it.
/// Which slot pays a reading is [`choose`]. Seeds `["sponsor", topic, funder, id (8, LE)]`; its
/// vault, a Token-2022 account of the pinned mint whose authority is the sponsorship, at seeds
/// `["svault", sponsorship]`. Its slots follow the head ([`SLOTS`]), its lists end it, in their
/// wire form ([`lists_at`]), sized to what they list.
pub mod sponsorship {
    pub const SEED: &[u8] = b"sponsor";
    pub const VAULT_SEED: &[u8] = b"svault";
    pub const MAGIC: [u8; 8] = *b"PQFSPN04";
    pub const BUMP: usize = 8;
    pub const VAULT_BUMP: usize = 9;
    /// Slots, `1..=MAX_SLOTS`.
    pub const N_SLOTS: usize = 10; // u8
    /// Slots `0..n_pinned` are pinned, each to its own listed seat.
    pub const N_PINNED: usize = 11; // u8, then 4 bytes zero
    pub const TOPIC: usize = 16;
    pub const FUNDER: usize = 48;
    pub const ID: usize = 80; // u64
    /// Base units a second, per slot, > 0.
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
    /// `n_slots` entries of [`SLOT_LEN`] bytes.
    pub const SLOTS: usize = 152;
    pub const SLOT_LEN: usize = 88;
    /// What the seat holding the slot counts as (`Accept::seat`; zero: none yet; a pinned slot's:
    /// its seat's address).
    pub const S_MACHINE: usize = 0;
    /// The seat whose reading the slot last paid (a pinned slot's: its seat, fixed).
    pub const S_SEAT: usize = 32;
    /// The unix second its accrual was last settled.
    pub const S_LAST_PAID: usize = 64; // i64
    /// Accrued and unpaid, base units.
    pub const S_BANKED: usize = 72; // u64
    /// The server `Date` of the reading it last paid: a slot pays only a newer one (review F1).
    pub const S_PAID_DATE: usize = 80; // u64

    /// Where slot `i`'s entry starts.
    #[must_use]
    pub const fn slot_at(i: usize) -> usize {
        SLOTS + i * SLOT_LEN
    }

    /// The slots of a sponsorship's bytes (0 for short bytes).
    #[must_use]
    pub fn n_slots(d: &[u8]) -> usize {
        usize::from(d.get(N_SLOTS).copied().unwrap_or(0)).min(crate::MAX_SLOTS)
    }

    /// Where the lists start: after the slots.
    #[must_use]
    pub fn lists_at(d: &[u8]) -> usize {
        slot_at(n_slots(d))
    }

    /// The account's length for `n` slots and lists of `lists_len` bytes.
    #[must_use]
    pub const fn len(n: usize, lists_len: usize) -> usize {
        slot_at(n) + lists_len
    }

    /// The lists of a sponsorship's bytes (magic checked by the caller): exactly the account's
    /// bytes after its slots, under the rules `Sponsor` applied, or `None`.
    #[must_use]
    pub fn accept(d: &[u8]) -> Option<pqtlsn_sol_wire::accept::Accept<'_>> {
        pqtlsn_sol_wire::accept::Accept::exact(d.get(lists_at(d)..)?)
    }

    /// [`accept`] as the feeds program reads a sponsorship it wrote: split by their counts, the
    /// rules not checked again (`Accept::kept`).
    #[must_use]
    pub fn kept(d: &[u8]) -> Option<pqtlsn_sol_wire::accept::Accept<'_>> {
        pqtlsn_sol_wire::accept::Accept::kept(d.get(lists_at(d)..)?)
    }

    /// One slot as stored.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Slot {
        pub machine: [u8; 32],
        pub seat: [u8; 32],
        pub last_paid: i64,
        pub banked: u64,
        pub paid_date: u64,
        pub pinned: bool,
    }

    /// Slot `i` of a sponsorship's bytes.
    #[must_use]
    pub fn slot(d: &[u8], i: usize) -> Option<Slot> {
        let at = slot_at(i);
        (i < n_slots(d)).then_some(())?;
        Some(Slot {
            machine: crate::arr(d, at + S_MACHINE)?,
            seat: crate::arr(d, at + S_SEAT)?,
            last_paid: crate::i64_at(d, at + S_LAST_PAID)?,
            banked: crate::u64_at(d, at + S_BANKED)?,
            paid_date: crate::u64_at(d, at + S_PAID_DATE)?,
            pinned: i < usize::from(*d.get(N_PINNED)?),
        })
    }

    /// Which slot pays a reading of `seat`, which the lists accepted as `machine` (what
    /// `Accept::answer` returned), dated `date`, at `now`:
    /// 1. a pinned slot whose seat is `seat`;
    /// 2. an unpinned slot `machine` holds (whichever of its seat identities last refreshed it);
    /// 3. otherwise the unpinned slot with the most accrued at `now` among those whose last paid
    ///    reading is older than `date`, taken over: an empty one first among equals, then the one
    ///    paid longest ago, then the lowest index.
    ///
    /// The slot pays only if `date` is newer than the reading it last paid (a held slot may not).
    /// `None`: no slot pays this reading now. The program and the keeper run this same rule.
    #[must_use]
    pub fn choose(d: &[u8], seat: &[u8; 32], machine: &[u8; 32], date: u64, now: i64) -> Option<usize> {
        let (rate, cap) = (crate::u64_at(d, RATE)?, crate::u64_at(d, CAP)?);
        let slots = || (0..n_slots(d)).filter_map(|i| slot(d, i).map(|s| (i, s)));
        let mine = slots()
            .find(|(_, s)| s.pinned && s.seat == *seat)
            .or_else(|| slots().find(|(_, s)| !s.pinned && s.machine == *machine))
            .map(|(i, s)| (i, s.paid_date));
        if let Some((i, paid)) = mine {
            return (date > paid).then_some(i);
        }
        let ripe = |s: &Slot| crate::bounty::accrued(s.banked, rate, cap, s.last_paid, now);
        slots()
            .filter(|(_, s)| !s.pinned && s.paid_date < date)
            .min_by_key(|(i, s)| (core::cmp::Reverse(ripe(s)), s.machine != [0; 32], s.paid_date, *i))
            .map(|(i, _)| i)
    }
}

/// A value settled by counting seats: `k` readings to propose, `q` to settle a contest, each from a
/// seat the tally accepts (`pqtlsn_sol_wire::accept`: listed by address, or attested under a listed
/// image on a listed platform over the floors; proved by a listed prover, if any is), each machine
/// counted once
/// (what its lists say each seat counts as, `Accept::seat`: a seat listed by address by its
/// address, an attested seat accepted by image by its machine), at most `slots` of them (`2q >
/// slots`, so two values can never both reach `q`). Seeds
/// `["tally", terms_digest]` ([`tally::terms_digest`]): its address is its terms, whose expiry
/// has passed by the time it may be closed, so a closed Tally is never made again at its address.
/// Its lists end it, in their wire form ([`tally::LISTS`]), sized to what they list.
pub mod tally {
    use super::*;
    pub const SEED: &[u8] = b"tally";
    pub const MAGIC: [u8; 8] = *b"PQFTAL04";
    pub const OPEN: u8 = 0;
    pub const PROPOSED: u8 = 1;
    pub const CONTESTED: u8 = 2;
    pub const FINAL: u8 = 3;
    pub const VOID: u8 = 4;
    pub const BUMP: usize = 8;
    pub const STATE: usize = 9; // then 1 byte zero
    pub const K: usize = 11;
    pub const Q: usize = 12;
    pub const N_VALUES: usize = 13;
    /// Valid in [`FINAL`].
    pub const FINAL_INDEX: usize = 14;
    /// Machines counted so far ([`COUNTED`] lists them).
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
    pub const SLOTS: usize = 162; // then 5 bytes zero
    pub const KEYS: usize = 168; // MAX_KEYS × 32
    /// `MAX_SEATS` entries of [`VALUE_LEN`] bytes: `kind, len, seats (bitmap over
    /// [`COUNTED`]: the machines that attested it), reserved (5), earliest_date u64, first_request (32), value (128)`.
    pub const VALUES: usize = 296;
    pub const VALUE_LEN: usize = 176;
    pub const V_KIND: usize = 0;
    pub const V_LEN: usize = 1;
    pub const V_SEATS: usize = 2;
    pub const V_EARLIEST: usize = 8;
    pub const V_FIRST_REQUEST: usize = 16;
    pub const V_VALUE: usize = 48;
    /// The machines counted (`Accept::seat`), in the order they attested: [`N_COUNTED`] x 32.
    pub const COUNTED: usize = VALUES + crate::MAX_SEATS * VALUE_LEN; // MAX_SEATS × 32
    /// The seats, images, platforms, floors and provers accepted, in `pqtlsn_sol_wire::accept`'s wire
    /// form, to the end of the account.
    pub const LISTS: usize = COUNTED + crate::MAX_SEATS * 32;
    const _: () = assert!(KEYS + crate::MAX_KEYS * 32 == VALUES && LISTS == 1960);
    pub const DIGEST_DOMAIN: &[u8] = b"pqtlsn-feeds/tally/v2";

    /// `Keccak(domain ‖ creator ‖ topic ‖ terms)`, `terms` being `CreateTally`'s data exactly
    /// ([`crate::ix::TallyTerms`]), which has one encoding.
    #[must_use]
    pub fn terms_digest<H: Keccak>(h: &H, creator: &[u8; 32], topic: &[u8; 32], terms: &[u8]) -> [u8; 32] {
        h.hashv(&[DIGEST_DOMAIN, creator, topic, terms])
    }

    /// The lists of a tally's bytes (magic checked by the caller): exactly the account's bytes from
    /// [`LISTS`] on, under the rules `CreateTally` applied, or `None`.
    #[must_use]
    pub fn accept(d: &[u8]) -> Option<pqtlsn_sol_wire::accept::Accept<'_>> {
        pqtlsn_sol_wire::accept::Accept::exact(d.get(LISTS..)?)
    }

    /// [`accept`] as the feeds program reads a tally it wrote: split by their counts, the rules not
    /// checked again (`Accept::kept`).
    #[must_use]
    pub fn kept(d: &[u8]) -> Option<pqtlsn_sol_wire::accept::Accept<'_>> {
        pqtlsn_sol_wire::accept::Accept::kept(d.get(LISTS..)?)
    }

    /// The machines counted, 32 bytes each, in the order they attested.
    #[must_use]
    pub fn counted(d: &[u8]) -> &[u8] {
        let n = usize::from(d.get(N_COUNTED).copied().unwrap_or(0)).min(crate::MAX_SEATS);
        d.get(COUNTED..COUNTED + 32 * n).unwrap_or(&[])
    }

    /// The final value of a Tally account (owner and address checked by the caller): `(kind,
    /// value)` in [`FINAL`], `None` otherwise.
    #[must_use]
    pub fn final_value(d: &[u8]) -> Option<(u8, &[u8])> {
        if d.get(..8)? != MAGIC || accept(d).is_none() || d[STATE] != FINAL {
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
    pub const LEAVES_LEN: usize = crate::k::KEYS * crate::k::KEY_LEAVES / 8;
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

#[cfg(test)]
mod tests {
    extern crate std;
    use super::sponsorship as sp;

    /// A sponsorship's bytes: `n` slots, the first `pins.len()` pinned to those seats, rate 1,
    /// cap 1,000, every slot last paid at 0; lists of one image on one platform.
    fn sponsorship(n: usize, pins: &[[u8; 32]]) -> std::vec::Vec<u8> {
        let lists = pqtlsn_sol_wire::accept::Accept { seats: &pins.concat(), images: &[7; 32], platforms: &[8; 32], ..Default::default() };
        let mut d = std::vec![0u8; sp::len(n, lists.encoded_len())];
        d[..8].copy_from_slice(&sp::MAGIC);
        d[sp::N_SLOTS] = n as u8;
        d[sp::N_PINNED] = pins.len() as u8;
        d[sp::RATE..sp::RATE + 8].copy_from_slice(&1u64.to_le_bytes());
        d[sp::CAP..sp::CAP + 8].copy_from_slice(&1_000u64.to_le_bytes());
        for (i, p) in pins.iter().enumerate() {
            d[sp::slot_at(i) + sp::S_SEAT..sp::slot_at(i) + sp::S_SEAT + 32].copy_from_slice(p);
        }
        lists.write(&mut d[sp::slot_at(n)..]).unwrap();
        d
    }

    /// What the program writes when slot `i` pays a reading of `seat` / `machine` dated `date` at
    /// `now` (accrual paid in full).
    fn pay(d: &mut [u8], i: usize, seat: u8, machine: u8, date: u64, now: i64) {
        let at = sp::slot_at(i);
        d[at + sp::S_MACHINE..at + sp::S_MACHINE + 32].copy_from_slice(&[machine; 32]);
        if !sp::slot(d, i).unwrap().pinned {
            d[at + sp::S_SEAT..at + sp::S_SEAT + 32].copy_from_slice(&[seat; 32]);
        }
        d[at + sp::S_PAID_DATE..at + sp::S_PAID_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[at + sp::S_LAST_PAID..at + sp::S_LAST_PAID + 8].copy_from_slice(&now.to_le_bytes());
    }

    fn choose(d: &[u8], seat: u8, machine: u8, date: u64, now: i64) -> Option<usize> {
        sp::choose(d, &[seat; 32], &[machine; 32], date, now)
    }

    #[test]
    fn a_machine_holds_one_slot_and_a_newcomer_takes_the_ripest() {
        let mut d = sponsorship(2, &[]);
        assert_eq!(sp::accept(&d).map(|a| (a.images.len(), a.platforms.len())), Some((32, 32)), "the lists follow the slots");
        // Seat 1 takes the first empty slot, seat 2 the other.
        assert_eq!(choose(&d, 1, 0xa1, 100, 100), Some(0));
        pay(&mut d, 0, 1, 0xa1, 100, 100);
        assert_eq!(choose(&d, 2, 0xa2, 110, 110), Some(1));
        pay(&mut d, 1, 2, 0xa2, 110, 110);
        // The holder refreshes its own slot only, and only with a newer reading.
        assert_eq!(choose(&d, 1, 0xa1, 150, 150), Some(0));
        assert_eq!(choose(&d, 1, 0xa1, 100, 150), None, "the reading it was paid for");
        // Another seat identity of the holder's machine refreshes the machine's slot, never a second.
        assert_eq!(choose(&d, 9, 0xa1, 150, 150), Some(0));
        // A third machine takes the slot paid longest ago (slot 0, at 100), whatever its holder.
        assert_eq!(choose(&d, 3, 0xa3, 150, 150), Some(0));
        pay(&mut d, 0, 3, 0xa3, 150, 150);
        // The displaced seat 1 takes the other slot, whose last paid reading (110) is older than its
        // new one; with only its old reading (100) it takes nothing back (ping-pong refused).
        assert_eq!(choose(&d, 1, 0xa1, 100, 160), None);
        assert_eq!(choose(&d, 1, 0xa1, 160, 160), Some(1));
    }

    #[test]
    fn a_pinned_slot_is_its_seats_alone() {
        let p = [0x50; 32];
        let mut d = sponsorship(2, &[p]);
        assert_eq!(choose(&d, 1, 0xa1, 100, 100), Some(1), "never the pinned slot");
        pay(&mut d, 1, 1, 0xa1, 100, 100);
        assert_eq!(choose(&d, 2, 0xa2, 200, 200), Some(1), "the only unpinned slot, ripe");
        assert_eq!(choose(&d, 0x50, 0x50, 200, 200), Some(0), "the pinned seat, by its address");
        pay(&mut d, 0, 0x50, 0x50, 200, 200);
        assert_eq!(choose(&d, 0x50, 0x50, 200, 300), None, "its own reading again");
        assert_eq!(choose(&d, 0x50, 0x50, 300, 300), Some(0), "never the other slot");
    }
}
