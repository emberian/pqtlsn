//! The reader's calls (`docs/FEEDS.md` §4): [`agree`] and [`median`] over Latest accounts of the
//! reader's own topics and seats, and [`signed`] over a SignedValue (idea K). None returns a value
//! without its date.
//!
//! What they trust: the account bytes they are handed (on-chain the runtime's; off-chain obtain
//! them through `pqtlsn-feeds-fetch`, which reads the endpoints its caller names that answer and
//! refuses a disagreement among those),
//! the reader's own pins, the base program's code and the feeds program's immutability.

use crate::layout::{latest as la, signed as sg};
use crate::{arr, i64_at, u64_at, Pda, FUTURE_S, MAX_SEATS, MAX_VALUE};
use pqtlsn_sol_wire::accept::{Accept, Appraisal};

/// The most Latest accounts one call takes.
pub const MAX_READINGS: usize = 32;

/// An account as the reader obtained it.
#[derive(Clone, Copy, Debug)]
pub struct Account<'a> {
    pub owner: [u8; 32],
    pub address: [u8; 32],
    pub data: &'a [u8],
}

/// The reader's pins.
#[derive(Clone, Copy, Debug)]
pub struct Pins<'a> {
    pub feeds_program: [u8; 32],
    /// Topic account addresses the reader accepts.
    pub topics: &'a [[u8; 32]],
    /// Whose readings the reader takes (`pqtlsn_sol_wire::accept`): seats by address (one per
    /// operator it believes independent: nothing on-chain can tell two operators apart), or any
    /// attested seat of a listed image on a listed platform over the floors (each machine counts
    /// once: one image, any number of machines); provers by key, or anyone. A Latest keeps its
    /// newest reading's prover and its seat's appraisal, so these apply to it as to a reading.
    pub accept: Accept<'a>,
    /// `(topic, spki_sha256)` pairs the reader accepts: the default.
    pub keys: &'a [([u8; 32], [u8; 32])],
    /// An explicit opt-in: accept any key for a topic's name, aged per key.
    pub name_only: bool,
    /// With `name_only`: `record_unix − first_unix` of the reading's key must be at least this.
    pub min_key_age_s: u64,
    /// With `name_only`: refuse when another key of the same Latest was seen within `max_age_s`.
    pub refuse_concurrent_keys: bool,
    /// Readings required, at least 1.
    pub k: u8,
    /// `now − date_unix` must not exceed this.
    pub max_age_s: u64,
    /// Across several topics, count one reading per seat (its newest), an attested seat by its
    /// machine. Within one topic, a machine is always one reading.
    pub distinct_seats: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agreed<'a> {
    pub kind: u8,
    pub value: &'a [u8],
    /// The oldest date among the agreeing readings.
    pub date_unix: u64,
    pub count: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Median {
    /// The lower median, at `scale` decimals.
    pub value: i128,
    pub scale: u8,
    /// The oldest date among the readings counted.
    pub date_unix: u64,
    pub count: u8,
}

/// A source's signed value, read under the reader's pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed<'a> {
    pub value: &'a [u8],
    pub timestamp: i64,
    pub root: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Owner,
    Magic,
    Address,
    /// A Latest of a topic the reader did not pin.
    Pin,
    Duplicate,
    TooFew,
    Ambiguous,
    Spread,
    ConcurrentKeys,
    /// More than [`MAX_READINGS`] accounts, or `k` 0.
    Bad,
    /// A fresh reading of the key topic carries another root (idea K): a revocation lands as this.
    KeyDisagree,
    /// The SignedValue does not check: its root, its seats or its key are not the reader's, or it
    /// is too old or ahead of the clock.
    Signed,
}

#[derive(Clone, Copy)]
struct Fresh<'a> {
    topic: [u8; 32],
    seat: [u8; 32],
    machine: [u8; 32],
    kind: u8,
    value: &'a [u8],
    date: u64,
}

/// Steps 1 to 5 of §4 for every account, then the acceptance, freshness and key rules: the fresh
/// readings. A Latest of a seat or prover the pins do not take is not counted (a reader that takes
/// seats by image may be handed every Latest of its topics).
fn fresh<'a, P: Pda>(
    pda: &P,
    pins: &Pins<'_>,
    accounts: &[Account<'a>],
    now: i64,
    out: &mut [Option<Fresh<'a>>; MAX_READINGS],
) -> Result<usize, Refusal> {
    if accounts.len() > MAX_READINGS || pins.k == 0 {
        return Err(Refusal::Bad);
    }
    let mut n = 0;
    for (i, a) in accounts.iter().enumerate() {
        let d = a.data;
        if a.owner != pins.feeds_program {
            return Err(Refusal::Owner);
        }
        if d.len() != la::LEN || d[..8] != la::MAGIC {
            return Err(Refusal::Magic);
        }
        let topic: [u8; 32] = arr(d, la::TOPIC).ok_or(Refusal::Magic)?;
        let seat: [u8; 32] = arr(d, la::SEAT).ok_or(Refusal::Magic)?;
        if pda.create_program_address(&[la::SEED, &topic, &seat, &[d[la::BUMP]]], &pins.feeds_program) != Some(a.address) {
            return Err(Refusal::Address);
        }
        if !pins.topics.contains(&topic) {
            return Err(Refusal::Pin);
        }
        if accounts[..i].iter().any(|b| b.address == a.address) {
            return Err(Refusal::Duplicate);
        }
        let submitter: [u8; 32] = arr(d, la::SUBMITTER).ok_or(Refusal::Magic)?;
        // What the pins count this seat as: its address if listed, its machine if taken by image
        // (every seat identity of one TDX host shares it).
        let Ok(machine) = pins.accept.answer(&seat, &submitter, Appraisal::kept(d.get(la::APPRAISAL..).ok_or(Refusal::Magic)?).as_ref()) else {
            continue;
        };
        let date = u64_at(d, la::DATE).ok_or(Refusal::Magic)?;
        let age = i128::from(now) - i128::from(date);
        if age > i128::from(pins.max_age_s) || -age > i128::from(FUTURE_S) {
            continue;
        }
        let spki: [u8; 32] = arr(d, la::SPKI).ok_or(Refusal::Magic)?;
        if pins.name_only {
            let record = i64_at(d, la::RECORD_UNIX).ok_or(Refusal::Magic)?;
            let n_keys = usize::from(d[la::N_KEYS]).min(crate::MAX_KEYS);
            let entry = |j: usize| la::KEYS + j * la::KEY_LEN;
            let Some(mine) = (0..n_keys).find(|&j| d[entry(j)..entry(j) + 32] == spki) else { continue };
            let first = i64_at(d, entry(mine) + la::KEY_FIRST).ok_or(Refusal::Magic)?;
            if i128::from(record) - i128::from(first) < i128::from(pins.min_key_age_s) {
                continue;
            }
            if pins.refuse_concurrent_keys {
                let since = i128::from(now) - i128::from(pins.max_age_s);
                for j in (0..n_keys).filter(|&j| j != mine) {
                    if i128::from(i64_at(d, entry(j) + la::KEY_LAST).ok_or(Refusal::Magic)?) >= since {
                        return Err(Refusal::ConcurrentKeys);
                    }
                }
            }
        } else if !pins.keys.contains(&(topic, spki)) {
            continue;
        }
        let len = usize::from(d[la::VALUE_LEN]).min(MAX_VALUE);
        let r = Fresh { topic, seat, machine, kind: d[la::KIND], value: &d[la::VALUE..la::VALUE + len], date };
        // One reading per machine (its newest): of each topic, or with `distinct_seats` of all of
        // them. Seat identities of one TDX host are one machine, not several readings.
        if let Some(kept) = out[..n].iter_mut().flatten().find(|f| f.machine == machine && (pins.distinct_seats || f.topic == topic)) {
            if r.date > kept.date {
                *kept = r;
            }
            continue;
        }
        out[n] = Some(r);
        n += 1;
    }
    Ok(n)
}

/// How many of `accounts` are fresh readings under `pins` (the readings [`agree`] and [`median`]
/// count): for a reader to say why it refused, `TooFew` of them or too many that disagree.
pub fn fresh_count<P: Pda>(pda: &P, pins: &Pins<'_>, accounts: &[Account<'_>], now_unix: i64) -> Result<usize, Refusal> {
    let mut f = [None; MAX_READINGS];
    fresh(pda, pins, accounts, now_unix, &mut f)
}

/// The value at least `pins.k` fresh readings agree on, byte for byte; `Ambiguous` if two values
/// do, `TooFew` if none.
pub fn agree<'a, P: Pda>(pda: &P, pins: &Pins<'_>, accounts: &[Account<'a>], now_unix: i64) -> Result<Agreed<'a>, Refusal> {
    let mut f = [None; MAX_READINGS];
    let n = fresh(pda, pins, accounts, now_unix, &mut f)?;
    let rs = &f[..n];
    let mut found: Option<Agreed<'a>> = None;
    for (i, r) in rs.iter().flatten().enumerate() {
        // Count each value once, at its first reading.
        if rs[..i].iter().flatten().any(|o| o.kind == r.kind && o.value == r.value) {
            continue;
        }
        let same = rs.iter().flatten().filter(|o| o.kind == r.kind && o.value == r.value);
        let count = same.clone().count();
        if count >= usize::from(pins.k) {
            if found.is_some() {
                return Err(Refusal::Ambiguous);
            }
            let date = same.map(|o| o.date).min().unwrap_or(r.date);
            found = Some(Agreed { kind: r.kind, value: r.value, date_unix: date, count: count as u8 });
        }
    }
    found.ok_or(Refusal::TooFew)
}

/// `-?[0-9]+(\.[0-9]+)?` at `scale` decimals, extra fraction digits truncated toward zero; `None`
/// for anything else or a value outside `i128`.
#[must_use]
pub fn parse_decimal(v: &[u8], scale: u8) -> Option<i128> {
    let (neg, v) = match v.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, v),
    };
    let (int, frac) = match v.iter().position(|&b| b == b'.') {
        Some(p) => (&v[..p], Some(&v[p + 1..])),
        None => (v, None),
    };
    let digit = |b: &u8| b.is_ascii_digit();
    if int.is_empty() || !int.iter().all(digit) || frac.is_some_and(|f| f.is_empty() || !f.iter().all(digit)) {
        return None;
    }
    let mut x: i128 = 0;
    for &b in int {
        x = x.checked_mul(10)?.checked_add(i128::from(b - b'0'))?;
    }
    let frac = frac.unwrap_or(&[]);
    for i in 0..usize::from(scale) {
        x = x.checked_mul(10)?.checked_add(frac.get(i).map_or(0, |b| i128::from(b - b'0')))?;
    }
    Some(if neg { -x } else { x })
}

/// The lower median of the fresh numeric readings, at `scale` decimals. A reading that is not a
/// JSON number of the plain form is skipped, not refused: one malformed reading must not stop `k`
/// good ones. With `max_spread`, refuse `Spread` when the counted readings differ by more.
pub fn median<P: Pda>(
    pda: &P,
    pins: &Pins<'_>,
    accounts: &[Account<'_>],
    now_unix: i64,
    scale: u8,
    max_spread: Option<u128>,
) -> Result<Median, Refusal> {
    let mut f = [None; MAX_READINGS];
    let n = fresh(pda, pins, accounts, now_unix, &mut f)?;
    let mut xs = [0i128; MAX_READINGS];
    let (mut m, mut date) = (0usize, u64::MAX);
    for r in f[..n].iter().flatten() {
        if r.kind != pqtlsn_sol_extract::TYPE_NUMBER {
            continue;
        }
        if let Some(x) = parse_decimal(r.value, scale) {
            xs[m] = x;
            m += 1;
            date = date.min(r.date);
        }
    }
    if m < usize::from(pins.k) {
        return Err(Refusal::TooFew);
    }
    let xs = &mut xs[..m];
    xs.sort_unstable();
    if let Some(s) = max_spread {
        if xs[m - 1].abs_diff(xs[0]) > s {
            return Err(Refusal::Spread);
        }
    }
    Ok(Median { value: xs[(m - 1) / 2], scale, date_unix: date, count: m as u8 })
}

/// Idea K's reading of a SignedValue:
/// 1. [`agree`] over the key topic's Latests (`key_latests`, under `pins`) gives the root; any
///    fresh reading carrying another root refuses (`KeyDisagree`), which is how a revocation
///    lands;
/// 2. the SignedValue's owner, magic and address check, its root is that root, at least `pins.k`
///    of its seats are pinned, and its server key is a pinned key of the key topic (any key with
///    `name_only`);
/// 3. its timestamp is at most `max_age_s` old and not more than `FUTURE_S` ahead.
pub fn signed<'a, P: Pda>(
    pda: &P,
    pins: &Pins<'_>,
    key_topic: &[u8; 32],
    key_latests: &[Account<'_>],
    value: &Account<'a>,
    now_unix: i64,
    max_age_s: u64,
) -> Result<Signed<'a>, Refusal> {
    let one = [*key_topic];
    let kp = Pins { topics: &one, ..*pins };
    let mut f = [None; MAX_READINGS];
    let n = fresh(pda, &kp, key_latests, now_unix, &mut f)?;
    let agreed = agree(pda, &kp, key_latests, now_unix)?;
    if f[..n].iter().flatten().any(|r| r.kind != agreed.kind || r.value != agreed.value) {
        return Err(Refusal::KeyDisagree);
    }
    let root = crate::hex32(agreed.value).ok_or(Refusal::KeyDisagree)?;
    let d = value.data;
    if value.owner != pins.feeds_program {
        return Err(Refusal::Owner);
    }
    if d.len() != sg::LEN || d[..8] != sg::MAGIC {
        return Err(Refusal::Magic);
    }
    let label: [u8; 32] = arr(d, sg::LABEL).ok_or(Refusal::Magic)?;
    if arr::<32>(d, sg::KEY_TOPIC) != Some(*key_topic)
        || pda.create_program_address(&[sg::SEED, key_topic, &label, &[d[sg::BUMP]]], &pins.feeds_program) != Some(value.address)
    {
        return Err(Refusal::Address);
    }
    let spki: [u8; 32] = arr(d, sg::SPKI).ok_or(Refusal::Magic)?;
    let n_seats = usize::from(d[sg::N_SEATS]).min(MAX_SEATS);
    // The vouching seats the reader takes: those whose key-topic Latest it was handed and takes now
    // (its seat and prover under the pins), fresh.
    let pinned = (0..n_seats).filter(|i| arr::<32>(d, sg::SEATS + 32 * i).is_some_and(|s| f[..n].iter().flatten().any(|r| r.seat == s))).count();
    let timestamp = i64_at(d, sg::TIMESTAMP).ok_or(Refusal::Magic)?;
    let age = i128::from(now_unix) - i128::from(timestamp);
    if arr::<32>(d, sg::ROOT) != Some(root)
        || pinned < usize::from(pins.k)
        || (!pins.name_only && !pins.keys.contains(&(*key_topic, spki)))
        || age > i128::from(max_age_s)
        || -age > i128::from(FUTURE_S)
    {
        return Err(Refusal::Signed);
    }
    let len = usize::from(d[sg::VALUE_LEN]).min(MAX_VALUE);
    Ok(Signed { value: &d[sg::VALUE..sg::VALUE + len], timestamp, root })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::test_support::FakePda;
    use std::vec::Vec;

    const FEEDS: [u8; 32] = [0xfe; 32];
    const TOPIC: [u8; 32] = [0x70; 32];
    const KEY: [u8; 32] = [0x5a; 32];
    const NOW: i64 = 1_796_800_000;

    struct L {
        seat: u8,
        value: &'static [u8],
        kind: u8,
        date: i64,
        spki: [u8; 32],
        keys: Vec<([u8; 32], i64, i64)>,
        record: i64,
        prover: [u8; 32],
        appraisal: Option<Appraisal>,
    }

    fn l(seat: u8, value: &'static [u8], date: i64) -> L {
        L { seat, value, kind: 2, date, spki: KEY, keys: std::vec![(KEY, NOW - 100_000, NOW)], record: NOW, prover: [0x50; 32], appraisal: None }
    }

    fn account(x: &L) -> (Vec<u8>, [u8; 32]) {
        let mut d = std::vec![0u8; la::LEN];
        d[..8].copy_from_slice(&la::MAGIC);
        d[la::BUMP] = 255;
        d[la::KIND] = x.kind;
        d[la::VALUE_LEN] = x.value.len() as u8;
        d[la::N_KEYS] = x.keys.len() as u8;
        d[la::TOPIC..la::TOPIC + 32].copy_from_slice(&TOPIC);
        d[la::SEAT..la::SEAT + 32].copy_from_slice(&[x.seat; 32]);
        d[la::DATE..la::DATE + 8].copy_from_slice(&(x.date as u64).to_le_bytes());
        d[la::RECORD_UNIX..la::RECORD_UNIX + 8].copy_from_slice(&x.record.to_le_bytes());
        d[la::SPKI..la::SPKI + 32].copy_from_slice(&x.spki);
        d[la::VALUE..la::VALUE + x.value.len()].copy_from_slice(x.value);
        d[la::SUBMITTER..la::SUBMITTER + 32].copy_from_slice(&x.prover);
        d[la::APPRAISAL..la::APPRAISAL + Appraisal::KEPT_LEN].copy_from_slice(&Appraisal::keep(x.appraisal.as_ref()));
        for (j, (k, first, last)) in x.keys.iter().enumerate() {
            let at = la::KEYS + j * la::KEY_LEN;
            d[at..at + 32].copy_from_slice(k);
            d[at + 32..at + 40].copy_from_slice(&first.to_le_bytes());
            d[at + 40..at + 48].copy_from_slice(&last.to_le_bytes());
        }
        let addr = FakePda.create_program_address(&[la::SEED, &TOPIC, &[x.seat; 32], &[255]], &FEEDS).unwrap();
        (d, addr)
    }

    /// The accounts of `ls` (their bytes leaked, so results may borrow them), handed to `f`.
    fn run<R>(ls: &[L], _pins: &Pins<'_>, f: impl FnOnce(&[Account<'static>]) -> R) -> R {
        let accts: Vec<_> =
            ls.iter().map(account).map(|(d, a)| Account { owner: FEEDS, address: a, data: std::boxed::Box::leak(d.into_boxed_slice()) }).collect();
        f(&accts)
    }

    /// Seats 1 to 4, by address.
    const SEATS: [u8; 128] = {
        let mut s = [0u8; 128];
        let mut i = 0;
        while i < 128 {
            s[i] = (i / 32) as u8 + 1;
            i += 1;
        }
        s
    };
    const KEYS: [([u8; 32], [u8; 32]); 1] = [(TOPIC, KEY)];
    const IMAGE: [u8; 32] = [0x6d; 32];
    const PLATFORM: [u8; 32] = [0x7d; 32];

    fn pins(k: u8) -> Pins<'static> {
        Pins {
            feeds_program: FEEDS,
            topics: &[TOPIC],
            accept: Accept {
                seats: &SEATS,
                images: &[],
                platforms: &[],
                floors: pqtlsn_sol_wire::accept::Floors { max_status: 0, min_tcb_eval: 0, min_tcb_date: 0 },
                provers: &[],
            },
            keys: &KEYS,
            name_only: false,
            min_key_age_s: 0,
            refuse_concurrent_keys: false,
            k,
            max_age_s: 600,
            distinct_seats: false,
        }
    }

    #[test]
    fn agree_returns_the_pair_with_the_older_date_and_refuses_two_pairs() {
        let ls = [l(1, b"7", NOW - 10), l(2, b"7", NOW - 50), l(3, b"8", NOW - 5)];
        let a = run(&ls, &pins(2), |a| agree(&FakePda, &pins(2), a, NOW)).unwrap();
        assert_eq!((a.value, a.date_unix, a.count), (&b"7"[..], (NOW - 50) as u64, 2));
        let ls = [l(1, b"7", NOW - 10), l(2, b"7", NOW - 50), l(3, b"8", NOW - 5), l(4, b"8", NOW - 5)];
        assert_eq!(run(&ls, &pins(2), |a| agree(&FakePda, &pins(2), a, NOW)), Err(Refusal::Ambiguous));
        assert_eq!(run(&ls[..1], &pins(2), |a| agree(&FakePda, &pins(2), a, NOW)), Err(Refusal::TooFew));
        // Two fresh readings that disagree are TooFew for --k 2, and fresh_count tells a reader
        // that it was disagreement (the devnet feeds read of two seats a minute apart), not age.
        let two = [l(1, b"7", NOW - 10), l(3, b"8", NOW - 5)];
        assert_eq!(run(&two, &pins(2), |a| agree(&FakePda, &pins(2), a, NOW)), Err(Refusal::TooFew));
        assert_eq!(run(&two, &pins(2), |a| fresh_count(&FakePda, &pins(2), a, NOW)), Ok(2));
        assert_eq!(run(&[l(1, b"7", NOW - 601)], &pins(1), |a| fresh_count(&FakePda, &pins(1), a, NOW)), Ok(0), "stale");
    }

    #[test]
    fn checks_refuse_and_skips_skip() {
        let p = pins(1);
        // A non-PDA address, another owner, a duplicate, an unpinned topic.
        let ls = [l(1, b"7", NOW)];
        assert_eq!(run(&ls, &p, |a| agree(&FakePda, &p, &[Account { address: [9; 32], ..a[0] }], NOW)), Err(Refusal::Address));
        assert_eq!(run(&ls, &p, |a| agree(&FakePda, &p, &[Account { owner: [9; 32], ..a[0] }], NOW)), Err(Refusal::Owner));
        assert_eq!(run(&ls, &p, |a| agree(&FakePda, &p, &[a[0], a[0]], NOW)), Err(Refusal::Duplicate));
        assert_eq!(run(&ls, &p, |a| agree(&FakePda, &Pins { topics: &[[0x71; 32]], ..p }, a, NOW)), Err(Refusal::Pin));
        // A seat the pins do not take is not counted: a reader may be handed every Latest of a topic.
        assert_eq!(run(&[l(9, b"7", NOW)], &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew));
        // A reading under an unpinned key is skipped by default; a future-dated or old one too.
        let mut other = l(1, b"7", NOW);
        other.spki = [0x66; 32];
        assert_eq!(run(&[other], &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew));
        assert_eq!(run(&[l(1, b"7", NOW + 61)], &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew));
        assert_eq!(run(&[l(1, b"7", NOW - 601)], &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew));
        assert!(run(&[l(1, b"7", NOW + 60)], &p, |a| agree(&FakePda, &p, a, NOW)).is_ok());
    }

    /// A reader that takes seats by image and platform counts two attested seats it never listed,
    /// each as its machine, at k = 2; one of another image, on another platform, below the floors,
    /// or proved by a prover the pins do not list, is not counted.
    #[test]
    fn a_reader_counts_attested_seats_by_image_and_platform_each_as_its_machine() {
        let floors = pqtlsn_sol_wire::accept::Floors { max_status: 0, min_tcb_eval: 17, min_tcb_date: 0 };
        let m = [IMAGE];
        let p = Pins { accept: Accept { seats: &[], images: m.as_flattened(), platforms: &PLATFORM, floors, provers: &[] }, ..pins(2) };
        let good = Appraisal { image: IMAGE, platform: PLATFORM, tcb_date: 0, tcb_eval: 17, status: 0, ppid_hash: [0; 32] };
        // Each attested seat on a platform of its own.
        let attested = |seat: u8, a: Appraisal| L { appraisal: Some(Appraisal { ppid_hash: [seat; 32], ..a }), ..l(seat, b"7", NOW - 10) };
        let two = [attested(20, good), attested(21, good)];
        let a = run(&two, &p, |a| agree(&FakePda, &p, a, NOW)).unwrap();
        assert_eq!((a.value, a.count), (&b"7"[..], 2), "two attested seats nobody listed, each counted");
        for (why, other) in [
            ("another image", Appraisal { image: [0x6e; 32], ..good }),
            ("another platform", Appraisal { platform: [0x7e; 32], ..good }),
            ("below the floors", Appraisal { tcb_eval: 16, ..good }),
        ] {
            let ls = [attested(20, good), attested(21, other)];
            assert_eq!(run(&ls, &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew), "{why}");
        }
        let ls = [attested(20, good), L { seat: 21, ..l(21, b"7", NOW - 10) }];
        assert_eq!(run(&ls, &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew), "a seat with no attestation");
        // A prover list: the Latest's newest reading must be a listed prover's.
        let provers = [[0x50; 32]];
        let pp = Pins { accept: Accept { provers: provers.as_flattened(), ..p.accept }, ..p };
        assert!(run(&two, &pp, |a| agree(&FakePda, &pp, a, NOW)).is_ok());
        let ls = [attested(20, good), L { prover: [0x51; 32], ..attested(21, good) }];
        assert_eq!(run(&ls, &pp, |a| agree(&FakePda, &pp, a, NOW)), Err(Refusal::TooFew), "another prover");
    }

    /// Two seat identities of one TDX host (one platform, one machine) are one reading: they never
    /// make k = 2 alone, and the newer of the two is the one counted.
    #[test]
    fn two_seats_of_one_machine_are_one_reading() {
        let floors = pqtlsn_sol_wire::accept::Floors { max_status: 0, min_tcb_eval: 17, min_tcb_date: 0 };
        let m = [IMAGE];
        let p = Pins { accept: Accept { seats: &[], images: m.as_flattened(), platforms: &PLATFORM, floors, provers: &[] }, ..pins(2) };
        let good = Appraisal { image: IMAGE, platform: PLATFORM, tcb_date: 0, tcb_eval: 17, status: 0, ppid_hash: [0; 32] };
        let on = |seat: u8, machine: u8, date: i64, v: &'static [u8]| L {
            appraisal: Some(Appraisal { ppid_hash: [machine; 32], ..good }),
            ..l(seat, v, date)
        };
        let one_host = [on(20, 0xaa, NOW - 10, b"7"), on(21, 0xaa, NOW - 5, b"7")];
        assert_eq!(run(&one_host, &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew));
        assert_eq!(run(&one_host, &p, |a| fresh_count(&FakePda, &p, a, NOW)), Ok(1));
        let p1 = Pins { k: 1, ..p };
        let newer = [on(20, 0xaa, NOW - 10, b"7"), on(21, 0xaa, NOW - 5, b"8")];
        assert_eq!(run(&newer, &p1, |a| agree(&FakePda, &p1, a, NOW)).map(|g| g.value), Ok(&b"8"[..]), "the machine's newest reading");
        let two_hosts = [on(20, 0xaa, NOW - 10, b"7"), on(21, 0xbb, NOW - 5, b"7")];
        assert_eq!(run(&two_hosts, &p, |a| agree(&FakePda, &p, a, NOW)).map(|g| g.count), Ok(2));
    }

    #[test]
    fn name_only_ages_keys_and_refuses_concurrent_ones() {
        let mut p = pins(1);
        p.name_only = true;
        p.min_key_age_s = 86_400;
        let mut young = l(1, b"7", NOW);
        young.spki = [0x66; 32];
        young.keys = std::vec![([0x66; 32], NOW - 3_600, NOW)];
        assert_eq!(run(&[young], &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::TooFew), "a young key is skipped");
        let mut old = l(1, b"7", NOW);
        old.spki = [0x66; 32];
        old.keys = std::vec![([0x66; 32], NOW - 100_000, NOW)];
        assert!(run(&[old], &p, |a| agree(&FakePda, &p, a, NOW)).is_ok(), "an old unpinned key counts under name_only");
        p.refuse_concurrent_keys = true;
        let mut two = l(1, b"7", NOW);
        two.keys = std::vec![(KEY, NOW - 100_000, NOW), ([0x66; 32], NOW - 100_000, NOW - 300)];
        assert_eq!(run(&[two], &p, |a| agree(&FakePda, &p, a, NOW)), Err(Refusal::ConcurrentKeys));
        let mut stale = l(1, b"7", NOW);
        stale.keys = std::vec![(KEY, NOW - 100_000, NOW), ([0x66; 32], NOW - 100_000, NOW - 601)];
        assert!(run(&[stale], &p, |a| agree(&FakePda, &p, a, NOW)).is_ok(), "a key last seen before max_age is not concurrent");
    }

    #[test]
    fn distinct_seats_keeps_the_newest_reading_per_seat() {
        // Seat 1 read two topics: 7 long ago on one, 8 lately on the other. Seat 2 read 7.
        let built: Vec<_> = [l(1, b"7", NOW - 100), l(2, b"7", NOW - 20)].iter().map(account).collect();
        let mut d1 = account(&l(1, b"8", NOW - 10)).0;
        d1[la::TOPIC..la::TOPIC + 32].copy_from_slice(&[0x71; 32]);
        let a1 = FakePda.create_program_address(&[la::SEED, &[0x71; 32], &[1; 32], &[255]], &FEEDS).unwrap();
        let topics = [TOPIC, [0x71; 32]];
        let keys = [(TOPIC, KEY), ([0x71; 32], KEY)];
        let p = Pins { topics: &topics, keys: &keys, ..pins(2) };
        let accts = [
            Account { owner: FEEDS, address: built[0].1, data: &built[0].0 },
            Account { owner: FEEDS, address: a1, data: &d1 },
            Account { owner: FEEDS, address: built[1].1, data: &built[1].0 },
        ];
        // Counting readings, 7 has two; counting seats, seat 1 now says 8 and 7 has one.
        assert_eq!(agree(&FakePda, &p, &accts, NOW).unwrap().value, b"7");
        assert_eq!(agree(&FakePda, &Pins { distinct_seats: true, ..p }, &accts, NOW), Err(Refusal::TooFew));
    }

    #[test]
    fn median_of_decimals() {
        let p = pins(3);
        let ls = [l(1, b"0.0421", NOW), l(2, b"0.0423", NOW), l(3, b"0.05", NOW)];
        let m = run(&ls, &p, |a| median(&FakePda, &p, a, NOW, 6, None)).unwrap();
        // The middle of three (FEEDS.md had 42,100 here, the lower of the first two).
        assert_eq!((m.value, m.count), (42_300, 3));
        assert_eq!(run(&ls, &p, |a| median(&FakePda, &p, a, NOW, 6, Some(7_000))), Err(Refusal::Spread));
        assert!(run(&ls, &p, |a| median(&FakePda, &p, a, NOW, 6, Some(7_900))).is_ok());
        let p2 = pins(2);
        let ls = [l(1, b"0.0421", NOW), l(2, b"0.0423", NOW), l(3, b"1e3", NOW)];
        assert_eq!(run(&ls, &p2, |a| median(&FakePda, &p2, a, NOW, 6, None)).unwrap().value, 42_100);
        let p1 = pins(1);
        assert_eq!(run(&[l(1, b"1e3", NOW)], &p1, |a| median(&FakePda, &p1, a, NOW, 6, None)), Err(Refusal::TooFew));
        assert_eq!(parse_decimal(b"-1.23456789", 6), Some(-1_234_567));
        assert_eq!(parse_decimal(b"12", 0), Some(12));
        for bad in [&b""[..], b"-", b"1.", b".5", b"+1", b"1e3", b"0x1", b"1.2.3"] {
            assert_eq!(parse_decimal(bad, 6), None, "{bad:?}");
        }
        assert_eq!(parse_decimal(b"1", 39), None, "overflow");
    }
}
