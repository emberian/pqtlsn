use super::*;
use layout::bet as B;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_extract::{Seg, TYPE_BOOL};

const E18: i128 = 1_000_000_000_000_000_000;

#[test]
fn decimals_read_exactly_at_scale_18_or_not_at_all() {
    assert_eq!(decimal_e18(b"0"), Some(0));
    assert_eq!(decimal_e18(b"-0"), Some(0));
    assert_eq!(decimal_e18(b"42"), Some(42 * E18));
    assert_eq!(decimal_e18(b"0.0421"), Some(421 * E18 / 10_000));
    assert_eq!(decimal_e18(b"-12.5"), Some(-125 * E18 / 10));
    assert_eq!(decimal_e18(b"0.000000000000000001"), Some(1));
    assert_eq!(decimal_e18(b"99999999999999999999.999999999999999999"), Some(100_000_000_000_000_000_000 * E18 - 1));
    for bad in [
        &b""[..],
        b"-",
        b"1e3",
        b"+1",
        b".5",
        b"1.",
        b"01",
        b"00",
        b"1.0000000000000000001",
        b"1,5",
        b"0x10",
        b" 1",
        b"100000000000000000000",
        b"--1",
        b"1.-5",
    ] {
        assert_eq!(decimal_e18(bad), None, "{:?}", core::str::from_utf8(bad));
    }
    // Two spellings of one value are one value.
    assert_eq!(decimal_e18(b"1.50"), decimal_e18(b"1.5"));
}

#[test]
fn each_rule_maps_a_value_to_a_side() {
    let n = TYPE_NUMBER;
    assert_eq!(side(rule::GE, n, b"100", n, b"100"), Some(Side::A));
    assert_eq!(side(rule::GE, n, b"100", n, b"99.999"), Some(Side::B));
    assert_eq!(side(rule::GT, n, b"100", n, b"100"), Some(Side::B));
    assert_eq!(side(rule::GT, n, b"100", n, b"100.000000000000000001"), Some(Side::A));
    assert_eq!(side(rule::LE, n, b"-1", n, b"-1.0"), Some(Side::A));
    assert_eq!(side(rule::LT, n, b"-1", n, b"-1.0"), Some(Side::B));
    // A string holding a number reads as one, under a string strike.
    assert_eq!(side(rule::GE, TYPE_STRING, b"97000", TYPE_STRING, b"97000.12"), Some(Side::A));
    // Another kind than the strike's, or a value a decimal rule cannot read, is evidence of nothing.
    assert_eq!(side(rule::GE, n, b"100", TYPE_STRING, b"100"), None);
    assert_eq!(side(rule::GE, n, b"100", n, b"1e3"), None);
    assert_eq!(side(rule::EQ, TYPE_BOOL, b"true", TYPE_BOOL, b"true"), Some(Side::A));
    assert_eq!(side(rule::EQ, TYPE_BOOL, b"true", TYPE_BOOL, b"false"), Some(Side::B));
    assert_eq!(side(rule::EQ, TYPE_STRING, b"yes", TYPE_STRING, b"yes "), Some(Side::B));
    assert_eq!(side(9, n, b"1", n, b"1"), None);
    assert!(!rule_valid(rule::GE, TYPE_BOOL, b"1"));
    assert!(!rule_valid(rule::GE, n, b"1e3"));
    assert!(!rule_valid(0, n, b"1"));
    assert!(rule_valid(rule::EQ, TYPE_BOOL, b"true"));
}

/// Neutral seat `k` (0-based) as a bit.
const fn nb(k: u16) -> u16 {
    1 << (2 + k)
}
const O_A: u16 = 1 << SEAT_B; // in for_a: B's own seat says A
const O_B: u16 = 1 << SEAT_A; // in for_b: A's own seat says B

#[test]
fn every_row_of_the_settlement_table() {
    let o = |fa, fb, q| {
        let o = outcome(fa, fb, 0, 0, q);
        (o.row, o.winner)
    };
    // Row 1: the opponent's own seat outranks any neutral seats.
    assert_eq!(o(O_A, 0, 1), (1, Winner::A));
    assert_eq!(o(O_A, nb(0) | nb(1) | nb(2), 2), (1, Winner::A));
    assert_eq!(o(0, O_B, 1), (1, Winner::B));
    assert_eq!(o(nb(0) | nb(7), O_B, 1), (1, Winner::B));
    // Row 2: each opponent's seat for the other side: contested.
    assert_eq!(o(O_A, O_B, 1), (2, Winner::Refund));
    assert_eq!(o(O_A | nb(0), O_B, 1), (2, Winner::Refund));
    // Row 3: q neutral seats, none against.
    assert_eq!(o(nb(0), 0, 1), (3, Winner::A));
    assert_eq!(o(0, nb(3) | nb(5), 2), (3, Winner::B));
    // Row 4: neutral seats on both sides.
    assert_eq!(o(nb(0) | nb(1), nb(2), 1), (4, Winner::Refund));
    // Row 5: fewer than q.
    assert_eq!(o(nb(0), 0, 2), (5, Winner::Refund));
    assert_eq!(o(0, nb(0) | nb(1), 3), (5, Winner::Refund));
    // Row 6: nothing.
    assert_eq!(o(0, 0, 1), (6, Winner::Refund));
    // Attested neutral seats count as neutral seats, each as itself.
    let w = |fa, fb, aa, ab, q| {
        let o = outcome(fa, fb, aa, ab, q);
        (o.row, o.winner)
    };
    assert_eq!(w(0, 0, 2, 0, 2), (3, Winner::A), "two attested seats for A");
    assert_eq!(w(nb(0), 0, 1, 0, 2), (3, Winner::A), "a listed and an attested seat");
    assert_eq!(w(0, 0, 1, 0, 2), (5, Winner::Refund));
    assert_eq!(w(0, 0, 2, 1, 1), (4, Winner::Refund), "an attested seat against");
    assert_eq!(w(O_A, 0, 0, 3, 1), (1, Winner::A), "the opponent's own seat still outranks them");
}

fn query() -> [u8; rq::QUERY_SIZE] {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Index(0), Seg::Key(b"price")], TYPE_NUMBER, 1 << 16, false).unwrap().encode()
}

fn propose<'a>(keys: &'a [u8], q: &'a [u8]) -> Propose<'a> {
    Propose {
        party_b: [0xbb; 32],
        id: 7,
        stake_a: 1_000,
        stake_b: 3_000,
        not_before: 1_800_000_000,
        accept_deadline_slot: 100,
        window_slots: 50,
        expiry_slot: 1_000,
        max_skew_s: 600,
        rule: rule::GE,
        q: 1,
        n_neutral: 2,
        name_only: false,
        keys,
        strike_kind: TYPE_NUMBER,
        strike: b"97000",
        query_index: 1,
        template: [0x7e; 32],
        name: b"api.example.com",
        query: q,
        measurements: &[],
        floors: Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 0 },
        provers: &[],
    }
}

#[test]
fn propose_round_trips_and_refuses_bad_terms() {
    let q = query();
    let keys = [0x5a; 32];
    let p = propose(&keys, &q);
    let mut buf = [0u8; Propose::MAX_LEN];
    let n = p.encode(&mut buf).unwrap();
    assert_eq!(Propose::parse(&buf[..n]), Some(p));
    assert_eq!(Propose::parse(&buf[..n - 1]), None);
    let mut long = buf[..n].to_vec();
    long.push(0);
    assert_eq!(Propose::parse(&long), None, "a trailing byte");
    let a = [0xaa; 32];
    assert!(p.valid(&a));
    assert!(!p.valid(&p.party_b), "A and B are one key");
    assert!(!Propose { q: 0, ..p }.valid(&a), "q = 0");
    assert!(!Propose { n_neutral: 0, q: 0, ..p }.valid(&a), "no neutral seat");
    assert!(!Propose { q: 3, ..p }.valid(&a), "q above the neutral seats");
    assert!(!Propose { n_neutral: 9, q: 1, ..p }.valid(&a), "more than eight neutral seats");
    // A neutral measurement: attested seats are any number, so q may exceed the listed seats.
    let m = [0x6d; 32];
    assert!(Propose { measurements: &m, q: 3, ..p }.valid(&a));
    assert!(Propose { measurements: &m, n_neutral: 0, q: 1, ..p }.valid(&a), "measurements alone");
    assert!(!Propose { measurements: &[0x6d; 64], ..p }.valid(&a), "a measurement twice");
    assert!(!Propose { measurements: &[0x6d; 32 * 7], ..p }.valid(&a), "nine entries");
    let mut mp = [0u8; 64];
    mp[32] = 1;
    let pr = [0x99; 32];
    let p2 = Propose { measurements: &mp, provers: &pr, ..p };
    let n = p2.encode(&mut buf).unwrap();
    assert_eq!(Propose::parse(&buf[..n]), Some(p2), "the neutral lists round-trip");
    assert!(!Propose { keys: &[], ..p }.valid(&a), "no key and not name_only");
    assert!(Propose { keys: &[], name_only: true, ..p }.valid(&a));
    assert!(!Propose { expiry_slot: 150, ..p }.valid(&a), "no full window after the accept deadline");
    assert!(!Propose { window_slots: 0, ..p }.valid(&a));
    assert!(!Propose { strike: b"1e5", ..p }.valid(&a));
    assert!(!Propose { name: b"", ..p }.valid(&a));
    // A query the base program would refuse in a request, or one whose answer is never of the
    // strike's kind: no request can ever answer the bet, so it is refused before it takes a stake.
    let junk: [u8; rq::QUERY_SIZE] = core::array::from_fn(|i| i as u8);
    assert!(!Propose { query: &junk, ..p }.valid(&a), "not a query");
    let mut quote = q;
    quote[100] = b'"';
    assert!(!Propose { query: &quote, ..p }.valid(&a), "a key with a quote");
    let mut slack = q;
    slack[195] = 1;
    assert!(!Propose { query: &slack, ..p }.valid(&a), "a nonzero unused byte");
    assert!(!Propose { strike_kind: TYPE_STRING, ..p }.valid(&a), "a number query, a string strike");
    let s = Query::json(b"application/json", &[Seg::Key(b"price")], TYPE_STRING, 1 << 16, false).unwrap().encode();
    assert!(Propose { query: &s, strike_kind: TYPE_STRING, ..p }.valid(&a), "a decimal in a JSON string");
}

/// A bet written by [`Propose::write`], ACTIVE.
fn bet() -> Vec<u8> {
    let q = query();
    let keys = [0x5a; 32];
    let mut b = vec![0u8; B::LEN];
    b[..8].copy_from_slice(&B::MAGIC);
    let seats = [[0xa0; 32], [0xb0; 32], [0xc0; 32], [0xc1; 32]];
    propose(&keys, &q).write(&Keccak256, &[0x9d; 32], &[0xaa; 32], &seats, &mut b).unwrap();
    b[B::STATE] = state::ACTIVE;
    b
}

#[test]
fn the_terms_hash_covers_every_term_and_nothing_else() {
    let b = bet();
    let th: [u8; 32] = b[B::TERMS_HASH..B::TERMS_HASH + 32].try_into().unwrap();
    assert_eq!(terms_hash(&Keccak256, &b), Some(th));
    for at in [
        B::PARTY_B,
        B::STAKE_B + 7,
        B::NOT_BEFORE,
        B::Q,
        B::NEUTRAL + 33,
        B::KEYS,
        B::STRIKE,
        B::QUERY + 195,
        B::NAME + 3,
        B::FLOORS + 1,
        B::MEASUREMENTS + 40,
        B::PROVERS + 255,
    ] {
        let mut c = b.clone();
        c[at] ^= 1;
        assert_ne!(terms_hash(&Keccak256, &c), Some(th), "offset {at}");
    }
    let mut c = b.clone();
    c[B::STATE] = state::WINDOW;
    c[B::FOR_A] = 4;
    c[B::N_ATT_A] = 1;
    c[B::ATT_B + 7] = 9;
    assert_eq!(terms_hash(&Keccak256, &c), Some(th), "the head is not a term");
    let k = Bet(&b);
    assert_eq!((k.seat_index(&[0xb0; 32]), k.seat_index(&[0xc1; 32]), k.seat_index(&[0xc2; 32])), (Some(1), Some(3), None));
    assert_eq!(k.seat(4), None);
    assert_eq!(b[B::ROW], 0xff);
}

#[test]
fn evidence_counts_once_per_seat_and_side_and_extends_the_window() {
    let mut b = bet();
    let e = |index, side| Evidence { who: Who::Seat(index), side, date: 0 };
    take(&mut b, &e(2, Side::A), 200).unwrap();
    assert_eq!((b[B::STATE], Bet(&b).u64(B::WINDOW_END_SLOT)), (state::WINDOW, 250));
    assert_eq!(take(&mut b, &e(2, Side::A), 210), Err(refuse::DUPLICATE));
    // Eleven readings from one seat leave one bit; the other side's is still free.
    for s in 0..10 {
        assert_eq!(take(&mut b, &e(2, Side::A), 211 + s), Err(refuse::DUPLICATE));
    }
    take(&mut b, &e(3, Side::B), 240).unwrap();
    assert_eq!(Bet(&b).u64(B::WINDOW_END_SLOT), 290, "a later bit opens a full window from itself");
    take(&mut b, &e(2, Side::B), 220).unwrap();
    assert_eq!(Bet(&b).u64(B::WINDOW_END_SLOT), 290, "never shortened");
    assert_eq!((Bet(&b).for_a(), Bet(&b).for_b()), (nb(0), nb(0) | nb(1)));
    assert_eq!(take(&mut b, &e(1, Side::A), 951), Err(refuse::LATE));
    take(&mut b, &e(1, Side::A), 950).unwrap();
    assert!(!settleable(&b, 1_000) && settleable(&b, 1_001));
    let mut p = bet();
    p[B::STATE] = state::PROPOSED;
    assert_eq!(take(&mut p, &e(2, Side::A), 200), Err(refuse::STATE));
    let a = bet();
    assert!(!settleable(&a, 1_000) && settleable(&a, 1_001), "no evidence: after expiry");
    // Attested neutral seats: by address, once per side, at most MAX_NEUTRAL a side.
    let mut c = bet();
    let at = |s: u8, side| Evidence { who: Who::Attested([s; 32]), side, date: 0 };
    take(&mut c, &at(1, Side::A), 200).unwrap();
    assert_eq!(take(&mut c, &at(1, Side::A), 201), Err(refuse::DUPLICATE));
    take(&mut c, &at(1, Side::B), 201).unwrap();
    for s in 2..=MAX_NEUTRAL as u8 {
        take(&mut c, &at(s, Side::A), 202).unwrap();
    }
    assert_eq!(take(&mut c, &at(99, Side::A), 203), Err(refuse::FULL));
    assert_eq!((Bet(&c).attested(Side::A).len() / 32, Bet(&c).attested(Side::B)), (MAX_NEUTRAL, &[1u8; 32][..]));
}

/// A FULFILLED request account answering the bet's question through `seat`, with `value` at the
/// bet's query index (1 of 2) and the server's `date`.
fn request(seat: [u8; 32], value: &[u8], kind: u8, date: u64) -> Vec<u8> {
    let mut d = vec![0u8; rq::QUERY + 2 * rq::QUERY_STRIDE + rq::RESULT_ROW_LEN];
    d[..8].copy_from_slice(&rq::MAGIC);
    d[rq::STATE] = rq::FULFILLED;
    d[rq::N_QUERIES] = 2;
    d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&seat);
    d[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].copy_from_slice(&[0x5a; 32]);
    let sid = digest::server_id(&Keccak256, b"api.example.com", &[0x5a; 32]).unwrap();
    d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&sid);
    d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&[0x7e; 32]);
    d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
    d[rq::QUERY + rq::QUERY_STRIDE..rq::QUERY + rq::QUERY_STRIDE + rq::QUERY_SIZE].copy_from_slice(&query());
    let row = rq::QUERY + 2 * rq::QUERY_STRIDE;
    d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(row as u32).to_le_bytes());
    d[row + 4] = kind;
    d[row + 5] = value.len() as u8;
    d[row + 8..row + 8 + value.len()].copy_from_slice(value);
    d
}

#[test]
fn a_reading_is_evidence_only_of_the_bets_question_from_its_seats() {
    let b = bet();
    let k = Bet(&b);
    let now = 1_800_000_100;
    let ev = |r: &[u8]| evidence(&Keccak256, &k, r, None, &[0; 32], now);
    assert_eq!(ev(&request([0xc0; 32], b"97000.5", TYPE_NUMBER, now - 10)), Ok(Evidence { who: Who::Seat(2), side: Side::A, date: now - 10 }));
    assert_eq!(ev(&request([0xc1; 32], b"96999", TYPE_NUMBER, now)).map(|e| (e.who, e.side)), Ok((Who::Seat(3), Side::B)));
    // B's own seat says A, A's own seat says B: both are evidence.
    assert_eq!(ev(&request([0xb0; 32], b"97000", TYPE_NUMBER, now)).map(|e| (e.who, e.side)), Ok((Who::Seat(1), Side::A)));
    assert_eq!(ev(&request([0xa0; 32], b"1", TYPE_NUMBER, now)).map(|e| (e.who, e.side)), Ok((Who::Seat(0), Side::B)));
    // A party's own seat for that party is refused.
    assert_eq!(ev(&request([0xa0; 32], b"97000", TYPE_NUMBER, now)), Err(refuse::OWN_SEAT));
    assert_eq!(ev(&request([0xb0; 32], b"1", TYPE_NUMBER, now)), Err(refuse::OWN_SEAT));
    // A seat the bet does not pin.
    assert_eq!(ev(&request([0xb1; 32], b"1", TYPE_NUMBER, now)), Err(refuse::NOT_PINNED));
    // Before not_before; too old; too far ahead; no Date.
    assert_eq!(ev(&request([0xc0; 32], b"1", TYPE_NUMBER, 1_799_999_999)), Err(refuse::PREMATURE));
    assert_eq!(ev(&request([0xc0; 32], b"1", TYPE_NUMBER, now - 601)), Err(refuse::DATE));
    assert_eq!(ev(&request([0xc0; 32], b"1", TYPE_NUMBER, now + 61)), Err(refuse::DATE));
    assert_eq!(ev(&request([0xc0; 32], b"1", TYPE_NUMBER, 0)), Err(refuse::DATE));
    // A value of another kind, or one the rule cannot read.
    assert_eq!(ev(&request([0xc0; 32], b"97000", TYPE_STRING, now)), Err(refuse::VALUE));
    assert_eq!(ev(&request([0xc0; 32], b"9.7e4", TYPE_NUMBER, now)), Err(refuse::VALUE));
    let good = request([0xc0; 32], b"97000", TYPE_NUMBER, now);
    let bent = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut r = good.clone();
        f(&mut r);
        ev(&r)
    };
    assert_eq!(bent(&|r| r[rq::STATE] = rq::UNANSWERED), Err(refuse::NOT_FULFILLED));
    assert_eq!(bent(&|r| r[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL), Err(refuse::POLICY));
    // An unpinned key, under its own correct server id.
    assert_eq!(
        bent(&|r| {
            r[rq::SPKI_SHA256] ^= 1;
            let spki: [u8; 32] = r[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].try_into().unwrap();
            let sid = digest::server_id(&Keccak256, b"api.example.com", &spki).unwrap();
            r[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&sid);
        }),
        Err(refuse::SERVER)
    );
    assert_eq!(bent(&|r| r[rq::SERVER_ID] ^= 1), Err(refuse::SERVER), "another name");
    assert_eq!(bent(&|r| r[rq::TEMPLATE] ^= 1), Err(refuse::TEMPLATE));
    assert_eq!(bent(&|r| r[rq::QUERY + rq::QUERY_STRIDE + 9] ^= 1), Err(refuse::QUERY));
    assert_eq!(bent(&|r| r[rq::N_QUERIES] = 1), Err(refuse::QUERY), "the query index past the request's queries");
}

/// The base program's attestation record of `seat`, running `measurement` at evaluation `eval`,
/// under `root`.
fn record(seat: [u8; 32], measurement: [u8; 32], eval: u32) -> Vec<u8> {
    use pqtlsn_sol_wire::attest::{attestation as at, INTEL_ROOT, MEASUREMENT_VERSION, PLATFORM_TDX};
    let mut a = vec![0u8; at::LEN];
    a[..8].copy_from_slice(&at::MAGIC);
    a[at::SEAT..at::SEAT + 32].copy_from_slice(&seat);
    a[at::PLATFORM] = PLATFORM_TDX;
    a[at::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
    a[at::MEASUREMENT..at::MEASUREMENT + 32].copy_from_slice(&measurement);
    a[at::ROOT..at::ROOT + 32].copy_from_slice(&INTEL_ROOT);
    a[at::TCB_EVAL..at::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
    a
}

/// A neutral seat may be an attested seat nobody listed, by its measurement over the floors; with a
/// prover list, neutral evidence (listed or attested) takes a listed prover, while a party's own
/// seat takes none.
#[test]
fn an_attested_neutral_seat_counts_by_its_measurement_and_neutral_evidence_by_a_listed_prover() {
    use pqtlsn_sol_wire::attest::INTEL_ROOT;
    let (q, keys, m, pr) = (query(), [0x5a; 32], [0x6d; 32], [0x99; 32]);
    let mut b = vec![0u8; B::LEN];
    b[..8].copy_from_slice(&B::MAGIC);
    let seats = [[0xa0; 32], [0xb0; 32], [0xc0; 32]];
    Propose { n_neutral: 1, measurements: &m, provers: &pr, ..propose(&keys, &q) }
        .write(&Keccak256, &[0x9d; 32], &[0xaa; 32], &seats, &mut b)
        .unwrap();
    let k = Bet(&b);
    let now = 1_800_000_100;
    let by = |seat: [u8; 32], prover: [u8; 32], value: &[u8]| {
        let mut r = request(seat, value, TYPE_NUMBER, now);
        r[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&prover);
        r
    };
    let td = [0xd0; 32];
    let ev = |r: &[u8], rec: Option<&[u8]>| evidence(&Keccak256, &k, r, rec, &INTEL_ROOT, now).map(|e| (e.who, e.side));
    assert_eq!(ev(&by(td, pr, b"97000"), Some(&record(td, m, 17))), Ok((Who::Attested(td), Side::A)), "nobody listed it");
    assert_eq!(ev(&by(td, pr, b"97000"), None), Err(refuse::NOT_PINNED), "no record: no seat of the bet's");
    assert_eq!(ev(&by(td, pr, b"97000"), Some(&record(td, [0x6e; 32], 17))), Err(refuse::MEASUREMENT));
    assert_eq!(ev(&by(td, pr, b"97000"), Some(&record(td, m, 16))), Err(refuse::FLOOR));
    assert_eq!(ev(&by(td, [0x98; 32], b"97000"), Some(&record(td, m, 17))), Err(refuse::PROVER), "an attested neutral seat, another prover");
    assert_eq!(ev(&by([0xc0; 32], [0x98; 32], b"97000"), None), Err(refuse::PROVER), "a listed neutral seat, another prover");
    assert_eq!(ev(&by([0xc0; 32], pr, b"97000"), None), Ok((Who::Seat(2), Side::A)));
    // The opponent's own seat: whoever proves (the party itself, the base case).
    assert_eq!(ev(&by([0xb0; 32], [0x98; 32], b"97000"), None), Ok((Who::Seat(1), Side::A)));
}
