use super::*;
use layout::payment as P;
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
fn each_condition_reads_a_value_against_its_target() {
    let n = TYPE_NUMBER;
    assert_eq!(meets(condition::GE, n, b"100", n, b"100"), Some(true));
    assert_eq!(meets(condition::GE, n, b"100", n, b"99.999"), Some(false));
    assert_eq!(meets(condition::GT, n, b"100", n, b"100"), Some(false));
    assert_eq!(meets(condition::GT, n, b"100", n, b"100.000000000000000001"), Some(true));
    assert_eq!(meets(condition::LE, n, b"-1", n, b"-1.0"), Some(true));
    assert_eq!(meets(condition::LT, n, b"-1", n, b"-1.0"), Some(false));
    // The weather refund's threshold: 6-hour precipitation above 2.5 mm.
    assert_eq!(meets(condition::GT, n, b"2.5", n, b"3.3"), Some(true));
    assert_eq!(meets(condition::GT, n, b"2.5", n, b"2.5"), Some(false));
    // A string holding a number reads as one, under a string kind.
    assert_eq!(meets(condition::GE, TYPE_STRING, b"97000", TYPE_STRING, b"97000.12"), Some(true));
    // Another kind than the payment's (the weather API's `null` for no rain reported), or a value a
    // decimal condition cannot read, is evidence of nothing.
    assert_eq!(meets(condition::GT, n, b"2.5", pqtlsn_sol_extract::TYPE_NULL, b"null"), None);
    assert_eq!(meets(condition::GE, n, b"100", TYPE_STRING, b"100"), None);
    assert_eq!(meets(condition::GE, n, b"100", n, b"1e3"), None);
    // The release bounty: a version published and not yanked.
    assert_eq!(meets(condition::EQ, TYPE_BOOL, b"false", TYPE_BOOL, b"false"), Some(true));
    assert_eq!(meets(condition::EQ, TYPE_BOOL, b"false", TYPE_BOOL, b"true"), Some(false));
    assert_eq!(meets(condition::EQ, TYPE_STRING, b"yes", TYPE_STRING, b"yes "), Some(false));
    assert_eq!(meets(9, n, b"1", n, b"1"), None);
    assert!(!condition_valid(condition::GE, TYPE_BOOL, b"1"));
    assert!(!condition_valid(condition::GE, n, b"1e3"));
    assert!(!condition_valid(0, n, b"1"));
    assert!(condition_valid(condition::EQ, TYPE_BOOL, b"false"));
}

/// Neutral seat `k` (0-based) as a bit.
const fn nb(k: u16) -> u16 {
    1 << (1 + k)
}
const OWN: u16 = 1 << PAYER_SEAT;

#[test]
fn a_release_takes_the_payers_seat_or_q_neutral_seats() {
    // Row 1: the payer's own seat, whatever q.
    assert_eq!(released(OWN, 0, 3), Some(row::PAYER_SEAT));
    assert_eq!(released(OWN | nb(0), 0, 1), Some(row::PAYER_SEAT));
    // Row 2: q neutral seats, listed and attested, each once.
    assert_eq!(released(nb(0), 0, 1), Some(row::NEUTRAL));
    assert_eq!(released(nb(3) | nb(7), 0, 2), Some(row::NEUTRAL));
    assert_eq!(released(nb(0), 1, 2), Some(row::NEUTRAL), "a listed and an attested seat");
    assert_eq!(released(0, 2, 2), Some(row::NEUTRAL), "two attested machines");
    // Fewer than q: nothing yet (a refund once the deadline has passed).
    assert_eq!(released(nb(0), 0, 2), None);
    assert_eq!(released(0, 1, 2), None);
    assert_eq!(released(0, 0, 1), None);
}

fn query() -> [u8; rq::QUERY_SIZE] {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Index(0), Seg::Key(b"price")], TYPE_NUMBER, 1 << 16, false).unwrap().encode()
}

fn propose<'a>(keys: &'a [u8], q: &'a [u8]) -> Propose<'a> {
    Propose {
        payee: [0xbb; 32],
        id: 7,
        amount: 1_000,
        payee_deposit: 3_000,
        not_before: 1_800_000_000,
        deadline: 1_800_086_400,
        accept_by: 1_799_990_000,
        max_skew_s: 600,
        condition: condition::GE,
        q: 1,
        n_neutral: 2,
        own_seat: true,
        name_only: false,
        keys,
        value_kind: TYPE_NUMBER,
        target: b"97000",
        query_index: 1,
        template: [0x7e; 32],
        name: b"api.example.com",
        query: q,
        images: &[],
        platforms: &[],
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
    assert!(Propose { own_seat: false, ..p }.valid(&a), "the payer's own seat is optional");
    assert!(Propose { payee_deposit: 0, ..p }.valid(&a), "a pure bounty");
    assert!(!p.valid(&p.payee), "the payer and the payee are one key");
    assert!(!Propose { amount: 0, ..p }.valid(&a), "a payment of nothing");
    assert!(!Propose { q: 0, ..p }.valid(&a), "q = 0");
    assert!(!Propose { n_neutral: 0, q: 0, ..p }.valid(&a), "no neutral seat");
    assert!(!Propose { q: 3, ..p }.valid(&a), "q above the neutral seats");
    assert!(!Propose { n_neutral: 9, q: 1, ..p }.valid(&a), "more than eight neutral seats");
    assert!(!Propose { not_before: p.deadline + 1, ..p }.valid(&a), "a reading window that ends before it starts");
    assert!(Propose { not_before: p.deadline, ..p }.valid(&a), "a window of one second");
    assert!(!Propose { accept_by: p.deadline + 1, ..p }.valid(&a), "accepted after the deadline");
    assert!(!Propose { deadline: u64::MAX, ..p }.valid(&a), "a refund time past the clock's end");
    // A neutral image on a platform: attested seats are any number, so q may exceed the listed
    // seats.
    let (m, pl) = (M, P_);
    assert!(Propose { images: &m, platforms: &pl, q: 3, ..p }.valid(&a));
    assert!(Propose { images: &m, platforms: &pl, n_neutral: 0, q: 1, ..p }.valid(&a), "an image on a platform alone");
    assert!(!Propose { images: &m, ..p }.valid(&a), "an image on no platform");
    assert!(!Propose { platforms: &pl, ..p }.valid(&a), "a platform for no image");
    assert!(!Propose { images: &[0x6d; 64], platforms: &pl, ..p }.valid(&a), "an image twice");
    assert!(!Propose { images: &m, platforms: &[0x7d; 64], ..p }.valid(&a), "a platform twice");
    let many: Vec<u8> = (0..8u8).flat_map(|i| [0x60 + i; 32]).collect();
    assert!(Propose { images: &many, platforms: &many, ..p }.valid(&a), "two seats, eight images, eight platforms: eighteen");
    assert!(!Propose { images: &many, platforms: &many, provers: &PR, ..p }.valid(&a), "nineteen entries");
    let mut mp = [0u8; 64];
    mp[32] = 1;
    let pr = [0x99; 32];
    let p2 = Propose { images: &mp, platforms: &pl, provers: &pr, own_seat: false, ..p };
    let n = p2.encode(&mut buf).unwrap();
    assert_eq!(Propose::parse(&buf[..n]), Some(p2), "the neutral lists round-trip");
    assert!(!Propose { keys: &[], ..p }.valid(&a), "no key and not name_only");
    assert!(Propose { keys: &[], name_only: true, ..p }.valid(&a));
    assert!(!Propose { target: b"1e5", ..p }.valid(&a));
    assert!(!Propose { name: b"", ..p }.valid(&a));
    // A query the base program would refuse in a request, or one whose answer is never of the
    // payment's kind: no request can ever release it, so it is refused before it takes the amount.
    let junk: [u8; rq::QUERY_SIZE] = core::array::from_fn(|i| i as u8);
    assert!(!Propose { query: &junk, ..p }.valid(&a), "not a query");
    let mut quote = q;
    quote[100] = b'"';
    assert!(!Propose { query: &quote, ..p }.valid(&a), "a key with a quote");
    let mut slack = q;
    slack[195] = 1;
    assert!(!Propose { query: &slack, ..p }.valid(&a), "a nonzero unused byte");
    assert!(!Propose { value_kind: TYPE_STRING, ..p }.valid(&a), "a number query, a string kind");
    let s = Query::json(b"application/json", &[Seg::Key(b"price")], TYPE_STRING, 1 << 16, false).unwrap().encode();
    assert!(Propose { query: &s, value_kind: TYPE_STRING, ..p }.valid(&a), "a decimal in a JSON string");
    // The flag bytes are 0 or 1.
    let n = p.encode(&mut buf).unwrap();
    let mut bad = buf[..n].to_vec();
    let flags = 32 + 8 * 6 + 4 + 3;
    bad[flags] = 2;
    assert_eq!(Propose::parse(&bad), None, "own_seat 2");
}

/// The image, the platform and the prover [`payment`]'s neutral side lists.
const M: [u8; 32] = [0x6d; 32];
const P_: [u8; 32] = [0x7d; 32];
const PR: [u8; 32] = [0x99; 32];

/// A payment written by [`Propose::write`] from `p` and its seats, its magic first.
fn written(p: &Propose<'_>, seats: &[[u8; 32]]) -> Vec<u8> {
    let mut b = vec![0u8; p.payment_len()];
    b[..8].copy_from_slice(&P::MAGIC);
    p.write(&Keccak256, &[0x9d; 32], &[0xaa; 32], seats, &mut b).unwrap();
    b
}

/// A payment naming the payer's seat, two neutral seats and an image on a platform, ACTIVE.
fn payment() -> Vec<u8> {
    let (q, keys) = (query(), [0x5a; 32]);
    let seats = [[0xa0; 32], [0xc0; 32], [0xc1; 32]];
    let mut b = written(&Propose { images: &M, platforms: &P_, ..propose(&keys, &q) }, &seats);
    b[P::STATE] = state::ACTIVE;
    b
}

/// A payment is as long as its terms (and, with an image listed, the attested evidence): the
/// typical payment of one key, a short target and name and one neutral seat is 584 bytes, and a
/// payment read from bytes of any other length, or of lists the rules refuse, is no payment.
#[test]
fn a_payment_is_sized_to_its_terms_and_read_back_whole() {
    let (q, keys) = (query(), [0x5a; 32]);
    let one = Propose { n_neutral: 1, target: b"0.04", ..propose(&keys, &q) };
    let b = written(&one, &[[0xa0; 32], [0xc0; 32]]);
    assert_eq!(b.len(), P::KEYS + 32 + 4 + 15 + (4 + 32 + Floors::LEN));
    assert_eq!(b.len(), 584);
    let k = Payment::read(&b).unwrap();
    assert_eq!((k.keys(), k.target(), k.name(), k.query()), (&keys[..], &b"0.04"[..], &b"api.example.com"[..], &q[..]));
    assert_eq!((k.n_neutral(), k.seat(0), k.seat(1), k.attested(), k.attested_at()), (1, Some([0xa0; 32]), Some([0xc0; 32]), &[][..], None));
    assert_eq!(k.terms().len(), b.len() - P::TERMS, "no image: the terms end the payment");
    let mut long = b.clone();
    long.push(0);
    assert!(Payment::read(&long).is_none() && Payment::read(&b[..b.len() - 1]).is_none(), "a byte more or less");
    // No seat of the payer's: index 0 names nothing, and a request through the zero address is
    // none of its seats.
    let bare = written(&Propose { own_seat: false, ..one }, &[[0xc0; 32]]);
    let k = Payment::read(&bare).unwrap();
    assert_eq!(
        (k.has_seat(), k.seat(0), k.seat(1), k.seat_index(&[0; 32]), k.seat_index(&[0xc0; 32])),
        (false, None, Some([0xc0; 32]), None, Some(1))
    );
    // An image listed: the attested evidence follows the terms.
    let with_m = written(&Propose { images: &M, platforms: &P_, ..one }, &[[0xa0; 32], [0xc0; 32]]);
    assert_eq!(with_m.len(), b.len() + 64 + P::ATT_LEN);
    let k = Payment::read(&with_m).unwrap();
    assert_eq!(k.attested_at(), Some(with_m.len() - P::ATT_LEN));
    assert!(Payment::read(&with_m[..with_m.len() - P::ATT_LEN]).is_none(), "the evidence cut off");
    // The longest terms Propose takes still make a payment the program can read.
    let (k4, name, target) = ([0x5a; 128], [b'n'; MAX_NAME], [b'1'; 20]);
    let (ims, pls): (Vec<u8>, Vec<u8>) = ((0..5u8).flat_map(|i| [0x60 + i; 32]).collect(), (0..5u8).flat_map(|i| [0x70 + i; 32]).collect());
    let big = Propose { keys: &k4, name: &name, target: &target, n_neutral: 8, images: &ims, platforms: &pls, ..propose(&keys, &q) };
    let seats: Vec<[u8; 32]> = (0..9u8).map(|i| [0xa0 + i; 32]).collect();
    let b = written(&big, &seats);
    assert_eq!(b.len(), P::KEYS + 128 + 20 + MAX_NAME + pqtlsn_sol_wire::accept::MAX_LEN + P::ATT_LEN);
    assert!(Payment::read(&b).is_some());
}

#[test]
fn the_terms_hash_covers_every_term_and_nothing_else() {
    let (q, keys) = (query(), [0x5a; 32]);
    let seats = [[0xa0; 32], [0xc0; 32], [0xc1; 32]];
    let b = written(&Propose { images: &M, platforms: &P_, provers: &PR, ..propose(&keys, &q) }, &seats);
    let th: [u8; 32] = b[P::TERMS_HASH..P::TERMS_HASH + 32].try_into().unwrap();
    let k = Payment::read(&b).unwrap();
    assert_eq!(terms_hash(&Keccak256, &k), th);
    let end = P::TERMS + k.terms().len();
    let lists = end - k.neutral().encoded_len();
    // Every byte of the keys, the target, the name and the lists, and the fixed terms.
    let target = P::KEYS + 32;
    // In the lists: a seat, the image, the platform, the floors.
    let (seat_b, image_b, platform_b, floors_b) = (lists + 1 + 33, lists + 1 + 64 + 1 + 2, lists + 2 + 64 + 32 + 1 + 3, lists + 3 + 64 + 64 + 1);
    for at in [
        P::PAYEE,
        P::AMOUNT + 7,
        P::PAYEE_DEPOSIT,
        P::NOT_BEFORE,
        P::DEADLINE + 2,
        P::ACCEPT_BY,
        P::CONDITION,
        P::Q,
        P::SEAT + 31,
        P::QUERY + 195,
        P::KEYS,
        target,
        target + 5 + 3,
        seat_b,
        image_b,
        platform_b,
        floors_b,
        end - 1,
    ] {
        let mut c = b.clone();
        c[at] ^= 1;
        assert_ne!(terms_hash(&Keccak256, &Payment::read(&c).unwrap()), th, "offset {at}");
    }
    let mut c = b.clone();
    c[P::STATE] = state::RELEASED;
    c[P::EVIDENCE] = 4;
    c[P::N_ATT] = 1;
    c[P::ROW] = 1;
    c[end + 7] = 9;
    assert_eq!(terms_hash(&Keccak256, &Payment::read(&c).unwrap()), th, "the head and the evidence are not terms");
    assert_eq!((k.seat_index(&[0xa0; 32]), k.seat_index(&[0xc1; 32]), k.seat_index(&[0xc2; 32])), (Some(0), Some(2), None));
    assert_eq!(k.seat(3), None);
    assert_eq!((k.neutral().images, k.neutral().platforms, k.neutral().provers), (&M[..], &P_[..], &PR[..]));
    assert_eq!(b[P::ROW], 0xff);
}

#[test]
fn evidence_counts_once_per_seat_and_settles_as_soon_as_it_releases() {
    let mut b = payment();
    let e = |index| Evidence { who: Who::Seat(index), date: 0 };
    // q = 1, the deadline far away: nothing to settle yet.
    let refund_at = Payment::read(&b).unwrap().refund_after();
    assert_eq!(settlement(&Payment::read(&b).unwrap(), refund_at), None, "not before deadline + skew");
    assert_eq!(settlement(&Payment::read(&b).unwrap(), refund_at + 1), Some((row::DEADLINE, false)), "the refund after it");
    take(&mut b, &e(1)).unwrap();
    assert_eq!(take(&mut b, &e(1)), Err(refuse::DUPLICATE));
    assert_eq!(settlement(&Payment::read(&b).unwrap(), 0), Some((row::NEUTRAL, true)), "released at once, at any time");
    take(&mut b, &e(PAYER_SEAT)).unwrap();
    assert_eq!(settlement(&Payment::read(&b).unwrap(), refund_at + 1), Some((row::PAYER_SEAT, true)), "a release outranks the deadline");
    assert_eq!(Payment::read(&b).unwrap().evidence(), OWN | nb(0));
    let mut p = payment();
    p[P::STATE] = state::PROPOSED;
    assert_eq!(take(&mut p, &e(1)), Err(refuse::STATE));
    assert_eq!(settlement(&Payment::read(&p).unwrap(), u64::MAX), None, "an unaccepted payment never settles");
    p[P::STATE] = state::RELEASED;
    assert_eq!(take(&mut p, &e(1)), Err(refuse::STATE));
    assert_eq!(settlement(&Payment::read(&p).unwrap(), u64::MAX), None, "a settled one never again");
    // Attested neutral seats: by machine, once, at most MAX_NEUTRAL.
    let mut c = payment();
    c[P::Q] = 2;
    let at = |s: u8| Evidence { who: Who::Attested([s; 32]), date: 0 };
    take(&mut c, &at(1)).unwrap();
    assert_eq!(take(&mut c, &at(1)), Err(refuse::DUPLICATE));
    assert_eq!(settlement(&Payment::read(&c).unwrap(), 0), None, "one machine of two");
    for s in 2..=MAX_NEUTRAL as u8 {
        take(&mut c, &at(s)).unwrap();
    }
    assert_eq!(take(&mut c, &at(99)), Err(refuse::FULL));
    assert_eq!(Payment::read(&c).unwrap().attested().len() / 32, MAX_NEUTRAL);
    assert_eq!(settlement(&Payment::read(&c).unwrap(), 0), Some((row::NEUTRAL, true)));
}

/// A FULFILLED request account answering the payment's question through `seat`, with `value` at
/// the payment's query index (1 of 2) and the server's `date`.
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
fn a_reading_is_evidence_only_of_the_payments_question_meeting_its_condition_from_its_seats() {
    let b = payment();
    let k = Payment::read(&b).unwrap();
    let now = 1_800_000_100;
    let ev = |r: &[u8]| evidence(&Keccak256, &k, r, &[0; 32], now);
    assert_eq!(ev(&request([0xc0; 32], b"97000.5", TYPE_NUMBER, now - 10)), Ok(Evidence { who: Who::Seat(1), date: now - 10 }));
    assert_eq!(ev(&request([0xc1; 32], b"97000", TYPE_NUMBER, now)).map(|e| e.who), Ok(Who::Seat(2)));
    // The payer's own seat says the condition is met: the base case.
    assert_eq!(ev(&request([0xa0; 32], b"97000", TYPE_NUMBER, now)).map(|e| e.who), Ok(Who::Seat(PAYER_SEAT)));
    // A reading that does not meet the condition is evidence of nothing, from any seat: the payer's
    // "not yet" takes nothing away.
    assert_eq!(ev(&request([0xa0; 32], b"96999", TYPE_NUMBER, now)), Err(refuse::NOT_MET));
    assert_eq!(ev(&request([0xc0; 32], b"1", TYPE_NUMBER, now)), Err(refuse::NOT_MET));
    // A seat the payment does not pin (the payee's own, say).
    assert_eq!(ev(&request([0xb0; 32], b"97000", TYPE_NUMBER, now)), Err(refuse::NOT_PINNED));
    // Before not_before; too old; too far ahead; no Date; after the deadline.
    assert_eq!(ev(&request([0xc0; 32], b"97000", TYPE_NUMBER, 1_799_999_999)), Err(refuse::PREMATURE));
    assert_eq!(ev(&request([0xc0; 32], b"97000", TYPE_NUMBER, now - 601)), Err(refuse::DATE));
    assert_eq!(ev(&request([0xc0; 32], b"97000", TYPE_NUMBER, now + 61)), Err(refuse::DATE));
    assert_eq!(ev(&request([0xc0; 32], b"97000", TYPE_NUMBER, 0)), Err(refuse::DATE));
    let deadline = k.u64(P::DEADLINE);
    let late = |date| evidence(&Keccak256, &k, &request([0xc0; 32], b"97000", TYPE_NUMBER, date), &[0; 32], date + 5);
    assert_eq!(late(deadline).map(|e| e.who), Ok(Who::Seat(1)), "dated at the deadline");
    assert_eq!(late(deadline + 1), Err(refuse::LATE), "a second after it");
    // A value of another kind, or one the condition cannot read.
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
    // With no seat of the payer's named, a request through the zero address is no seat of it.
    let (q, keys) = (query(), [0x5a; 32]);
    let bare = written(&Propose { own_seat: false, n_neutral: 1, ..propose(&keys, &q) }, &[[0xc0; 32]]);
    let kb = Payment::read(&bare).unwrap();
    assert_eq!(evidence(&Keccak256, &kb, &request([0; 32], b"97000", TYPE_NUMBER, now), &[0; 32], now), Err(refuse::NOT_PINNED));
    assert_eq!(evidence(&Keccak256, &kb, &request([0xc0; 32], b"97000", TYPE_NUMBER, now), &[0; 32], now).map(|e| e.who), Ok(Who::Seat(1)));
}

/// The request `r` as `Commit` leaves it for a seat attested under Intel's root running `image` on
/// [`P_`] at evaluation `eval`, on a machine of its own (PPID hash: the seat's address xor 0x0f).
fn appraised(r: &[u8], image: [u8; 32], eval: u32) -> Vec<u8> {
    let seat: [u8; 32] = r[rq::SEAT..rq::SEAT + 32].try_into().unwrap();
    appraised_on(r, seat.map(|b| b ^ 0x0f), image, eval)
}

/// [`appraised`] on the machine `ppid_hash`.
fn appraised_on(r: &[u8], ppid_hash: [u8; 32], image: [u8; 32], eval: u32) -> Vec<u8> {
    use pqtlsn_sol_wire::attest::{appraisal as ap, INTEL_ROOT, MEASUREMENT_VERSION, TEE_TDX};
    let mut r = r.to_vec();
    let a = &mut r[rq::APPRAISAL..rq::APPRAISAL + ap::LEN];
    a[ap::PPID_HASH..ap::PPID_HASH + 32].copy_from_slice(&ppid_hash);
    a[ap::TEE] = TEE_TDX;
    a[ap::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
    a[ap::IMAGE..ap::IMAGE + 32].copy_from_slice(&image);
    a[ap::PLATFORM..ap::PLATFORM + 32].copy_from_slice(&P_);
    a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&INTEL_ROOT);
    a[ap::TCB_EVAL..ap::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
    r
}

/// A neutral seat may be an attested seat nobody listed, by its image on a listed platform over the
/// floors; with a prover list, neutral evidence (listed or attested) takes a listed prover, while the
/// payer's own seat takes none.
#[test]
fn an_attested_neutral_seat_counts_by_its_image_and_platform_and_neutral_evidence_by_a_listed_prover() {
    use pqtlsn_sol_wire::attest::{appraisal as ap, INTEL_ROOT};
    let (q, keys, m, pr) = (query(), [0x5a; 32], M, PR);
    let seats = [[0xa0; 32], [0xc0; 32]];
    let b = written(&Propose { n_neutral: 1, images: &m, platforms: &P_, provers: &pr, ..propose(&keys, &q) }, &seats);
    let k = Payment::read(&b).unwrap();
    let now = 1_800_000_100;
    let by = |seat: [u8; 32], prover: [u8; 32], value: &[u8]| {
        let mut r = request(seat, value, TYPE_NUMBER, now);
        r[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&prover);
        r
    };
    let td = [0xd0; 32];
    let ev = |r: &[u8]| evidence(&Keccak256, &k, r, &INTEL_ROOT, now).map(|e| e.who);
    assert_eq!(ev(&appraised(&by(td, pr, b"97000"), m, 17)), Ok(Who::Attested(td.map(|x| x ^ 0x0f))), "nobody listed it: its machine");
    assert_eq!(ev(&by(td, pr, b"97000")), Err(refuse::NOT_PINNED), "not attested: no seat of the payment's");
    assert_eq!(ev(&appraised(&by(td, pr, b"97000"), [0x6e; 32], 17)), Err(refuse::IMAGE));
    let mut elsewhere = appraised(&by(td, pr, b"97000"), m, 17);
    elsewhere[rq::APPRAISAL + ap::PLATFORM] ^= 1;
    assert_eq!(ev(&elsewhere), Err(refuse::PLATFORM), "a listed image on an unlisted platform");
    assert_eq!(ev(&appraised(&by(td, pr, b"97000"), m, 16)), Err(refuse::FLOOR));
    assert_eq!(ev(&appraised(&by(td, [0x98; 32], b"97000"), m, 17)), Err(refuse::PROVER), "an attested neutral seat, another prover");
    assert_eq!(ev(&by([0xc0; 32], [0x98; 32], b"97000")), Err(refuse::PROVER), "a listed neutral seat, another prover");
    assert_eq!(ev(&by([0xc0; 32], pr, b"97000")), Ok(Who::Seat(1)));
    // The payer's own seat: whoever proves (the payee itself, the base case).
    assert_eq!(ev(&by([0xa0; 32], [0x98; 32], b"97000")), Ok(Who::Seat(PAYER_SEAT)));
}

/// Two seat identities of one TDX host (one PPID) are one attested neutral seat: they do not make
/// two neutral seats (a q of 2 does not release), two machines do (a q of 2 releases).
#[test]
fn two_identities_of_one_machine_are_one_neutral_seat() {
    use pqtlsn_sol_wire::attest::INTEL_ROOT;
    let (q, keys, m) = (query(), [0x5a; 32], M);
    let b = written(&Propose { n_neutral: 0, q: 2, own_seat: false, images: &m, platforms: &P_, provers: &[], ..propose(&keys, &q) }, &[]);
    let now = 1_800_000_100;
    let host = [0x77; 32];
    let submit = |b: &mut Vec<u8>, seat: [u8; 32], ppid: [u8; 32]| {
        let r = appraised_on(&request(seat, b"97000", TYPE_NUMBER, now), ppid, m, 17);
        let e = evidence(&Keccak256, &Payment::read(b).unwrap(), &r, &INTEL_ROOT, now).unwrap();
        take(b, &e)
    };
    let mut one = b.clone();
    one[P::STATE] = state::ACTIVE;
    submit(&mut one, [0xd0; 32], host).unwrap();
    assert_eq!(submit(&mut one, [0xd1; 32], host), Err(refuse::DUPLICATE), "another identity of the same host");
    assert_eq!(settlement(&Payment::read(&one).unwrap(), now), None, "one machine of two: not released");
    let mut two = b.clone();
    two[P::STATE] = state::ACTIVE;
    submit(&mut two, [0xd0; 32], host).unwrap();
    submit(&mut two, [0xd1; 32], [0x78; 32]).unwrap();
    assert_eq!(settlement(&Payment::read(&two).unwrap(), now), Some((row::NEUTRAL, true)), "two machines: released");
}
