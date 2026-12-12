use super::*;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_wire::accept::{Appraisal, Floors};

const SENTRY: [u8; 32] = [0x51; 32];
const SEATS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];
const BOUNTY: u64 = 400;

fn entries() -> Vec<(&'static [u8], &'static [u8], [u8; 32])> {
    vec![(b"anyhow", b"1.0.93", [0xa1; 32]), (b"log", b"0.4.10", [0xb2; 32]), (b"serde", b"1.0.215", [0xc3; 32])]
}

fn post_data(es: &[(&[u8], &[u8], [u8; 32])]) -> Vec<u8> {
    let mut d = vec![es.len() as u8];
    for (c, v, sum) in es {
        d.push(c.len() as u8);
        d.extend(*c);
        d.push(v.len() as u8);
        d.extend(*v);
        d.extend(sum);
    }
    d
}

fn create_data(quorum: u8, seats: &[[u8; 32]], n: u16, heap: u32) -> Vec<u8> {
    create_watch(quorum, seats, n, heap, 0, 0, 0)
}

/// The image attested seats here run, and the platform they run it on.
const IMAGE: [u8; 32] = [0x6d; 32];
const PLATFORM: [u8; 32] = [0x7d; 32];
/// The one prover an attestation of [`create_accepting`] may list.
const PROVER: [u8; 32] = [0x44; 32];

/// `Create`'s data accepting `seats` by address, `images` on [`PLATFORM`] (if any image is listed)
/// at evaluation 17 or later, and `provers`.
fn create_accepting(quorum: u8, seats: &[[u8; 32]], images: &[[u8; 32]], provers: &[[u8; 32]], n: u16, heap: u32) -> Vec<u8> {
    let (s, i, p) = (seats.concat(), images.concat(), provers.concat());
    let platforms: &[u8] = if images.is_empty() { &[] } else { &PLATFORM };
    let a = Accept { seats: &s, images: &i, platforms, floors: Floors { max_status: 0, min_tcb_eval: 17, min_tcb_date: 0 }, provers: &p };
    let mut d = vec![0x77; 32];
    d.push(quorum);
    let mut w = [0u8; 512];
    let k = a.write(&mut w).unwrap();
    d.extend(&w[..k]);
    d.extend(BOUNTY.to_le_bytes());
    d.extend(1_000u64.to_le_bytes());
    d.extend(n.to_le_bytes());
    d.extend(heap.to_le_bytes());
    d.extend(2u16.to_le_bytes());
    d.extend([0x99; 32]);
    d.extend([0u8; 24]);
    d.extend(OSV_SENTRY);
    d.extend(root(b"my-program"));
    d
}

/// The root package's name as `Create` takes it.
fn root(name: &[u8]) -> Vec<u8> {
    [&[name.len() as u8][..], name].concat()
}

/// An attestation of [`entries`] under `create_accepting`'s terms, posted.
fn att_accepting(quorum: u8, seats: &[[u8; 32]], images: &[[u8; 32]], provers: &[[u8; 32]]) -> Vec<u8> {
    let es = entries();
    let heap: usize = es.iter().map(|e| e.0.len() + e.1.len()).sum();
    let cd = create_accepting(quorum, seats, images, provers, es.len() as u16, heap as u32);
    let t = Terms::parse(&cd).unwrap();
    let mut d = vec![0u8; t.len()];
    t.write(&mut d, &[0x10; 32], &SENTRY, &[0x20; 32], &[0; 32], false, 0, 254, 5).unwrap();
    post(&Keccak256, &mut d, &post_data(&es)).unwrap();
    d
}

/// A reading from `seat`, a seat nobody listed, attested running `image` on [`PLATFORM`] at
/// evaluation `eval`, proved by `submitter`, on a machine of its own (its PPID hash: the seat's
/// address xor 0x0f).
fn attested_sr(seat: [u8; 32], image: [u8; 32], eval: u32, submitter: [u8; 32], checksum: [u8; 32]) -> Reading {
    on_machine(seat, seat.map(|b| b ^ 0x0f), image, eval, submitter, checksum)
}

/// [`attested_sr`] on the machine `ppid_hash`.
fn on_machine(seat: [u8; 32], ppid_hash: [u8; 32], image: [u8; 32], eval: u32, submitter: [u8; 32], checksum: [u8; 32]) -> Reading {
    let appraisal = Appraisal { image, platform: PLATFORM, tcb_date: 0, tcb_eval: eval, status: 0, ppid_hash };
    Reading { seat, submitter, checksum, appraisal: Some(appraisal), ..Reading::default() }
}

const FLAG_BOUNTY: u64 = 100;
const OSV_SENTRY: [u8; 32] = [0x0a; 32];

/// `Create`'s data with watch terms.
fn create_watch(quorum: u8, seats: &[[u8; 32]], n: u16, heap: u32, flag_bounty: u64, pool: u64, watch_slots: u64) -> Vec<u8> {
    let mut d = vec![0x77; 32];
    d.push(quorum);
    d.push(seats.len() as u8);
    seats.iter().for_each(|s| d.extend(s));
    d.extend([0, 0]);
    d.extend([0u8; 13]);
    d.push(0);
    d.extend(BOUNTY.to_le_bytes());
    d.extend(1_000u64.to_le_bytes());
    d.extend(n.to_le_bytes());
    d.extend(heap.to_le_bytes());
    d.extend(2u16.to_le_bytes());
    d.extend([0x99; 32]);
    d.extend(flag_bounty.to_le_bytes());
    d.extend(pool.to_le_bytes());
    d.extend(watch_slots.to_le_bytes());
    d.extend(OSV_SENTRY);
    d.extend(root(b"my-program"));
    d
}

fn new_att(quorum: u8) -> Vec<u8> {
    let es = entries();
    let heap: usize = es.iter().map(|e| e.0.len() + e.1.len()).sum();
    let cd = create_data(quorum, &SEATS, es.len() as u16, heap as u32);
    let t = Terms::parse(&cd).unwrap();
    let mut d = vec![0u8; t.len()];
    t.write(&mut d, &[0x10; 32], &SENTRY, &[0x20; 32], &[0; 32], false, 0, 254, 5).unwrap();
    post(&Keccak256, &mut d, &post_data(&es)).unwrap();
    d
}

/// A reading from listed seat `seat` naming `checksum`.
fn sr(seat: usize, checksum: [u8; 32]) -> Reading {
    Reading { seat: SEATS[seat], checksum, request: [0x60 + seat as u8; 32], ..Reading::default() }
}

/// The requester of the readings of listed seat `seat` here.
fn rq_of(seat: usize) -> [u8; 32] {
    [0x40 + seat as u8; 32]
}

#[test]
fn terms_refuse_what_cannot_be_met() {
    assert!(Terms::parse(&create_data(1, &SEATS, 3, 10)).is_ok());
    assert_eq!(Terms::parse(&create_data(0, &SEATS, 3, 10)), Err(refuse::TERMS), "quorum 0");
    assert_eq!(Terms::parse(&create_data(4, &SEATS, 3, 10)), Err(refuse::TERMS), "quorum above the seats");
    assert_eq!(Terms::parse(&create_data(1, &[[1; 32], [1; 32]], 3, 10)), Err(refuse::TERMS), "a seat twice");
    assert_eq!(Terms::parse(&create_data(1, &[], 3, 10)), Err(refuse::TERMS));
    assert_eq!(Terms::parse(&create_data(1, &SEATS, 0, 0)), Err(refuse::TERMS));
    // By image, a quorum past the listed seats waits for seats that show up, up to MAX_QUORUM.
    assert!(Terms::parse(&create_accepting(2, &[], &[IMAGE], &[], 3, 10)).is_ok());
    assert!(Terms::parse(&create_accepting(8, &SEATS[..1], &[IMAGE], &[], 3, 10)).is_ok());
    assert_eq!(Terms::parse(&create_accepting(9, &[], &[IMAGE], &[], 3, 10)), Err(refuse::TERMS), "past MAX_QUORUM");
    assert_eq!(Terms::parse(&create_accepting(1, &[], &[], &[PROVER], 3, 10)), Err(refuse::TERMS), "no seat at all");
    let mut long = create_data(1, &SEATS, 3, 10);
    long.push(0);
    assert_eq!(Terms::parse(&long), Err(refuse::TERMS));
}

#[test]
fn entries_post_in_order_and_the_digest_is_the_lockfiles() {
    let d = new_att(1);
    let v = View::new(&d).unwrap();
    assert_eq!((v.posted(), v.n_entries(), v.state()), (3, 3, POSTING));
    // A head of 808 bytes, three entries of 81 under quorum 1, the 33 name bytes, then the three
    // listed seats in the lists' wire form and nothing else.
    assert_eq!(layout::HEAD_LEN, 808);
    assert_eq!(d.len(), 808 + 3 * 81 + 33 + (4 + 13 + 3 * 32));
    assert_eq!(v.accept().seats, SEATS.as_flattened());
    assert!(View::new(&[&d[..], &[0]].concat()).is_none(), "a byte after the lists");
    let e = v.entry(1).unwrap();
    assert_eq!((e.krate, e.version, e.checksum, e.state), (&b"log"[..], &b"0.4.10"[..], [0xb2; 32], WANTED));
    let mut want = [0u8; 32];
    for (c, ver, sum) in entries() {
        want = digest_step(&Keccak256, &want, c, ver, &sum);
    }
    assert_eq!(v.a32(layout::DIGEST), want);
    assert_eq!(v.readings_missing(), 3);
}

#[test]
fn posting_refuses_disorder_duplicates_bad_names_and_overflow() {
    let es = entries();
    let heap: usize = es.iter().map(|e| e.0.len() + e.1.len()).sum();
    let fresh = || {
        let cd = create_data(1, &SEATS, 3, heap as u32);
        let t = Terms::parse(&cd).unwrap();
        let mut d = vec![0u8; t.len()];
        t.write(&mut d, &[0x10; 32], &SENTRY, &[0x20; 32], &[0; 32], false, 0, 254, 5).unwrap();
        d
    };
    let mut d = fresh();
    assert_eq!(post(&Keccak256, &mut d, &post_data(&[es[1], es[0]])), Err(refuse::ORDER));
    let mut d = fresh();
    assert_eq!(post(&Keccak256, &mut d, &post_data(&[es[0], es[0]])), Err(refuse::ORDER), "a duplicate");
    let mut d = fresh();
    assert_eq!(post(&Keccak256, &mut d, &post_data(&[(b"a/b", b"1.0", [0; 32])])), Err(refuse::ORDER));
    let mut d = fresh();
    post(&Keccak256, &mut d, &post_data(&es[..1])).unwrap();
    assert_eq!(post(&Keccak256, &mut d, &post_data(&[es[0]])), Err(refuse::ORDER), "not after the last batch");
    post(&Keccak256, &mut d, &post_data(&es[1..])).unwrap();
    assert_eq!(post(&Keccak256, &mut d, &post_data(&[(b"zz", b"1.0.0", [0; 32])])), Err(refuse::FULL));
    let cd = create_data(1, &SEATS, 3, heap as u32);
    let t = Terms::parse(&cd).unwrap();
    let mut w = vec![0u8; t.len()];
    w[9] = 1;
    assert_eq!(t.write(&mut w, &[0; 32], &SENTRY, &[0; 32], &[0; 32], false, 0, 0, 0), Err(refuse::ACCOUNT), "an account in use");
}

#[test]
fn readings_found_while_posting_are_free_and_seal_deposits_the_rest_exactly() {
    let mut d = new_att(2);
    let f = fill(&mut d, 0, &sr(0, [0xa1; 32]), Some(&rq_of(0)), 6).unwrap();
    assert_eq!(f, Filled { agreed: true, pay: 0, state: POSTING });
    assert_eq!(View(&d).readings_missing(), 5);
    assert_eq!(seal(&mut d, 100), Ok(5 * BOUNTY));
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.u64(layout::OWED), v.u64(layout::DEADLINE_SLOT)), (OPEN, 5 * BOUNTY, 1_100));
    assert_eq!(seal(&mut d, 101), Err(refuse::STATE));
}

#[test]
fn an_open_attestation_pays_each_reading_to_its_requester_and_completes_at_quorum() {
    let mut d = new_att(2);
    assert_eq!(seal(&mut d, 100), Ok(6 * BOUNTY));
    let mut paid = 0;
    for (i, (_, _, sum)) in entries().into_iter().enumerate() {
        for seat in [0, 2] {
            let f = fill(&mut d, i, &sr(seat, sum), Some(&rq_of(seat)), 200).unwrap();
            assert!(f.agreed);
            paid += f.pay;
        }
        let e = View(&d).entry(i).unwrap();
        assert_eq!((e.state, e.counted), (PRESENT, &[SEATS[0], SEATS[2]].concat()[..]), "the seats it counted, in order");
    }
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.present(), v.u64(layout::OWED), v.u64(layout::PAID), paid), (COMPLETE, 3, 0, 6 * BOUNTY, 6 * BOUNTY));
    assert_eq!(v.u64(layout::DONE_SLOT), 200);
    assert_eq!(fill(&mut d, 0, &sr(1, [0xa1; 32]), Some(&rq_of(1)), 201), Err(refuse::STATE));
}

#[test]
fn fill_refuses_a_stranger_an_entry_past_the_end_and_a_seat_twice() {
    let mut d = new_att(2);
    seal(&mut d, 100).unwrap();
    let good = sr(1, [0xb2; 32]);
    let mut stranger = good;
    stranger.seat = [9; 32];
    assert_eq!(fill(&mut d, 1, &stranger, Some(&rq_of(1)), 1), Err(refuse::SEAT));
    assert_eq!(fill(&mut d, 3, &good, Some(&rq_of(1)), 1), Err(refuse::INDEX));
    assert_eq!(fill(&mut d, 1, &good, Some(&rq_of(1)), 1).map(|f| f.pay), Ok(BOUNTY));
    assert_eq!(fill(&mut d, 1, &good, Some(&rq_of(1)), 1), Err(refuse::COUNTED));
    fill(&mut d, 1, &sr(0, [0xb2; 32]), Some(&rq_of(0)), 1).unwrap();
    assert_eq!(fill(&mut d, 1, &sr(2, [0xb2; 32]), Some(&rq_of(2)), 1), Err(refuse::NOT_WANTED));
}

#[test]
fn a_disagreeing_seat_fails_it_with_the_evidence_and_the_rest_returns() {
    let mut d = new_att(1);
    seal(&mut d, 100).unwrap();
    fill(&mut d, 0, &sr(0, [0xa1; 32]), Some(&rq_of(0)), 150).unwrap();
    let liar = sr(1, [0xee; 32]);
    let f = fill(&mut d, 2, &liar, Some(&rq_of(1)), 160).unwrap();
    assert_eq!(f, Filled { agreed: false, pay: BOUNTY, state: FAILED }, "a reading the payer asked for is paid whatever it says");
    let v = View::new(&d).unwrap();
    assert_eq!(u32::from_le_bytes(d[layout::FAIL_ENTRY..layout::FAIL_ENTRY + 4].try_into().unwrap()), 2);
    assert_eq!(v.a32(layout::FAIL_REQUESTER), rq_of(1));
    assert_eq!(Reading::from_bytes(&d[layout::FAIL_READING..]), Some(liar));
    assert_eq!(v.entry(2).unwrap().checksum, [0xc3; 32], "the lockfile's side stays");
    assert_eq!(v.u64(layout::OWED), BOUNTY);
    // More seats cannot clear it.
    assert_eq!(fill(&mut d, 2, &sr(2, [0xc3; 32]), Some(&rq_of(2)), 161), Err(refuse::STATE));
    assert_eq!(reclaim(&mut d, 161), Ok(()));
    assert_eq!((View(&d).state(), View(&d).u64(layout::OWED)), (FAILED, 0));
}

#[test]
fn an_open_attestation_lapses_only_after_its_deadline() {
    let mut d = new_att(1);
    seal(&mut d, 100).unwrap();
    assert_eq!(reclaim(&mut d, 1_100), Err(refuse::NOT_YET));
    assert_eq!(reclaim(&mut d, 1_101), Ok(()));
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.u64(layout::DONE_SLOT), v.u64(layout::OWED)), (LAPSED, 1_101, 0));
    let mut p = new_att(1);
    assert_eq!(reclaim(&mut p, 5), Err(refuse::STATE), "nothing deposited while posting");
}

#[test]
fn a_lockfile_already_read_completes_at_seal_with_no_deposit() {
    let mut d = new_att(1);
    for (i, (_, _, sum)) in entries().into_iter().enumerate() {
        fill(&mut d, i, &sr(i, sum), Some(&rq_of(i)), 50).unwrap();
    }
    assert_eq!(View(&d).state(), POSTING, "complete only once sealed");
    assert_eq!(seal(&mut d, 60), Ok(0));
    assert_eq!(View(&d).state(), COMPLETE);
}

#[test]
fn seal_waits_for_every_entry() {
    let es = entries();
    let heap: usize = es.iter().map(|e| e.0.len() + e.1.len()).sum();
    let cd = create_data(1, &SEATS, 3, heap as u32);
    let t = Terms::parse(&cd).unwrap();
    let mut d = vec![0u8; t.len()];
    t.write(&mut d, &[0x10; 32], &SENTRY, &[0x20; 32], &[0; 32], false, 0, 254, 5).unwrap();
    post(&Keccak256, &mut d, &post_data(&es[..2])).unwrap();
    assert_eq!(seal(&mut d, 9), Err(refuse::INCOMPLETE));
}

#[test]
fn fill_stops_paying_at_the_deadline() {
    let mut d = new_att(1);
    seal(&mut d, 100).unwrap();
    assert_eq!(fill(&mut d, 0, &sr(0, [0xa1; 32]), Some(&rq_of(0)), 1_100).map(|f| f.pay), Ok(BOUNTY), "at the deadline");
    assert_eq!(fill(&mut d, 1, &sr(0, [0xb2; 32]), Some(&rq_of(0)), 1_101), Err(refuse::LATE));
    assert_eq!(View(&d).u64(layout::OWED), 2 * BOUNTY, "what was not paid is reclaimed whole");
    reclaim(&mut d, 1_101).unwrap();
    assert_eq!(View(&d).state(), LAPSED);
}

/// An attestation of [`entries`] with `quorum`, a watch pool of `pool` for `FLAG_BOUNTY` flags
/// until slot 100 + 5,000, sealed at 100.
fn watched(quorum: u8, pool: u64) -> Vec<u8> {
    let es = entries();
    let heap: usize = es.iter().map(|e| e.0.len() + e.1.len()).sum();
    let cd = create_watch(quorum, &SEATS, es.len() as u16, heap as u32, FLAG_BOUNTY, pool, 5_000);
    let t = Terms::parse(&cd).unwrap();
    let mut d = vec![0u8; t.len()];
    t.write(&mut d, &[0x10; 32], &SENTRY, &[0x20; 32], &[0; 32], false, 0, 254, 5).unwrap();
    post(&Keccak256, &mut d, &post_data(&es)).unwrap();
    assert_eq!(seal(&mut d, 100), Ok(3 * u64::from(quorum) * BOUNTY + pool));
    d
}

fn ev(seat: usize, listed: bool, date: u64) -> Evidence {
    let mut id = [0u8; MAX_ADVISORY_ID];
    id[..17].copy_from_slice(b"RUSTSEC-2026-0009");
    Evidence {
        request: [(0x60 + seat as u8).wrapping_add(date as u8); 32],
        seat: SEATS[seat],
        counts_as: SEATS[seat],
        requester: [0x40 + seat as u8; 32],
        date,
        slot: 7,
        listed,
        id,
        id_len: if listed { 17 } else { 0 },
    }
}

const ATT: [u8; 32] = [0xaa; 32];

#[test]
fn watch_terms_are_whole_and_seal_deposits_the_pool() {
    assert_eq!(Terms::parse(&create_watch(1, &SEATS, 3, 10, 0, 500, 10)), Err(refuse::TERMS), "a pool with no bounty");
    assert_eq!(Terms::parse(&create_watch(1, &SEATS, 3, 10, 100, 500, 0)), Err(refuse::TERMS), "a pool with no watch");
    assert!(Terms::parse(&create_watch(1, &SEATS, 3, 10, 100, 0, 0)).is_ok(), "flags without bounties");
    let d = watched(1, 500);
    let v = View::new(&d).unwrap();
    assert_eq!((v.u64(layout::WATCH_UNTIL), v.u64(layout::WATCH_POOL), v.a32(layout::OSV_SENTRY)), (5_100, 500, OSV_SENTRY));
    assert_eq!((watch_reserve(&d, 5_100), watch_reserve(&d, 5_101)), (500, 0));
    assert_eq!(watch_reserve(&new_att(1), 0), 0, "nothing deposited while posting");
}

/// Review F4: a flag records the created slot of the attestation it is a flag of, and an existing
/// flag is taken only by the attestation of that created slot (an attestation made again at the
/// same address has a later one: refused, nothing written).
#[test]
fn a_flag_is_the_flag_of_its_attestation_as_created() {
    let mut d = watched(1, 500);
    let mut f = vec![0u8; layout::flag::len(1)];
    flag(&mut d, &mut f, &ATT, 1, YANKED, 250, &ev(2, true, 1_000), 200).unwrap();
    let made = View::new(&d).unwrap().u64(layout::CREATED_SLOT);
    assert_eq!(FlagView::new(&f).unwrap().attestation_slot(), made);
    let mut again = d.clone();
    again[layout::CREATED_SLOT..layout::CREATED_SLOT + 8].copy_from_slice(&(made + 1).to_le_bytes());
    let before = f.clone();
    assert_eq!(flag(&mut again, &mut f, &ATT, 1, YANKED, 250, &ev(0, true, 2_000), 300), Err(refuse::ACCOUNT));
    assert_eq!(f, before, "nothing written");
}

#[test]
fn a_flag_confirms_at_quorum_one_pays_its_requester_once_and_keeps_history() {
    let mut d = watched(1, 500);
    let mut f = vec![0u8; layout::flag::len(1)];
    let out = flag(&mut d, &mut f, &ATT, 1, YANKED, 250, &ev(2, true, 1_000), 200).unwrap();
    assert!(out.created && out.confirmed);
    assert_eq!((out.pay_each, out.n_payees, out.payees[0]), (FLAG_BOUNTY, 1, [0x42; 32]), "the reading's requester, not the sender");
    let v = View::new(&d).unwrap();
    assert_eq!((v.u64(layout::FLAG_PAID), v.state()), (FLAG_BOUNTY, OPEN), "a flag never changes the attestation's state");
    assert_eq!(u32::from_le_bytes(d[layout::N_FLAGS..layout::N_FLAGS + 4].try_into().unwrap()), 1);
    assert_eq!(watch_reserve(&d, 200), 400);
    let fv = FlagView::new(&f).unwrap();
    assert_eq!((fv.attestation(), fv.index(), fv.kind(), fv.confirmed(), fv.n_counted()), (ATT, 1, YANKED, true, 1));
    assert_eq!(
        fv.evidence(0),
        Some(Evidenced { seat: SEATS[2], request: ev(2, true, 1_000).request, requester: [0x42; 32], date: 1_000, slot: 7, counts_as: SEATS[2] })
    );
    assert_eq!(fv.id(), b"", "a yank has no id");
    // A flag keeps `quorum` seats' evidence (its size): past it, another seat's older reading adds
    // nothing, the same seat again neither.
    assert_eq!(flag(&mut d, &mut f, &ATT, 1, YANKED, 250, &ev(0, true, 900), 201), Err(refuse::NOTHING_NEW));
    assert_eq!(flag(&mut d, &mut f, &ATT, 1, YANKED, 250, &ev(2, true, 1_000), 202), Err(refuse::NOTHING_NEW));
    assert_eq!(f.len(), 368, "224 + 144 x quorum");
    // The yank undone: recorded as the latest, nothing erased.
    flag(&mut d, &mut f, &ATT, 1, YANKED, 250, &ev(0, false, 2_000), 203).unwrap();
    let fv = FlagView::new(&f).unwrap();
    assert_eq!((fv.confirmed(), fv.n_counted(), fv.latest_listed(), fv.u64(layout::flag::LATEST_DATE)), (true, 1, false, 2_000));
    assert_eq!(fv.a32(layout::flag::LATEST_SEAT), SEATS[0]);
    // Yanked again later.
    flag(&mut d, &mut f, &ATT, 1, YANKED, 250, &ev(2, true, 3_000), 204).unwrap();
    assert!(FlagView::new(&f).unwrap().latest_listed());
    assert_eq!(View(&d).u64(layout::FLAG_PAID), FLAG_BOUNTY, "paid once per flag");
}

#[test]
fn an_advisory_keeps_its_first_id_and_at_quorum_two_pays_both_requesters() {
    let mut d = watched(2, 500);
    let mut f = vec![0u8; layout::flag::len(2)];
    let out = flag(&mut d, &mut f, &ATT, 2, ADVISORY, 250, &ev(1, true, 1_000), 200).unwrap();
    assert_eq!((out.confirmed, out.pay_each), (false, 0), "one seat of two");
    assert!(!FlagView::new(&f).unwrap().confirmed());
    let mut other = ev(0, true, 1_001);
    other.id[..19].copy_from_slice(b"GHSA-r6v5-fh4h-64xc");
    other.id_len = 19;
    let out = flag(&mut d, &mut f, &ATT, 2, ADVISORY, 250, &other, 210).unwrap();
    assert!(out.confirmed);
    assert_eq!((out.pay_each, &out.payees[..out.n_payees]), (FLAG_BOUNTY, &[[0x41; 32], [0x40; 32]][..]), "in the order counted");
    let fv = FlagView::new(&f).unwrap();
    assert_eq!((fv.id(), fv.u64(layout::flag::CONFIRMED_SLOT), fv.u64(layout::flag::PAID)), (&b"RUSTSEC-2026-0009"[..], 210, 2 * FLAG_BOUNTY));
    assert_eq!(View(&d).u64(layout::FLAG_PAID), 2 * FLAG_BOUNTY);
}

#[test]
fn flags_past_the_pool_or_the_watch_are_recorded_unpaid() {
    let mut d = watched(1, 150);
    let mut f0 = vec![0u8; layout::flag::len(1)];
    let mut f1 = vec![0u8; layout::flag::len(1)];
    let mut f2 = vec![0u8; layout::flag::len(1)];
    assert_eq!(flag(&mut d, &mut f0, &ATT, 0, YANKED, 1, &ev(0, true, 10), 200).unwrap().pay_each, FLAG_BOUNTY);
    let out = flag(&mut d, &mut f1, &ATT, 1, YANKED, 1, &ev(0, true, 10), 200).unwrap();
    assert_eq!((out.confirmed, out.pay_each), (true, 0), "50 left, 100 needed");
    let out = flag(&mut d, &mut f2, &ATT, 2, ADVISORY, 1, &ev(0, true, 10), 5_101).unwrap();
    assert_eq!((out.confirmed, out.pay_each), (true, 0), "the watch ended");
    assert_eq!((View(&d).u64(layout::FLAG_PAID), watch_reserve(&d, 5_100), watch_reserve(&d, 5_101)), (FLAG_BOUNTY, 50, 0));
    assert_eq!(u32::from_le_bytes(d[layout::N_CONFIRMED..layout::N_CONFIRMED + 4].try_into().unwrap()), 3);
    // Posting: recorded, never paid.
    let mut p = new_att(1);
    let mut f = vec![0u8; layout::flag::len(1)];
    assert_eq!(flag(&mut p, &mut f, &ATT, 0, YANKED, 1, &ev(0, true, 10), 6).map(|o| (o.confirmed, o.pay_each)), Ok((true, 0)));
}

#[test]
fn flag_refuses_a_negative_with_nothing_to_note_strangers_and_mixups() {
    let mut d = watched(1, 500);
    let mut f = vec![0u8; layout::flag::len(1)];
    assert_eq!(flag(&mut d, &mut f, &ATT, 0, YANKED, 1, &ev(0, false, 10), 200), Err(refuse::NOTHING_NEW));
    assert_eq!(f, vec![0u8; layout::flag::len(1)], "nothing written");
    assert_eq!(flag(&mut d, &mut f, &ATT, 3, YANKED, 1, &ev(0, true, 10), 200), Err(refuse::INDEX));
    assert_eq!(flag(&mut d, &mut f, &ATT, 0, 3, 1, &ev(0, true, 10), 200), Err(refuse::KIND));
    flag(&mut d, &mut f, &ATT, 0, YANKED, 1, &ev(0, true, 10), 200).unwrap();
    assert_eq!(flag(&mut d, &mut f, &ATT, 0, ADVISORY, 1, &ev(1, true, 11), 200), Err(refuse::ACCOUNT), "another kind's account");
    assert_eq!(flag(&mut d, &mut f, &ATT, 1, YANKED, 1, &ev(1, true, 11), 200), Err(refuse::ACCOUNT), "another entry's account");
    assert_eq!(flag(&mut d, &mut f, &[0xbb; 32], 0, YANKED, 1, &ev(1, true, 11), 200), Err(refuse::ACCOUNT), "another attestation's");
    let mut short = vec![0u8; layout::flag::len(2)];
    assert_eq!(flag(&mut d, &mut short, &ATT, 2, YANKED, 1, &ev(0, true, 10), 200), Err(refuse::ACCOUNT));
}

/// A seat nobody listed is accepted by its image and platform and counts as its machine: two
/// attested seats of two machines fill a quorum of two, each reading's requester paid; the same
/// seat cannot count twice; an unlisted image, a listed image on an unlisted platform, an
/// appraisal below the floors and, under a prover list,
/// another prover are refused.
#[test]
fn attested_seats_are_accepted_by_image_and_platform_and_count_by_machine() {
    let mut d = att_accepting(2, &SEATS[..1], &[IMAGE], &[]);
    seal(&mut d, 100).unwrap();
    let (a, b) = ([0xa0; 32], [0xb0; 32]);
    let r = |seat, m, eval| attested_sr(seat, m, eval, PROVER, [0xb2; 32]);
    let who = Some(&[7u8; 32]);
    assert_eq!(fill(&mut d, 1, &r(a, [0x6e; 32], 17), who, 200), Err(refuse::IMAGE));
    let mut elsewhere = r(a, IMAGE, 17);
    elsewhere.appraisal = elsewhere.appraisal.map(|ap| Appraisal { platform: [0x7e; 32], ..ap });
    assert_eq!(fill(&mut d, 1, &elsewhere, who, 200), Err(refuse::PLATFORM), "a listed image on an unlisted platform");
    assert_eq!(fill(&mut d, 1, &r(a, IMAGE, 16), who, 200), Err(refuse::FLOOR));
    let mut unattested = r(a, IMAGE, 17);
    unattested.appraisal = None;
    assert_eq!(fill(&mut d, 1, &unattested, who, 200), Err(refuse::SEAT));
    assert_eq!(fill(&mut d, 1, &r(a, IMAGE, 17), who, 200).map(|f| f.pay), Ok(BOUNTY));
    assert_eq!(fill(&mut d, 1, &r(a, IMAGE, 17), who, 200), Err(refuse::COUNTED), "one seat counts once");
    assert_eq!(View(&d).entry(1).unwrap().state, WANTED);
    assert_eq!(fill(&mut d, 1, &r(b, IMAGE, 17), who, 200).map(|f| f.pay), Ok(BOUNTY));
    let e = View(&d).entry(1).unwrap();
    assert_eq!((e.state, e.counted), (PRESENT, &[a.map(|x| x ^ 0x0f), b.map(|x| x ^ 0x0f)].concat()[..]), "what counted: their machines");
    // A listed address and an attested seat together, too.
    fill(&mut d, 0, &sr(0, [0xa1; 32]), Some(&rq_of(0)), 201).unwrap();
    fill(&mut d, 0, &attested_sr(a, IMAGE, 17, PROVER, [0xa1; 32]), who, 201).unwrap();
    assert_eq!(View(&d).entry(0).unwrap().state, PRESENT);
    // Under a prover list, another submitter is refused, a listed one counts.
    let mut p = att_accepting(1, &[], &[IMAGE], &[PROVER]);
    seal(&mut p, 100).unwrap();
    let other = attested_sr(a, IMAGE, 17, [0x45; 32], [0xb2; 32]);
    assert_eq!(fill(&mut p, 1, &other, who, 200), Err(refuse::PROVER));
    assert!(fill(&mut p, 1, &r(a, IMAGE, 17), who, 200).is_ok());
}

/// Two seat identities on one TDX host (one PPID) are one machine: they do not make a quorum of
/// two, for an entry or a flag; two machines do. Listed seats count by address whatever they run.
#[test]
fn two_identities_of_one_machine_are_not_a_quorum_of_two() {
    let host = [0x77; 32];
    let who = Some(&[7u8; 32]);
    let (a, b, c) = ([0xa0; 32], [0xb0; 32], [0xc0; 32]);
    let mut d = att_accepting(2, &SEATS[..2], &[IMAGE], &[]);
    seal(&mut d, 100).unwrap();
    let r = |seat, ppid| on_machine(seat, ppid, IMAGE, 17, PROVER, [0xb2; 32]);
    assert!(fill(&mut d, 1, &r(a, host), who, 200).is_ok());
    assert_eq!(fill(&mut d, 1, &r(b, host), who, 200), Err(refuse::COUNTED), "another identity of the same host");
    assert_eq!(View(&d).entry(1).unwrap().state, WANTED, "still one machine of two");
    assert!(fill(&mut d, 1, &r(c, [0x78; 32]), who, 200).is_ok(), "another machine");
    assert_eq!(View(&d).entry(1).unwrap().state, PRESENT);
    // Two listed seats on one host: the lister vouches for them, two seats.
    let ap = Appraisal { image: IMAGE, platform: PLATFORM, tcb_eval: 17, ppid_hash: host, ..Appraisal::default() };
    let listed = |k: usize| Reading { appraisal: Some(ap), ..sr(k, [0xa1; 32]) };
    fill(&mut d, 0, &listed(0), Some(&rq_of(0)), 201).unwrap();
    fill(&mut d, 0, &listed(1), Some(&rq_of(1)), 201).unwrap();
    assert_eq!(View(&d).entry(0).unwrap().state, PRESENT);
    // A flag at quorum two: two identities of one host are one seat's evidence.
    let mut w = att_accepting(2, &SEATS[..1], &[IMAGE], &[]);
    seal(&mut w, 100).unwrap();
    let mut f = vec![0u8; layout::flag::len(2)];
    let e = |seat: [u8; 32], ppid: [u8; 32], date: u64| Evidence { seat, counts_as: ppid, requester: seat, ..ev(0, true, date) };
    assert!(!flag(&mut w, &mut f, &ATT, 0, YANKED, 1, &e(a, host, 10), 200).unwrap().confirmed);
    assert_eq!(flag(&mut w, &mut f, &ATT, 0, YANKED, 1, &e(b, host, 10), 201), Err(refuse::NOTHING_NEW), "the same machine again");
    assert!(flag(&mut w, &mut f, &ATT, 0, YANKED, 1, &e(c, [0x78; 32], 10), 202).unwrap().confirmed, "a second machine");
    let fv = FlagView::new(&f).unwrap();
    assert!(fv.counted(&host) && fv.counted(&[0x78; 32]) && !fv.counted(&b));
}

/// A reused reading (an artifact's, no requester) counts only while POSTING, and pays nobody; once
/// sealed only a reading from its request counts.
#[test]
fn a_reused_reading_counts_only_while_posting_and_is_never_paid() {
    let mut d = new_att(2);
    assert_eq!(fill(&mut d, 0, &sr(0, [0xa1; 32]), None, 6), Ok(Filled { agreed: true, pay: 0, state: POSTING }));
    assert_eq!(fill(&mut d, 0, &sr(0, [0xa1; 32]), None, 6), Err(refuse::COUNTED), "the first and the latest of one seat count once");
    assert_eq!(seal(&mut d, 100), Ok(5 * BOUNTY), "the reused reading is not deposited for");
    assert_eq!(fill(&mut d, 0, &sr(1, [0xa1; 32]), None, 101), Err(refuse::STATE));
    assert_eq!(fill(&mut d, 0, &sr(1, [0xa1; 32]), Some(&rq_of(1)), 101).map(|f| f.pay), Ok(BOUNTY));
    // A reused reading naming another checksum fails it while POSTING, with no requester kept.
    let mut p = new_att(1);
    assert_eq!(fill(&mut p, 1, &sr(0, [0xee; 32]), None, 6).map(|f| f.state), Ok(FAILED));
    assert_eq!(View(&p).a32(layout::FAIL_REQUESTER), [0; 32]);
}

/// The root package's name is kept, a valid crate name; the names of a run of entries are what an
/// OSV batch of them names.
#[test]
fn the_root_is_kept_and_a_run_of_entries_names_its_versions() {
    let d = new_att(1);
    assert_eq!(View(&d).root(), b"my-program");
    let names: Vec<_> = View(&d).names(1, 2).unwrap().collect();
    assert_eq!(names, [(&b"log"[..], &b"0.4.10"[..]), (&b"serde"[..], &b"1.0.215"[..])]);
    assert!(View(&d).names(2, 2).is_none() && View(&d).names(0, 0).is_none(), "past the entries, or none");
    let mut bad = create_data(1, &SEATS, 3, 10);
    let n = bad.len();
    bad[n - 11..].copy_from_slice(b"1my-program");
    assert_eq!(Terms::parse(&bad), Err(refuse::TERMS), "not a crate name");
}

/// A batch reading records every entry it covers, negatives with their date; an older one changes
/// nothing; a newer one records an advisory withdrawn.
#[test]
fn a_sweep_records_each_covered_entrys_answer_with_its_date() {
    let mut d = watched(1, 500);
    let listed = |i: usize| Ok(i == 1);
    assert_eq!(sweep(&mut d, 0, 3, 1_000, &listed), Ok(3));
    let v = View(&d);
    let got: Vec<_> = (0..3).map(|i| v.entry(i).map(|e| (e.advisory, e.advisory_date))).collect();
    assert_eq!(got, [Some((ADV_NONE, 1_000)), Some((ADV_LISTED, 1_000)), Some((ADV_NONE, 1_000))]);
    assert_eq!(sweep(&mut d, 0, 3, 900, &listed), Err(refuse::NOTHING_NEW), "older");
    assert_eq!(sweep(&mut d, 1, 1, 1_001, &|_| Ok(false)), Ok(1), "withdrawn");
    assert_eq!(View(&d).entry(1).map(|e| e.advisory), Some(ADV_NONE));
    assert_eq!(sweep(&mut d, 2, 2, 2_000, &listed), Err(refuse::INDEX), "past the entries");
    assert_eq!(View(&d).state(), OPEN, "a sweep never changes the attestation's state");
}
