use super::*;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_registry_sentry::Reading;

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
    let mut d = vec![0x77; 32];
    d.push(quorum);
    d.push(seats.len() as u8);
    seats.iter().for_each(|s| d.extend(s));
    d.extend(BOUNTY.to_le_bytes());
    d.extend(1_000u64.to_le_bytes());
    d.extend(n.to_le_bytes());
    d.extend(heap.to_le_bytes());
    d.extend(2u16.to_le_bytes());
    d.extend([0x99; 32]);
    d
}

fn new_att(quorum: u8) -> Vec<u8> {
    let es = entries();
    let heap: usize = es.iter().map(|e| e.0.len() + e.1.len()).sum();
    let cd = create_data(quorum, &SEATS, es.len() as u16, heap as u32);
    let t = Terms::parse(&cd).unwrap();
    let mut d = vec![0u8; len(es.len(), heap)];
    t.write(&mut d, &[0x10; 32], &SENTRY, &[0x20; 32], &[0; 32], false, 0, 254, 5).unwrap();
    post(&Keccak256, &mut d, &post_data(&es)).unwrap();
    d
}

fn sr(krate: &[u8], version: &[u8], seat: usize, checksum: [u8; 32]) -> SeatReading {
    SeatReading {
        sentry: SENTRY,
        artifact: [0; 32],
        key: artifact_key(&Keccak256, krate, version),
        bump: 255,
        slot: 9,
        requester: [0x40 + seat as u8; 32],
        reading: Reading { seat: SEATS[seat], checksum, ..Reading::default() },
    }
}

#[test]
fn terms_refuse_what_cannot_be_met() {
    assert!(Terms::parse(&create_data(1, &SEATS, 3, 10)).is_ok());
    assert_eq!(Terms::parse(&create_data(0, &SEATS, 3, 10)), Err(refuse::TERMS), "quorum 0");
    assert_eq!(Terms::parse(&create_data(4, &SEATS, 3, 10)), Err(refuse::TERMS), "quorum above the seats");
    assert_eq!(Terms::parse(&create_data(1, &[[1; 32], [1; 32]], 3, 10)), Err(refuse::TERMS), "a seat twice");
    assert_eq!(Terms::parse(&create_data(1, &[], 3, 10)), Err(refuse::TERMS));
    assert_eq!(Terms::parse(&create_data(1, &SEATS, 0, 0)), Err(refuse::TERMS));
    let mut long = create_data(1, &SEATS, 3, 10);
    long.push(0);
    assert_eq!(Terms::parse(&long), Err(refuse::TERMS));
}

#[test]
fn entries_post_in_order_and_the_digest_is_the_lockfiles() {
    let d = new_att(1);
    let v = View::new(&d).unwrap();
    assert_eq!((v.posted(), v.n_entries(), v.state()), (3, 3, POSTING));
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
        let mut d = vec![0u8; len(3, heap)];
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
    let mut w = vec![0u8; len(3, heap)];
    let cd = create_data(1, &SEATS, 3, heap as u32);
    let t = Terms::parse(&cd).unwrap();
    w[9] = 1;
    assert_eq!(t.write(&mut w, &[0; 32], &SENTRY, &[0; 32], &[0; 32], false, 0, 0, 0), Err(refuse::ACCOUNT), "an account in use");
}

#[test]
fn readings_found_while_posting_are_free_and_seal_deposits_the_rest_exactly() {
    let mut d = new_att(2);
    let f = fill(&Keccak256, &mut d, 0, &sr(b"anyhow", b"1.0.93", 0, [0xa1; 32]), &[7; 32], 6).unwrap();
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
    for (i, (c, v, sum)) in entries().into_iter().enumerate() {
        for seat in [0, 2] {
            let f = fill(&Keccak256, &mut d, i, &sr(c, v, seat, sum), &[7; 32], 200).unwrap();
            assert!(f.agreed);
            paid += f.pay;
        }
        assert_eq!(View(&d).entry(i).unwrap().state, PRESENT);
    }
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.present(), v.u64(layout::OWED), v.u64(layout::PAID), paid), (COMPLETE, 3, 0, 6 * BOUNTY, 6 * BOUNTY));
    assert_eq!(v.u64(layout::DONE_SLOT), 200);
    assert_eq!(fill(&Keccak256, &mut d, 0, &sr(b"anyhow", b"1.0.93", 1, [0xa1; 32]), &[7; 32], 201), Err(refuse::STATE));
}

#[test]
fn fill_refuses_another_sentry_subject_seat_and_a_seat_twice() {
    let mut d = new_att(2);
    seal(&mut d, 100).unwrap();
    let good = sr(b"log", b"0.4.10", 1, [0xb2; 32]);
    let mut other = good;
    other.sentry = [0x52; 32];
    assert_eq!(fill(&Keccak256, &mut d, 1, &other, &[7; 32], 1), Err(refuse::SENTRY));
    assert_eq!(fill(&Keccak256, &mut d, 0, &good, &[7; 32], 1), Err(refuse::SUBJECT), "log's reading for anyhow");
    let mut stranger = good;
    stranger.reading.seat = [9; 32];
    assert_eq!(fill(&Keccak256, &mut d, 1, &stranger, &[7; 32], 1), Err(refuse::SEAT));
    assert_eq!(fill(&Keccak256, &mut d, 3, &good, &[7; 32], 1), Err(refuse::INDEX));
    assert_eq!(fill(&Keccak256, &mut d, 1, &good, &[7; 32], 1).map(|f| f.pay), Ok(BOUNTY));
    assert_eq!(fill(&Keccak256, &mut d, 1, &good, &[7; 32], 1), Err(refuse::COUNTED));
    fill(&Keccak256, &mut d, 1, &sr(b"log", b"0.4.10", 0, [0xb2; 32]), &[7; 32], 1).unwrap();
    assert_eq!(fill(&Keccak256, &mut d, 1, &sr(b"log", b"0.4.10", 2, [0xb2; 32]), &[7; 32], 1), Err(refuse::NOT_WANTED));
}

#[test]
fn a_disagreeing_seat_fails_it_with_the_evidence_and_the_rest_returns() {
    let mut d = new_att(1);
    seal(&mut d, 100).unwrap();
    fill(&Keccak256, &mut d, 0, &sr(b"anyhow", b"1.0.93", 0, [0xa1; 32]), &[7; 32], 150).unwrap();
    let liar = sr(b"serde", b"1.0.215", 1, [0xee; 32]);
    let f = fill(&Keccak256, &mut d, 2, &liar, &[8; 32], 160).unwrap();
    assert_eq!(f, Filled { agreed: false, pay: BOUNTY, state: FAILED }, "a reading the payer asked for is paid whatever it says");
    let v = View::new(&d).unwrap();
    assert_eq!(u32::from_le_bytes(d[layout::FAIL_ENTRY..layout::FAIL_ENTRY + 4].try_into().unwrap()), 2);
    assert_eq!(v.a32(layout::FAIL_ADDRESS), [8; 32]);
    assert_eq!(SeatReading::from_bytes(&d[layout::FAIL_READING..layout::HEAD_LEN]), Some(liar));
    assert_eq!(v.entry(2).unwrap().checksum, [0xc3; 32], "the lockfile's side stays");
    assert_eq!(v.u64(layout::OWED), BOUNTY);
    // More seats cannot clear it.
    assert_eq!(fill(&Keccak256, &mut d, 2, &sr(b"serde", b"1.0.215", 2, [0xc3; 32]), &[7; 32], 161), Err(refuse::STATE));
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
    for (i, (c, v, sum)) in entries().into_iter().enumerate() {
        fill(&Keccak256, &mut d, i, &sr(c, v, i, sum), &[7; 32], 50).unwrap();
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
    let mut d = vec![0u8; len(3, heap)];
    t.write(&mut d, &[0x10; 32], &SENTRY, &[0x20; 32], &[0; 32], false, 0, 254, 5).unwrap();
    post(&Keccak256, &mut d, &post_data(&es[..2])).unwrap();
    assert_eq!(seal(&mut d, 9), Err(refuse::INCOMPLETE));
}
