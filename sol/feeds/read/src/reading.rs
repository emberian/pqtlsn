//! The reading rule (`docs/FEEDS.md` §0.1): when a sol-pqtlsn request is a reading of a topic.
//! `Record`, `Attest` and `PostSigned` apply it; so may any program that takes readings.
//!
//! The rule says what a reading is and whose: its seat (the request's), its prover (the request's
//! submitter) and, for an attested seat, the appraisal its answer was committed under (the
//! request's copy). It does not say whom to
//! believe: that is each account's own lists (a sponsorship's, a tally's, a reader's pins), all by
//! `pqtlsn_sol_wire::accept`. A seat closed since does not undo its readings: a closed seat's
//! releases were signed while it was live, and the request keeps the appraisal `Commit` copied.

use pqtlsn_sol_wire::accept::Appraisal;
use pqtlsn_sol_wire::account::{self, request as rq};
use pqtlsn_wire::{ct_eq, digest, Keccak};

/// A topic's question: the server's name, the template's digest, which query of the request and
/// the bytes it must be, and the oldest a reading may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms<'a> {
    pub name: &'a [u8],
    pub template_digest: [u8; 32],
    pub query_index: u8,
    /// [`crate::QUERY_SIZE`] bytes.
    pub query: &'a [u8],
    pub max_skew_s: u32,
}

/// An account as the reader was handed it.
#[derive(Clone, Copy, Debug)]
pub struct View<'a> {
    pub address: &'a [u8; 32],
    pub owner: &'a [u8; 32],
    pub data: &'a [u8],
}

/// What a reading says, and whose word it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading<'a> {
    /// The seat that served it (the request's `SEAT`).
    pub seat: [u8; 32],
    /// Its prover: the request's `SUBMITTER`.
    pub submitter: [u8; 32],
    /// The appraisal the answer was committed under, if the seat was attested
    /// ([`Appraisal::of_answer`]).
    pub appraisal: Option<Appraisal>,
    pub kind: u8,
    pub value: &'a [u8],
    /// The server's `Date`, unix seconds (never 0).
    pub date: u64,
    /// The key the session saw: the request's `SPKI_SHA256`. The rule accepts any key; whoever
    /// relies on the reading applies its key pins.
    pub spki: [u8; 32],
    pub commit_slot: u64,
    pub requester: [u8; 32],
}

/// Whether `request` (an account of `base_program`) is a reading of `terms` at chain time `now`,
/// the seat's appraisal the request's copy, read under `root`; on refusal, the
/// number of the check of
/// §0.1 that failed (1 to 10; 6 and 7 are retired: the seat is the request's, live or not).
pub fn reading<'a, H: Keccak>(
    h: &H,
    base_program: &[u8; 32],
    root: &[u8; 32],
    terms: &Terms<'_>,
    request: View<'a>,
    now: i64,
) -> Result<Reading<'a>, u8> {
    let r = request.data;
    // R1: the base program's request.
    if !rq::is_request(r) || request.owner != base_program {
        return Err(1);
    }
    // R2: every query matched.
    if r[rq::STATE] != rq::FULFILLED {
        return Err(2);
    }
    // R3: the server's name, with whatever key the session saw.
    let spki: [u8; 32] = crate::arr(r, rq::SPKI_SHA256).ok_or(1)?;
    let server_id = digest::server_id(h, terms.name, &spki).ok_or(3)?;
    if !ct_eq(&server_id, &r[rq::SERVER_ID..rq::SERVER_ID + 32]) {
        return Err(3);
    }
    // R4: the template.
    if r[rq::TEMPLATE..rq::TEMPLATE + 32] != terms.template_digest {
        return Err(4);
    }
    // R5: the query, byte for byte, at its index.
    let qi = usize::from(terms.query_index);
    let at = rq::QUERY + qi * rq::QUERY_STRIDE;
    if usize::from(r[rq::N_QUERIES]) <= qi || terms.query.len() != rq::QUERY_SIZE || r.get(at..at + rq::QUERY_SIZE) != Some(terms.query) {
        return Err(5);
    }
    // R8: a joint request.
    if r[rq::REQUEST_SHAPE] != rq::SHAPE_JOINT {
        return Err(8);
    }
    // R9: the value and its date.
    let res = account::result(r, qi).ok_or(9)?;
    let date = crate::u64_at(r, rq::RESULT_DATE).ok_or(9)?;
    if date == 0 {
        return Err(9);
    }
    // R10: not older than the topic allows, not ahead of the clock by more than FUTURE_S.
    let age = i128::from(now) - i128::from(date);
    if age > i128::from(terms.max_skew_s) || -age > i128::from(crate::FUTURE_S) {
        return Err(10);
    }
    Ok(Reading {
        seat: crate::arr(r, rq::SEAT).ok_or(1)?,
        submitter: crate::arr(r, rq::SUBMITTER).ok_or(1)?,
        appraisal: Appraisal::of_answer(r, root),
        kind: res.kind,
        value: res.value,
        date,
        spki,
        commit_slot: crate::u64_at(r, rq::COMMIT_SLOT).ok_or(9)?,
        requester: crate::arr(r, rq::REQUESTER).ok_or(9)?,
    })
}

/// Whether `request` asks `terms`' question: the checks of [`reading`] a request passes before it
/// concludes (R1, R3, R4, R5, R8: the base program's joint request of the topic's server, template
/// and query), in [`reading`]'s order; on refusal, the number of the check that failed. What a
/// keeper counts another's request in flight by (it is not a reading yet: R2, R9 and R10 wait for
/// its conclusion). `reading` keeps its own copy of these checks, so the programs that run it are
/// not changed by this one; a test holds the two to the same answers.
pub fn asks<H: Keccak>(h: &H, base_program: &[u8; 32], terms: &Terms<'_>, request: View<'_>) -> Result<(), u8> {
    let r = request.data;
    if !rq::is_request(r) || request.owner != base_program {
        return Err(1);
    }
    let spki: [u8; 32] = crate::arr(r, rq::SPKI_SHA256).ok_or(1)?;
    let server_id = digest::server_id(h, terms.name, &spki).ok_or(3)?;
    if !ct_eq(&server_id, &r[rq::SERVER_ID..rq::SERVER_ID + 32]) {
        return Err(3);
    }
    if r[rq::TEMPLATE..rq::TEMPLATE + 32] != terms.template_digest {
        return Err(4);
    }
    let qi = usize::from(terms.query_index);
    let at = rq::QUERY + qi * rq::QUERY_STRIDE;
    if usize::from(r[rq::N_QUERIES]) <= qi || terms.query.len() != rq::QUERY_SIZE || r.get(at..at + rq::QUERY_SIZE) != Some(terms.query) {
        return Err(5);
    }
    if r[rq::REQUEST_SHAPE] != rq::SHAPE_JOINT {
        return Err(8);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_support::H;
    use pqtlsn_sol_wire::account::request as rq;

    pub const BASE: [u8; 32] = [0x9d; 32];
    pub const SEAT: [u8; 32] = [0x51; 32];
    pub const PROVER: [u8; 32] = [0x0e; 32];
    pub const SPKI: [u8; 32] = [0x5a; 32];
    pub const NOW: i64 = 1_796_800_000;

    pub fn query() -> [u8; rq::QUERY_SIZE] {
        let mut q = [0u8; rq::QUERY_SIZE];
        q[0] = 7;
        q[34] = 1;
        q
    }

    pub fn terms(q: &[u8]) -> Terms<'_> {
        Terms { name: b"api.example.com", template_digest: [0x77; 32], query_index: 0, query: q, max_skew_s: 600 }
    }

    /// A FULFILLED one-query joint request of [`SEAT`] for [`terms`] dated `date`.
    pub fn request(date: u64, value: &[u8]) -> [u8; rq::HEAD_LEN + rq::QUERY_SIZE] {
        let mut r = [0u8; rq::HEAD_LEN + rq::QUERY_SIZE];
        r[..8].copy_from_slice(&rq::MAGIC);
        r[rq::STATE] = rq::FULFILLED;
        r[rq::N_QUERIES] = 1;
        r[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].copy_from_slice(&SPKI);
        r[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&digest::server_id(&H, b"api.example.com", &SPKI).unwrap());
        r[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&[0x77; 32]);
        r[rq::QUERY..rq::QUERY + rq::QUERY_SIZE].copy_from_slice(&query());
        r[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
        r[rq::RESULT_KIND] = 2;
        r[rq::RESULT_LEN] = value.len() as u8;
        r[rq::RESULT_VALUE..rq::RESULT_VALUE + value.len()].copy_from_slice(value);
        r[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        r[rq::COMMIT_SLOT..rq::COMMIT_SLOT + 8].copy_from_slice(&99u64.to_le_bytes());
        r[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&[0x33; 32]);
        r[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&PROVER);
        r
    }

    fn run(r: &[u8], now: i64) -> Result<Reading<'static>, u8> {
        let q = query();
        let r: &'static [u8] = Box::leak(r.to_vec().into_boxed_slice());
        reading(&H, &BASE, &[0; 32], &terms(&q), View { address: &[1; 32], owner: &BASE, data: r }, now)
    }

    extern crate std;
    use std::boxed::Box;

    #[test]
    fn a_fulfilled_joint_request_is_a_reading_and_each_check_refuses_alone() {
        let date = (NOW - 30) as u64;
        let ok = run(&request(date, b"0.0421"), NOW).unwrap();
        assert_eq!(
            (ok.value, ok.date, ok.kind, ok.seat, ok.submitter, ok.appraisal, ok.spki, ok.commit_slot, ok.requester),
            (&b"0.0421"[..], date, 2, SEAT, PROVER, None, SPKI, 99, [0x33; 32])
        );

        let mutate = |f: &dyn Fn(&mut [u8])| {
            let mut r = request(date, b"1");
            f(&mut r);
            r
        };
        let cases: [(u8, std::vec::Vec<u8>); 7] = [
            (1, mutate(&|r| r[7] = b'Z').to_vec()),
            (2, mutate(&|r| r[rq::STATE] = rq::UNANSWERED).to_vec()),
            (3, mutate(&|r| r[rq::SERVER_ID] ^= 1).to_vec()),
            (4, mutate(&|r| r[rq::TEMPLATE] ^= 1).to_vec()),
            (5, mutate(&|r| r[rq::QUERY + 3] ^= 1).to_vec()),
            (8, mutate(&|r| r[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL).to_vec()),
            (9, mutate(&|r| r[rq::RESULT_DATE..rq::RESULT_DATE + 8].fill(0)).to_vec()),
        ];
        for (want, r) in cases {
            assert_eq!(run(&r, NOW).unwrap_err(), want);
            // `asks` refuses exactly the static checks, with the same number; the rest it passes.
            let q = query();
            let asked = asks(&H, &BASE, &terms(&q), View { address: &[1; 32], owner: &BASE, data: &r });
            assert_eq!(asked, if [1, 3, 4, 5, 8].contains(&want) { Err(want) } else { Ok(()) }, "check {want}");
        }
        // R5: a query index the request does not have.
        let r = mutate(&|r| r[rq::N_QUERIES] = 0);
        assert_eq!(run(&r, NOW).unwrap_err(), 5);
        let q = query();
        assert_eq!(asks(&H, &BASE, &terms(&q), View { address: &[1; 32], owner: &BASE, data: &r }), Err(5));
        // A request still open asks the question; another owner's does not.
        let open = mutate(&|r| r[rq::STATE] = rq::OPEN);
        assert_eq!(asks(&H, &BASE, &terms(&q), View { address: &[1; 32], owner: &BASE, data: &open }), Ok(()));
        assert_eq!(asks(&H, &BASE, &terms(&q), View { address: &[1; 32], owner: &[2; 32], data: &open }), Err(1));
        // R10: too old, too far ahead; the edges pass.
        assert_eq!(run(&request((NOW - 601) as u64, b"1"), NOW).unwrap_err(), 10);
        assert!(run(&request((NOW - 600) as u64, b"1"), NOW).is_ok());
        assert_eq!(run(&request((NOW + 61) as u64, b"1"), NOW).unwrap_err(), 10);
        assert!(run(&request((NOW + 60) as u64, b"1"), NOW).is_ok());
        // R1: another owner.
        let q = query();
        let r = request(date, b"1");
        assert_eq!(reading(&H, &BASE, &[0; 32], &terms(&q), View { address: &[1; 32], owner: &[2; 32], data: &r }, NOW).unwrap_err(), 1);
    }
}
