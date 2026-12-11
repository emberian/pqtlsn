//! Reading a FACT answer (`pqtlsn_sol_wire::fact`), meant to be copied: every check a consumer of
//! a fact must make before it acts on it (docs/DESIGN.md §6, "Binding a fact to the requester"). A consumer program calls
//! [`check_fact`] on the request account it was handed, from its own `Use` instruction, with what
//! it pinned ([`FactWant`]).
//!
//! What the answer says: the server named by `server_id` answered the template, and the member of
//! the JSON object both queries read satisfies the predicate; that object's subject member equals
//! result row 1, and the response carried `RESULT_DATE`. What binds it to the party being served
//! is the subject: a value only that party could have put at the service (its own address in a
//! profile field it controls, S1), or an account id the consumer itself issued or linked (S2, S3).
//! A subject that is only the service's own account id binds nothing, and a fact without the
//! subject flag is about whoever held the credential in the template: [`check_fact`] refuses both
//! (the second by requiring the flag).

use pqtlsn_sol_extract::Query;
use pqtlsn_sol_wire::account::{self, request as rq};
use pqtlsn_sol_wire::fact::{FactPolicy, KIND_FACT};

/// What the consumer pinned, and whom it is serving now.
#[derive(Clone, Copy, Debug)]
pub struct FactWant<'a> {
    /// The predicate and constant it requires; the subject flag must be set.
    pub policy: FactPolicy,
    /// `pqtlsn_sol_wire::digest::server_id` of the pinned name **and key**.
    pub server_id: [u8; 32],
    /// The template digest it requires: the template fixes the path, so which object is read.
    pub template: [u8; 32],
    /// The two queries it requires (value, subject), in the request's encoding.
    pub queries: [&'a [u8]; 2],
    /// The seat it trusts.
    pub seat: [u8; 32],
    /// The party it is serving: it signed the consumer's transaction, or the consumer pins it.
    pub requester: [u8; 32],
    /// The subject that binds the fact to that party: S1, the requester's own encoding at the
    /// service; or S2/S3, an id the consumer issued or linked.
    pub subject: &'a [u8],
    /// Now (unix seconds) and the oldest `Date` it accepts.
    pub now_unix: u64,
    pub max_age_s: u64,
}

/// Why a fact was not taken, one variant per check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 1. Not the sol-pqtlsn program's account, not a request, not FULFILLED.
    NotAnAnswer,
    /// 1. Not a fact (`DISCLOSURE`, `RESULT_KIND`), or not a joint request under the asymmetric
    ///    engine.
    NotAFact,
    /// 2. Another predicate or constant, or no subject flag.
    Policy,
    /// 3. Another server (name or key) or template.
    Server,
    /// 4. Not the queries it asked, or they do not read one JSON object.
    Queries,
    /// 5. Result row 1 is not the subject it requires.
    Subject,
    /// 6. Another requester, or another seat.
    Party,
    /// 7. No `Date`, or older than `max_age_s` (or from the future).
    Stale,
}

/// The fact, once every check passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactAnswer {
    /// The predicate's output.
    pub holds: bool,
    pub date_unix: u64,
    pub slot: u64,
}

/// Every check of docs/DESIGN.md §6 ("Binding a fact to the requester") on a request account's bytes `data`, owned by `owner`, where
/// `sol_program` is the sol-pqtlsn program the consumer pinned.
pub fn check_fact(data: &[u8], owner: &[u8; 32], sol_program: &[u8; 32], want: &FactWant<'_>) -> Result<FactAnswer, Refusal> {
    // 1. Owner, magic, FULFILLED (`answer` checks the magic and the state), a fact.
    if owner != sol_program {
        return Err(Refusal::NotAnAnswer);
    }
    let ans = account::answer(data).ok_or(Refusal::NotAnAnswer)?;
    if ans.disclosure != rq::DISCLOSE_FACT || ans.kind != KIND_FACT || ans.shape != rq::SHAPE_JOINT || ans.value.len() != 1 {
        return Err(Refusal::NotAFact);
    }
    // 2. The policy it requires, with the subject flag.
    if !want.policy.subject || FactPolicy::from_bytes(&ans.fact_policy) != Some(want.policy) {
        return Err(Refusal::Policy);
    }
    // 3. The server, by name and key, and the template.
    if ans.server_id != want.server_id || ans.template != want.template {
        return Err(Refusal::Server);
    }
    // 4. Its own two queries, and they read one JSON object: the same path but for the last key.
    // (The extractor refuses a key seen twice on a path, so one object holds one subject.)
    if ans.n_queries != 2 {
        return Err(Refusal::Queries);
    }
    let q = |k: usize| ans.query.get(k * rq::QUERY_STRIDE..k * rq::QUERY_STRIDE + rq::QUERY_SIZE);
    let (q0, q1) = (q(0).ok_or(Refusal::Queries)?, q(1).ok_or(Refusal::Queries)?);
    if q0 != want.queries[0] || q1 != want.queries[1] {
        return Err(Refusal::Queries);
    }
    let (d0, d1) = (Query::decode(q0).map_err(|_| Refusal::Queries)?, Query::decode(q1).map_err(|_| Refusal::Queries)?);
    if !d0.same_object(&d1) {
        return Err(Refusal::Queries);
    }
    // 5. Result row 1 is the subject that binds the fact to the party served.
    let row = account::result(data, 1).ok_or(Refusal::Subject)?;
    if row.code != 0 || row.value != want.subject {
        return Err(Refusal::Subject);
    }
    // 6. The party it serves, and the seat it trusts.
    if ans.requester != want.requester {
        return Err(Refusal::Party);
    }
    if ans.seat != want.seat {
        return Err(Refusal::Party);
    }
    // 7. Recent by its own measure; a fact with no `Date` is refused.
    if ans.date_unix == 0 || ans.date_unix > want.now_unix || want.now_unix - ans.date_unix > want.max_age_s {
        return Err(Refusal::Stale);
    }
    Ok(FactAnswer { holds: ans.value[0] == 1, date_unix: ans.date_unix, slot: ans.slot })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_extract::{Seg, TYPE_NUMBER, TYPE_STRING};
    use pqtlsn_sol_wire::fact::AT_LEAST;

    const PROGRAM: [u8; 32] = [9; 32];
    const NOW: u64 = 1_765_188_000;

    fn query(path: &[Seg<'_>], t: u8) -> [u8; rq::QUERY_SIZE] {
        Query::json(b"application/json", path, t, 1 << 16, true).unwrap().encode()
    }

    struct Fixture {
        data: Vec<u8>,
        q0: [u8; rq::QUERY_SIZE],
        q1: [u8; rq::QUERY_SIZE],
        policy: FactPolicy,
    }

    /// A concluded fact as the program leaves it (`process/fact.rs`): balance >= 1000 about the
    /// object at `/account`, subject `/account/owner` = "req-addr".
    fn fixture() -> Fixture {
        let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap().with_subject();
        let q0 = query(&[Seg::Key(b"account"), Seg::Key(b"balance")], TYPE_NUMBER);
        let q1 = query(&[Seg::Key(b"account"), Seg::Key(b"owner")], TYPE_STRING);
        let rows = rq::HEAD_LEN + 2 * rq::QUERY_STRIDE;
        let mut d = vec![0u8; rows + rq::RESULT_ROW_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::DISCLOSURE] = rq::DISCLOSE_FACT;
        d[rq::REQUEST_SHAPE] = rq::SHAPE_JOINT;
        d[rq::FACT_POLICY..rq::FACT_POLICY + rq::FACT_POLICY_LEN].copy_from_slice(&policy.to_bytes());
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&[1; 32]);
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&[2; 32]);
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&[3; 32]);
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&[4; 32]);
        d[rq::N_QUERIES] = 2;
        d[rq::QUERY..rq::QUERY + rq::QUERY_SIZE].copy_from_slice(&q0);
        d[rq::QUERY + rq::QUERY_STRIDE..rq::QUERY + rq::QUERY_STRIDE + rq::QUERY_SIZE].copy_from_slice(&q1);
        d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(rows as u32).to_le_bytes());
        d[rq::RESULT_KIND] = KIND_FACT;
        d[rq::RESULT_LEN] = 1;
        d[rq::RESULT_VALUE] = 1;
        d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(NOW - 60).to_le_bytes());
        d[rows + 4] = TYPE_STRING;
        d[rows + 5] = 8;
        d[rows + 8..rows + 16].copy_from_slice(b"req-addr");
        Fixture { data: d, q0, q1, policy }
    }

    fn want<'a>(f: &'a Fixture) -> FactWant<'a> {
        FactWant {
            policy: f.policy,
            server_id: [1; 32],
            template: [2; 32],
            queries: [&f.q0, &f.q1],
            seat: [3; 32],
            requester: [4; 32],
            subject: b"req-addr",
            now_unix: NOW,
            max_age_s: 3600,
        }
    }

    #[test]
    fn a_fact_bound_to_the_requester_passes_every_check() {
        let f = fixture();
        assert_eq!(check_fact(&f.data, &PROGRAM, &PROGRAM, &want(&f)), Ok(FactAnswer { holds: true, date_unix: NOW - 60, slot: 0 }));
    }

    /// Each check refuses on its own: one field changed at a time.
    #[test]
    fn each_check_refuses_a_fact_that_fails_it() {
        use Refusal::*;
        let f = fixture();
        let w = want(&f);
        let check = |d: &[u8], w: &FactWant<'_>| check_fact(d, &PROGRAM, &PROGRAM, w);
        let edited = |at: usize, b: &[u8]| {
            let mut d = f.data.clone();
            d[at..at + b.len()].copy_from_slice(b);
            d
        };
        assert_eq!(check_fact(&f.data, &[8; 32], &PROGRAM, &w), Err(NotAnAnswer), "another owner");
        assert_eq!(check(&edited(rq::STATE, &[rq::RELEASED]), &w), Err(NotAnAnswer));
        assert_eq!(check(&edited(rq::DISCLOSURE, &[rq::DISCLOSE_FULL]), &w), Err(NotAFact));
        assert_eq!(check(&edited(rq::RESULT_KIND, &[TYPE_NUMBER]), &w), Err(NotAFact));
        // A fact without the subject flag is about the credential holder: refused either way.
        let plain = FactPolicy { subject: false, ..f.policy };
        assert_eq!(check(&edited(rq::FACT_POLICY, &plain.to_bytes()), &w), Err(Policy));
        assert_eq!(check(&f.data, &FactWant { policy: plain, ..w }), Err(Policy));
        let other = FactPolicy::new(AT_LEAST, b"2000").unwrap().with_subject();
        assert_eq!(check(&f.data, &FactWant { policy: other, ..w }), Err(Policy));
        assert_eq!(check(&f.data, &FactWant { server_id: [7; 32], ..w }), Err(Server));
        assert_eq!(check(&f.data, &FactWant { template: [7; 32], ..w }), Err(Server));
        // The subject read from another object, or the value's own key, even when pinned so.
        let other_q = query(&[Seg::Key(b"other"), Seg::Key(b"owner")], TYPE_STRING);
        let same_key = query(&[Seg::Key(b"account"), Seg::Key(b"balance")], TYPE_STRING);
        for q1 in [other_q, same_key] {
            let d = edited(rq::QUERY + rq::QUERY_STRIDE, &q1);
            assert_eq!(check(&d, &FactWant { queries: [&f.q0, &q1], ..w }), Err(Queries));
            assert_eq!(check(&d, &w), Err(Queries), "not the query it asked");
        }
        assert_eq!(check(&f.data, &FactWant { subject: b"someone", ..w }), Err(Subject));
        assert_eq!(check(&f.data, &FactWant { requester: [7; 32], ..w }), Err(Party));
        assert_eq!(check(&f.data, &FactWant { seat: [7; 32], ..w }), Err(Party));
        assert_eq!(check(&f.data, &FactWant { now_unix: NOW + 3600, ..w }), Err(Stale));
        assert_eq!(check(&edited(rq::RESULT_DATE, &0u64.to_le_bytes()), &w), Err(Stale), "no Date");
    }
}
