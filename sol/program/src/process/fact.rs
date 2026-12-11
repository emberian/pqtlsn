//! A request whose disclosure policy is FACT (`pqtlsn_sol_wire::fact`): no share is released and
//! nothing is decrypted. The submitter posts the fact it claims ([`post_fact`]); the seat, having
//! checked the fact proof, posts its Jorts signature over that fact, the request and the
//! commitment it read ([`fact_release`]), which concludes the request [`rq::FULFILLED`] with
//! [`fact::KIND_FACT`] and the output as its one-byte value.
//!
//! The rule every mechanism obeys (selective-disclosure study §B.2): what the seats attest is fixed
//! on-chain by the submitter first, and a release counts only if it signs that same value. A
//! release is checked against the digest the submitter posted, never against one the seat names,
//! so the seat cannot conclude a fact the submitter did not post (and before a post nothing can
//! conclude), and a release made for one response commitment, statement, request or output is
//! worth nothing for another.
//!
//! Under a policy with the subject flag the post also carries the subject the seat read as query 1
//! and the response's `Date`; both are in the posted digest, so the seat's release counts only if
//! they are what it read. The program stores the subject as result row 1 and the date as
//! `RESULT_DATE` at the post; they become part of the answer only when the release concludes.
//!
//! A child of `process`: it uses that module's account helpers.

use super::*;
use pqtlsn_sol_wire::fact::{self, FactBody, FactPolicy, FactRelease, POLICY_BYTES};

/// The submitter posts the fact it claims, once, after its commitment and before the release
/// window ends. Data: [`FactBody::post_bytes`] (the output, 0 or 1 and 1 for an assertion; the
/// subject exactly when the policy has the subject flag; the response's `Date`).
pub(super) fn post_fact(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    let (slot, _) = chain::clock()?;
    let mut r = req.try_borrow_mut()?;
    if r[rq::DISCLOSURE] != rq::DISCLOSE_FACT || r[rq::STATE] != rq::COMMITTED || r[rq::FACT_POSTED] != 0 {
        return Err(e(err::WRONG_STATE));
    }
    if r[rq::SUBMITTER..rq::SUBMITTER + 32] != *submitter.address().as_array() {
        return Err(SIGNER);
    }
    before_release_end(&r, slot)?;
    let policy = FactPolicy::from_bytes(&r[rq::FACT_POLICY..rq::FACT_POLICY + POLICY_BYTES]).ok_or(STATE)?;
    let body = FactBody::from_post_bytes(policy, d).ok_or(BAD)?;
    if body.policy.subject {
        // Result row 1 (the request has two queries: `create_request`), as `put_result` lays it.
        let at = usize::try_from(rd_u32(&r, rq::RESULTS)?).map_err(|_| STATE)?;
        let v = body.subject.value();
        let row = r.get_mut(at..at + rq::RESULT_ROW_LEN).ok_or(STATE)?;
        row[..4].copy_from_slice(&0u32.to_le_bytes());
        row[4] = body.subject.kind;
        row[5] = v.len() as u8;
        row[8..8 + v.len()].copy_from_slice(v);
    }
    wr(&mut r, rq::RESULT_DATE, &body.date_unix.to_le_bytes())?;
    wr(&mut r, rq::FACT_DIGEST, &body.digest(&SolKeccak))?;
    r[rq::FACT_POSTED] = 1 + body.output;
    Ok(())
}

/// The seat releases the posted fact. Data: its Jorts signature over [`FactRelease::digest`] with
/// the request's statement digest, response commitment, record count and posted fact digest as
/// stored now. Taken once, until the release window ends; it concludes the request. Refused for
/// an attested seat whose registration has lapsed, as a `Release` is ([`attestation_counts`]).
pub(super) fn fact_release(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req, seat] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    check(seat, id, st::LEN, &st::MAGIC)?;
    if d.len() != jorts::SIG_LEN {
        return Err(BAD);
    }
    let (slot, unix) = chain::clock()?;
    let msg = {
        let r = req.try_borrow()?;
        if r[rq::DISCLOSURE] != rq::DISCLOSE_FACT || r[rq::STATE] != rq::COMMITTED {
            return Err(e(err::WRONG_STATE));
        }
        // Nothing to sign before the submitter posted its fact.
        if r[rq::FACT_POSTED] == 0 {
            return Err(e(err::WRONG_STATE));
        }
        if r[rq::SEAT..rq::SEAT + 32] != *seat.address().as_array() {
            return Err(STATE);
        }
        before_release_end(&r, slot)?;
        FactRelease {
            program_id: *id.as_array(),
            request: *req.address().as_array(),
            statement_digest: arr(&r, rq::STATEMENT_DIGEST)?,
            resp_commit: arr(&r, rq::RESP_COMMIT)?,
            n_records: rd_u32(&r, rq::N_RECORDS)?,
            fact: arr(&r, rq::FACT_DIGEST)?,
        }
        .digest(&SolKeccak)
    };
    {
        let mut s = seat.try_borrow_mut()?;
        seat_live(&s, slot)?;
        attestation_counts(&s, unix)?;
        sign_once(&mut s, &msg, d, true)?;
    }
    let mut r = req.try_borrow_mut()?;
    let output = r[rq::FACT_POSTED] - 1;
    r[rq::STATE] = rq::FULFILLED;
    wr(&mut r, rq::RESULT_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::RESULT_CODE, &0u32.to_le_bytes())?;
    r[rq::RESULT_KIND] = fact::KIND_FACT;
    r[rq::RESULT_LEN] = 1;
    // `RESULT_DATE` and, with a subject, result row 1 were written by the post.
    wr(&mut r, rq::RESULT_VALUE, &[output])
}
