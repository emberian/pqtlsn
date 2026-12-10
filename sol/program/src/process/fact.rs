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
//! A child of `process`: it uses that module's account helpers.

use super::*;
use pqtlsn_sol_wire::fact::{self, FactBody, FactPolicy, FactRelease, POLICY_BYTES};

/// The submitter posts the fact it claims, once, after its commitment and before the release
/// window ends. Data: the output byte (0 or 1; 1 for an assertion).
pub(super) fn post_fact(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    let &[output] = d else { return Err(BAD) };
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
    let body = FactBody::new(policy, output).ok_or(BAD)?;
    wr(&mut r, rq::FACT_DIGEST, &body.digest(&SolKeccak))?;
    r[rq::FACT_POSTED] = 1 + output;
    Ok(())
}

/// The seat releases the posted fact. Data: its Jorts signature over [`FactRelease::digest`] with
/// the request's statement digest, response commitment, record count and posted fact digest as
/// stored now. Taken once, until the release window ends; it concludes the request.
pub(super) fn fact_release(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req, seat] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    check(seat, id, st::LEN, &st::MAGIC)?;
    if d.len() != jorts::SIG_LEN {
        return Err(BAD);
    }
    let (slot, _) = chain::clock()?;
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
        sign_once(&mut s, &msg, d, true)?;
    }
    let mut r = req.try_borrow_mut()?;
    let output = r[rq::FACT_POSTED] - 1;
    r[rq::STATE] = rq::FULFILLED;
    wr(&mut r, rq::RESULT_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::RESULT_CODE, &0u32.to_le_bytes())?;
    r[rq::RESULT_KIND] = fact::KIND_FACT;
    r[rq::RESULT_LEN] = 1;
    wr(&mut r, rq::RESULT_DATE, &0u64.to_le_bytes())?;
    wr(&mut r, rq::RESULT_VALUE, &[output])
}
