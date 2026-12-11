//! A chain-ordered receipt, checked against the request account its statement names: the notary's
//! receipt binds a deferred response only through the commitment the application fixed
//! ([`pqtlsn_mpc::receipt::Receipt::verify_committed`]), and here that is the account's
//! `RESP_COMMIT`.

use crate::chain::ChainView;
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_mpc::quorum::{statement_digest, ReleaseOrder, SignedMessage};
use pqtlsn_mpc::receipt::{Receipt, Verified};
use pqtlsn_sol_wire::account::request as rq;

/// [`Receipt::verify`] for a chain-ordered receipt, with its records bound by the request account
/// its statement names, as `view` reads it.
///
/// # Seam contract: receipt to chain
///
/// *It guarantees:* the seats' signatures are valid for the seat keys the receipt carries and the
/// statement names, and enough of them signed it; the request account the statement names
/// holds this statement's digest and is past COMMITTED (the seat released); the records it
/// carries are the buffer sealed there; and the response it discloses opens under the secret
/// it discloses.
///
/// *It assumes:* that `view` reads the chain honestly (the verifier's own endpoints), and
/// that the verifier knows the seat's keys by other means ([`Verified::seat_key_digests`],
/// [`Receipt::verify_pinned`]): a receipt cannot vouch for its own signers.
///
/// *A breach is caught by* `sol/client/tests/matrix.rs` `run`: the receipt of every
/// supported policy's session is verified by this function against the account the real
/// program wrote (the commitment the chain computes, not one computed beside it), and must
/// open to the response the server sent.
pub fn verify_on_chain(receipt: &Receipt, view: &dyn ChainView) -> Result<Verified> {
    let m = SignedMessage::parse(&receipt.signed_message)?;
    let st = &m.statement;
    if st.release != ReleaseOrder::ChainOrdered {
        return Err(MpcError::Refused("a relayed receipt's statement binds its response itself: no request account to read"));
    }
    let cluster = view.cluster();
    if cluster.program_id != st.chain.program_id || cluster.genesis != st.chain.genesis {
        return Err(MpcError::Refused("the chain read is not the program and cluster the statement names"));
    }
    let data = view.account(&st.context)?.ok_or(MpcError::Refused("the statement's request account is not on the chain (or not the program's)"))?;
    if !rq::is_request(&data) {
        return Err(MpcError::Refused("the statement's request account is not a request"));
    }
    let at = |o: usize| -> [u8; 32] { data[o..o + 32].try_into().expect("32 bytes inside the head") };
    if Some(at(rq::STATEMENT_DIGEST)) != statement_digest(&receipt.signed_message) {
        return Err(MpcError::Refused("the request account committed another statement"));
    }
    if !matches!(data[rq::STATE], rq::RELEASED | rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED) {
        return Err(MpcError::Refused("the seat has not released the request (its account is not past COMMITTED)"));
    }
    receipt.verify_committed(at(rq::RESP_COMMIT))
}
