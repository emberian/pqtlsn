//! A chain-ordered receipt (`pqtlsn-receipt/4`, statement kind 2), checked against what the
//! commitment of the request it was made for recorded (its account, or its `pqtlsn/request` event): the notary's receipt binds a deferred response only through the
//! commitment the application fixed ([`pqtlsn_mpc::receipt::Receipt::verify_committed`]), and here
//! that is the account's `RESP_COMMIT`.

use crate::chain::{session_context, ChainView};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_mpc::quorum::{statement_digest, SignedMessage};
use pqtlsn_mpc::receipt::{Receipt, ReceiptExt, Verified};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_wire::statement::Kind;
use pqtlsn_wire::table::Check;

/// What a request's commitment recorded, as a receipt of it is checked against: from the request
/// account while it lives ([`Committed::of_account`]), or after `CloseRequest` from the
/// `pqtlsn/request` event its conclusion or settlement logged ([`Committed::of_event`]). Neither
/// reads the serving seat's account, so a seat that has closed since leaves its answers verifiable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Committed {
    pub seat: [u8; 32],
    pub submitter: [u8; 32],
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    /// The serving seat's link-key hash (Keccak-256 of the ML-DSA-87 key that signs its receipts).
    pub seat_link_key: [u8; 32],
    /// The request's state.
    pub state: u8,
    /// The response check the request demanded (`account::request::CHECK`), which the statement
    /// does not name: the rule its disclosed response is read by, as `Open` read it.
    pub check: Check,
    /// Whether the committed records cross the request's limit at their last record
    /// (`account::request::OVER`, which `Commit` computed from them): then the check demands no
    /// `close_notify` of them, as `Open` concluded (`pqtlsn_wire::check::verdict`).
    pub over: bool,
}

impl Committed {
    /// From a request account's data.
    pub fn of_account(data: &[u8]) -> Result<Self> {
        if !rq::is_request(data) || data.len() < rq::HEAD_LEN {
            return Err(MpcError::Refused("the request account is not a request"));
        }
        let at = |o: usize| -> [u8; 32] { data[o..o + 32].try_into().expect("32 bytes inside the head") };
        Ok(Self {
            seat: at(rq::SEAT),
            submitter: at(rq::SUBMITTER),
            statement_digest: at(rq::STATEMENT_DIGEST),
            resp_commit: at(rq::RESP_COMMIT),
            seat_link_key: at(rq::SEAT_LINK_KEY),
            state: data[rq::STATE],
            check: Check::from_byte(data[rq::CHECK]).ok_or(MpcError::Refused("the request account demands no response check the notary runs"))?,
            over: data[rq::OVER] != 0,
        })
    }

    /// From the body of a `pqtlsn/request` event (`account::event::request_event`) of request
    /// `request`; `None` for a body of another request or shorter than its fixed fields.
    #[must_use]
    pub fn of_event(body: &[u8], request: &[u8; 32]) -> Option<Self> {
        use pqtlsn_sol_wire::account::event::request as ev;
        if body.len() < ev::VALUE || body[ev::REQUEST..ev::REQUEST + 32] != *request {
            return None;
        }
        let at = |o: usize| -> [u8; 32] { body[o..o + 32].try_into().expect("32 bytes inside the body") };
        Some(Self {
            seat: at(ev::SEAT),
            submitter: at(ev::SUBMITTER),
            statement_digest: at(ev::STATEMENT_DIGEST),
            resp_commit: at(ev::RESP_COMMIT),
            seat_link_key: at(ev::SEAT_LINK_KEY),
            state: body[ev::STATE],
            check: Check::from_byte(body[ev::CHECK])?,
            over: body[ev::OVER] != 0,
        })
    }
}

/// The pins (SHA3-256, as receipts name keys) of `seat_keys`, each of which must be the serving
/// seat's recorded link key `link` (Keccak-256, as the chain names it).
pub fn seat_pins(seat_keys: &[Vec<u8>], link: &[u8; 32]) -> Result<Vec<[u8; 32]>> {
    if *link == [0; 32] {
        return Err(MpcError::Refused("the request records no serving seat's key: nothing committed it"));
    }
    seat_keys
        .iter()
        .map(|k| {
            (pqtlsn_crypto::keccak::keccak256_parts(&[k.as_slice()]) == *link)
                .then(|| pqtlsn_crypto::keccak::sha3_256(k))
                .ok_or(MpcError::Refused("the receipt carries a seat key other than the serving seat's the request recorded"))
        })
        .collect()
}

/// [`Receipt::verify`] for a chain-ordered receipt of request `request` against what its
/// commitment recorded (`c`), under `cluster`.
///
/// # Seam contract: receipt to chain
///
/// *It guarantees:* the receipt's seat keys are the serving seat's the commitment recorded (its
/// link key, copied from its account at `Commit`), their signatures valid and enough of them; the
/// statement is a deferred one (kind 2) whose context is the cluster's program and genesis,
/// `request`, the request's submitter and its serving seat ([`session_context`]); the commitment
/// recorded this statement's digest and the request is past COMMITTED (the seat released); the
/// records it carries are the buffer sealed there; and the response it discloses opens under the
/// secret it discloses, read by the response check the request demanded at the limit crossing its
/// commitment recorded, as `Open` read it, its verdict on the whole stream included.
///
/// *It assumes:* that `c` is what the chain holds (read through the verifier's own endpoints).
///
/// *A breach is caught by* `sol/client/tests/matrix.rs` `run`: the receipt of every supported
/// policy's session is verified against the account the real program wrote, and again after its
/// seat has closed, and must open to the response the server sent.
pub fn verify_committed(receipt: &Receipt, cluster: &crate::chain::Cluster, request: &[u8; 32], c: &Committed) -> Result<Verified> {
    let m = SignedMessage::parse(&receipt.signed_message)?;
    let st = &m.statement;
    if !matches!(st.kind(), Kind::SharedDeferred | Kind::SharedSealed) {
        return Err(MpcError::Refused(
            "not a deferred or sealed receipt: a relayed or resumed statement binds its response itself, no request account to read",
        ));
    }
    if st.context != session_context(cluster, request, &c.submitter, &c.seat) {
        return Err(MpcError::Refused("the statement's context is not this program's, cluster's, request's, submitter's and seat's"));
    }
    if Some(c.statement_digest) != statement_digest(&receipt.signed_message) {
        return Err(MpcError::Refused("the request committed another statement"));
    }
    if !matches!(c.state, rq::RELEASED | rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER | rq::FAULTED | rq::SEALED) {
        return Err(MpcError::Refused("the seat has not released the request (it is not past COMMITTED)"));
    }
    seat_pins(&receipt.seat_keys, &c.seat_link_key)?;
    receipt.verify_committed(c.resp_commit, c.check, c.over)
}

/// [`verify_committed`] against the request account `view` reads.
pub fn verify_on_chain(receipt: &Receipt, view: &dyn ChainView, request: &[u8; 32]) -> Result<Verified> {
    let data = view.account(request)?.ok_or(MpcError::Refused("the request account is not on the chain (or not the program's)"))?;
    verify_committed(receipt, &view.cluster(), request, &Committed::of_account(&data)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A receipt's seat keys are pinned to the serving seat's recorded link key, by Keccak-256 as
    /// the chain names it, to their SHA3-256 as receipts name them: another key, or a request that
    /// records none, is refused.
    #[test]
    fn a_receipt_is_pinned_to_the_seat_key_the_request_recorded() {
        let key = vec![7u8; 2592];
        let link = pqtlsn_crypto::keccak::keccak256_parts(&[&key]);
        assert_eq!(seat_pins(std::slice::from_ref(&key), &link).unwrap(), vec![pqtlsn_crypto::keccak::sha3_256(&key)]);
        assert!(seat_pins(&[vec![8u8; 2592]], &link).is_err());
        assert!(seat_pins(std::slice::from_ref(&key), &[0; 32]).is_err());
    }

    /// What the commitment recorded reads the same from the account and from its event; an event
    /// of another request is not this one's.
    #[test]
    fn the_account_and_its_event_record_the_same_commitment() {
        use pqtlsn_sol_wire::account::event;
        let mut d = vec![0u8; rq::HEAD_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::CHECK] = rq::CHECK_TAGS | rq::CHECK_CLOSE;
        d[rq::OVER] = 1;
        for (at, b) in [(rq::SEAT, 1), (rq::SUBMITTER, 2), (rq::STATEMENT_DIGEST, 3), (rq::RESP_COMMIT, 4), (rq::SEAT_LINK_KEY, 5)] {
            d[at..at + 32].fill(b);
        }
        let from_account = Committed::of_account(&d).unwrap();
        let (body, len) = event::request_event(&d, event::SETTLED, &[9; 32], 1).unwrap();
        assert_eq!(Committed::of_event(&body[..len], &[9; 32]), Some(from_account));
        assert_eq!((from_account.seat_link_key, from_account.check, from_account.over), ([5; 32], Check::TagsAndClose, true));
        assert_eq!(Committed::of_event(&body[..len], &[8; 32]), None);
    }
}
