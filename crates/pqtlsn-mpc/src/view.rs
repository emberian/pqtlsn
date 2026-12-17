//! What a relying party may conclude from a receipt and what the prover chose to disclose with it.
//!
//! [`view`] runs [`ReceiptExt::verify`] (signatures, every digest the statement carries, the hellos,
//! the request template the receipt carries, the commitment of a disclosed `SATS_0` and the response
//! opened under it, the commitment of a disclosed `CATS_0` and the request records opened under it);
//! the requests are [`Verified::requests`], and with `CATS_0` disclosed their plaintexts
//! [`Verified::request_plaintext`], on both sides of a client `KeyUpdate`.
//!
//! The result never says more than was checked: everything not established is listed in
//! [`View::unchecked`], in words.

use crate::error::Result;
use crate::keyupdate::RequestSplit;
use crate::receipt::{Attested, Receipt, ReceiptExt, Verified};
use crate::relay::RequestBinding;

/// What a relying party may conclude.
#[derive(Clone, Debug)]
pub struct View {
    pub verified: Verified,
    /// Whether the request records were opened under a disclosed `CATS_0` and are the signed
    /// templates with their hidden bytes filled within their classes.
    pub request_opened: bool,
    /// What this view could not establish, in words.
    pub unchecked: Vec<&'static str>,
}

/// The relying party's view of `receipt`.
pub fn view(receipt: &Receipt) -> Result<View> {
    let verified = receipt.verify()?;
    let mut unchecked = Vec::new();
    if !verified.peek_resistant() {
        unchecked.push("the engine does not prevent the prover from reading the response before committing to it (it got a receipt only by not deviating, but could have retried)");
    }
    let binding = verified.request_binding();
    match binding {
        RequestBinding::Prover => unchecked.push(
            "that the server received every request record: the prover held the connection and could have withheld the last ones (no proper prefix of the request is a complete HTTP request, so the server then answered an incomplete one, if at all)",
        ),
        RequestBinding::Seat(_) => unchecked.push(
            "that the server received exactly the request records, beyond the word of the one seat that held the connection to the server",
        ),
    }
    let prover_tail = matches!(verified.attested, Attested::Shared { request_split: RequestSplit::ProverTail { .. }, .. });
    if prover_tail && binding == RequestBinding::Prover {
        unchecked.push("that the server received the body records the receipt carries: the prover alone sealed the body after the KeyUpdate, and held the connection");
    }
    match verified.close_notify {
        None => unchecked.push("the response: server_application_traffic_secret_0 was not disclosed"),
        Some(false) => unchecked.push("that the response is complete: the records do not end with the server's close_notify"),
        Some(true) => {}
    }
    if verified.requests.len() > 1 {
        unchecked.push("that the server received every request of the list: the prover could have sent it a prefix of their records");
    }
    let request_opened = verified.request_plaintext.is_some();
    if !request_opened {
        if verified.requests.iter().any(|r| !r.hidden.is_empty()) {
            unchecked.push("the hidden bytes' values (only their positions, lengths and classes are attested): client_application_traffic_secret_0 was not disclosed");
        }
        unchecked.push("that the request records open to the templates: client_application_traffic_secret_0 was not disclosed (the seats' signatures still attest the templates)");
    }
    Ok(View { verified, request_opened, unchecked })
}
