//! What a relying party may conclude from a receipt and what the prover chose to disclose with it.
//!
//! [`view`] runs [`Receipt::verify`] (signatures, every digest the statement carries, the hellos,
//! the commitment of a disclosed `SATS_0` and the response opened under it) and then reads the
//! request: the template (the request as every seat checked it, private bytes zeroed, with the
//! ranges) must be the one whose digest the seats signed and must pass the request grammar for the
//! attested server name. If the request was split at a client `KeyUpdate` and the prover discloses
//! `CATS_1` (which the seats handed it after the response commitment), the records after the
//! `KeyUpdate` must open under it, numbered from 0, to exactly the template's bytes after the split.
//!
//! The result never says more than was checked: everything not established is listed in
//! [`View::unchecked`], in words.

use crate::error::{MpcError, Result};
use crate::keyupdate;
use crate::receipt::{Receipt, Verified};
use pqtlsn_tls::request::{check_template, decode_template, ByteClass};
use std::ops::Range;

/// The request as attested: every public byte, and the holes with their classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedRequest {
    pub method: String,
    pub target: String,
    /// The plaintext with every private byte zero.
    pub template: Vec<u8>,
    /// Private ranges, each with the class the computation enforced on its bytes.
    pub hidden: Vec<(Range<usize>, ByteClass)>,
    /// Where the request changed keys, if it was split at a client `KeyUpdate`: bytes before
    /// `split` were encrypted by the computation, bytes after by the seats.
    pub split: Option<usize>,
    /// Whether the records after the `KeyUpdate` were opened under a disclosed `CATS_1` and equal
    /// the template's tail.
    pub tail_opened: bool,
}

impl AttestedRequest {
    /// The request for display: each hidden range shown as `[hidden: n bytes, class]`.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut at = 0;
        for (r, class) in &self.hidden {
            out.push_str(&String::from_utf8_lossy(&self.template[at..r.start]));
            out.push_str(&format!("[hidden: {} bytes, {class:?}]", r.len()));
            at = r.end;
        }
        out.push_str(&String::from_utf8_lossy(&self.template[at..]));
        out
    }
}

/// What a relying party may conclude.
#[derive(Clone, Debug)]
pub struct View {
    pub verified: Verified,
    /// The request, if a template was disclosed and checked.
    pub request: Option<AttestedRequest>,
    /// What this view could not establish, in words.
    pub unchecked: Vec<&'static str>,
}

fn refused(why: &'static str) -> MpcError {
    MpcError::Refused(why)
}

/// The relying party's view of `receipt`, given the disclosed request template (as
/// [`pqtlsn_tls::request::encode_template`] encodes it) and the disclosed `CATS_1`, either of which
/// may be withheld.
pub fn view(receipt: &Receipt, template: Option<&[u8]>, cats1: Option<&[u8]>) -> Result<View> {
    let verified = receipt.verify()?;
    let st = &verified.statement;
    let mut unchecked = Vec::new();
    if !verified.peek_resistant() {
        unchecked.push("the engine does not prevent the prover from reading the response before committing to it (it got a receipt only by not deviating, but could have retried)");
    }
    match verified.request_binding() {
        crate::relay::RequestBinding::Prover => unchecked.push(
            "that the server received every request record: the prover held the connection and could have withheld the last ones (no proper prefix of the request is a complete HTTP request, so the server then answered an incomplete one, if at all)",
        ),
        crate::relay::RequestBinding::Seat(_) => unchecked.push(
            "that the server received exactly the request records, beyond the word of the one seat that held the connection to the server",
        ),
    }
    match verified.close_notify {
        None => unchecked.push("the response: server_application_traffic_secret_0 was not disclosed"),
        Some(false) => unchecked.push("that the response is complete: the records do not end with the server's close_notify"),
        Some(true) => {}
    }
    let request = match template {
        None => {
            unchecked.push("what was asked: no request template was disclosed");
            None
        }
        Some(encoded) => {
            let (checked, digest) = check_template(encoded, &st.server_name).map_err(|_| refused("the template is outside the request grammar"))?;
            if digest != st.request_template {
                return Err(refused("the template is not the one the seats signed"));
            }
            let (text, ranges) = decode_template(encoded).map_err(|_| refused("template"))?;
            let mut hidden: Vec<(Range<usize>, ByteClass)> = ranges.iter().map(|r| (r.clone(), checked.classes[r.start])).collect();
            hidden.sort_by_key(|(r, _)| r.start);
            // The record layout tells a split request from a joint one: a joint request is one
            // record; a split one is the head (if any), the KeyUpdate record, then the tail.
            let split_at = keyupdate::split_point(&text, &ranges);
            let head = usize::from(split_at > 0);
            let tail_len = text.len() - split_at;
            let tail_records = tail_len.div_ceil(keyupdate::MAX_RECORD_CONTENT);
            let split = (receipt.request_records.len() == head + 1 + tail_records && tail_len > 0).then_some(split_at);
            let mut tail_opened = false;
            match (split, cats1) {
                (Some(b), Some(c)) => {
                    let opened = keyupdate::open_tail(st.suite, c, &receipt.request_records[head + 1..])
                        .ok_or(refused("the records after the KeyUpdate do not open under the disclosed CATS_1"))?;
                    if opened != text[b..] {
                        return Err(refused("the records after the KeyUpdate are not the template's tail"));
                    }
                    tail_opened = true;
                }
                (Some(_), None) => {
                    unchecked.push("the records after the KeyUpdate: CATS_1 was not disclosed (the seats' signatures still attest the template)")
                }
                (None, Some(_)) => return Err(refused("CATS_1 disclosed for a request that was not split")),
                (None, None) => {}
            }
            if !hidden.is_empty() {
                unchecked.push("the hidden bytes' values (only their positions, lengths and classes are attested)");
            }
            Some(AttestedRequest { method: checked.method, target: checked.target, template: text, hidden, split, tail_opened })
        }
    };
    Ok(View { verified, request, unchecked })
}
