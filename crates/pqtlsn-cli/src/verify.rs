//! What a receipt attests, checked as `pqtlsn verify` checks it: the seats' signatures (against
//! pinned keys if given), the certificate chain under the verifier's roots, and an application's
//! binding of a deferred response ([`check`]'s `bind`); the disclosed response's body ([`body`]).

use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::receipt::{Receipt, Verified};
use pqtlsn_mpc::session::Engine;
use std::path::{Path, PathBuf};

/// A receipt that verified.
pub struct Checked {
    pub verified: Verified,
    /// `valid: <server> at <time>, <k> of <n> seats signed (<pins>)`.
    pub line: String,
    /// What the verifier should know beside it (stderr lines).
    pub notes: Vec<String>,
    /// [`crate::notarize::render`] and `certificate_chain_valid`.
    pub json: serde_json::Value,
}

/// The engine's name as the commands print it.
#[must_use]
pub const fn engine_name(e: Engine) -> &'static str {
    match e {
        Engine::Authenticated => "authenticated",
        Engine::Asymmetric => "asymmetric",
        Engine::Resumption => "resumption",
    }
}

/// Certificates from a DER file or every certificate of a PEM file.
pub fn read_certificates(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let Ok(text) = std::str::from_utf8(&bytes) else { return Ok(vec![bytes]) };
    if !text.contains("-----BEGIN CERTIFICATE-----") {
        return Ok(vec![bytes]);
    }
    let mut certs = Vec::new();
    for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let b64: String = block.split("-----END CERTIFICATE-----").next().unwrap_or_default().split_whitespace().collect();
        certs.push(pqtlsn_crypto::base64_decode(b64.as_bytes()).ok_or_else(|| format!("{}: a PEM block is not base64", path.display()))?);
    }
    Ok(certs)
}

/// Verify `receipt`: under the seat keys `pins` (SHA3-256, seat by seat) if any, else the keys it
/// carries; then `bind` if given (an application's binding of the response, which verifies the
/// receipt itself, e.g. `Receipt::verify_committed` with the commitment it fixed); then the
/// certificate chain under `roots` (DER or PEM files; none: the Mozilla roots), which must
/// validate it if they were given.
pub fn check(
    receipt: &Receipt,
    pins: &[[u8; 32]],
    roots: &[PathBuf],
    bind: Option<&dyn Fn(&Receipt) -> Result<Verified, MpcError>>,
) -> Result<Checked, String> {
    let pinned = if pins.is_empty() { receipt.verify() } else { receipt.verify_pinned(pins) };
    let v = match (pinned, bind) {
        (Ok(_), Some(bind)) => bind(receipt),
        (r, _) => r,
    }
    .map_err(|e| format!("the receipt does not verify: {e}"))?;
    // The seats verified the chain under their roots; it is checked again under the verifier's.
    let (anchors, whose) = if roots.is_empty() {
        (pqtlsn_tls::webpki::Roots::Mozilla, "the Mozilla roots")
    } else {
        let certs = roots.iter().map(|p| read_certificates(p).map_err(|e| format!("--roots {e}"))).collect::<Result<Vec<_>, _>>()?.concat();
        (pqtlsn_tls::webpki::Roots::Custom(certs), "your roots")
    };
    let chain_ok = receipt.verify_chain(&anchors, pqtlsn_tls::webpki::P256CaPolicy::ChromeSunset2027).is_ok();
    if !chain_ok && !roots.is_empty() {
        return Err(format!("the certificate chain does not validate for {} at the statement's time under {whose}", v.statement.server_name));
    }
    let short = |d: &[u8; 32]| format!("{}…", &hex::encode(d)[..8]);
    let keys = if pins.is_empty() {
        let list = v.seat_key_digests.iter().map(short).collect::<Vec<_>>().join(", ");
        format!("{} {list}: not pinned by you", if v.seat_key_digests.len() == 1 { "pin" } else { "pins" })
    } else {
        "pinned".to_string()
    };
    let line = format!(
        "valid: {} at {}, {} of {} seats signed ({keys})",
        v.statement.server_name,
        crate::iso_date(v.statement.time_unix),
        v.signers.len(),
        v.seats
    );
    let mut notes = Vec::new();
    if !chain_ok {
        notes.push(format!("the certificate chain does not validate under {whose} at the statement's time (the seats validated it under theirs)"));
    }
    if !v.peek_resistant() {
        notes.push(format!(
            "the {} engine is not peek resistant: the prover could have read the response before committing to it",
            engine_name(v.engine())
        ));
    }
    if !v.response_bound {
        notes
            .push("the response is not bound by this receipt: a deferred receipt's records are bound by the commitment its application fixed".into());
    }
    if pins.is_empty() {
        notes.push("compare the pins with the seat keys you trust (`pqtlsn notary key` prints a seat's), or pass them with --pin".into());
    }
    let mut json = crate::notarize::render(&v);
    json["certificate_chain_valid"] = chain_ok.into();
    Ok(Checked { verified: v, line, notes, json })
}

/// The body of the disclosed response, as its HTTP framing delimits it (chunks decoded) for the
/// method of the request the seats signed (none for `HEAD`).
pub fn body(v: &Verified, receipt: &Receipt) -> Result<Vec<u8>, String> {
    let plain = v.response_plaintext.as_deref().ok_or(if receipt.disclosed_sats.is_none() {
        "the receipt does not disclose the response (notarize with --disclose)"
    } else {
        "the response is not bound by this receipt, so it is not opened"
    })?;
    pqtlsn_tls::http::body(plain, &v.request.method)
        .map_err(|e| format!("the response is not an HTTP/1.1 message: {e}"))?
        .ok_or_else(|| "the response is cut short: no whole HTTP message".into())
}
