//! What a receipt attests, checked as `pqtlsn verify` checks it, under the verifier's [`Policy`]:
//! the seats' signatures against keys the verifier trusts ([`Keys::Pinned`]) or, asked for
//! explicitly, against only the keys the receipt carries ([`Keys::Unpinned`]: what it claims,
//! verified against nothing); the certificate chain under the verifier's roots, which fails the
//! verification unless the verifier waives it; and an application's binding of a deferred response
//! ([`check`]'s `bind`). The result carries a machine-readable verdict ([`Checked::json`]'s
//! `verdict`); the disclosed response's body is [`body`].

use pqtlsn_mpc::error::MpcError;
use pqtlsn_mpc::receipt::{Receipt, ReceiptExt, Verified};
use pqtlsn_mpc::session::Engine;
use std::path::{Path, PathBuf};

/// Whose seat keys a receipt's signatures are checked against.
#[derive(Clone, Copy, Debug)]
pub enum Keys<'a> {
    /// The SHA3-256 of each seat's key, seat by seat, and where the verifier took them from (`--pin`,
    /// or the account of the seat a request names).
    Pinned { pins: &'a [[u8; 32]], from: &'a str },
    /// The keys the receipt carries: what it claims, verified against no key the verifier trusts.
    /// Only on the verifier's explicit word (`--unpinned`).
    Unpinned,
}

/// What a verifier requires of a receipt.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    pub keys: Keys<'a>,
    /// Root certificates (DER or PEM files) the chain is checked under; none: the Mozilla roots.
    pub roots: &'a [PathBuf],
    /// Accept a chain those roots do not validate (`--waive-chain`).
    pub waive_chain: bool,
}

/// A receipt that verified under a [`Policy`].
pub struct Checked {
    pub verified: Verified,
    /// Whether the policy accepts it: its keys pinned (and its chain valid, or waived). An unpinned
    /// receipt is shown, never accepted.
    pub accepted: bool,
    /// `valid: <server> at <time>, ...` when accepted, else `unpinned: ...`.
    pub line: String,
    /// What the verifier should know beside it (stderr lines).
    pub notes: Vec<String>,
    /// [`crate::notarize::render`], with `valid` set to [`Checked::accepted`],
    /// `certificate_chain_valid`, and `verdict`: `{accepted, keys: "pinned"|"unpinned",
    /// pinned_by, chain: "valid"|"waived", roots: "mozilla"|"yours", engine, peek_resistant,
    /// response_bound}`.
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

/// Verify `receipt` under `policy`: its signatures under the pinned seat keys (or, unpinned, the
/// keys it carries); then `bind` if given (an application's binding of the response, which verifies
/// the receipt itself, e.g. `Receipt::verify_committed` with the commitment it fixed); then the
/// certificate chain under the policy's roots, which must validate it unless the policy waives it.
/// `Err` for anything the policy refuses; an unpinned receipt that is consistent in itself is `Ok`
/// with [`Checked::accepted`] false.
pub fn check(receipt: &Receipt, policy: &Policy<'_>, bind: Option<&dyn Fn(&Receipt) -> Result<Verified, MpcError>>) -> Result<Checked, String> {
    let signed = match policy.keys {
        Keys::Pinned { pins, .. } => receipt.verify_pinned(pins),
        Keys::Unpinned => receipt.verify(),
    };
    let v = match (signed, bind) {
        (Ok(_), Some(bind)) => bind(receipt),
        (r, _) => r,
    }
    .map_err(|e| format!("the receipt does not verify: {e}"))?;
    // The seats verified the chain under their roots; it is checked again under the verifier's.
    let (anchors, whose, roots) = if policy.roots.is_empty() {
        (pqtlsn_tls::webpki::Roots::Mozilla, "the Mozilla roots", "mozilla")
    } else {
        let certs = policy.roots.iter().map(|p| read_certificates(p).map_err(|e| format!("--roots {e}"))).collect::<Result<Vec<_>, _>>()?.concat();
        (pqtlsn_tls::webpki::Roots::Custom(certs), "your roots", "yours")
    };
    let chain_ok = receipt.verify_chain(&anchors, pqtlsn_tls::webpki::P256CaPolicy::ChromeSunset2027).is_ok();
    if !chain_ok && !policy.waive_chain {
        return Err(format!(
            "the certificate chain does not validate for {} at the statement's time under {whose} (--waive-chain accepts it anyway)",
            v.statement.server_name
        ));
    }
    let short = |d: &[u8; 32]| format!("{}…", &hex::encode(d)[..8]);
    let (accepted, keys, pinned_by) = match policy.keys {
        Keys::Pinned { from, .. } => (true, format!("keys pinned by {from}"), Some(from)),
        Keys::Unpinned => {
            let list = v.seat_key_digests.iter().map(short).collect::<Vec<_>>().join(", ");
            (false, format!("with the keys the receipt carries, {list}: none pinned by you"), None)
        }
    };
    let chain = if chain_ok { format!("chain valid under {whose}") } else { format!("chain NOT valid under {whose}, waived") };
    let line = format!(
        "{}: {} at {}, {} of {} seats signed ({keys}); {chain}",
        if accepted { "valid" } else { "unpinned" },
        v.statement.server_name,
        crate::iso_date(v.statement.time_unix),
        v.signers.len(),
        v.seats
    );
    let mut notes = Vec::new();
    if !accepted {
        notes.push("nothing you trust signed this: pass each seat's key with --pin (`pqtlsn notary key` prints a seat's) to verify it".into());
    }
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
    let mut json = crate::notarize::render(&v);
    json["valid"] = accepted.into();
    json["certificate_chain_valid"] = chain_ok.into();
    json["verdict"] = serde_json::json!({
        "accepted": accepted,
        "keys": if accepted { "pinned" } else { "unpinned" },
        "pinned_by": pinned_by,
        "chain": if chain_ok { "valid" } else { "waived" },
        "roots": roots,
        "engine": engine_name(v.engine()),
        "peek_resistant": v.peek_resistant(),
        "response_bound": v.response_bound,
    });
    Ok(Checked { verified: v, accepted, line, notes, json })
}

/// The bodies of the disclosed response's answers, concatenated, as their HTTP framing delimits
/// them (chunks decoded) for the methods of the requests the seats signed (none for `HEAD`).
pub fn body(v: &Verified, receipt: &Receipt) -> Result<Vec<u8>, String> {
    let plain = v.response_plaintext.as_deref().ok_or(if receipt.disclosed_sats.is_none() {
        "the receipt does not disclose the response (notarize with --disclose)"
    } else {
        "the response is not bound by this receipt, so it is not opened"
    })?;
    let methods: Vec<&str> = v.requests.iter().map(|r| r.method.as_str()).collect();
    let each = pqtlsn_tls::http::body_each(plain, &methods).map_err(|e| format!("the response is not HTTP/1.1 messages: {e}"))?;
    if each.len() != methods.len() {
        return Err(format!("the response holds {} of the {} answers", each.len(), methods.len()));
    }
    each.into_iter()
        .map(|b| b.ok_or_else(|| "the response is cut short: no whole HTTP message".to_string()))
        .collect::<Result<Vec<_>, _>>()
        .map(|b| b.concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notarize::{notarize, parse_https_url, GroupChoice, HttpsUrl, Notary, Options, Request, SuiteChoice};
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    use pqtlsn_test_support as common;

    /// The verifier's policy decides, on one receipt of a server under a private root: its seat's
    /// pin and that root accept it (`valid:`, the verdict pinned and the chain valid); another pin
    /// refuses it; `--unpinned` shows it and accepts nothing (`unpinned:`, `valid` false); the
    /// Mozilla roots, which do not hold that root, refuse it unless the chain is waived (accepted,
    /// the verdict `waived`).
    #[test]
    fn a_receipt_is_accepted_only_under_pinned_keys_and_a_chain_that_validates() {
        let (pki, _) = common::server::pki_named("localhost");
        let root = pki.root_der.clone();
        let port = common::server::serve_forever(pki, NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256);
        let url = HttpsUrl { pin: vec![([127, 0, 0, 1], port).into()], ..parse_https_url(&format!("https://localhost:{port}/")).unwrap() };
        let request = Request { url, headers: Vec::new(), redact_headers: Vec::new(), data: None, redact_body: false };
        let o = Options {
            engine: pqtlsn_mpc::session::Engine::Asymmetric,
            group: GroupChoice::Pure,
            suite: SuiteChoice::Chacha20,
            disclose: pqtlsn_mpc::Disclose::ALL,
            roots: vec![root.clone()],
            ..Options::default()
        };
        let done = notarize(&[request], Notary::InProcess, &o).unwrap();
        let (receipt, pins) = (done.receipt, done.verified.seat_key_digests);
        let file = std::env::temp_dir().join(format!("pqtlsn-verify-root-{}-{port}.der", std::process::id()));
        std::fs::write(&file, &root).unwrap();
        let roots = vec![file.clone()];
        let pinned = Keys::Pinned { pins: &pins, from: "--pin" };

        let c = check(&receipt, &Policy { keys: pinned, roots: &roots, waive_chain: false }, None).unwrap();
        assert!(c.accepted && c.line.starts_with("valid: localhost at "), "{}", c.line);
        assert_eq!(c.json["valid"], true);
        assert_eq!(
            c.json["verdict"],
            serde_json::json!({ "accepted": true, "keys": "pinned", "pinned_by": "--pin", "chain": "valid", "roots": "yours",
                "engine": "asymmetric", "peek_resistant": false, "response_bound": true })
        );

        let other = [[7u8; 32]];
        assert!(check(&receipt, &Policy { keys: Keys::Pinned { pins: &other, from: "--pin" }, roots: &roots, waive_chain: false }, None).is_err());

        let c = check(&receipt, &Policy { keys: Keys::Unpinned, roots: &roots, waive_chain: false }, None).unwrap();
        assert!(!c.accepted && c.line.starts_with("unpinned: localhost at "), "{}", c.line);
        assert_eq!(
            (c.json["valid"].clone(), c.json["verdict"]["keys"].clone(), c.json["verdict"]["pinned_by"].clone()),
            (false.into(), "unpinned".into(), serde_json::Value::Null)
        );

        let e = check(&receipt, &Policy { keys: pinned, roots: &[], waive_chain: false }, None).err().unwrap();
        assert!(e.contains("does not validate") && e.contains("the Mozilla roots"), "{e}");
        let c = check(&receipt, &Policy { keys: pinned, roots: &[], waive_chain: true }, None).unwrap();
        assert!(c.accepted && c.line.contains("waived"), "{}", c.line);
        assert_eq!(
            (c.json["verdict"]["chain"].clone(), c.json["verdict"]["roots"].clone(), c.json["certificate_chain_valid"].clone()),
            ("waived".into(), "mozilla".into(), false.into())
        );
        std::fs::remove_file(&file).ok();
    }
}
