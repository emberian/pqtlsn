// SPDX-License-Identifier: Apache-2.0 OR MIT
//! AWS Nitro Enclaves attestation document verifier (`COSE_Sign1` / ES384 + X.509 chain).
//!
//! Verifies genuine AWS Nitro Security Module (NSM) CBOR `COSE_Sign1` attestation documents
//! against the pinned **AWS Nitro Enclaves Root G1** certificate (or explicit caller-supplied
//! anchors):
//!
//! 1. Parses the CBOR `COSE_Sign1` (accepting both untagged arrays and CBOR Tag 18), requiring
//!    protected header `alg = -35` (`ES384`) and a 96-byte raw `R || S` P-384 signature.
//! 2. Parses the CBOR attestation payload (`module_id`, `digest = "SHA384"`, `timestamp`,
//!    `pcrs`, `certificate`, `cabundle`, optional `user_data`, `nonce`, `public_key`).
//! 3. Walks the X.509 certificate chain `certificate -> cabundle[last..=0]` to a pinned root,
//!    verifying CA flags, issuer/subject DNs, ECDSA-P384 link signatures (including root
//!    self-signature), and certificate validity at BOTH the document's own timestamp and the
//!    verifier's clock, so a back-dated document signed by an expired leaf key never verifies,
//!    even with the age gate disabled. Only [`verify_nitro_core`], the archival entry point,
//!    checks validity at the document timestamp alone.
//! 4. Verifies the ES384 COSE signature over RFC 9052 `Sig_structure` using the leaf
//!    certificate's P-384 public key.
//! 5. Enforces fail-closed wall-clock freshness when a freshness window is configured.
//! 6. Extracts `PCR0`, `PCR1`, `PCR2`, `folded_measurement = SHA-256(PCR0 || PCR1 || PCR2)`,
//!    `user_data`, `nonce`, and `public_key`, honestly reporting `TcbStatus::NoPolicyOnPlatform`.

use std::collections::BTreeMap;

use ciborium::value::Value as CborValue;
use p384::ecdsa::signature::Verifier;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::types::{TcbStatus, VerifyTime};
use crate::x509_chain::{self, parse_cert, pem_cert_to_der};

/// Embedded AWS Nitro Enclaves Root G1 certificate (PEM).
pub const AWS_NITRO_ROOT_PEM: &str = include_str!("roots/aws_nitro_root_g1.pem");

/// SHA-256 fingerprint of the DER of [`AWS_NITRO_ROOT_PEM`].
pub const AWS_NITRO_ROOT_SHA256: [u8; 32] = [
    0x64, 0x1A, 0x03, 0x21, 0xA3, 0xE2, 0x44, 0xEF, 0xE4, 0x56, 0x46, 0x31, 0x95, 0xD6, 0x06, 0x31, 0x7E, 0xD7, 0xCD, 0xCC, 0x3C, 0x17, 0x56, 0xE0,
    0x98, 0x93, 0xF3, 0xC6, 0x8F, 0x79, 0xBB, 0x5B,
];

/// Default maximum age (seconds) for Nitro document freshness checks.
pub const DEFAULT_MAX_DOC_AGE_SECS: u64 = 3600;

/// Maximum clock skew (seconds) a Nitro document's timestamp may sit ahead of the verifier.
pub const MAX_FUTURE_SKEW_SECS: u64 = 60;

/// COSE algorithm identifier for ES384 (ECDSA w/ SHA-384).
const COSE_ALG_ES384: i128 = -35;

/// RFC 9052 CBOR tag for `COSE_Sign1`.
const CBOR_TAG_COSE_SIGN1: u64 = 18;

/// Maximum `user_data` length permitted by the Nitro NSM specification.
pub const NITRO_MAX_USER_DATA_LEN: usize = 1024;
/// Maximum `nonce` / `public_key` length permitted by the Nitro NSM specification.
pub const NITRO_MAX_FIELD_LEN: usize = 1024;
/// Maximum serialized Nitro `COSE_Sign1` document size accepted (DoS guard before CBOR decode).
pub const MAX_NITRO_DOC_BYTES: usize = 64 * 1024;

/// Return the embedded AWS Nitro Enclaves Root G1 DER bytes.
pub fn aws_nitro_root_der() -> Vec<u8> {
    pem_cert_to_der(AWS_NITRO_ROOT_PEM, "AWS Nitro root G1").expect("embedded AWS Nitro root PEM is valid")
}

/// Errors produced during AWS Nitro attestation verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NitroError {
    #[error("COSE_Sign1 parse: {0}")]
    CoseParse(String),
    #[error("COSE algorithm is not ES384 (-35)")]
    UnsupportedAlgorithm,
    #[error("expected 96-byte ES384 signature, got {0}")]
    BadSignatureLength(usize),
    #[error("Nitro payload parse: {0}")]
    PayloadParse(String),
    #[error("unsupported Nitro digest {0:?} (expected SHA384)")]
    UnsupportedDigest(String),
    #[error("Nitro freshness: {0}")]
    Freshness(String),
    #[error("{0}")]
    CertChain(String),
    #[error("COSE signature verification failed: {0}")]
    Signature(String),
    #[error("missing required PCR{0}")]
    MissingPcr(u8),
    #[error("PCR{index} must be 48 bytes, got {len}")]
    BadPcrLength { index: u8, len: usize },
    #[error("user_data length {0} exceeds maximum {NITRO_MAX_USER_DATA_LEN}")]
    UserDataTooLong(usize),
}

#[derive(Deserialize)]
struct AttDocWire {
    module_id: String,
    digest: String,
    timestamp: u64,
    pcrs: BTreeMap<u8, ByteBuf>,
    certificate: ByteBuf,
    cabundle: Vec<ByteBuf>,
    #[serde(default)]
    public_key: Option<ByteBuf>,
    #[serde(default)]
    user_data: Option<ByteBuf>,
    #[serde(default)]
    nonce: Option<ByteBuf>,
}

/// Verified AWS Nitro Enclaves attestation document claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NitroVerifiedReport {
    pub module_id: String,
    pub digest: String,
    /// Document timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    pub pcr0: [u8; 48],
    pub pcr1: [u8; 48],
    pub pcr2: [u8; 48],
    pub pcrs: BTreeMap<u8, Vec<u8>>,
    /// Folded code identity: `SHA-256(PCR0 || PCR1 || PCR2)`.
    pub folded_measurement: [u8; 32],
    pub user_data: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
    /// Always [`TcbStatus::NoPolicyOnPlatform`]: Nitro documents expose no firmware/microcode TCB.
    pub tcb: TcbStatus,
}

/// Fail-closed freshness check of a Nitro document timestamp (`doc_ts_ms`) against `now_unix`.
///
/// Refuses negative/pre-epoch clocks, documents more than [`MAX_FUTURE_SKEW_SECS`] ahead of the
/// verifier's clock, and documents older than `max_age_secs`.
pub fn check_nitro_freshness(now_unix: i64, doc_ts_ms: u64, max_age_secs: u64) -> Result<(), NitroError> {
    if now_unix < 0 {
        return Err(NitroError::Freshness("verifier clock is before the Unix epoch; refused".into()));
    }
    let now_secs = now_unix as u64;
    let doc_ts = doc_ts_ms / 1000;
    if doc_ts > now_secs {
        let ahead = doc_ts - now_secs;
        if ahead > MAX_FUTURE_SKEW_SECS {
            return Err(NitroError::Freshness(format!("document timestamp is {ahead}s ahead of verifier clock (max skew {MAX_FUTURE_SKEW_SECS}s)")));
        }
        return Ok(());
    }
    let age = now_secs - doc_ts;
    if age > max_age_secs {
        return Err(NitroError::Freshness(format!("stale attestation document: {age}s old (max {max_age_secs}s)")));
    }
    Ok(())
}

/// Compute `SHA-256(PCR0 || PCR1 || PCR2)`.
pub fn fold_pcrs(pcr0: &[u8; 48], pcr1: &[u8; 48], pcr2: &[u8; 48]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pcr0);
    h.update(pcr1);
    h.update(pcr2);
    h.finalize().into()
}

/// Parse a `COSE_Sign1` envelope (accepting optional CBOR Tag 18), returning
/// `(protected, payload, signature)`.
fn parse_cose_sign1(doc_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), NitroError> {
    let mut cursor = doc_bytes;
    let value: CborValue = ciborium::from_reader(&mut cursor).map_err(|e| NitroError::CoseParse(e.to_string()))?;
    if !cursor.is_empty() {
        return Err(NitroError::CoseParse("trailing bytes after COSE_Sign1".into()));
    }
    let inner = match value {
        CborValue::Tag(CBOR_TAG_COSE_SIGN1, boxed) => *boxed,
        CborValue::Tag(other, _) => {
            return Err(NitroError::CoseParse(format!("unexpected CBOR tag {other} (expected 18)")));
        }
        other => other,
    };
    let CborValue::Array(mut parts) = inner else {
        return Err(NitroError::CoseParse("COSE_Sign1 must be a 4-element array".into()));
    };
    if parts.len() != 4 {
        return Err(NitroError::CoseParse(format!("COSE_Sign1 must have 4 elements, got {}", parts.len())));
    }
    let sig = match parts.pop().unwrap() {
        CborValue::Bytes(b) => b,
        _ => return Err(NitroError::CoseParse("signature must be bstr".into())),
    };
    let payload = match parts.pop().unwrap() {
        CborValue::Bytes(b) => b,
        _ => return Err(NitroError::CoseParse("payload must be bstr".into())),
    };
    if !matches!(parts.pop().unwrap(), CborValue::Map(_)) {
        return Err(NitroError::CoseParse("unprotected header must be a map".into()));
    }
    let protected = match parts.pop().unwrap() {
        CborValue::Bytes(b) => b,
        _ => return Err(NitroError::CoseParse("protected header must be bstr".into())),
    };
    Ok((protected, payload, sig))
}

/// Verify an AWS Nitro attestation document against `anchors` and `time`.
///
/// The certificate chain must be valid at the document timestamp AND at `time.now_unix`; the
/// optional age gate (`time.nitro_max_age_secs`) bounds the document timestamp on top of that.
pub fn verify_nitro(doc_bytes: &[u8], anchors: &[Vec<u8>], time: VerifyTime) -> Result<NitroVerifiedReport, NitroError> {
    verify_nitro_inner(doc_bytes, anchors, Some(time))
}

/// Shared verifier body. `time = None` is the archival mode of [`verify_nitro_core`]: there is no
/// verifier clock, so chain validity is checked at the document timestamp only.
fn verify_nitro_inner(doc_bytes: &[u8], anchors: &[Vec<u8>], time: Option<VerifyTime>) -> Result<NitroVerifiedReport, NitroError> {
    if anchors.is_empty() {
        return Err(NitroError::CertChain("no pinned AWS Nitro root certificates configured".into()));
    }
    if doc_bytes.len() > MAX_NITRO_DOC_BYTES {
        return Err(NitroError::CoseParse(format!("Nitro document length {} exceeds maximum {MAX_NITRO_DOC_BYTES}", doc_bytes.len())));
    }

    let (protected, payload, signature) = parse_cose_sign1(doc_bytes)?;

    // Check protected header is a map with unique keys, no unsupported critical headers (label 2),
    // and alg (label 1) == -35 (ES384).
    let mut hdr_cursor = protected.as_slice();
    let hdr: CborValue = ciborium::from_reader(&mut hdr_cursor).map_err(|e| NitroError::CoseParse(format!("protected header: {e}")))?;
    if !hdr_cursor.is_empty() {
        return Err(NitroError::CoseParse("trailing bytes in COSE protected header".into()));
    }
    let map = hdr.as_map().ok_or_else(|| NitroError::CoseParse("protected header must be a map".into()))?;
    let mut seen_keys: Vec<i128> = Vec::with_capacity(map.len());
    let mut alg: Option<i128> = None;
    for (k, v) in map {
        let Some(ki) = k.as_integer().map(i128::from) else {
            return Err(NitroError::CoseParse("protected header key must be an integer".into()));
        };
        if seen_keys.contains(&ki) {
            return Err(NitroError::CoseParse(format!("duplicate key {ki} in COSE protected header")));
        }
        seen_keys.push(ki);
        if ki == 1 {
            alg = v.as_integer().map(i128::from);
        } else if ki == 2 {
            // RFC 9052 §3.1: fail closed on any unhandled critical header parameter.
            return Err(NitroError::CoseParse("unsupported critical header (crit) in COSE protected header".into()));
        }
    }
    if alg != Some(COSE_ALG_ES384) {
        return Err(NitroError::UnsupportedAlgorithm);
    }
    if signature.len() != 96 {
        return Err(NitroError::BadSignatureLength(signature.len()));
    }

    let mut payload_cursor = payload.as_slice();
    let doc: AttDocWire = ciborium::from_reader(&mut payload_cursor).map_err(|e| NitroError::PayloadParse(e.to_string()))?;
    if !payload_cursor.is_empty() {
        return Err(NitroError::PayloadParse("trailing bytes after Nitro payload".into()));
    }
    if doc.digest != "SHA384" {
        return Err(NitroError::UnsupportedDigest(doc.digest));
    }

    if let Some(VerifyTime { now_unix, nitro_max_age_secs: Some(max_age) }) = time {
        check_nitro_freshness(now_unix, doc.timestamp, max_age)?;
    }

    // X.509 chain: cabundle is [root, int1, ..., intN]; verify_chain expects leaf-first.
    if doc.cabundle.is_empty() {
        return Err(NitroError::CertChain("empty cabundle".into()));
    }
    if doc.cabundle.len() >= x509_chain::MAX_CHAIN_LEN {
        return Err(NitroError::CertChain(format!("cabundle length {} exceeds maximum {}", doc.cabundle.len(), x509_chain::MAX_CHAIN_LEN - 1)));
    }
    let mut chain: Vec<&[u8]> = Vec::with_capacity(doc.cabundle.len() + 1);
    chain.push(doc.certificate.as_ref());
    chain.extend(doc.cabundle.iter().rev().map(|c| c.as_ref()));
    let doc_ts_secs = i64::try_from(doc.timestamp / 1000).map_err(|_| NitroError::PayloadParse("timestamp overflow".into()))?;
    // Verify the X.509 link signatures ONCE across both document time and verifier clock.
    if let Some(t) = time {
        x509_chain::verify_chain_at_times(&chain, anchors, &[(None, doc_ts_secs), (Some("at verifier clock"), t.now_unix)])
            .map_err(NitroError::CertChain)?;
    } else {
        x509_chain::verify_chain_at_times(&chain, anchors, &[(None, doc_ts_secs)]).map_err(NitroError::CertChain)?;
    }

    let leaf = parse_cert(doc.certificate.as_ref()).map_err(NitroError::CertChain)?;
    x509_chain::check_end_entity_signing_leaf(&leaf).map_err(NitroError::CertChain)?;

    // RFC 9052 Sig_structure = ["Signature1", protected, external_aad(empty), payload].
    let sig_structure = CborValue::Array(vec![
        CborValue::Text("Signature1".to_string()),
        CborValue::Bytes(protected),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(payload),
    ]);
    let mut signed = Vec::new();
    ciborium::into_writer(&sig_structure, &mut signed).map_err(|e| NitroError::CoseParse(format!("Sig_structure encode: {e}")))?;

    let vk = x509_chain::p384_key(&leaf).map_err(NitroError::Signature)?;
    let sig = p384::ecdsa::Signature::from_slice(&signature).map_err(|e| NitroError::Signature(e.to_string()))?;
    vk.verify(&signed, &sig).map_err(|e| NitroError::Signature(e.to_string()))?;

    let get_pcr = |idx: u8| -> Result<[u8; 48], NitroError> {
        let raw = doc.pcrs.get(&idx).ok_or(NitroError::MissingPcr(idx))?;
        raw.as_ref().try_into().map_err(|_| NitroError::BadPcrLength { index: idx, len: raw.len() })
    };
    let pcr0 = get_pcr(0)?;
    let pcr1 = get_pcr(1)?;
    let pcr2 = get_pcr(2)?;
    let folded_measurement = fold_pcrs(&pcr0, &pcr1, &pcr2);

    let user_data = doc.user_data.map(|u| u.into_vec());
    if let Some(ref ud) = user_data {
        if ud.len() > NITRO_MAX_USER_DATA_LEN {
            return Err(NitroError::UserDataTooLong(ud.len()));
        }
    }
    let nonce = doc.nonce.map(|n| n.into_vec());
    if let Some(ref n) = nonce {
        if n.len() > NITRO_MAX_FIELD_LEN {
            return Err(NitroError::PayloadParse(format!("nonce length {} exceeds maximum {NITRO_MAX_FIELD_LEN}", n.len())));
        }
    }
    let public_key = doc.public_key.map(|p| p.into_vec());
    if let Some(ref pk) = public_key {
        if pk.len() > NITRO_MAX_FIELD_LEN {
            return Err(NitroError::PayloadParse(format!("public_key length {} exceeds maximum {NITRO_MAX_FIELD_LEN}", pk.len())));
        }
    }
    let pcrs = doc.pcrs.into_iter().map(|(k, v)| (k, v.into_vec())).collect();

    Ok(NitroVerifiedReport {
        module_id: doc.module_id,
        digest: doc.digest,
        timestamp_ms: doc.timestamp,
        pcr0,
        pcr1,
        pcr2,
        pcrs,
        folded_measurement,
        user_data,
        nonce,
        public_key,
        tcb: TcbStatus::NoPolicyOnPlatform,
    })
}

/// Archival crypto core anchored to the embedded AWS Nitro Enclaves Root G1: certificate
/// validity is checked against the document's own timestamp only and no wall-clock gate runs, so
/// archived real hardware documents verify deterministically. This proves only that the document
/// was genuine when signed; live admission must use [`verify_nitro`] or [`NitroVerifier`].
pub fn verify_nitro_core(doc_bytes: &[u8]) -> Result<NitroVerifiedReport, NitroError> {
    let anchors = [aws_nitro_root_der()];
    verify_nitro_inner(doc_bytes, &anchors, None)
}

/// Stateful verifier for AWS Nitro Enclaves attestation documents.
#[derive(Clone, Debug)]
pub struct NitroVerifier {
    anchors: Vec<Vec<u8>>,
    max_age_secs: Option<u64>,
}

impl NitroVerifier {
    /// Default production verifier anchored to the embedded AWS Nitro Root G1 with a 3600s
    /// freshness window.
    pub fn new() -> Self {
        Self { anchors: vec![aws_nitro_root_der()], max_age_secs: Some(DEFAULT_MAX_DOC_AGE_SECS) }
    }

    /// Anchored to the embedded AWS Nitro Root G1 with no document-age window (freshness comes
    /// from a caller nonce); the certificate chain is still checked at the verifier clock.
    pub fn without_freshness() -> Self {
        Self { anchors: vec![aws_nitro_root_der()], max_age_secs: None }
    }

    /// Anchored to the embedded AWS Nitro Root G1 with a custom freshness window (seconds).
    pub fn with_max_age(secs: u64) -> Self {
        Self { anchors: vec![aws_nitro_root_der()], max_age_secs: Some(secs) }
    }

    /// Anchor to explicit DER root certificates (e.g. test-only roots).
    pub fn with_anchors(anchors: Vec<Vec<u8>>, max_age_secs: Option<u64>) -> Self {
        Self { anchors, max_age_secs }
    }

    /// Verify a Nitro document at wall-clock `now_unix`.
    pub fn verify_at(&self, doc_bytes: &[u8], now_unix: i64) -> Result<NitroVerifiedReport, NitroError> {
        let time = VerifyTime { now_unix, nitro_max_age_secs: self.max_age_secs };
        verify_nitro(doc_bytes, &self.anchors, time)
    }

    /// Verify a Nitro document against wall-clock `SystemTime::now()`.
    pub fn verify(&self, doc_bytes: &[u8]) -> Result<NitroVerifiedReport, NitroError> {
        let now_unix = VerifyTime::now().map_err(NitroError::Freshness)?.now_unix;
        self.verify_at(doc_bytes, now_unix)
    }
}

impl Default for NitroVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC_MS: u64 = 1_700_000_000_000;
    const DOC_S: i64 = (DOC_MS / 1000) as i64;

    #[test]
    fn pinned_nitro_root_fingerprint_matches_embedded_pem() {
        let der = aws_nitro_root_der();
        let fp: [u8; 32] = Sha256::digest(&der).into();
        assert_eq!(fp, AWS_NITRO_ROOT_SHA256);
    }

    /// A leaf whose certificate expired before the verifier clock must not verify a back-dated
    /// document, even with the age gate disabled (nonce-freshness mode). Only the archival
    /// [`verify_nitro_core`] path judges validity at the document timestamp alone.
    #[test]
    fn expired_leaf_backdated_doc_rejected_at_verifier_clock() {
        use crate::synthetic;
        let p = synthetic::pki(&rcgen::PKCS_ECDSA_P384_SHA384, "nitro-exp", true);
        // Leaf notAfter is 2000-01-01; sign the document "in 1999".
        let backdated_ms = 915_148_800_000u64;
        let doc = synthetic::nitro_doc_full(
            &p,
            [7u8; 48],
            [1u8; 48],
            [2u8; 48],
            Some(b"fresh-verifier-nonce"),
            Some(b"fresh-verifier-nonce"),
            None,
            backdated_ms,
            &[&p.root, &p.int],
        );
        let anchors = vec![p.root.clone()];
        let now = 1_800_000_000i64;
        let err = verify_nitro(&doc, &anchors, VerifyTime::at_without_nitro_freshness(now)).unwrap_err();
        assert!(matches!(&err, NitroError::CertChain(s) if s.contains("verifier clock")), "{err}");
        let err = NitroVerifier::with_anchors(anchors.clone(), None).verify_at(&doc, now).unwrap_err();
        assert!(matches!(err, NitroError::CertChain(_)), "{err}");
        // The archival path (doc-timestamp validity only) still accepts it.
        verify_nitro_inner(&doc, &anchors, None).expect("archival verification at doc time");
    }

    #[test]
    fn non_map_unprotected_header_rejected() {
        use crate::synthetic;
        let p = synthetic::pki(&rcgen::PKCS_ECDSA_P384_SHA384, "nitro-hdr", false);
        let doc = synthetic::nitro_doc(&p, [7u8; 48], b"ud", DOC_MS, &[&p.root, &p.int]);
        let anchors = vec![p.root.clone()];
        let t = VerifyTime::at_without_nitro_freshness(DOC_S);
        verify_nitro(&doc, &anchors, t).expect("honest doc verifies");
        let mut v: CborValue = ciborium::from_reader(doc.as_slice()).unwrap();
        if let CborValue::Array(parts) = &mut v {
            parts[1] = CborValue::Bytes(b"smuggled".to_vec());
        }
        let mut bad = Vec::new();
        ciborium::into_writer(&v, &mut bad).unwrap();
        assert_eq!(verify_nitro(&bad, &anchors, t).unwrap_err(), NitroError::CoseParse("unprotected header must be a map".into()));
    }

    #[test]
    fn freshness_gates_are_fail_closed() {
        check_nitro_freshness(DOC_S, DOC_MS, 3600).unwrap();
        check_nitro_freshness(DOC_S + 3600, DOC_MS, 3600).unwrap();
        check_nitro_freshness(DOC_S - MAX_FUTURE_SKEW_SECS as i64, DOC_MS, 3600).unwrap();

        let err = check_nitro_freshness(DOC_S + 3601, DOC_MS, 3600).unwrap_err();
        assert!(err.to_string().contains("stale"), "{err}");

        let err = check_nitro_freshness(0, DOC_MS, 3600).unwrap_err();
        assert!(err.to_string().contains("ahead"), "{err}");

        let err = check_nitro_freshness(-1, DOC_MS, 3600).unwrap_err();
        assert!(err.to_string().contains("epoch"), "{err}");

        let err = check_nitro_freshness(DOC_S, DOC_MS + (MAX_FUTURE_SKEW_SECS + 1) * 1000, 3600).unwrap_err();
        assert!(err.to_string().contains("ahead"), "{err}");
    }
}
