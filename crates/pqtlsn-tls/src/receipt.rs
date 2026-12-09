//! Versioned post-quantum notarization receipts, selective disclosure, and verification.
//!
//! This module deliberately separates three things verifiers often conflate:
//!
//! * TLS authentication facts (chain, `CertificateVerify`, negotiated group/suite, transcript hash);
//! * exact ciphertext-record commitments and Merkleized plaintext disclosures;
//! * notary authorization: threshold ML-DSA-87 signatures over the canonical statement.
//!
//! The current software path emits `local-reference-v1` request proofs. That object is explicit
//! rather than silently claiming MPC security; `mpc-in-process-v1` is reserved for the distributed
//! `pqtlsn-mpc` execution and carries its own transcript commitment.

use pqtlsn_crypto::mldsa::{self, SigningKey};
use pqtlsn_crypto::rng::Prg;

use crate::client::TlsConnection;
use crate::commitment::{
    plaintext_proof, records_commitment, sha3_512, Direction, RecordEpoch, RecordObservation,
    SelectiveCleartextDisclosure,
};
use crate::error::{receipt, Error, Result};
use crate::groups::NamedGroup;
use crate::key_schedule::CipherSuite;
use crate::webpki::{verify_server_certificate, CertificateChainReport, P256CaPolicy};

mod hex_vec_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(value: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        value
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        let values = Vec::<String>::deserialize(deserializer)?;
        values
            .into_iter()
            .map(|v| hex::decode(v).map_err(serde::de::Error::custom))
            .collect()
    }
}

pub const RECEIPT_SCHEMA_VERSION: u32 = 1;
pub const MLDSA87_CONTEXT: &[u8] = b"pqtlsn/receipt/v1";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type")]
pub enum BlindedRequestProof {
    /// Reference software execution. It commits the request ciphertext but does **not** claim that
    /// the request plaintext or TLS client keys were hidden from a single local party.
    #[serde(rename = "local-reference-v1")]
    LocalReferenceV1 {
        #[serde(with = "hex::serde")]
        request_plaintext_sha3_512: Vec<u8>,
        security_note: String,
    },
    /// Distributed execution proof shape reserved for the `pqtlsn-mpc` integration seam.
    #[serde(rename = "mpc-in-process-v1")]
    MpcInProcessV1 {
        parties: u16,
        threshold: u16,
        #[serde(with = "hex::serde")]
        mpc_transcript_sha3_512: Vec<u8>,
    },
}

/// The exact statement signed by the ML-DSA-87 notaries.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NotarizationStatement {
    pub schema_version: u32,
    pub created_at_unix: u64,
    pub url: String,
    pub server_hostname: String,
    pub server_port: u16,
    pub tls_named_group: NamedGroup,
    pub cipher_suite: CipherSuite,
    pub threshold: u16,
    pub notary_count: u16,
    pub redacted_headers: Vec<String>,
    pub blinded_request_proof: BlindedRequestProof,
    #[serde(with = "hex::serde")]
    pub client_hello: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub server_hello: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub hello_hash: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub handshake_hash: Vec<u8>,
    #[serde(with = "hex_vec_vec")]
    pub certificate_chain: Vec<Vec<u8>>,
    pub certificate_verify_scheme: u16,
    #[serde(with = "hex::serde")]
    pub certificate_verify_signature: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub certificate_verify_signed_content: Vec<u8>,
    pub certificate_report: CertificateChainReport,
    #[serde(with = "hex::serde")]
    pub blinded_request_proof_commitment: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub request_ciphertext_commit: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub response_ciphertext_commit: Vec<u8>,
    /// Exact encrypted application records in both directions. Plaintext is absent; every record has
    /// a plaintext Merkle root against which selective leaves can be disclosed.
    pub application_records: Vec<RecordObservation>,
    /// `server_handshake_traffic_secret` permits offline audit of the authentication flight but not
    /// application plaintext. This is a deliberate transparency tradeoff of the reference schema.
    #[serde(with = "hex::serde")]
    pub server_handshake_traffic_secret: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NotarySignature {
    pub party_index: u16,
    #[serde(with = "hex::serde")]
    pub mldsa87_public_key: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub signature: Vec<u8>,
}

/// Complete versioned receipt type requested by the CLI.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PqNotarizedReceipt {
    pub schema_version: u32,
    pub statement: NotarizationStatement,
    pub selective_cleartext_disclosures: Vec<SelectiveCleartextDisclosure>,
    pub mldsa87_notary_signatures: Vec<NotarySignature>,
}

fn app_records(observations: &[RecordObservation], direction: Direction) -> Vec<RecordObservation> {
    observations
        .iter()
        .filter(|r| {
            r.direction == direction
                && matches!(r.epoch, RecordEpoch::Application(_))
                && r.inner_content_type == Some(crate::wire::CONTENT_APPLICATION_DATA)
        })
        .cloned()
        .collect()
}

fn statement_message(statement: &NotarizationStatement) -> Result<Vec<u8>> {
    let encoded = serde_json::to_vec(statement)
        .map_err(|e| Error::Receipt(format!("statement serialization failed: {e}")))?;
    Ok(sha3_512(&[b"pqtlsn statement preimage v1", &encoded]).to_vec())
}

/// Produce a selective disclosure for one byte in an archived application record.
pub fn disclose_byte<S: std::io::Read + std::io::Write>(
    conn: &TlsConnection<S>,
    direction: Direction,
    epoch: u64,
    sequence: u64,
    byte_offset: usize,
) -> Result<SelectiveCleartextDisclosure> {
    let plaintext = conn
        .archived_plaintext(direction, epoch, sequence)
        .ok_or_else(|| Error::Receipt("requested plaintext record is not archived".into()))?;
    let (chunk, path) = plaintext_proof(direction.tag(), sequence, plaintext, byte_offset)?;
    Ok(SelectiveCleartextDisclosure {
        direction,
        epoch,
        record_sequence: sequence,
        byte_offset,
        leaf_index: (byte_offset / crate::commitment::PLAINTEXT_LEAF_BYTES) as u64,
        cleartext_leaf: chunk,
        merkle_path: path,
    })
}

/// Build the unsigned statement from a completed connection and HTTP request plaintext.
pub fn build_statement<S: std::io::Read + std::io::Write>(
    conn: &TlsConnection<S>,
    url: &str,
    port: u16,
    request_plaintext: &[u8],
    redacted_headers: &[String],
    threshold: u16,
    notary_count: u16,
    created_at_unix: u64,
) -> Result<NotarizationStatement> {
    let evidence = conn.evidence();
    let all: Vec<RecordObservation> = conn
        .observations()
        .iter()
        .filter(|r| matches!(r.epoch, RecordEpoch::Application(_)))
        .cloned()
        .collect();
    let request = app_records(&all, Direction::ClientToServer);
    let response = app_records(&all, Direction::ServerToClient);
    if request.is_empty() || response.is_empty() {
        return receipt(
            "TLS transcript contains no committed request or response application records",
        );
    }
    let req_hash =
        sha3_512(&[b"pqtlsn request plaintext reference v1", request_plaintext]).to_vec();
    let proof = BlindedRequestProof::LocalReferenceV1 {
        request_plaintext_sha3_512: req_hash.clone(),
        security_note: "reference execution: no multi-party hiding of request plaintext is claimed"
            .into(),
    };
    let proof_encoded = serde_json::to_vec(&proof).map_err(|e| Error::Receipt(e.to_string()))?;
    Ok(NotarizationStatement {
        schema_version: RECEIPT_SCHEMA_VERSION,
        created_at_unix,
        url: url.to_string(),
        server_hostname: evidence.server_name.clone(),
        server_port: port,
        tls_named_group: evidence.group,
        cipher_suite: evidence.cipher_suite,
        threshold,
        notary_count,
        redacted_headers: redacted_headers.to_vec(),
        blinded_request_proof: proof,
        client_hello: evidence.client_hello.clone(),
        server_hello: evidence.server_hello.clone(),
        hello_hash: evidence.hello_hash.clone(),
        handshake_hash: evidence.handshake_hash.clone(),
        certificate_chain: evidence.certificate_chain.clone(),
        certificate_verify_scheme: evidence.certificate_verify_scheme,
        certificate_verify_signature: evidence.certificate_verify_signature.clone(),
        certificate_verify_signed_content: evidence.certificate_verify_signed_content.clone(),
        certificate_report: evidence.certificate_report.clone(),
        blinded_request_proof_commitment: sha3_512(&[b"pqtlsn blinded proof v1", &proof_encoded])
            .to_vec(),
        request_ciphertext_commit: records_commitment(b"request", &request).to_vec(),
        response_ciphertext_commit: records_commitment(b"response", &response).to_vec(),
        application_records: all,
        server_handshake_traffic_secret: evidence.server_handshake_traffic_secret.clone(),
    })
}

/// Sign a statement with `keys.len()` local ML-DSA-87 keys. The keys are generated locally only in
/// the reference CLI; a production deployment supplies independent party keys.
pub fn sign_statement(
    statement: NotarizationStatement,
    keys: &[SigningKey],
    disclosures: Vec<SelectiveCleartextDisclosure>,
) -> Result<PqNotarizedReceipt> {
    if keys.len() != statement.notary_count as usize {
        return receipt("notary key count does not match statement");
    }
    let message = statement_message(&statement)?;
    let mut signatures = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        let mut prg = Prg::from_os();
        signatures.push(NotarySignature {
            party_index: i as u16,
            mldsa87_public_key: key.public_key(),
            signature: key.sign(&message, MLDSA87_CONTEXT, &mut prg),
        });
    }
    Ok(PqNotarizedReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        statement,
        selective_cleartext_disclosures: disclosures,
        mldsa87_notary_signatures: signatures,
    })
}

/// Generate independent local reference keys. This is a testing/reference key source, not a
/// distributed key-generation ceremony.
pub fn generate_reference_keys(n: u16) -> Vec<SigningKey> {
    (0..n)
        .map(|_| SigningKey::generate(&mut Prg::from_os()))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReceiptVerificationReport {
    pub valid: bool,
    pub checked_signatures: usize,
    pub checked_disclosures: usize,
    pub certificate_valid: bool,
    pub p256_ca_key_in_verified_path: bool,
    pub tls_named_group: NamedGroup,
    pub cipher_suite: CipherSuite,
}

fn commitment_matches(record: &RecordObservation) -> bool {
    let ct = sha3_512(&[b"pqtlsn ciphertext v1", &record.ciphertext]).to_vec();
    ct == record.ciphertext_sha3_512 && record.plaintext_root.len() == 64
}

/// Verify a receipt cryptographically and against Mozilla WebPKI. The verifier validates exact
/// certificate bytes and `CertificateVerify` again; it does not trust the embedded report.
pub fn verify_receipt(
    receipt_value: &PqNotarizedReceipt,
    now_unix: u64,
) -> Result<ReceiptVerificationReport> {
    if receipt_value.schema_version != RECEIPT_SCHEMA_VERSION
        || receipt_value.statement.schema_version != RECEIPT_SCHEMA_VERSION
    {
        return receipt("unsupported receipt schema version");
    }
    let st = &receipt_value.statement;
    if st.threshold == 0 || st.threshold > st.notary_count {
        return receipt("invalid receipt threshold parameters");
    }
    if !NamedGroup::from_u16(st.tls_named_group.code()).is_some_and(|g| g == st.tls_named_group) {
        return receipt("unsupported TLS named group in receipt");
    }

    // Exact application-record commitment consistency and directional filtering.
    if st
        .application_records
        .iter()
        .any(|r| !commitment_matches(r))
    {
        return receipt("an application record ciphertext commitment is inconsistent");
    }
    let request = app_records(&st.application_records, Direction::ClientToServer);
    let response = app_records(&st.application_records, Direction::ServerToClient);
    if request.is_empty() || response.is_empty() {
        return receipt("receipt is missing committed request/response records");
    }
    if records_commitment(b"request", &request).to_vec() != st.request_ciphertext_commit {
        return receipt("request ciphertext commitment mismatch");
    }
    if records_commitment(b"response", &response).to_vec() != st.response_ciphertext_commit {
        return receipt("response ciphertext commitment mismatch");
    }

    // Independent WebPKI and CertificateVerify validation. Enforce the sunset at verification time:
    // a pre-2027 receipt remains historically verifiable, while RejectNow callers can pass a pinned
    // future policy externally in a later API extension.
    let report = verify_server_certificate(
        &st.server_hostname,
        &st.certificate_chain,
        st.certificate_verify_scheme,
        &st.certificate_verify_signature,
        &st.certificate_verify_signed_content,
        now_unix,
        P256CaPolicy::ChromeSunset2027,
    )?;
    let concatenated: Vec<u8> = st.certificate_chain.concat();
    if sha3_512(&[b"pqtlsn cert chain v1", &concatenated]).to_vec()
        != st.certificate_report.cert_chain_sha3_512
    {
        return receipt("embedded certificate-chain hash does not match certificate bytes");
    }

    for disclosure in &receipt_value.selective_cleartext_disclosures {
        if !disclosure.verify(&st.application_records) {
            return receipt("selective cleartext disclosure Merkle proof invalid");
        }
    }

    let message = statement_message(st)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut checked = 0usize;
    for sig in &receipt_value.mldsa87_notary_signatures {
        if sig.party_index >= st.notary_count || !seen.insert(sig.party_index) {
            return receipt("duplicate or out-of-range notary signature index");
        }
        if !mldsa::verify(
            &sig.mldsa87_public_key,
            &message,
            MLDSA87_CONTEXT,
            &sig.signature,
        ) {
            return receipt("invalid ML-DSA-87 notary signature");
        }
        checked += 1;
    }
    if checked < st.threshold as usize {
        return receipt("receipt does not meet its notary threshold");
    }

    Ok(ReceiptVerificationReport {
        valid: true,
        checked_signatures: checked,
        checked_disclosures: receipt_value.selective_cleartext_disclosures.len(),
        certificate_valid: true,
        p256_ca_key_in_verified_path: report.p256_ca_key_in_verified_path,
        tls_named_group: st.tls_named_group,
        cipher_suite: st.cipher_suite,
    })
}
