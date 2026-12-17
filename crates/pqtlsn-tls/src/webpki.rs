//! Strict Mozilla-WebPKI chain validation and the Chrome P-256 CA sunset policy.

use core::time::Duration;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::{EndEntityCert, KeyUsage};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

use pqtlsn_crypto::keccak::sha3_256_parts;

use crate::error::{certificate, Error, Result};

/// Unix timestamp of 2027-03-15T00:00:00Z, Chrome's announced P-256 CA distrust date.
pub const CHROME_P256_CA_SUNSET_UNIX: u64 = 1_805_068_800;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum P256CaPolicy {
    /// Enforce Chrome parity: P-256 CA keys become fatal at `CHROME_P256_CA_SUNSET_UNIX`.
    #[default]
    ChromeSunset2027,
    /// Enforce the future policy now (useful for migration testing; much of today's WebPKI fails).
    RejectP256CaRoots,
    /// Measure and report, but do not enforce. This is not the default for notarization.
    ReportOnly,
}

/// What a successful verification found about the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateChainReport {
    pub chain_len: usize,
    pub verified_intermediate_count: usize,
    /// SHA3-256 of the trust anchor's SubjectPublicKeyInfo.
    pub trust_anchor_spki_sha3_256: [u8; 32],
    pub p256_ca_key_in_verified_path: bool,
    pub policy: P256CaPolicy,
    pub verified_at_unix: u64,
}

/// SHA-256 of the SubjectPublicKeyInfo of a DER certificate: the server key the statement names
/// (`pqtlsn_wire::digest::server_id`), what a relying party pins. `None` if the certificate does
/// not parse.
#[must_use]
pub fn leaf_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der).ok()?;
    Some(pqtlsn_crypto::sha2::sha256(cert.tbs_certificate.subject_pki.raw))
}

fn is_p256_spki(spki_der: &[u8]) -> bool {
    let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(spki_der) else {
        return false;
    };
    if spki.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1" {
        return false;
    }
    // id-ecPublicKey parameters for secp256r1/P-256, OID 1.2.840.10045.3.1.7,
    // as the raw content octets of the OBJECT IDENTIFIER.
    spki.algorithm.parameters.map(|p| p.data == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]).unwrap_or(false)
}

fn map_cert_verify_scheme(scheme: u16) -> Result<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm> {
    use crate::sigalgs::*;
    match scheme {
        0x0403 => Ok(ECDSA_P256_SHA256),
        0x0503 => Ok(ECDSA_P384_SHA384),
        0x0804 => Ok(RSA_PSS_2048_8192_SHA256_LEGACY_KEY),
        0x0805 => Ok(RSA_PSS_2048_8192_SHA384_LEGACY_KEY),
        0x0806 => Ok(RSA_PSS_2048_8192_SHA512_LEGACY_KEY),
        0x0807 => Ok(ED25519),
        _ => certificate(format!("unsupported TLS 1.3 CertificateVerify signature scheme {scheme:#06x}")),
    }
}

/// The trust anchors a chain must end in.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Roots {
    /// The Mozilla root program (`webpki-roots`).
    #[default]
    Mozilla,
    /// Explicit DER root certificates (test PKIs and private deployments).
    Custom(Vec<Vec<u8>>),
}

impl Roots {
    /// Whether every explicit root is a certificate usable as a trust anchor: what a configuration
    /// that names root files is checked for when it is read, not at the first handshake.
    pub fn check(&self) -> Result<()> {
        if let Roots::Custom(ders) = self {
            for d in ders {
                webpki::anchor_from_trusted_cert(&CertificateDer::from(d.as_slice()))
                    .map_err(|e| Error::Certificate(format!("unusable trust anchor: {e:?}")))?;
            }
        }
        Ok(())
    }
}

/// Verify the server's exact transmitted chain to `roots`, its SAN for `hostname`, and its TLS 1.3
/// `CertificateVerify` signature over `signed_content`.
///
/// `rustls-webpki` performs validity-time, chain-signature, basic-constraints, serverAuth EKU,
/// intermediate EKU chaining, and name-constraints processing. The additional sunset pass inspects
/// the actual verified path returned by webpki, not merely the transmitted certificates.
#[allow(clippy::too_many_arguments)]
pub fn verify_server_certificate(
    hostname: &str,
    chain: &[Vec<u8>],
    signature_scheme: u16,
    signature: &[u8],
    signed_content: &[u8],
    now_unix: u64,
    policy: P256CaPolicy,
    roots: &Roots,
) -> Result<CertificateChainReport> {
    verify(hostname, chain, Some((signature_scheme, signature, signed_content)), now_unix, policy, roots)
}

/// The chain checks of [`verify_server_certificate`] without a `CertificateVerify`: what a third
/// party can re-check of a certificate chain carried in a receipt, under its own trust anchors.
pub fn verify_chain(hostname: &str, chain: &[Vec<u8>], now_unix: u64, policy: P256CaPolicy, roots: &Roots) -> Result<CertificateChainReport> {
    verify(hostname, chain, None, now_unix, policy, roots)
}

fn verify(
    hostname: &str,
    chain: &[Vec<u8>],
    certificate_verify: Option<(u16, &[u8], &[u8])>,
    now_unix: u64,
    policy: P256CaPolicy,
    roots: &Roots,
) -> Result<CertificateChainReport> {
    if chain.is_empty() {
        return certificate("empty certificate chain");
    }
    if hostname.is_empty() || hostname.len() > 253 || hostname.bytes().any(|b| b == 0) {
        return certificate("invalid DNS hostname for WebPKI verification");
    }

    let leaf_der = CertificateDer::from(chain[0].as_slice());
    let intermediates: Vec<CertificateDer<'_>> = chain[1..].iter().map(|c| CertificateDer::from(c.as_slice())).collect();
    let leaf = EndEntityCert::try_from(&leaf_der).map_err(|e| Error::Certificate(format!("leaf certificate is not parseable X.509: {e:?}")))?;
    let server_name = ServerName::try_from(hostname).map_err(|e| Error::Certificate(format!("invalid server name for WebPKI: {e:?}")))?;
    let time = UnixTime::since_unix_epoch(Duration::from_secs(now_unix));
    let custom_der: Vec<CertificateDer<'_>> = match roots {
        Roots::Mozilla => Vec::new(),
        Roots::Custom(ders) => ders.iter().map(|d| CertificateDer::from(d.as_slice())).collect(),
    };
    let custom: Vec<rustls_pki_types::TrustAnchor<'_>> = custom_der
        .iter()
        .map(|d| webpki::anchor_from_trusted_cert(d).map_err(|e| Error::Certificate(format!("unusable trust anchor: {e:?}"))))
        .collect::<Result<_>>()?;
    let anchors: &[rustls_pki_types::TrustAnchor<'_>] = match roots {
        Roots::Mozilla => webpki_roots::TLS_SERVER_ROOTS,
        Roots::Custom(_) => &custom,
    };
    let path = leaf
        .verify_for_usage(crate::sigalgs::ALL, anchors, &intermediates, time, KeyUsage::server_auth(), None, None)
        .map_err(|e| Error::Certificate(format!("WebPKI path validation failed: {e:?}")))?;
    leaf.verify_is_valid_for_subject_name(&server_name)
        .map_err(|e| Error::Certificate(format!("certificate SAN does not match {hostname}: {e:?}")))?;

    if let Some((signature_scheme, signature, signed_content)) = certificate_verify {
        let sig_alg = map_cert_verify_scheme(signature_scheme)?;
        leaf.verify_signature(sig_alg, signed_content, signature)
            .map_err(|e| Error::Certificate(format!("TLS 1.3 CertificateVerify signature invalid: {e:?}")))?;
    }

    // A `TrustAnchor` keeps its SubjectPublicKeyInfo without the outer SEQUENCE; webpki puts it back.
    let anchor_spki = webpki::spki_for_anchor(path.anchor());
    let mut p256_ca = is_p256_spki(anchor_spki.as_ref());
    let mut verified_intermediate_count = 0;
    for intermediate in path.intermediate_certificates() {
        verified_intermediate_count += 1;
        p256_ca |= is_p256_spki(intermediate.subject_public_key_info().as_ref());
    }
    let enforce = match policy {
        P256CaPolicy::ChromeSunset2027 => now_unix >= CHROME_P256_CA_SUNSET_UNIX,
        P256CaPolicy::RejectP256CaRoots => true,
        P256CaPolicy::ReportOnly => false,
    };
    if enforce && p256_ca {
        return Err(Error::Policy(format!(
            "verified certificate path uses a P-256 CA key, distrusted by Chrome policy at {}",
            if policy == P256CaPolicy::RejectP256CaRoots { "the requested early-enforcement time" } else { "2027-03-15" }
        )));
    }

    Ok(CertificateChainReport {
        chain_len: chain.len(),
        verified_intermediate_count,
        trust_anchor_spki_sha3_256: sha3_256_parts(&[anchor_spki.as_ref()]),
        p256_ca_key_in_verified_path: p256_ca,
        policy,
        verified_at_unix: now_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_sunset_timestamp_is_2027_03_15() {
        // 2027-01-01T00Z is 1798761600; March 15 follows 31 January + 28 February + 14 March days.
        assert_eq!(CHROME_P256_CA_SUNSET_UNIX, 1_798_761_600 + (31 + 28 + 14) * 86_400);
    }

    #[test]
    fn p256_spki_oid_detection_is_exact() {
        // DER SubjectPublicKeyInfo with algorithm id-ecPublicKey + explicit secp256r1 parameters.
        let mut p256 = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00, 0x04,
        ];
        p256.extend_from_slice(&[1u8; 64]);
        assert!(is_p256_spki(&p256));
        // secp384r1 parameters 1.3.132.0.34 encode as 2b 81 04 00 22 and must not match.
        let mut p384 = p256.clone();
        p384[18] = 0x05;
        p384[19] = 0x2b;
        p384[20] = 0x81;
        p384[21] = 0x04;
        p384[22] = 0x00;
        p384[23] = 0x22;
        assert!(!is_p256_spki(&p384));
    }

    /// The trust anchor's own key is on the verified path: when it is the only P-256 CA key there, the
    /// sunset policy still sees it, and the report names the anchor's SubjectPublicKeyInfo as DER.
    #[test]
    fn a_p256_trust_anchor_counts_as_a_p256_ca_key() {
        use x509_parser::pem::Pem;
        use x509_parser::prelude::X509Certificate;
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
        let t: u64 = std::fs::read_to_string(format!("{dir}/chains-captured-unix.txt")).unwrap().trim().parse().unwrap();
        let pem = std::fs::read(format!("{dir}/chain-github.com.pem")).unwrap();
        let chain: Vec<Vec<u8>> = Pem::iter_from_buffer(&pem).map(|p| p.unwrap().contents).collect();
        // chain[1], Sectigo's DV E36, holds a P-256 key. As the only root, it is the path's only CA.
        let (_, ca) = X509Certificate::from_der(&chain[1]).unwrap();
        let roots = Roots::Custom(vec![chain[1].clone()]);

        let r = verify_chain("github.com", &chain[..1], t, P256CaPolicy::ReportOnly, &roots).unwrap();
        assert_eq!(r.verified_intermediate_count, 0);
        assert!(r.p256_ca_key_in_verified_path);
        assert_eq!(r.trust_anchor_spki_sha3_256, sha3_256_parts(&[ca.tbs_certificate.subject_pki.raw]));
        assert!(matches!(verify_chain("github.com", &chain[..1], t, P256CaPolicy::RejectP256CaRoots, &roots), Err(Error::Policy(_))));
    }
}
