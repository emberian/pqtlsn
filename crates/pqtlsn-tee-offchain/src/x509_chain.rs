// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Pure-Rust X.509 certificate-chain and CRL verification primitives.
//!
//! Dispatches signature verification explicitly by OID (fail-closed on any unsupported
//! algorithm), covering the two algorithms AMD SEV-SNP (RSASSA-PSS) and AWS Nitro Enclaves
//! (ECDSA-P384-SHA384) sign with, without native C/assembly crypto backends.
//!
//! pqtlsn trim: the Intel (ECDSA-P256) and RSA PKCS#1 v1.5 arms and the WebPKI server-auth path
//! (EKU, name constraints) of the source are removed; nothing here verifies them.

use sha2::{Sha256, Sha384, Sha512};
use thiserror::Error;
use x509_parser::prelude::*;

/// `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`) — AMD ARK/ASK/VCEK/CRL signing algorithm
/// (RSA-4096, MGF1-SHA-384, salt length 48) and WebPKI `rsa_pss_rsae_*` links. Its
/// `RSASSA-PSS-params` are read and validated per signature ([`rsa_pss_params`]).
pub const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
/// `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`) — AWS Nitro Enclaves root/int/leaf chain.
pub const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";

/// Maximum X.509 certificate chain depth accepted (bounds DoS amplification).
pub const MAX_CHAIN_LEN: usize = 8;
/// Minimum RSA modulus length accepted for X.509 signatures (2048 bits).
const MIN_RSA_MODULUS_BYTES: usize = 256;
/// RFC 5280 `deltaCRLIndicator` extension OID (`2.5.29.27`).
const OID_DELTA_CRL_INDICATOR: &str = "2.5.29.27";
/// RFC 5280 `issuingDistributionPoint` extension OID (`2.5.29.28`).
const OID_ISSUING_DISTRIBUTION_POINT: &str = "2.5.29.28";

/// Errors returned when validating X.509 CRLs against a verified certificate path.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CrlError {
    #[error("CRL parse: {0}")]
    Parse(String),
    #[error("CRL issuer does not match any CA certificate in the verified chain")]
    IssuerUnknown,
    #[error("CRL signature: {0}")]
    Signature(String),
    #[error("CRL not current: {0}")]
    NotCurrent(String),
    #[error("{cert} certificate is REVOKED by a configured CRL")]
    Revoked { cert: &'static str },
    #[error("no CRL covering the {cert} certificate is configured")]
    Missing { cert: &'static str },
}

/// Strictly parse one DER-encoded X.509 certificate, refusing trailing bytes.
pub fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>, String> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|e| format!("certificate parse: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing bytes after certificate".into());
    }
    Ok(cert)
}

/// Decode all `CERTIFICATE` PEM blocks from `pem_bytes`, failing closed on malformed PEM or
/// non-`CERTIFICATE` labels.
pub fn pem_certs(pem_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for block in x509_parser::pem::Pem::iter_from_buffer(pem_bytes) {
        let block = block.map_err(|e| format!("PEM parse: {e}"))?;
        if block.label != "CERTIFICATE" {
            return Err(format!("PEM block label is {:?}, expected CERTIFICATE", block.label));
        }
        out.push(block.contents);
    }
    Ok(out)
}

/// Decode a single PEM `CERTIFICATE` block to its DER bytes.
pub fn pem_cert_to_der(pem: &str, what: &str) -> Result<Vec<u8>, String> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|e| format!("{what} PEM parse: {e}"))?;
    if block.label != "CERTIFICATE" {
        return Err(format!("{what} PEM label is {:?}, expected CERTIFICATE", block.label));
    }
    Ok(block.contents)
}

/// Extract the root certificate from a user-supplied file: a PEM bundle's last `CERTIFICATE`
/// block, or the whole file when DER-encoded. Validates that the result parses as X.509.
pub fn root_certificate(file: &[u8]) -> Result<Vec<u8>, String> {
    let der = if file.starts_with(b"-----BEGIN") {
        let mut certs = pem_certs(file)?;
        certs.pop().ok_or("no certificate in the PEM file")?
    } else {
        file.to_vec()
    };
    parse_cert(&der)?;
    Ok(der)
}

/// Extract an ECDSA P-384 verifying key from an X.509 certificate's `SubjectPublicKeyInfo`.
pub fn p384_key(cert: &X509Certificate<'_>) -> Result<p384::ecdsa::VerifyingKey, String> {
    p384::ecdsa::VerifyingKey::from_sec1_bytes(cert.public_key().subject_public_key.data.as_ref()).map_err(|e| format!("P-384 key: {e}"))
}

/// `id-sha256`, `id-sha384`, `id-sha512` (NIST hash OIDs, RFC 4055 §2.1).
const OID_HASH_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_HASH_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_HASH_SHA512: &str = "2.16.840.1.101.3.4.2.3";
/// `id-mgf1` (`1.2.840.113549.1.1.8`, RFC 8017 §B.2.1).
const OID_MGF1: &str = "1.2.840.113549.1.1.8";

/// The hash of an RSASSA-PSS signature, read from its `RSASSA-PSS-params`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PssHash {
    Sha256,
    Sha384,
    Sha512,
}

impl PssHash {
    /// The digest length in bytes, which is also the only salt length accepted.
    pub const fn digest_len(self) -> usize {
        match self {
            PssHash::Sha256 => 32,
            PssHash::Sha384 => 48,
            PssHash::Sha512 => 64,
        }
    }

    fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_HASH_SHA256 => Some(PssHash::Sha256),
            OID_HASH_SHA384 => Some(PssHash::Sha384),
            OID_HASH_SHA512 => Some(PssHash::Sha512),
            _ => None,
        }
    }
}

/// Read and validate the `RSASSA-PSS-params` (RFC 4055 §3.1) of an `id-RSASSA-PSS`
/// `AlgorithmIdentifier`. The parameters are mandatory and must name, explicitly:
///
/// * `hashAlgorithm` SHA-256, SHA-384 or SHA-512 (the RFC 4055 default, SHA-1, is refused);
/// * `maskGenAlgorithm` `id-mgf1` over the **same** hash;
/// * `saltLength` equal to the digest length (the profile of RFC 8446 `rsa_pss_*` and of the
///   WebPKI; RFC 4055 recommends it);
/// * `trailerField` 1.
///
/// Anything else fails closed, so the encoded parameters are both honoured and validated.
pub fn rsa_pss_params(alg: &AlgorithmIdentifier<'_>) -> Result<PssHash, String> {
    use x509_parser::signature_algorithm::SignatureAlgorithm;

    if alg.algorithm.to_id_string() != OID_RSASSA_PSS {
        return Err("not an id-RSASSA-PSS algorithm identifier".into());
    }
    let params = match SignatureAlgorithm::try_from(alg) {
        Ok(SignatureAlgorithm::RSASSA_PSS(params)) => params,
        _ => return Err("missing or malformed RSASSA-PSS-params".into()),
    };
    let Some(hash_alg) = params.hash_algorithm() else {
        return Err("RSASSA-PSS-params omit hashAlgorithm (SHA-1 default refused)".into());
    };
    let hash_oid = hash_alg.algorithm.to_id_string();
    let hash = PssHash::from_oid(&hash_oid).ok_or_else(|| format!("RSASSA-PSS hashAlgorithm {hash_oid} is not SHA-256/384/512"))?;
    if params.mask_gen_algorithm_raw().is_none() {
        return Err("RSASSA-PSS-params omit maskGenAlgorithm (MGF1-SHA-1 default refused)".into());
    }
    let mgf = params.mask_gen_algorithm().map_err(|e| format!("malformed RSASSA-PSS maskGenAlgorithm: {e}"))?;
    if mgf.mgf.to_id_string() != OID_MGF1 {
        return Err(format!("RSASSA-PSS maskGenAlgorithm {} is not MGF1", mgf.mgf));
    }
    if mgf.hash.to_id_string() != hash_oid {
        return Err(format!("RSASSA-PSS MGF1 hash {} differs from the message hash {hash_oid}", mgf.hash));
    }
    if params.salt_length() as usize != hash.digest_len() {
        return Err(format!("RSASSA-PSS saltLength {} differs from the {}-byte digest", params.salt_length(), hash.digest_len()));
    }
    if params.trailer_field() != 1 {
        return Err(format!("RSASSA-PSS trailerField {} is not 1", params.trailer_field()));
    }
    Ok(hash)
}

/// Verify an RSASSA-PSS signature with MGF1 over `hash` and salt length = digest length.
///
/// `issuer_spki` is the issuer's `SubjectPublicKeyInfo.subjectPublicKey` bit-string bytes
/// (PKCS#1 DER `RSAPublicKey`); `message` is the signed TBS DER; `signature` is the raw
/// signature. The modulus must be at least 2048 bits.
pub fn verify_rsa_pss(hash: PssHash, issuer_spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    use rsa::pkcs1::DecodeRsaPublicKey;
    use rsa::pss::{Signature as PssSignature, VerifyingKey};
    use rsa::signature::Verifier;

    let pk = rsa::RsaPublicKey::from_pkcs1_der(issuer_spki).map_err(|e| format!("issuer RSA public key (PKCS#1) decode: {e}"))?;
    if rsa::traits::PublicKeyParts::size(&pk) < MIN_RSA_MODULUS_BYTES {
        return Err(format!("RSA modulus too small ({} bits, minimum {})", rsa::traits::PublicKeyParts::size(&pk) * 8, MIN_RSA_MODULUS_BYTES * 8));
    }
    let sig = PssSignature::try_from(signature).map_err(|e| format!("PSS signature decode: {e}"))?;
    let salt = hash.digest_len();
    let verified = match hash {
        PssHash::Sha256 => VerifyingKey::<Sha256>::new_with_salt_len(pk, salt).verify(message, &sig),
        PssHash::Sha384 => VerifyingKey::<Sha384>::new_with_salt_len(pk, salt).verify(message, &sig),
        PssHash::Sha512 => VerifyingKey::<Sha512>::new_with_salt_len(pk, salt).verify(message, &sig),
    };
    verified.map_err(|e| format!("RSA-PSS-{hash:?} signature verify FAILED: {e}"))
}

/// Verify an **RSASSA-PSS / SHA-384** signature (MGF1-SHA-384, salt 48): the AMD
/// ARK/ASK/VCEK/CRL profile, for callers that hold no `AlgorithmIdentifier`.
pub fn verify_rsa_pss_sha384(issuer_spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    verify_rsa_pss(PssHash::Sha384, issuer_spki, message, signature)
}

/// Verify TBS DER bytes against `issuer`'s public key, dispatching strictly on the signature
/// `AlgorithmIdentifier`. For `id-RSASSA-PSS` the encoded parameters are read and validated
/// ([`rsa_pss_params`]). Fails closed on any unrecognized algorithm OID.
pub fn verify_tbs_signature(sig_alg: &AlgorithmIdentifier<'_>, issuer: &X509Certificate<'_>, tbs: &[u8], signature: &[u8]) -> Result<(), String> {
    let sig_alg_oid = sig_alg.algorithm.to_id_string();
    match sig_alg_oid.as_str() {
        OID_RSASSA_PSS => verify_rsa_pss(rsa_pss_params(sig_alg)?, issuer.public_key().subject_public_key.data.as_ref(), tbs, signature),
        OID_ECDSA_SHA384 => {
            use p384::ecdsa::signature::Verifier;
            let vk = p384_key(issuer)?;
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(|e| format!("ECDSA-SHA384 DER signature decode: {e}"))?;
            vk.verify(tbs, &sig).map_err(|e| format!("ECDSA-SHA384 signature verify FAILED: {e}"))
        }
        other => Err(format!("unsupported X.509 signature algorithm OID {other}")),
    }
}

/// Verify that an X.509 certificate is permitted to act as an end-entity signing leaf:
/// `BasicConstraints.cA` MUST be `false` (not a CA), and if a `KeyUsage` extension is present it
/// MUST permit `digitalSignature`.
pub fn check_end_entity_signing_leaf(cert: &X509Certificate<'_>) -> Result<(), String> {
    if cert.is_ca() {
        return Err("leaf certificate must not be a CA".into());
    }
    match cert.key_usage() {
        Ok(Some(ku)) if !ku.value.digital_signature() => Err("leaf certificate KeyUsage does not permit digitalSignature".into()),
        Err(e) => Err(format!("malformed leaf KeyUsage extension: {e}")),
        _ => Ok(()),
    }
}

/// Verify that a CA certificate satisfies `BasicConstraints` (`cA = true`, `pathLenConstraint`
/// respected for `sub_ca_count` intermediate CAs below it) and, when `KeyUsage` is present,
/// permits `keyCertSign`.
pub fn check_ca_constraints(ca: &X509Certificate<'_>, sub_ca_count: usize) -> Result<(), String> {
    match ca.basic_constraints() {
        Ok(Some(bc)) => {
            if !bc.value.ca {
                return Err("issuer is not a CA".into());
            }
            if let Some(max_len) = bc.value.path_len_constraint {
                if sub_ca_count > max_len as usize {
                    return Err(format!("CA pathLenConstraint exceeded ({sub_ca_count} intermediate CAs > limit {max_len})"));
                }
            }
        }
        Ok(None) => return Err("issuer lacks BasicConstraints CA=true".into()),
        Err(e) => return Err(format!("malformed CA BasicConstraints extension: {e}")),
    }
    match ca.key_usage() {
        Ok(Some(ku)) if !ku.value.key_cert_sign() => Err("CA KeyUsage does not permit keyCertSign".into()),
        Err(e) => Err(format!("malformed CA KeyUsage extension: {e}")),
        _ => Ok(()),
    }
}

/// Verify one certificate-chain link:
/// 1. `child.issuer() == issuer.subject()`.
/// 2. RFC 5280 §4.1.1.2: outer `signatureAlgorithm` equals `tbsCertificate.signature`.
/// 3. If `issuer` carries `KeyUsage`, it permits `keyCertSign`.
/// 4. `child`'s signature verifies under `issuer`'s public key.
pub fn verify_cert_link(child: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Result<(), String> {
    if child.issuer() != issuer.subject() {
        return Err("issuer name does not match the next certificate's subject".into());
    }
    if child.signature_algorithm != child.tbs_certificate.signature {
        return Err("certificate outer signatureAlgorithm does not match tbsCertificate.signature".into());
    }
    match issuer.key_usage() {
        Ok(Some(ku)) if !ku.value.key_cert_sign() => {
            return Err("issuer KeyUsage does not permit keyCertSign".into());
        }
        Err(e) => return Err(format!("malformed issuer KeyUsage extension: {e}")),
        _ => {}
    }
    verify_tbs_signature(&child.signature_algorithm, issuer, child.tbs_certificate.as_ref(), child.signature_value.data.as_ref())
}

/// Walk `chain` (leaf first, root last) once, verifying every link signature once and checking
/// certificate validity at every timestamp in `at_unix_times`:
/// 1. `1 <= chain.len() <= MAX_CHAIN_LEN` and root (`chain.last()`) is byte-identical to an anchor.
/// 2. Every certificate parses strictly and is valid at every `(label, unix_time)` in `at_unix_times`.
/// 3. Every issuer (root and intermediates) has `BasicConstraints` `cA = true`, respects
///    `pathLenConstraint`, and (when `KeyUsage` is present) sets `keyCertSign`.
/// 4. Every link (including root self-signature) matches issuer/subject DN, matches inner/outer
///    signature algorithms, and verifies cryptographically.
pub fn verify_chain_at_times(chain: &[&[u8]], anchors: &[Vec<u8>], at_unix_times: &[(Option<&str>, i64)]) -> Result<(), String> {
    if chain.is_empty() {
        return Err("empty certificate chain".into());
    }
    if chain.len() > MAX_CHAIN_LEN {
        return Err(format!("certificate chain length {} exceeds maximum {MAX_CHAIN_LEN}", chain.len()));
    }
    let root = chain.last().ok_or("empty certificate chain")?;
    if !anchors.iter().any(|a| a.as_slice() == *root) {
        return Err("chain does not end at a pinned root".into());
    }
    let times: Vec<(Option<&str>, ASN1Time)> = at_unix_times
        .iter()
        .map(|&(label, ts)| ASN1Time::from_timestamp(ts).map(|t| (label, t)).map_err(|e| format!("verification time: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let parsed: Vec<X509Certificate<'_>> = chain.iter().map(|d| parse_cert(d)).collect::<Result<Vec<_>, _>>()?;
    for (i, cert) in parsed.iter().enumerate() {
        for &(label, at) in &times {
            if !cert.validity().is_valid_at(at) {
                return Err(match label {
                    Some(lbl) => {
                        format!("{lbl}: certificate {i} is not valid at the verification time")
                    }
                    None => format!("certificate {i} is not valid at the verification time"),
                });
            }
        }
        let issuer_idx = if i + 1 < parsed.len() { i + 1 } else { i };
        let issuer = &parsed[issuer_idx];
        // Number of intermediate CA certificates strictly below `issuer` in the chain.
        let sub_ca_count = if i + 1 < parsed.len() { i } else { i.saturating_sub(1) };
        check_ca_constraints(issuer, sub_ca_count).map_err(|e| format!("issuer of certificate {i}: {e}"))?;
        verify_cert_link(cert, issuer).map_err(|e| format!("chain link {i}: {e}"))?;
    }
    Ok(())
}

/// Walk `chain` (leaf first, root last) at a single timestamp `at_unix`.
pub fn verify_chain(chain: &[&[u8]], anchors: &[Vec<u8>], at_unix: i64) -> Result<(), String> {
    verify_chain_at_times(chain, anchors, &[(None, at_unix)])
}

/// Read one DER TLV with a single-byte tag: `(tag, contents, rest)`. Definite lengths only
/// (DER), minimal long-form lengths up to 4 bytes.
pub fn der_tlv(i: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if i.len() < 2 {
        return Err("truncated DER header".into());
    }
    let tag = i[0];
    let (len, hdr) = match i[1] {
        n if n < 0x80 => (n as usize, 2usize),
        0x80 => return Err("indefinite length is not DER".into()),
        n => {
            let k = (n & 0x7f) as usize;
            if k > 4 || i.len() < 2 + k {
                return Err("bad DER long-form length".into());
            }
            let mut len = 0usize;
            for &b in &i[2..2 + k] {
                len = (len << 8) | b as usize;
            }
            if len < 0x80 || i[2] == 0 {
                return Err("non-minimal DER length".into());
            }
            (len, 2 + k)
        }
    };
    let end = hdr.checked_add(len).ok_or("DER length overflow")?;
    if i.len() < end {
        return Err("DER contents truncated".into());
    }
    Ok((tag, &i[hdr..end], &i[end..]))
}

/// Extract the signed-TBS DER bytes of a DER `CertificateList` (its first inner SEQUENCE).
pub fn crl_tbs_der(crl_der: &[u8]) -> Result<&[u8], String> {
    let (tag, outer, rest_outer) = der_tlv(crl_der)?;
    if tag != 0x30 || !rest_outer.is_empty() {
        return Err("CRL is not a single DER SEQUENCE".into());
    }
    let (tag, _, rest) = der_tlv(outer)?;
    if tag != 0x30 {
        return Err("CRL tbsCertList is not a SEQUENCE".into());
    }
    Ok(&outer[..outer.len() - rest.len()])
}

/// Verify a DER X.509 CRL against an already-verified certificate chain (leaf first, root last).
///
/// Finds the CA certificate in `chain[1..]` whose subject equals `crl.issuer()`, verifies the
/// CRL's signature under that CA's public key, enforces `thisUpdate <= at <= nextUpdate` (refusing
/// missing or expired `nextUpdate`), and refuses if the immediate child certificate's serial
/// appears on the CRL.
pub fn verify_crl_against_chain(crl_der: &[u8], chain: &[(&'static str, &X509Certificate<'_>)], at: ASN1Time) -> Result<(), CrlError> {
    let (rest, crl) = CertificateRevocationList::from_der(crl_der).map_err(|e| CrlError::Parse(e.to_string()))?;
    if !rest.is_empty() {
        return Err(CrlError::Parse("trailing bytes after CRL".into()));
    }

    // RFC 5280 §5.1.1.2: outer CRL signatureAlgorithm must match tbsCertList.signature.
    if crl.signature_algorithm != crl.tbs_cert_list.signature {
        return Err(CrlError::Signature("CRL outer signatureAlgorithm does not match tbsCertList.signature".into()));
    }
    // Fail closed on Delta CRLs and partitioned/indirect IssuingDistributionPoint CRLs, which
    // only cover a subset of revoked serials and must not silently clear revocation checks.
    for ext in crl.extensions() {
        let oid = ext.oid.to_id_string();
        if oid == OID_DELTA_CRL_INDICATOR {
            return Err(CrlError::Parse("delta CRLs are not supported".into()));
        }
        if oid == OID_ISSUING_DISTRIBUTION_POINT && ext.critical {
            return Err(CrlError::Parse("critical IssuingDistributionPoint partitioned/indirect CRL is not supported".into()));
        }
    }

    if crl.last_update() > at {
        return Err(CrlError::NotCurrent("thisUpdate is in the future".into()));
    }
    match crl.next_update() {
        None => return Err(CrlError::NotCurrent("no nextUpdate".into())),
        Some(n) if n < at => {
            return Err(CrlError::NotCurrent(format!("nextUpdate {n} has passed")));
        }
        Some(_) => {}
    }

    let tbs = crl_tbs_der(crl_der).map_err(CrlError::Signature)?;

    // Check every CA in chain[1..] whose subject equals crl.issuer() (not just the first DN hit).
    let mut matched_any = false;
    let mut last_sig_err: Option<String> = None;
    for i in 1..chain.len() {
        if crl.issuer() != chain[i].1.subject() {
            continue;
        }
        let issuer = chain[i].1;
        let subject = chain[i - 1].1;
        let subject_name = chain[i - 1].0;
        match issuer.key_usage() {
            Ok(Some(ku)) if !ku.value.crl_sign() => {
                return Err(CrlError::Signature("CRL issuer KeyUsage does not permit cRLSign".into()));
            }
            Err(e) => {
                return Err(CrlError::Signature(format!("malformed CRL issuer KeyUsage extension: {e}")));
            }
            _ => {}
        }
        match verify_tbs_signature(&crl.signature_algorithm, issuer, tbs, crl.signature_value.data.as_ref()) {
            Ok(()) => {
                matched_any = true;
                if crl.iter_revoked_certificates().any(|r| r.user_certificate == subject.serial) {
                    return Err(CrlError::Revoked { cert: subject_name });
                }
            }
            Err(e) => {
                last_sig_err = Some(e);
            }
        }
    }
    if !matched_any {
        return match last_sig_err {
            Some(e) => Err(CrlError::Signature(e)),
            None => Err(CrlError::IssuerUnknown),
        };
    }
    Ok(())
}

/// Verify a set of DER CRLs against an already-verified chain, optionally requiring complete
/// revocation coverage for every non-root certificate. With `require_complete`, each issuer in
/// `chain[1..]` must have issued at least one supplied CRL; consequently an ARK/root CRL alone
/// cannot silently leave the VCEK/PCK leaf unchecked. Every supplied CRL is still fully checked
/// for issuer signature, currency, supported scope, and immediate-child serial membership.
pub fn verify_crls_against_chain(
    crls: &[Vec<u8>],
    chain: &[(&'static str, &X509Certificate<'_>)],
    at: ASN1Time,
    require_complete: bool,
) -> Result<(), CrlError> {
    if chain.is_empty() {
        return Err(CrlError::Parse("empty certificate chain".into()));
    }
    for crl in crls {
        verify_crl_against_chain(crl, chain, at)?;
    }
    if !require_complete {
        return Ok(());
    }

    let mut issuer_names = Vec::with_capacity(crls.len());
    for der in crls {
        let (rest, crl) = CertificateRevocationList::from_der(der).map_err(|e| CrlError::Parse(e.to_string()))?;
        if !rest.is_empty() {
            return Err(CrlError::Parse("trailing bytes after CRL".into()));
        }
        issuer_names.push(crl.issuer().as_raw().to_vec());
    }
    for i in 1..chain.len() {
        let issuer = chain[i].1.subject().as_raw();
        if !issuer_names.iter().any(|name| name.as_slice() == issuer) {
            return Err(CrlError::Missing { cert: chain[i - 1].0 });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
            n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    const OID_PSS: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
    const OID_MGF1_DER: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
    const SHA1: &[u8] = &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];

    fn sha2(n: u8) -> Vec<u8> {
        vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n]
    }

    fn hash_alg(oid: &[u8]) -> Vec<u8> {
        tlv(0x30, &[oid, &[0x05, 0x00][..]].concat())
    }

    /// `AlgorithmIdentifier { id-RSASSA-PSS, RSASSA-PSS-params }` with each field optional.
    fn pss_alg(hash: Option<&[u8]>, mgf_hash: Option<&[u8]>, salt: Option<u8>, trailer: Option<u8>) -> Vec<u8> {
        let mut params = Vec::new();
        if let Some(h) = hash {
            params.extend(tlv(0xA0, &hash_alg(h)));
        }
        if let Some(h) = mgf_hash {
            params.extend(tlv(0xA1, &tlv(0x30, &[OID_MGF1_DER, &hash_alg(h)[..]].concat())));
        }
        if let Some(s) = salt {
            params.extend(tlv(0xA2, &[0x02, 0x01, s]));
        }
        if let Some(t) = trailer {
            params.extend(tlv(0xA3, &[0x02, 0x01, t]));
        }
        tlv(0x30, &[OID_PSS, &tlv(0x30, &params)[..]].concat())
    }

    fn params_of(der: &[u8]) -> Result<PssHash, String> {
        let (rest, alg) = AlgorithmIdentifier::from_der(der).expect("algorithm identifier");
        assert!(rest.is_empty());
        rsa_pss_params(&alg)
    }

    #[test]
    fn rsa_pss_params_are_read_from_the_encoding_and_validated() {
        let (s256, s384, s512) = (sha2(1), sha2(2), sha2(3));
        // The three profiles are read from the parameters, not assumed.
        assert_eq!(params_of(&pss_alg(Some(&s256), Some(&s256), Some(32), None)), Ok(PssHash::Sha256));
        assert_eq!(params_of(&pss_alg(Some(&s384), Some(&s384), Some(48), Some(1))), Ok(PssHash::Sha384));
        assert_eq!(params_of(&pss_alg(Some(&s512), Some(&s512), Some(64), None)), Ok(PssHash::Sha512));
        // Salt other than the digest length; MGF1 over another hash; the SHA-1 defaults
        // (omitted hashAlgorithm, omitted maskGenAlgorithm, explicit SHA-1); a bad trailer.
        assert!(params_of(&pss_alg(Some(&s256), Some(&s256), Some(20), None)).is_err());
        assert!(params_of(&pss_alg(Some(&s384), Some(&s384), Some(32), None)).is_err());
        assert!(params_of(&pss_alg(Some(&s256), Some(&s384), Some(32), None)).is_err());
        assert!(params_of(&pss_alg(None, Some(&s256), Some(32), None)).is_err());
        assert!(params_of(&pss_alg(Some(&s256), None, Some(32), None)).is_err());
        assert!(params_of(&pss_alg(Some(SHA1), Some(SHA1), Some(20), None)).is_err());
        assert!(params_of(&pss_alg(Some(&s256), Some(&s256), Some(32), Some(2))).is_err());
        // An id-RSASSA-PSS identifier with no parameters at all.
        assert!(params_of(&tlv(0x30, OID_PSS)).is_err());
    }

    #[test]
    fn rsa_pss_sha256_and_sha512_links_verify_only_under_their_own_hash() {
        use rsa::pkcs1::EncodeRsaPublicKey;
        use rsa::pss::SigningKey;
        use rsa::signature::{RandomizedSigner, SignatureEncoding};

        let mut rng = rand::thread_rng();
        let sk = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
        let spki = sk.to_public_key().to_pkcs1_der().unwrap().as_bytes().to_vec();
        let tbs = b"stand-in TBS DER for a WebPKI rsa_pss_rsae link";
        let sig256 = SigningKey::<Sha256>::new(sk.clone()).sign_with_rng(&mut rng, tbs).to_vec();
        let sig512 = SigningKey::<Sha512>::new(sk).sign_with_rng(&mut rng, tbs).to_vec();
        verify_rsa_pss(PssHash::Sha256, &spki, tbs, &sig256).expect("PSS-SHA256 verifies");
        verify_rsa_pss(PssHash::Sha512, &spki, tbs, &sig512).expect("PSS-SHA512 verifies");
        // The old verifier treated every PSS link as SHA-384/48: neither verifies that way.
        assert!(verify_rsa_pss(PssHash::Sha384, &spki, tbs, &sig256).is_err());
        assert!(verify_rsa_pss(PssHash::Sha384, &spki, tbs, &sig512).is_err());
        assert!(verify_rsa_pss(PssHash::Sha512, &spki, tbs, &sig256).is_err());
    }
}
