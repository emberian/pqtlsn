// SPDX-License-Identifier: Apache-2.0 OR MIT
//! AMD SEV-SNP certificate-chain trust, AMD KDS pinned roots (Milan / Genoa / Turin), VCEK
//! X.509 extension corroboration, and CRL revocation checks.
//!
//! ## Pinned roots (provenance)
//!
//! Embedded KDS `cert_chain` responses (two PEM `CERTIFICATE` blocks: ASK then self-signed ARK,
//! RSA-4096 signed with RSASSA-PSS / MGF1-SHA-384):
//! - Milan ARK SHA-256: `69D063B45344D26A2E94E1F4210DE49EF555308287D4C174445C95639A540BCD`
//! - Genoa ARK SHA-256: `4C6598D19C18719C5DFD4A7D335F674E5BFE1D8F800CEA2CF270C10D103DB2F1`
//! - Turin ARK SHA-256: `1F084161A44BB6D93778A904877D4819CAFA5D05EF4193B2DED9DD9C73DD3F6A`

use p384::ecdsa::VerifyingKey;
use thiserror::Error;
use x509_parser::prelude::*;

use crate::x509_chain::{
    check_ca_constraints, check_end_entity_signing_leaf, der_tlv, p384_key, parse_cert, pem_cert_to_der, pem_certs, verify_cert_link,
    verify_crls_against_chain, CrlError,
};

pub use crate::x509_chain::verify_rsa_pss_sha384;

/// A parsed AMD SEV-SNP `TCB_VERSION`: the four security patch levels present on every product
/// line, plus Turin's `fmc` level (always 0 on Milan/Genoa).
///
/// Wire byte layout (SEV-SNP ABI specification):
/// - Milan / Genoa: `[0]=bootloader, [1]=tee, [6]=snp, [7]=microcode`
/// - Turin:         `[0]=fmc, [1]=bootloader, [2]=tee, [3]=snp, [7]=microcode`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcbVersion {
    pub fmc: u8,
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

impl TcbVersion {
    /// All-zero floor, accepted only through an explicit offline/test policy opt-out.
    pub const ZERO: TcbVersion = TcbVersion { fmc: 0, bootloader: 0, tee: 0, snp: 0, microcode: 0 };

    /// Decode a report's 8-byte little-endian `TCB_VERSION` under `product`'s layout.
    pub fn from_report_bytes(b: [u8; 8], product: SnpProduct) -> TcbVersion {
        match product {
            SnpProduct::Milan | SnpProduct::Genoa => TcbVersion { fmc: 0, bootloader: b[0], tee: b[1], snp: b[6], microcode: b[7] },
            SnpProduct::Turin => TcbVersion { fmc: b[0], bootloader: b[1], tee: b[2], snp: b[3], microcode: b[7] },
        }
    }

    /// Encode under `product`'s layout (reserved bytes zero).
    pub fn to_report_bytes(&self, product: SnpProduct) -> [u8; 8] {
        let mut b = [0u8; 8];
        match product {
            SnpProduct::Milan | SnpProduct::Genoa => {
                b[0] = self.bootloader;
                b[1] = self.tee;
                b[6] = self.snp;
                b[7] = self.microcode;
            }
            SnpProduct::Turin => {
                b[0] = self.fmc;
                b[1] = self.bootloader;
                b[2] = self.tee;
                b[3] = self.snp;
                b[7] = self.microcode;
            }
        }
        b
    }

    /// True iff every component is at least `min`.
    pub fn meets(&self, min: &TcbVersion) -> bool {
        self.fmc >= min.fmc && self.bootloader >= min.bootloader && self.tee >= min.tee && self.snp >= min.snp && self.microcode >= min.microcode
    }
}

// AMD VCEK X.509 extension OIDs under enterprise arc 1.3.6.1.4.1.3704 (AMD pub. 57230).
pub const OID_VCEK_BL_SPL: &str = "1.3.6.1.4.1.3704.1.3.1";
pub const OID_VCEK_TEE_SPL: &str = "1.3.6.1.4.1.3704.1.3.2";
pub const OID_VCEK_SNP_SPL: &str = "1.3.6.1.4.1.3704.1.3.3";
pub const OID_VCEK_UCODE_SPL: &str = "1.3.6.1.4.1.3704.1.3.8";
pub const OID_VCEK_FMC_SPL: &str = "1.3.6.1.4.1.3704.1.3.9";
pub const OID_VCEK_HW_ID: &str = "1.3.6.1.4.1.3704.1.4";

/// Length of the `hwID` VCEK extension and the report's `CHIP_ID` field.
pub const HW_ID_LEN: usize = 64;

/// Failure modes of the `VCEK <- ASK <- ARK` trust path.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnpChainError {
    #[error("no VCEK certificate appended to the SNP report bytes")]
    NoVcek,
    #[error("chain does not end at a pinned root")]
    UnpinnedRoot,
    #[error("{what} parse: {detail}")]
    Parse { what: &'static str, detail: String },
    #[error("{cert} certificate is not valid at the verification time")]
    NotValidAtTime { cert: &'static str },
    #[error("{cert} certificate is not a CA")]
    NotACa { cert: &'static str },
    #[error("{link} signature: {detail}")]
    LinkSignature { link: &'static str, detail: String },
    #[error("VCEK P-384 key: {0}")]
    VcekKey(String),
    #[error("VCEK certificate lacks the AMD {name} extension")]
    VcekExtensionMissing { name: &'static str },
    #[error("VCEK certificate carries the AMD {name} extension twice")]
    VcekExtensionDuplicate { name: &'static str },
    #[error("VCEK AMD {name} extension malformed: {detail}")]
    VcekExtensionMalformed { name: &'static str, detail: String },
    #[error("SNP CRL issuer is neither the pinned ARK nor the pinned ASK")]
    CrlIssuerUnknown,
    #[error("SNP CRL signature: {0}")]
    CrlSignature(String),
    #[error("SNP CRL not current: {0}")]
    CrlNotCurrent(String),
    #[error("{cert} certificate is REVOKED by a configured AMD CRL")]
    Revoked { cert: &'static str },
    #[error("no AMD CRL covering the {cert} certificate is configured")]
    MissingCrl { cert: &'static str },
}

impl From<CrlError> for SnpChainError {
    fn from(e: CrlError) -> Self {
        match e {
            CrlError::Parse(detail) => SnpChainError::Parse { what: "SNP CRL", detail },
            CrlError::IssuerUnknown => SnpChainError::CrlIssuerUnknown,
            CrlError::Signature(s) => SnpChainError::CrlSignature(s),
            CrlError::NotCurrent(s) => SnpChainError::CrlNotCurrent(s),
            CrlError::Revoked { cert } => SnpChainError::Revoked { cert },
            CrlError::Missing { cert } => SnpChainError::MissingCrl { cert },
        }
    }
}

/// Pinned AMD roots (ARK + ASK) for one SEV-SNP product line, plus optional DER CRLs.
#[derive(Debug, Clone)]
pub struct SnpTrust {
    pub ark_der: Vec<u8>,
    pub ask_der: Vec<u8>,
    pub product: SnpProduct,
    pub crls: Vec<Vec<u8>>,
}

/// AMD KDS URL serving the ASK+ARK PEM chain for `product`.
pub fn amd_kds_cert_chain_url(product: &str) -> String {
    format!("https://kdsintf.amd.com/vcek/v1/{product}/cert_chain")
}

/// AMD KDS URL serving the ARK-issued DER CRL for `product`.
pub fn amd_kds_crl_url(product: &str) -> String {
    format!("https://kdsintf.amd.com/vcek/v1/{product}/crl")
}

/// Supported AMD EPYC SEV-SNP product lines with embedded AMD KDS root chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SnpProduct {
    /// 3rd-gen EPYC (Zen 3).
    Milan,
    /// 4th-gen EPYC (Zen 4).
    Genoa,
    /// 5th-gen EPYC (Zen 5).
    Turin,
}

const AMD_MILAN_CERT_CHAIN_PEM: &str = include_str!("roots/amd_milan_cert_chain.pem");
const AMD_GENOA_CERT_CHAIN_PEM: &str = include_str!("roots/amd_genoa_cert_chain.pem");
const AMD_TURIN_CERT_CHAIN_PEM: &str = include_str!("roots/amd_turin_cert_chain.pem");

impl SnpProduct {
    pub fn name(self) -> &'static str {
        match self {
            SnpProduct::Milan => "Milan",
            SnpProduct::Genoa => "Genoa",
            SnpProduct::Turin => "Turin",
        }
    }

    pub fn cert_chain_pem(self) -> &'static str {
        match self {
            SnpProduct::Milan => AMD_MILAN_CERT_CHAIN_PEM,
            SnpProduct::Genoa => AMD_GENOA_CERT_CHAIN_PEM,
            SnpProduct::Turin => AMD_TURIN_CERT_CHAIN_PEM,
        }
    }

    pub fn cert_chain_url(self) -> String {
        amd_kds_cert_chain_url(self.name())
    }

    /// True iff this product's TCB carries an FMC patch level (Turin).
    pub fn has_fmc(self) -> bool {
        matches!(self, SnpProduct::Turin)
    }

    /// Identify an embedded product from an ARK certificate DER, if it matches one of the three
    /// pinned AMD roots.
    pub fn from_embedded_ark(ark_der: &[u8]) -> Option<SnpProduct> {
        for p in [SnpProduct::Milan, SnpProduct::Genoa, SnpProduct::Turin] {
            if let Ok(t) = SnpTrust::for_product(p) {
                if t.ark_der.as_slice() == ark_der {
                    return Some(p);
                }
            }
        }
        None
    }
}

impl SnpTrust {
    /// Build pinned roots from separate ARK and ASK PEM blocks.
    pub fn from_pem(ark_pem: &str, ask_pem: &str, product: SnpProduct) -> Result<SnpTrust, String> {
        Ok(SnpTrust { ark_der: pem_cert_to_der(ark_pem, "ARK")?, ask_der: pem_cert_to_der(ask_pem, "ASK")?, product, crls: Vec::new() })
    }

    /// Build pinned roots from a KDS `cert_chain` two-block PEM response (ASK first, ARK second).
    pub fn from_kds_cert_chain(chain_pem: &str, product: SnpProduct) -> Result<SnpTrust, String> {
        let mut ders = pem_certs(chain_pem.as_bytes()).map_err(|e| format!("KDS cert_chain {e}"))?;
        if ders.len() != 2 {
            return Err(format!("KDS cert_chain must hold exactly 2 certs (ASK then ARK), got {}", ders.len()));
        }
        let ark_der = ders.pop().expect("len==2");
        let ask_der = ders.pop().expect("len==2");
        Ok(SnpTrust { ark_der, ask_der, product, crls: Vec::new() })
    }

    /// Load the embedded real AMD KDS roots (ASK + ARK) for `product`.
    pub fn for_product(product: SnpProduct) -> Result<SnpTrust, String> {
        SnpTrust::from_kds_cert_chain(product.cert_chain_pem(), product)
    }

    /// Attach an operator-supplied DER CRL (ARK- or ASK-issued).
    pub fn with_crl(mut self, crl_der: Vec<u8>) -> SnpTrust {
        self.crls.push(crl_der);
        self
    }
}

/// Verified VCEK certificate endorsement: its P-384 verifying key, certified TCB, and chip hwID.
#[derive(Debug, Clone)]
pub struct VcekEndorsement {
    pub key: VerifyingKey,
    pub tcb: TcbVersion,
    pub hw_id: [u8; HW_ID_LEN],
}

/// Decode an SPL extension value: a lone minimal non-negative DER INTEGER in `0..=255`.
fn decode_spl(name: &'static str, v: &[u8]) -> Result<u8, SnpChainError> {
    let bad = |detail: String| SnpChainError::VcekExtensionMalformed { name, detail };
    let (tag, c, rest) = der_tlv(v).map_err(bad)?;
    if tag != 0x02 || !rest.is_empty() {
        return Err(bad(format!("expected a lone DER INTEGER, tag {tag:#04x}")));
    }
    match c {
        [x] if *x < 0x80 => Ok(*x),
        [0x00, x] if *x >= 0x80 => Ok(*x),
        _ => Err(bad(format!("INTEGER is not a minimal 0..=255 value: {c:02x?}"))),
    }
}

/// Decode the 64-byte `hwID` extension (DER OCTET STRING of 64 bytes, or legacy raw 64 bytes).
fn decode_hw_id(v: &[u8]) -> Result<[u8; HW_ID_LEN], SnpChainError> {
    let name = "hwID";
    let bad = |detail: String| SnpChainError::VcekExtensionMalformed { name, detail };
    let raw: &[u8] = if v.len() == HW_ID_LEN {
        v
    } else {
        let (tag, c, rest) = der_tlv(v).map_err(bad)?;
        if tag != 0x04 || !rest.is_empty() {
            return Err(bad(format!("expected a lone OCTET STRING, tag {tag:#04x}")));
        }
        c
    };
    raw.try_into().map_err(|_| bad(format!("hwID is {} bytes, want {HW_ID_LEN}", raw.len())))
}

/// True if `vcek` carries the Turin `fmcSPL` extension OID.
pub(crate) fn vcek_has_fmc_extension(vcek_der: &[u8]) -> bool {
    parse_cert(vcek_der).is_ok_and(|c| c.extensions().iter().any(|e| e.oid.to_id_string() == OID_VCEK_FMC_SPL))
}

/// Parse required AMD extensions from a VCEK certificate (fail-closed if any is missing or
/// duplicated).
fn vcek_extensions(vcek: &X509Certificate<'_>, product: SnpProduct) -> Result<(TcbVersion, [u8; HW_ID_LEN]), SnpChainError> {
    let wanted: &[(&'static str, &'static str)] = &[
        ("blSPL", OID_VCEK_BL_SPL),
        ("teeSPL", OID_VCEK_TEE_SPL),
        ("snpSPL", OID_VCEK_SNP_SPL),
        ("ucodeSPL", OID_VCEK_UCODE_SPL),
        ("fmcSPL", OID_VCEK_FMC_SPL),
        ("hwID", OID_VCEK_HW_ID),
    ];
    let mut found: [Option<&[u8]>; 6] = [None; 6];
    for ext in vcek.extensions() {
        let oid = ext.oid.to_id_string();
        if let Some(k) = wanted.iter().position(|(_, o)| *o == oid) {
            if found[k].is_some() {
                return Err(SnpChainError::VcekExtensionDuplicate { name: wanted[k].0 });
            }
            found[k] = Some(ext.value);
        }
    }
    let get = |k: usize| found[k].ok_or(SnpChainError::VcekExtensionMissing { name: wanted[k].0 });
    let tcb = TcbVersion {
        bootloader: decode_spl("blSPL", get(0)?)?,
        tee: decode_spl("teeSPL", get(1)?)?,
        snp: decode_spl("snpSPL", get(2)?)?,
        microcode: decode_spl("ucodeSPL", get(3)?)?,
        fmc: if product.has_fmc() { decode_spl("fmcSPL", get(4)?)? } else { 0 },
    };
    Ok((tcb, decode_hw_id(get(5)?)?))
}

/// Verify `VCEK <- ASK <- pinned-ARK` at `at_unix`, enforce any configured CRLs, and extract the
/// VCEK's P-384 key, certified TCB, and chip `hwID`.
pub fn verify_snp_cert_chain_at(vcek_der: &[u8], trust: &SnpTrust, at_unix: i64) -> Result<VcekEndorsement, SnpChainError> {
    verify_snp_cert_chain_at_with_crl_requirement(vcek_der, trust, at_unix, false)
}

/// Verify the SNP chain and either check only the supplied CRLs or require a current, valid CRL
/// covering both the ASK and VCEK (`require_crl = true`).
pub fn verify_snp_cert_chain_at_with_crl_requirement(
    vcek_der: &[u8],
    trust: &SnpTrust,
    at_unix: i64,
    require_crl: bool,
) -> Result<VcekEndorsement, SnpChainError> {
    if vcek_der.is_empty() {
        return Err(SnpChainError::NoVcek);
    }
    fn parse_with<'a>(what: &'static str, der: &'a [u8]) -> Result<X509Certificate<'a>, SnpChainError> {
        parse_cert(der).map_err(|detail| SnpChainError::Parse { what, detail })
    }
    let ark = parse_with("pinned ARK", &trust.ark_der)?;
    let ask = parse_with("pinned ASK", &trust.ask_der)?;
    let vcek = parse_with("VCEK", vcek_der)?;

    let at = ASN1Time::from_timestamp(at_unix).map_err(|e| SnpChainError::Parse { what: "verification time", detail: e.to_string() })?;
    for (name, cert) in [("ARK", &ark), ("ASK", &ask), ("VCEK", &vcek)] {
        if !cert.validity().is_valid_at(at) {
            return Err(SnpChainError::NotValidAtTime { cert: name });
        }
    }
    check_ca_constraints(&ark, 1).map_err(|_| SnpChainError::NotACa { cert: "ARK" })?;
    check_ca_constraints(&ask, 0).map_err(|_| SnpChainError::NotACa { cert: "ASK" })?;
    check_end_entity_signing_leaf(&vcek).map_err(|detail| SnpChainError::LinkSignature { link: "VCEK", detail })?;

    let link = |link: &'static str, r: Result<(), String>| r.map_err(|detail| SnpChainError::LinkSignature { link, detail });
    link("ARK self", verify_cert_link(&ark, &ark))?;
    link("ASK<-ARK", verify_cert_link(&ask, &ark))?;
    link("VCEK<-ASK", verify_cert_link(&vcek, &ask))?;

    let chain_refs = [("VCEK", &vcek), ("ASK", &ask), ("ARK", &ark)];
    verify_crls_against_chain(&trust.crls, &chain_refs, at, require_crl)?;

    let (tcb, hw_id) = vcek_extensions(&vcek, trust.product)?;
    let key = p384_key(&vcek).map_err(SnpChainError::VcekKey)?;
    Ok(VcekEndorsement { key, tcb, hw_id })
}

/// Verify `VCEK <- ASK <- pinned-ARK` at wall-clock `SystemTime::now()`.
pub fn verify_snp_cert_chain(vcek_der: &[u8], trust: &SnpTrust) -> Result<VcekEndorsement, SnpChainError> {
    let now = crate::types::VerifyTime::now().map_err(|detail| SnpChainError::Parse { what: "system clock", detail })?;
    verify_snp_cert_chain_at(vcek_der, trust, now.now_unix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509_chain::{self, crl_tbs_der};
    use sha2::{Digest, Sha256};

    #[test]
    fn real_amd_roots_load_and_self_verify_with_expected_fingerprints() {
        let expected_fps = [
            (SnpProduct::Milan, "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd"),
            (SnpProduct::Genoa, "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1"),
            (SnpProduct::Turin, "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a"),
        ];
        for (product, fp_hex) in expected_fps {
            let trust = SnpTrust::for_product(product).expect("embedded AMD roots load");
            assert_eq!(hex::encode(Sha256::digest(&trust.ark_der)), fp_hex);
            assert_eq!(SnpProduct::from_embedded_ark(&trust.ark_der), Some(product));

            let ark = parse_cert(&trust.ark_der).expect("ARK parse");
            let ask = parse_cert(&trust.ask_der).expect("ASK parse");
            assert!(ark.is_ca());
            assert!(ask.is_ca());
            verify_cert_link(&ark, &ark).expect("ARK RSA-PSS self-verify");
            verify_cert_link(&ask, &ark).expect("ASK<-ARK RSA-PSS verify");
        }
    }

    #[test]
    fn wrong_product_ark_rejects_real_ask() {
        let products = [SnpProduct::Milan, SnpProduct::Genoa, SnpProduct::Turin];
        for p in products {
            let real = SnpTrust::for_product(p).unwrap();
            let real_ask = parse_cert(&real.ask_der).unwrap();
            for q in products {
                if p == q {
                    continue;
                }
                let other = SnpTrust::for_product(q).unwrap();
                let wrong_ark = parse_cert(&other.ark_der).unwrap();
                assert!(verify_cert_link(&real_ask, &wrong_ark).is_err());
            }
        }
    }

    #[test]
    fn real_amd_crls_verify_under_real_arks_and_revoked_serial_detected() {
        let crls = [
            (SnpProduct::Milan, &include_bytes!("../tests/data/amd_milan_crl.der")[..]),
            (SnpProduct::Genoa, &include_bytes!("../tests/data/amd_genoa_crl.der")[..]),
            (SnpProduct::Turin, &include_bytes!("../tests/data/amd_turin_crl.der")[..]),
        ];
        for (product, der) in crls {
            let trust = SnpTrust::for_product(product).unwrap();
            let ark = parse_cert(&trust.ark_der).unwrap();
            let ask = parse_cert(&trust.ask_der).unwrap();
            let (_, crl) = CertificateRevocationList::from_der(der).expect("CRL parse");
            assert_eq!(crl.issuer(), ark.subject());
            assert_eq!(crl.signature_algorithm.algorithm.to_id_string(), x509_chain::OID_RSASSA_PSS);
            verify_rsa_pss_sha384(ark.public_key().subject_public_key.data.as_ref(), crl_tbs_der(der).unwrap(), crl.signature_value.data.as_ref())
                .expect("real AMD CRL verifies under real ARK");
            assert!(!crl.iter_revoked_certificates().any(|r| r.user_certificate == ask.serial));
        }

        // Genoa CRL lists retired ASK serial 0x020001.
        let (_, g) = CertificateRevocationList::from_der(include_bytes!("../tests/data/amd_genoa_crl.der")).unwrap();
        let revoked: Vec<Vec<u8>> = g.iter_revoked_certificates().map(|r| r.raw_serial().to_vec()).collect();
        assert_eq!(revoked, vec![vec![0x02, 0x00, 0x01]]);
    }

    #[test]
    fn spl_hwid_and_tcb_layout_roundtrip_and_strict_rejections() {
        assert_eq!(decode_spl("blSPL", &[0x02, 0x01, 0x07]), Ok(7));
        assert_eq!(decode_spl("blSPL", &[0x02, 0x02, 0x00, 0xC8]), Ok(200));
        for bad in [
            &[0x02, 0x02, 0x00, 0x07][..],
            &[0x02, 0x01, 0x80][..],
            &[0x04, 0x01, 0x07][..],
            &[0x02, 0x01, 0x07, 0x00][..],
            &[0x02, 0x02, 0x01, 0x00][..],
            &[][..],
        ] {
            assert!(matches!(decode_spl("blSPL", bad), Err(SnpChainError::VcekExtensionMalformed { name: "blSPL", .. })));
        }

        let id = [0x5Au8; HW_ID_LEN];
        let mut wrapped = vec![0x04, 0x40];
        wrapped.extend_from_slice(&id);
        assert_eq!(decode_hw_id(&wrapped), Ok(id));
        assert_eq!(decode_hw_id(&id), Ok(id));
        assert!(decode_hw_id(&wrapped[..40]).is_err());

        for p in [SnpProduct::Milan, SnpProduct::Genoa, SnpProduct::Turin] {
            let t = TcbVersion { fmc: if p.has_fmc() { 9 } else { 0 }, bootloader: 1, tee: 2, snp: 3, microcode: 4 };
            assert_eq!(TcbVersion::from_report_bytes(t.to_report_bytes(p), p), t);
        }
    }

    #[test]
    fn rsa_pss_sha384_link_primitive_roundtrips_and_rejects_tamper() {
        use rsa::pkcs1::EncodeRsaPublicKey;
        use rsa::pss::{Signature as PssSignature, SigningKey};
        use rsa::signature::{RandomizedSigner, SignatureEncoding};
        use rsa::RsaPrivateKey;
        use sha2::Sha384;

        let mut rng = rand::thread_rng();
        let sk = RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
        let spki = sk.to_public_key().to_pkcs1_der().unwrap().as_bytes().to_vec();
        let signing = SigningKey::<Sha384>::new(sk);
        let msg = b"stand-in TBS DER for AMD ARK/ASK PSS-SHA384";
        let sig: PssSignature = signing.sign_with_rng(&mut rng, msg);
        let sig_bytes = sig.to_bytes();

        verify_rsa_pss_sha384(&spki, msg, &sig_bytes).expect("valid PSS");
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0xFF;
        assert!(verify_rsa_pss_sha384(&spki, &bad_msg, &sig_bytes).is_err());
        let mut bad_sig = sig_bytes.to_vec();
        let n = bad_sig.len();
        bad_sig[n - 1] ^= 0xFF;
        assert!(verify_rsa_pss_sha384(&spki, msg, &bad_sig).is_err());
    }
}
