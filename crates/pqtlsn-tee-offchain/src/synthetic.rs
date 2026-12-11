// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Synthetic X.509 PKI and hardware-format evidence generators for testing and local dev rigs.
//!
//! Strictly gated behind `#[cfg(any(test, feature = "insecure-synthetic-pki"))]`: NEVER compiled
//! into default production builds. Synthetic evidence proves nothing about real silicon — trust
//! rests solely with whoever holds the generated `leaf_key` and explicitly pins the synthetic root.
//!
//! Every synthetic report generated here passes the same cryptographic, X.509 chain and AMD
//! VCEK extension corroboration checks as real hardware evidence, but only when its root is
//! explicitly pinned in place of the vendor's.
//!
//! pqtlsn trim: the TDX quote builder, the unified `evidence` builder and the PKI directory I/O
//! of the source are removed.

use p384::pkcs8::DecodePrivateKey as _;
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams, CustomExtension, DnType, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, RevokedCertParams, SerialNumber, SignatureAlgorithm, PKCS_ECDSA_P384_SHA384,
};
use sha2::{Digest, Sha256};

use crate::snp::{
    policy_bits, SnpProduct, TcbVersion, CHIP_ID_LEN, MEASUREMENT_LEN, OFF_CHIP_ID, OFF_CURRENT_TCB, OFF_GUEST_SVN, OFF_KEY_INFO, OFF_MEASUREMENT,
    OFF_POLICY, OFF_REPORTED_TCB, OFF_REPORT_DATA, OFF_SIGNATURE, OFF_SIGNATURE_ALGO, OFF_VERSION, OFF_VMPL, OID_VCEK_BL_SPL, OID_VCEK_FMC_SPL,
    OID_VCEK_HW_ID, OID_VCEK_SNP_SPL, OID_VCEK_TEE_SPL, OID_VCEK_UCODE_SPL, P384_SCALAR_LEN, REPORT_DATA_LEN, REPORT_LEN, SIG_ALGO_ECDSA_P384_SHA384,
    SIG_COMPONENT_LEN,
};

/// Default serial numbers used on synthetic SNP intermediate/leaf certificates for CRL testing.
pub const SYNTH_ASK_SERIAL: u64 = 0x0A51;
pub const SYNTH_VCEK_SERIAL: u64 = 0x0FCE;

/// Default TCB endorsed on synthetic SNP VCEK certificates built by [`vendor_pki`].
pub const DEFAULT_SYNTH_SNP_TCB: TcbVersion = TcbVersion { fmc: 0, bootloader: 3, tee: 1, snp: 8, microcode: 72 };

/// Default non-zero chip `hwID` endorsed on synthetic SNP VCEK certificates built by [`vendor_pki`].
pub fn default_synth_chip_id() -> [u8; CHIP_ID_LEN] {
    let mut c = [0u8; CHIP_ID_LEN];
    for (i, b) in c.iter_mut().enumerate() {
        *b = 0x21u8.wrapping_add(i as u8);
    }
    c
}

/// A `root -> int -> leaf` X.509 certificate chain (DER) plus the leaf's PKCS#8 private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pki {
    pub root: Vec<u8>,
    pub int: Vec<u8>,
    pub leaf: Vec<u8>,
    pub leaf_key: Vec<u8>,
}

impl Pki {
    /// SHA-256 of the root certificate DER.
    pub fn root_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.root).into()
    }
}

fn ca_params(cn: &str, serial: Option<u64>) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.serial_number = serial.map(SerialNumber::from);
    p
}

fn arcs(oid: &str) -> Vec<u64> {
    oid.split('.').map(|a| a.parse().unwrap()).collect()
}

fn spl_der(v: u8) -> Vec<u8> {
    if v < 0x80 {
        vec![0x02, 0x01, v]
    } else {
        vec![0x02, 0x02, 0x00, v]
    }
}

fn build_vcek_extensions(product: SnpProduct, tcb: TcbVersion, hw_id: [u8; CHIP_ID_LEN], omit: Option<&'static str>) -> Vec<CustomExtension> {
    let mut hw = vec![0x04, 0x40];
    hw.extend_from_slice(&hw_id);
    let mut all = vec![
        (OID_VCEK_BL_SPL, spl_der(tcb.bootloader)),
        (OID_VCEK_TEE_SPL, spl_der(tcb.tee)),
        (OID_VCEK_SNP_SPL, spl_der(tcb.snp)),
        (OID_VCEK_UCODE_SPL, spl_der(tcb.microcode)),
        (OID_VCEK_HW_ID, hw),
    ];
    if product.has_fmc() {
        all.push((OID_VCEK_FMC_SPL, spl_der(tcb.fmc)));
    }
    all.into_iter().filter(|(o, _)| Some(*o) != omit).map(|(o, c)| CustomExtension::from_oid_content(&arcs(o), c)).collect()
}

/// Generate a fresh `root -> int -> leaf` X.509 PKI with `alg`.
pub fn pki(alg: &'static SignatureAlgorithm, tag: &str, leaf_expired: bool) -> Pki {
    let (rk, ik, lk) = (KeyPair::generate_for(alg).unwrap(), KeyPair::generate_for(alg).unwrap(), KeyPair::generate_for(alg).unwrap());
    let rp = ca_params(&format!("{tag} root"), None);
    let root = rp.self_signed(&rk).unwrap();
    let ip = ca_params(&format!("{tag} int"), Some(SYNTH_ASK_SERIAL));
    let int = ip.signed_by(&ik, &Issuer::from_params(&rp, &rk)).unwrap();
    let mut lp = CertificateParams::new(Vec::<String>::new()).unwrap();
    lp.distinguished_name.push(DnType::CommonName, format!("{tag} leaf"));
    lp.serial_number = Some(SerialNumber::from(SYNTH_VCEK_SERIAL));
    if leaf_expired {
        lp.not_after = date_time_ymd(2000, 1, 1);
    }
    let leaf = lp.signed_by(&lk, &Issuer::from_params(&ip, &ik)).unwrap();
    Pki { root: root.der().to_vec(), int: int.der().to_vec(), leaf: leaf.der().to_vec(), leaf_key: lk.serialized_der().to_vec() }
}

/// Full synthetic SNP PKI bundle retaining CA signing keys so tests can issue real signed CRLs.
pub struct SnpPkiBundle {
    pub product: SnpProduct,
    pub pki: Pki,
    pub tcb: TcbVersion,
    pub hw_id: [u8; CHIP_ID_LEN],
    ark_key: KeyPair,
    ark_params: CertificateParams,
    ask_key: KeyPair,
    ask_params: CertificateParams,
}

impl SnpPkiBundle {
    /// Sign a DER CRL issued by the synthetic ARK.
    pub fn ark_crl(&self, revoked_serials: &[u64], next_update_year: i32) -> Vec<u8> {
        sign_crl(&self.ark_params, &self.ark_key, revoked_serials, next_update_year)
    }

    /// Sign a DER CRL issued by the synthetic ASK.
    pub fn ask_crl(&self, revoked_serials: &[u64], next_update_year: i32) -> Vec<u8> {
        sign_crl(&self.ask_params, &self.ask_key, revoked_serials, next_update_year)
    }

    /// A CRL carrying the genuine ARK issuer name but signed by a fresh, wrong key.
    pub fn forged_ark_crl(&self, revoked_serials: &[u64], next_update_year: i32) -> Vec<u8> {
        let wrong_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        sign_crl(&self.ark_params, &wrong_key, revoked_serials, next_update_year)
    }
}

/// Sign a DER X.509 CRL under `issuer_params` / `issuer_key`.
pub fn sign_crl(issuer_params: &CertificateParams, issuer_key: &KeyPair, revoked: &[u64], next_update_year: i32) -> Vec<u8> {
    let params = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(next_update_year, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|&s| RevokedCertParams {
                serial_number: SerialNumber::from(s),
                revocation_time: date_time_ymd(2021, 1, 1),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    params.signed_by(&Issuer::from_params(issuer_params, issuer_key)).expect("CRL sign").der().to_vec()
}

/// Build an `ARK -> ASK -> VCEK` ECDSA P-384 chain whose VCEK carries real AMD VCEK X.509
/// extensions (`blSPL`, `teeSPL`, `snpSPL`, `ucodeSPL`, optional Turin `fmcSPL`, and `hwID`).
pub fn build_snp_pki_bundle(
    product: SnpProduct,
    tcb: TcbVersion,
    hw_id: [u8; CHIP_ID_LEN],
    omit_oid: Option<&'static str>,
    leaf_expired: bool,
) -> SnpPkiBundle {
    let ark_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ark_params = ca_params("ARK-synth", None);
    let ark_cert = ark_params.self_signed(&ark_key).unwrap();

    let ask_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ask_params = ca_params("ASK-synth", Some(SYNTH_ASK_SERIAL));
    let ask_cert = ask_params.signed_by(&ask_key, &Issuer::from_params(&ark_params, &ark_key)).unwrap();

    let vcek_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut vcek_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    vcek_params.distinguished_name.push(DnType::CommonName, "VCEK-synth");
    vcek_params.serial_number = Some(SerialNumber::from(SYNTH_VCEK_SERIAL));
    if leaf_expired {
        vcek_params.not_after = date_time_ymd(2000, 1, 1);
    }
    vcek_params.custom_extensions = build_vcek_extensions(product, tcb, hw_id, omit_oid);
    let vcek_cert = vcek_params.signed_by(&vcek_key, &Issuer::from_params(&ask_params, &ask_key)).unwrap();

    SnpPkiBundle {
        product,
        pki: Pki {
            root: ark_cert.der().to_vec(),
            int: ask_cert.der().to_vec(),
            leaf: vcek_cert.der().to_vec(),
            leaf_key: vcek_key.serialized_der().to_vec(),
        },
        tcb,
        hw_id,
        ark_key,
        ark_params,
        ask_key,
        ask_params,
    }
}

fn p384_signer(k: &[u8]) -> p384::ecdsa::SigningKey {
    p384::ecdsa::SigningKey::from_pkcs8_der(k).expect("P-384 PKCS#8 key")
}

/// Mutable field set for constructing synthetic SEV-SNP reports.
#[derive(Clone, Debug)]
pub struct SnpFields {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub vmpl: u32,
    pub sig_algo: u32,
    pub key_info: u32,
    pub reported_tcb: TcbVersion,
    /// `CURRENT_TCB`; `None` writes `reported_tcb`.
    pub current_tcb: Option<TcbVersion>,
    pub chip_id: [u8; CHIP_ID_LEN],
    pub measurement: [u8; MEASUREMENT_LEN],
    pub report_data: [u8; REPORT_DATA_LEN],
}

/// Construct and sign a 1184-byte synthetic SEV-SNP report from `f` under `product`'s TCB layout.
pub fn snp_report_from_fields(p: &Pki, f: &SnpFields, product: SnpProduct) -> Vec<u8> {
    use p384::ecdsa::signature::Signer;

    let mut r = vec![0u8; REPORT_LEN];
    r[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&f.version.to_le_bytes());
    r[OFF_GUEST_SVN..OFF_GUEST_SVN + 4].copy_from_slice(&f.guest_svn.to_le_bytes());
    r[OFF_POLICY..OFF_POLICY + 8].copy_from_slice(&f.policy.to_le_bytes());
    r[OFF_VMPL..OFF_VMPL + 4].copy_from_slice(&f.vmpl.to_le_bytes());
    r[OFF_SIGNATURE_ALGO..OFF_SIGNATURE_ALGO + 4].copy_from_slice(&f.sig_algo.to_le_bytes());
    r[OFF_KEY_INFO..OFF_KEY_INFO + 4].copy_from_slice(&f.key_info.to_le_bytes());
    let tcb = f.reported_tcb.to_report_bytes(product);
    let current = f.current_tcb.unwrap_or(f.reported_tcb).to_report_bytes(product);
    r[OFF_CURRENT_TCB..OFF_CURRENT_TCB + 8].copy_from_slice(&current);
    r[OFF_REPORTED_TCB..OFF_REPORTED_TCB + 8].copy_from_slice(&tcb);
    r[OFF_REPORT_DATA..OFF_REPORT_DATA + REPORT_DATA_LEN].copy_from_slice(&f.report_data);
    r[OFF_MEASUREMENT..OFF_MEASUREMENT + MEASUREMENT_LEN].copy_from_slice(&f.measurement);
    r[OFF_CHIP_ID..OFF_CHIP_ID + CHIP_ID_LEN].copy_from_slice(&f.chip_id);

    let sig: p384::ecdsa::Signature = p384_signer(&p.leaf_key).sign(&r[..OFF_SIGNATURE]);
    let be = sig.to_bytes();
    for i in 0..P384_SCALAR_LEN {
        r[OFF_SIGNATURE + i] = be[P384_SCALAR_LEN - 1 - i];
        r[OFF_SIGNATURE + SIG_COMPONENT_LEN + i] = be[2 * P384_SCALAR_LEN - 1 - i];
    }
    r
}

/// Construct and sign a well-formed synthetic SEV-SNP report matching `vendor_pki(AmdSevSnp, _)`'s
/// VCEK extensions (`DEFAULT_SYNTH_SNP_TCB`, `default_synth_chip_id()`).
pub fn snp_report(p: &Pki, measurement: [u8; 48], report_data: [u8; 64], version: u32) -> Vec<u8> {
    let f = SnpFields {
        version,
        guest_svn: 0,
        policy: policy_bits::RESERVED_MBO,
        vmpl: 0,
        sig_algo: SIG_ALGO_ECDSA_P384_SHA384,
        key_info: 0,
        reported_tcb: DEFAULT_SYNTH_SNP_TCB,
        current_tcb: None,
        chip_id: default_synth_chip_id(),
        measurement,
        report_data,
    };
    snp_report_from_fields(p, &f, SnpProduct::Milan)
}

/// Construct and sign a synthetic AWS Nitro CBOR `COSE_Sign1` (ES384) attestation document with
/// optional `user_data`, `nonce`, and `public_key`.
#[allow(clippy::too_many_arguments)]
pub fn nitro_doc_full(
    p: &Pki,
    pcr0: [u8; 48],
    pcr1: [u8; 48],
    pcr2: [u8; 48],
    user_data: Option<&[u8]>,
    nonce: Option<&[u8]>,
    public_key: Option<&[u8]>,
    ts_ms: u64,
    cabundle: &[&[u8]],
) -> Vec<u8> {
    use ciborium::value::Value as V;
    use p384::ecdsa::signature::Signer;

    let bytes = |b: &[u8]| V::Bytes(b.to_vec());
    let mut entries = vec![
        (V::Text("module_id".into()), V::Text("i-synth-enc0".into())),
        (V::Text("digest".into()), V::Text("SHA384".into())),
        (V::Text("timestamp".into()), V::Integer(ts_ms.into())),
        (
            V::Text("pcrs".into()),
            V::Map(vec![(V::Integer(0u8.into()), bytes(&pcr0)), (V::Integer(1u8.into()), bytes(&pcr1)), (V::Integer(2u8.into()), bytes(&pcr2))]),
        ),
        (V::Text("certificate".into()), bytes(&p.leaf)),
        (V::Text("cabundle".into()), V::Array(cabundle.iter().map(|c| bytes(c)).collect())),
    ];
    if let Some(ud) = user_data {
        entries.push((V::Text("user_data".into()), bytes(ud)));
    }
    if let Some(n) = nonce {
        entries.push((V::Text("nonce".into()), bytes(n)));
    }
    if let Some(pk) = public_key {
        entries.push((V::Text("public_key".into()), bytes(pk)));
    }

    let mut payload = Vec::new();
    ciborium::into_writer(&V::Map(entries), &mut payload).unwrap();
    let mut protected = Vec::new();
    ciborium::into_writer(&V::Map(vec![(V::Integer(1.into()), V::Integer((-35i64).into()))]), &mut protected).unwrap();
    let mut signed = Vec::new();
    ciborium::into_writer(&V::Array(vec![V::Text("Signature1".into()), bytes(&protected), bytes(&[]), bytes(&payload)]), &mut signed).unwrap();
    let sig: p384::ecdsa::Signature = p384_signer(&p.leaf_key).sign(&signed);
    let mut out = Vec::new();
    ciborium::into_writer(&V::Array(vec![bytes(&protected), V::Map(vec![]), bytes(&payload), bytes(&sig.to_bytes())]), &mut out).unwrap();
    out
}

/// Convenience builder for a synthetic AWS Nitro attestation document carrying `user_data`.
pub fn nitro_doc(p: &Pki, pcr0: [u8; 48], user_data: &[u8], ts_ms: u64, cabundle: &[&[u8]]) -> Vec<u8> {
    nitro_doc_full(p, pcr0, [1u8; 48], [2u8; 48], Some(user_data), None, None, ts_ms, cabundle)
}
