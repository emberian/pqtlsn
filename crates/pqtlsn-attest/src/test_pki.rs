//! A throwaway DCAP PKI for tests (feature `test-pki`). It signs quotes and collateral that are
//! structurally real (the same DER, JSON and quote layouts Intel's are), under [`crate::TEST_ROOT_KEY`].
//!
//! Nothing it makes passes under [`crate::INTEL_SGX_ROOT_CA_KEY`]. A program built with
//! `attest-test-root` pins this root, and such a build is never deployed (`sol/DEPLOY.md`).

use crate::host::CollateralV3;
use crate::{quote, x509};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

const SGX_EXT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01];
const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).expect("a scalar below n")
}

fn public(k: &SigningKey) -> [u8; 64] {
    k.verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().expect("65-byte point")
}

/// The root's signing key's public half; equal to [`crate::TEST_ROOT_KEY`] (a test checks it).
#[must_use]
pub fn root_key() -> [u8; 64] {
    public(&key(0x11))
}

fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match v.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(v);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn int(v: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = v.iter().copied().skip_while(|&b| b == 0).collect();
    if v.is_empty() || v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

fn oid(b: &[u8]) -> Vec<u8> {
    tlv(0x06, b)
}

fn name(cn: &[u8]) -> Vec<u8> {
    seq(&[tlv(0x31, &seq(&[oid(&[0x55, 0x04, 0x03]), tlv(0x0c, cn)]))])
}

fn civil(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, secs / 3600, secs / 60 % 60, secs % 60)
}

fn utc(t: i64) -> Vec<u8> {
    let (y, m, d, h, mi, s) = civil(t);
    tlv(0x17, format!("{:02}{m:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes())
}

fn iso(t: i64) -> String {
    let (y, m, d, h, mi, s) = civil(t);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn sign(k: &SigningKey, msg: &[u8]) -> [u8; 64] {
    let s: Signature = k.sign(msg);
    s.to_bytes().into()
}

fn sig_der(sig: &[u8; 64]) -> Vec<u8> {
    seq(&[int(&sig[..32]), int(&sig[32..])])
}

fn signed(k: &SigningKey, tbs: Vec<u8>) -> Vec<u8> {
    let sig = sign(k, &tbs);
    let mut bits = vec![0u8];
    bits.extend(sig_der(&sig));
    seq(&[tbs, seq(&[oid(ECDSA_WITH_SHA256)]), tlv(0x03, &bits)])
}

fn cert(
    issuer: &SigningKey,
    issuer_cn: &[u8],
    subject: &SigningKey,
    subject_cn: &[u8],
    serial: u8,
    (from, to): (i64, i64),
    exts: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut point = vec![0u8, 4];
    point.extend(public(subject));
    let spki =
        seq(&[seq(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])]), tlv(0x03, &point)]);
    let mut tbs = vec![
        tlv(0xa0, &int(&[2])),
        int(&[serial]),
        seq(&[oid(ECDSA_WITH_SHA256)]),
        name(issuer_cn),
        seq(&[utc(from), utc(to)]),
        name(subject_cn),
        spki,
    ];
    if let Some(e) = exts {
        tbs.push(tlv(0xa3, &seq(&[e])));
    }
    signed(issuer, seq(&tbs))
}

fn crl(issuer: &SigningKey, issuer_cn: &[u8], this: i64, next: i64, revoked: &[u8]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = revoked.iter().map(|s| seq(&[int(&[*s]), utc(this)])).collect();
    let mut tbs = vec![int(&[1]), seq(&[oid(ECDSA_WITH_SHA256)]), name(issuer_cn), utc(this), utc(next)];
    if !entries.is_empty() {
        tbs.push(seq(&entries));
    }
    signed(issuer, seq(&tbs))
}

fn pem(der: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for (i, c) in der.chunks(3).enumerate() {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for j in 0..4 {
            s.push(if j <= c.len() { A[(n >> (18 - 6 * j)) as usize & 63] as char } else { '=' });
        }
        if i % 16 == 15 {
            s.push('\n');
        }
    }
    s.push_str("\n-----END CERTIFICATE-----\n");
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What a test quote attests and how its platform stands.
#[derive(Clone, Debug)]
pub struct Spec {
    pub mrtd: [u8; 48],
    pub rtmr: [[u8; 48]; 3],
    pub report_data: [u8; 64],
    /// The platform's TCB status in its TCB info level.
    pub status: &'static str,
    /// TD attributes (byte 3 bit 4 is SEPT_VE_DISABLE; byte 0 bit 0 DEBUG).
    pub td_attributes: [u8; 8],
    /// Revoke the PCK leaf on the PCK CA's CRL.
    pub revoke_pck: bool,
    /// Collateral and certificates are valid from here for 30 days.
    pub issued: i64,
    /// Advisory IDs (`INTEL-SA-…`) listed on the TCB info's OutOfDate level, as Intel's real TCB
    /// infos list them: about 18 bytes each, so 250 make the document larger than a 4,096-byte
    /// transaction and drive the buffered post.
    pub tcb_advisories: usize,
    /// The TD report's host-set fields and `XFAM`.
    pub mrconfigid: [u8; 48],
    pub mrowner: [u8; 48],
    pub mrownerconfig: [u8; 48],
    pub xfam: [u8; 8],
    pub rtmr3: [u8; 48],
    /// The TD's launch TCB (`TEE_TCB_SVN`): `[module ISVSVN, module version, …]`.
    pub tee_tcb_svn: [u8; 16],
    /// `Some`: a version 5 quote with a TD 1.5 report whose current TCB (`TEE_TCB_SVN2`) is this.
    pub tee_tcb_svn2: Option<[u8; 16]>,
    /// The TDX component SVNs the TCB info's top level asks for, and that level's `tcbDate`.
    pub level_tdx: [u8; 16],
    pub level_date: &'static str,
    /// The TDX module identities the TCB info lists: (version, levels of (ISVSVN, status)).
    pub modules: Vec<(u8, Vec<(u8, &'static str)>)>,
    /// The QE identity's level status, and the advisories on it and on the TCB info's top level.
    pub qe_status: &'static str,
    pub qe_advisories: Vec<&'static str>,
    pub level_advisories: Vec<&'static str>,
    /// `tcbEvaluationDataNumber` of both documents, and how long after `issued` they expire.
    pub eval: u32,
    pub validity_s: i64,
    /// Serials the root CRL revokes (the PCK CA is 2, TCB Signing 3).
    pub root_revokes: Vec<u8>,
    /// The seed of the TCB Signing key (0x33), for a second signer.
    pub tcb_key: u8,
    /// The serial of the TCB Signing certificate.
    pub tcb_serial: u8,
    /// The first byte of the QE report's attributes (0x11: initialised, 64-bit; 0x02 is DEBUG).
    pub qe_attributes: u8,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            mrtd: [1; 48],
            rtmr: [[2; 48], [3; 48], [4; 48]],
            report_data: [0; 64],
            status: "UpToDate",
            td_attributes: [0, 0, 0, 0x10, 0, 0, 0, 0],
            revoke_pck: false,
            issued: 1_750_000_000,
            tcb_advisories: 0,
            mrconfigid: [0; 48],
            mrowner: [0; 48],
            mrownerconfig: [0; 48],
            xfam: [0xe7, 0x02, 0x06, 0, 0, 0, 0, 0],
            rtmr3: [0; 48],
            tee_tcb_svn: [4, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            tee_tcb_svn2: None,
            level_tdx: [0; 16],
            level_date: "2024-03-13T00:00:00Z",
            modules: vec![(1, vec![(4, "UpToDate")])],
            qe_status: "UpToDate",
            qe_advisories: Vec::new(),
            level_advisories: Vec::new(),
            eval: 17,
            validity_s: 30 * 86_400,
            root_revokes: Vec::new(),
            tcb_key: 0x33,
            tcb_serial: 3,
            qe_attributes: 0x11,
        }
    }
}

pub const FMSPC: [u8; 6] = [0x00, 0x90, 0x6e, 0xd5, 0x00, 0x00];
const QE_MRSIGNER: [u8; 32] = [0x5a; 32];
const PCK_SERIAL: u8 = 0x42;

/// A full quote (v4) and its collateral, signed by the test PKI.
#[must_use]
pub fn make(spec: &Spec) -> (Vec<u8>, CollateralV3) {
    let (root, ca, tcb, pck, ak) = (key(0x11), key(0x22), key(spec.tcb_key), key(0x44), key(0x55));
    let (from, to) = (spec.issued, spec.issued + spec.validity_s);
    let root_cert = cert(&root, x509::CN_ROOT, &root, x509::CN_ROOT, 1, (from, to + 3650 * 86_400), None);
    let ca_cert = cert(&root, x509::CN_ROOT, &ca, x509::CN_PLATFORM_CA, 2, (from, to + 365 * 86_400), None);
    let tcb_cert = cert(&root, x509::CN_ROOT, &tcb, x509::CN_TCB_SIGNING, spec.tcb_serial, (from, to + 365 * 86_400), None);

    // The PCK leaf with its SGX extension: CPUSVN all 2, PCESVN 11, the FMSPC.
    let sub = |n: &[u8]| oid(&[SGX_EXT, n].concat());
    let mut comps: Vec<Vec<u8>> = (1..=16u8).map(|i| seq(&[sub(&[2, i]), int(&[2])])).collect();
    comps.push(seq(&[sub(&[2, 17]), int(&[11])]));
    comps.push(seq(&[sub(&[2, 18]), tlv(0x04, &[2u8; 16])]));
    let sgx = seq(&[
        seq(&[sub(&[1]), tlv(0x04, &[9u8; 16])]),
        seq(&[sub(&[2]), seq(&comps)]),
        seq(&[sub(&[3]), tlv(0x04, &[0, 0])]),
        seq(&[sub(&[4]), tlv(0x04, &FMSPC)]),
        seq(&[sub(&[5]), tlv(0x0a, &[1])]),
        seq(&[sub(&[6]), tlv(0x04, &[8u8; 16])]),
        seq(&[
            sub(&[7]),
            seq(&[seq(&[sub(&[7, 1]), tlv(0x01, &[0])]), seq(&[sub(&[7, 2]), tlv(0x01, &[0])]), seq(&[sub(&[7, 3]), tlv(0x01, &[0xff])])]),
        ]),
    ]);
    let ext = seq(&[oid(SGX_EXT), tlv(0x04, &sgx)]);
    let pck_cert = cert(&ca, x509::CN_PLATFORM_CA, &pck, x509::CN_PCK, PCK_SERIAL, (from, to + 365 * 86_400), Some(ext));

    // The TD report: by default TEE_TCB_SVN [4, 1, 2, 0..] (module TDX_01 at ISVSVN 4).
    let mut td = vec![0u8; if spec.tee_tcb_svn2.is_some() { quote::TD15_LEN } else { quote::TD10_LEN }];
    td[..16].copy_from_slice(&spec.tee_tcb_svn);
    if let Some(svn2) = spec.tee_tcb_svn2 {
        td[quote::td::TEE_TCB_SVN2..quote::td::TEE_TCB_SVN2 + 16].copy_from_slice(&svn2);
    }
    td[quote::td::XFAM..quote::td::XFAM + 8].copy_from_slice(&spec.xfam);
    for (at, v) in [
        (quote::td::MRCONFIGID, &spec.mrconfigid),
        (quote::td::MROWNER, &spec.mrowner),
        (quote::td::MROWNERCONFIG, &spec.mrownerconfig),
        (quote::td::RTMR3, &spec.rtmr3),
    ] {
        td[at..at + 48].copy_from_slice(v);
    }
    td[quote::td::TDATTRIBUTES..quote::td::TDATTRIBUTES + 8].copy_from_slice(&spec.td_attributes);
    td[quote::td::MRTD..quote::td::MRTD + 48].copy_from_slice(&spec.mrtd);
    for (i, r) in spec.rtmr.iter().enumerate() {
        td[quote::td::RTMR0 + 48 * i..quote::td::RTMR0 + 48 * (i + 1)].copy_from_slice(r);
    }
    td[quote::td::REPORTDATA..quote::td::REPORTDATA + 64].copy_from_slice(&spec.report_data);
    let mut header = vec![0u8; quote::HEADER_LEN];
    let adv = |ids: &[&str]| {
        if ids.is_empty() {
            String::new()
        } else {
            format!(",\"advisoryIDs\":[{}]", ids.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(","))
        }
    };
    header[..2].copy_from_slice(&(if spec.tee_tcb_svn2.is_some() { 5u16 } else { 4 }).to_le_bytes());
    if spec.tee_tcb_svn2.is_some() {
        // Version 5: the body's type (3, a TD 1.5 report) and size precede it.
        header.extend(3u16.to_le_bytes());
        header.extend(648u32.to_le_bytes());
    }
    header[2..4].copy_from_slice(&2u16.to_le_bytes());
    header[4..8].copy_from_slice(&0x81u32.to_le_bytes());
    header[12..28].copy_from_slice(&quote::INTEL_QE_VENDOR_ID);
    let signed_part = [header, td].concat();
    let ak_pub = public(&ak);
    let auth = [7u8; 32];
    let mut qe = vec![0u8; quote::QE_REPORT_LEN];
    qe[quote::qe::ATTRIBUTES] = spec.qe_attributes;
    qe[quote::qe::MRSIGNER..quote::qe::MRSIGNER + 32].copy_from_slice(&QE_MRSIGNER);
    qe[quote::qe::ISVPRODID..quote::qe::ISVPRODID + 2].copy_from_slice(&2u16.to_le_bytes());
    qe[quote::qe::ISVSVN..quote::qe::ISVSVN + 2].copy_from_slice(&4u16.to_le_bytes());
    let h = crate::Sha256::hashv(&crate::host::HostSha, &[&ak_pub, &auth]);
    qe[quote::qe::REPORTDATA..quote::qe::REPORTDATA + 32].copy_from_slice(&h);
    let chain = [pem(&pck_cert), pem(&ca_cert), pem(&root_cert)].concat();
    let mut cert_data = qe.clone();
    cert_data.extend(sign(&pck, &qe));
    cert_data.extend((auth.len() as u16).to_le_bytes());
    cert_data.extend(auth);
    cert_data.extend(5u16.to_le_bytes());
    cert_data.extend((chain.len() as u32).to_le_bytes());
    cert_data.extend(chain.as_bytes());
    let mut sig_data = sign(&ak, &signed_part).to_vec();
    sig_data.extend(ak_pub);
    sig_data.extend(6u16.to_le_bytes());
    sig_data.extend((cert_data.len() as u32).to_le_bytes());
    sig_data.extend(cert_data);
    let mut q = signed_part;
    q.extend((sig_data.len() as u32).to_le_bytes());
    q.extend(sig_data);

    let svns = |v: u8| (0..16).map(|_| format!("{{\"svn\":{v}}}")).collect::<Vec<_>>().join(",");
    let tdx_svns = spec.level_tdx.iter().map(|v| format!("{{\"svn\":{v}}}")).collect::<Vec<_>>().join(",");
    let modules = spec
        .modules
        .iter()
        .map(|(version, levels)| {
            let levels = levels
                .iter()
                .map(|(isvsvn, status)| format!("{{\"tcb\":{{\"isvsvn\":{isvsvn}}},\"tcbDate\":\"2024-03-13T00:00:00Z\",\"tcbStatus\":\"{status}\"}}"))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"id\":\"TDX_{version:02X}\",\"mrsigner\":\"{}\",\"attributes\":\"0000000000000000\",\"attributesMask\":\"FFFFFFFFFFFFFFFF\",\"tcbLevels\":[{levels}]}}",
                "0".repeat(96)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let tcb_info = format!(
        "{{\"id\":\"TDX\",\"version\":3,\"issueDate\":\"{}\",\"nextUpdate\":\"{}\",\"fmspc\":\"{}\",\"pceId\":\"0000\",\"tcbType\":0,\"tcbEvaluationDataNumber\":{},\
\"tdxModule\":{{\"mrsigner\":\"{}\",\"attributes\":\"0000000000000000\",\"attributesMask\":\"FFFFFFFFFFFFFFFF\"}},\
\"tdxModuleIdentities\":[{}],\
\"tcbLevels\":[{{\"tcb\":{{\"sgxtcbcomponents\":[{}],\"pcesvn\":11,\"tdxtcbcomponents\":[{}]}},\"tcbDate\":\"{}\",\"tcbStatus\":\"{}\"{}}},\
{{\"tcb\":{{\"sgxtcbcomponents\":[{}],\"pcesvn\":5,\"tdxtcbcomponents\":[{}]}},\"tcbDate\":\"2018-01-04T00:00:00Z\",\"tcbStatus\":\"OutOfDate\"{}}}]}}",
        iso(from),
        iso(to),
        hex(&FMSPC).to_uppercase(),
        spec.eval,
        "0".repeat(96),
        modules,
        svns(2),
        tdx_svns,
        spec.level_date,
        spec.status,
        adv(&spec.level_advisories),
        svns(1),
        svns(0),
        if spec.tcb_advisories == 0 {
            String::new()
        } else {
            format!(",\"advisoryIDs\":[{}]", (0..spec.tcb_advisories).map(|i| format!("\"INTEL-SA-{:05}\"", i)).collect::<Vec<_>>().join(","))
        },
    );
    let qe_identity = format!(
        "{{\"id\":\"TD_QE\",\"version\":2,\"issueDate\":\"{}\",\"nextUpdate\":\"{}\",\"tcbEvaluationDataNumber\":{},\"miscselect\":\"00000000\",\"miscselectMask\":\"FFFFFFFF\",\
\"attributes\":\"11000000000000000000000000000000\",\"attributesMask\":\"FBFFFFFFFFFFFFFF0000000000000000\",\"mrsigner\":\"{}\",\"isvprodid\":2,\
\"tcbLevels\":[{{\"tcb\":{{\"isvsvn\":4}},\"tcbDate\":\"2024-03-13T00:00:00Z\",\"tcbStatus\":\"{}\"{}}}]}}",
        iso(from),
        iso(to),
        spec.eval,
        hex(&QE_MRSIGNER).to_uppercase(),
        spec.qe_status,
        adv(&spec.qe_advisories),
    );
    let chain_of = |c: &[u8]| [pem(c), pem(&root_cert)].concat();
    let c = CollateralV3 {
        pck_crl_issuer_chain: chain_of(&ca_cert),
        root_ca_crl: crl(&root, x509::CN_ROOT, from, to, &spec.root_revokes),
        pck_crl: crl(&ca, x509::CN_PLATFORM_CA, from, to, if spec.revoke_pck { &[0x07, PCK_SERIAL] } else { &[0x07] }),
        tcb_info_issuer_chain: chain_of(&tcb_cert),
        tcb_info_signature: sign(&tcb, tcb_info.as_bytes()),
        tcb_info,
        qe_identity_issuer_chain: chain_of(&tcb_cert),
        qe_identity_signature: sign(&tcb, qe_identity.as_bytes()),
        qe_identity,
    };
    (q, c)
}

/// The PCK leaf, PCK CA and TCB Signing certificates (DER) of a [`make`] quote and collateral,
/// for posting them.
#[must_use]
pub fn certs(q: &[u8], c: &CollateralV3) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let quote = crate::quote::Quote::parse(q).expect("a test quote");
    let (leaf, ca) = crate::host::pck_chain(&quote, &root_key()).expect("a test chain");
    let tcb = crate::host::pem_certs(c.tcb_info_issuer_chain.as_bytes()).expect("PEM").remove(0);
    (leaf, ca, tcb)
}

/// ECDSA by a test key, for tests that need a signature the PKI did not make.
#[must_use]
pub fn sign_with(seed: u8, msg: &[u8]) -> ([u8; 64], [u8; 64]) {
    let k = key(seed);
    (public(&k), sign(&k, msg))
}
