//! The checker on real Intel TDX quotes with Intel's collateral for them.
//!
//! Vectors (copied from `tee-verify-core`'s tests): `tdx_quote` and `tdx_quote_outdated` with their
//! collateral are Phala-Network/dcap-qvl's test vectors, for which `dcap-qvl` 0.5 reports
//! `UpToDate` (FMSPC B0C06F000000) and `OutOfDate` (FMSPC 90C06F000000; a version 5 quote with a
//! TD 1.5 report whose current TCB differs from its launch TCB); `chutes_tdx_quote.bin` is a
//! quote from Chutes' public evidence endpoint, without collateral. The Intel root is Intel's
//! published certificate.

use pqtlsn_attest::host::{self, CollateralV3, HostP256, HostSha};
use pqtlsn_attest::quote::Quote;
use pqtlsn_attest::{binding, collateral, precompile, verify, Error, Sha256, P256};

const UPTODATE: &[u8] = include_bytes!("data/tdx_quote");
const UPTODATE_COLLATERAL: &str = include_str!("data/tdx_quote_collateral.json");
const OUTDATED: &[u8] = include_bytes!("data/tdx_quote_outdated");
const OUTDATED_COLLATERAL: &str = include_str!("data/tdx_quote_outdated_collateral.json");
const CHUTES: &[u8] = include_bytes!("data/chutes_tdx_quote.bin");
const ROOT_PEM: &[u8] = include_bytes!("data/intel_sgx_root_ca.pem");

/// 2025-06-21T00:00:00Z, two days after the up-to-date quote's collateral was issued (2025-06-19).
const NOW_UPTODATE: i64 = 1_750_464_000;
/// 2026-02-20T00:00:00Z, two days after the outdated quote's (2026-02-18).
const NOW_OUTDATED: i64 = 1_771_545_600;

fn own_report_data(q: &[u8]) -> [u8; 64] {
    Quote::parse(q).unwrap().report_data().try_into().unwrap()
}

#[test]
fn pinned_root_is_intels_certificate_key() {
    let der = host::pem_certs(ROOT_PEM).unwrap().remove(0);
    let root = pqtlsn_attest::x509::Cert::parse(&der).unwrap();
    assert_eq!(root.key, pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY);
    assert!(HostP256.verify(&root.key, root.tbs, &root.sig), "self-signed");
}

#[test]
fn up_to_date_quote_passes_with_its_collateral() {
    let c = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    let a = host::check_quote(UPTODATE, &c, NOW_UPTODATE, &own_report_data(UPTODATE)).unwrap();
    assert_eq!(a.status, pqtlsn_attest::STATUS_UP_TO_DATE);
    assert_eq!(a.fmspc, [0xb0, 0xc0, 0x6f, 0, 0, 0]);
    assert_eq!(a.tcb_eval, 17);
    let q = Quote::parse(UPTODATE).unwrap();
    assert_eq!((a.image, a.platform), (binding::image(&HostSha, &q), binding::platform(&HostSha, &q)));
    assert_eq!(a.quote_digest, HostSha.hashv(&[q.signed]));
    // The level's date (2024-03-13, the TDX module's and the platform's level here).
    assert_eq!(a.tcb_date, 1_710_288_000);
    assert_eq!((a.evidence, a.algorithm), (pqtlsn_attest::EVIDENCE_TDX_ECDSA_P256, pqtlsn_attest::ALG_ECDSA_P256_SHA256));
    // The oldest of its collateral: the PCK CRL, 2025-06-19T10:00:35Z.
    assert_eq!(a.collateral_issued, 1_750_327_235);
    assert_eq!(a.pck_ca, collateral::CA_PLATFORM);
    assert!(a.advisories.ids().is_empty() && !a.advisories.incomplete, "Intel lists no advisory on an UpToDate level");
    // The PPID is the PCK certificate's, hashed.
    let (leaf, _) = host::pck_chain(&q, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap();
    let pck = pqtlsn_attest::x509::Cert::parse(&leaf).unwrap();
    let ext = pqtlsn_attest::x509::SgxExtension::from_extensions(pck.extensions.unwrap()).unwrap();
    assert_eq!(a.ppid_hash, HostSha.hashv(&[&ext.ppid]));
    assert_ne!(ext.ppid, [0; 16]);
    assert_eq!((a.sgx_type, a.platform_flags), (ext.sgx_type, ext.flags));
}

/// Collateral more than seven days old is refused though Intel's `nextUpdate` (30 days) has not
/// passed: here 12 days after issue.
#[test]
fn up_to_date_quote_refused_on_old_collateral() {
    let c = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    let rd = own_report_data(UPTODATE);
    assert_eq!(host::check_quote(UPTODATE, &c, 1_751_328_000, &rd), Err(Error::Expired("collateral older than the accepted age")));
    // Seven days to the second after the oldest item passes; one second more does not.
    let oldest = 1_750_327_235;
    assert!(host::check_quote(UPTODATE, &c, oldest + pqtlsn_attest::MAX_COLLATERAL_AGE_S, &rd).is_ok());
    assert!(host::check_quote(UPTODATE, &c, oldest + pqtlsn_attest::MAX_COLLATERAL_AGE_S + 1, &rd).is_err());
}

#[test]
fn up_to_date_quote_refused_for_another_binding() {
    let c = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    let mut rd = own_report_data(UPTODATE);
    rd[63] ^= 1;
    assert_eq!(host::check_quote(UPTODATE, &c, NOW_UPTODATE, &rd), Err(Error::Binding));
}

#[test]
fn up_to_date_quote_refused_outside_collateral_validity() {
    let c = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    // 2025-08-01: the TCB info's nextUpdate (2025-07-19) has passed.
    assert!(matches!(host::check_quote(UPTODATE, &c, 1_754_006_400, &own_report_data(UPTODATE)), Err(Error::Expired(_))));
}

#[test]
fn tampered_quotes_are_refused() {
    let c = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    let rd = own_report_data(UPTODATE);
    // One byte of RTMR2 (TD report at 48, RTMR2 at 424): the attestation key's signature fails.
    let mut q = UPTODATE.to_vec();
    q[48 + 424] ^= 1;
    assert_eq!(host::check_quote(&q, &c, NOW_UPTODATE, &rd), Err(Error::Signature("quote")));
    // One byte of the QE report's ISVSVN (QE report at 48 + 584 + 4 + 128 + 6 = 770, ISVSVN at 258).
    let mut q = UPTODATE.to_vec();
    q[770 + 258] ^= 1;
    assert_eq!(host::check_quote(&q, &c, NOW_UPTODATE, &rd), Err(Error::Signature("QE report")));
    // The attestation key: the QE report no longer binds it.
    let mut q = UPTODATE.to_vec();
    q[48 + 584 + 4 + 64] ^= 1;
    assert!(matches!(host::check_quote(&q, &c, NOW_UPTODATE, &rd), Err(Error::Mismatch(_))));
}

#[test]
fn tampered_collateral_is_refused() {
    let mut c = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    c.tcb_info = c.tcb_info.replacen("\"OutOfDate\"", "\"UpToDate\"", 1);
    assert_eq!(host::check_quote(UPTODATE, &c, NOW_UPTODATE, &own_report_data(UPTODATE)).err(), Some(Error::Signature("collateral")));
}

#[test]
fn outdated_quote_is_refused_for_its_tcb() {
    let c = CollateralV3::from_json(OUTDATED_COLLATERAL).unwrap();
    let q = Quote::parse(OUTDATED).unwrap();
    assert_eq!(q.version, 5);
    // A TD 1.5 report after a TD-preserving update: the module's ISVSVN was 7 at launch, is 13 now.
    assert_eq!((q.tee_tcb_svn()[..3].to_vec(), q.tee_tcb_svn2().unwrap()[..3].to_vec()), (vec![7, 1, 3], vec![13, 1, 3]));
    assert!(matches!(host::check_quote(OUTDATED, &c, NOW_OUTDATED, &own_report_data(OUTDATED)), Err(Error::Tcb(_))));
}

/// Intel's TCB info of 2026-12-10 for FMSPC B0C06F000000 (5.5 KB, as its PCS served it) in the
/// held layout: four platform levels, the advisories of each, both TDX module identities.
#[test]
fn intels_current_tcb_info_parses_with_its_advisories() {
    let served = include_str!("../../client/tests/data/pcs-2026-12-10/tcb.json");
    let doc = served.strip_prefix("{\"tcbInfo\":").unwrap();
    let doc = &doc[..doc.rfind(",\"signature\":\"").unwrap()];
    let mut t = [0u8; collateral::tcb_info::LEN];
    collateral::parse_tcb_info(doc.as_bytes(), &mut t).unwrap();
    let t = collateral::TcbInfo::new(&t).unwrap();
    t.bounded().unwrap();
    assert_eq!((t.eval(), t.levels().count()), (20, 4));
    assert_eq!(t.modules().map(|m| m.levels().count()).sum::<usize>(), 6);
    assert!(t.modules().all(|m| m.levels().all(|(_, _, _, adv)| !adv.overflowed())));
    let mut versions: Vec<u8> = t.modules().map(|m| m.version).collect();
    versions.sort_unstable();
    assert_eq!(versions, [1, 3]);
    for l in t.levels() {
        let n = l.advisories.ids().count();
        match l.status {
            pqtlsn_attest::STATUS_UP_TO_DATE => assert_eq!((n, l.advisories.overflowed()), (0, false)),
            _ => assert!(n > 0 && l.advisories.ids().all(|id| id != collateral::ADVISORY_OTHER), "every one an INTEL-SA number"),
        }
    }
    // Its oldest level lists 23 advisories: sixteen are kept, and the level says there were more.
    let oldest = t.levels().last().unwrap();
    assert_eq!((oldest.advisories.ids().count(), oldest.advisories.overflowed()), (16, true));
    assert_eq!(t.levels().filter(|l| l.advisories.overflowed()).count(), 1);
}

#[test]
fn chutes_quote_signatures_and_low_s() {
    let q = Quote::parse(CHUTES).unwrap();
    let (leaf, _) = host::pck_chain(&q, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap();
    let pck = pqtlsn_attest::x509::Cert::parse(&leaf).unwrap();
    assert!(HostP256.verify(&pck.key, q.qe_report, &q.qe_sig));
    assert!(HostP256.verify(&q.ak, q.signed, &q.sig));
    // Its quote signature has a high s; the precompile's form verifies too, and is low.
    let low = precompile::low_s(&q.sig);
    assert_ne!(low, q.sig);
    assert!(HostP256.verify(&q.ak, q.signed, &low));
    assert_eq!(precompile::low_s(&low), low);
}

#[test]
fn compact_form_round_trips_and_checks_the_same() {
    let c = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    let q = Quote::parse(UPTODATE).unwrap();
    let mut compact = vec![0u8; q.compact_len()];
    q.write_compact(&mut compact).unwrap();
    assert_eq!(compact.len(), 632 + 64 + 64 + 384 + 64 + 32);
    let cq = Quote::parse_compact(&compact).unwrap();
    let (leaf, ca) = host::pck_chain(&q, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap();
    let held = host::hold(&c, &ca, NOW_UPTODATE, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap();
    let rd = own_report_data(UPTODATE);
    let full = verify::check(&q, &leaf, &held.collateral().unwrap(), NOW_UPTODATE, &rd, &HostSha, &HostP256).unwrap();
    let comp = verify::check(&cq, &leaf, &held.collateral().unwrap(), NOW_UPTODATE, &rd, &HostSha, &HostP256).unwrap();
    assert_eq!(full, comp);
}

#[test]
fn stored_collateral_supersedes_only_forward() {
    let a = CollateralV3::from_json(UPTODATE_COLLATERAL).unwrap();
    let mut t = [0u8; collateral::tcb_info::LEN];
    collateral::parse_tcb_info(a.tcb_info.as_bytes(), &mut t).unwrap();
    let t = collateral::TcbInfo::new(&t).unwrap();
    assert!(!t.supersedes(&t), "the same issue date is not newer");
    assert_eq!(t.levels().count(), 2);
    let levels: Vec<_> = t.levels().collect();
    assert!(levels[0].sgx >= levels[1].sgx, "highest first");
}

/// Quotes of seat images on Google Cloud TDX VMs (`seat/image/gcp-2026-12-10`, `gcp-2026-12-11`):
/// one image on three platforms (two firmware builds, two machine types) and a second image on one
/// of those platforms. The image hash is the same wherever an image runs, the platform hash the
/// same whatever runs on it. The values are `seat/image/releases.py`'s, an implementation of the
/// two definitions apart from this crate's.
#[test]
fn gcp_quotes_split_into_image_and_platform() {
    const C3_F21E: &[u8] = include_bytes!("../../../seat/image/gcp-2026-12-10/c3-standard-4.f21e6b48.quote");
    const C4_8FD7: &[u8] = include_bytes!("../../../seat/image/gcp-2026-12-10/c4-standard-2.8fd75eca.quote");
    const C4_F21E: &[u8] = include_bytes!("../../../seat/image/gcp-2026-12-10/c4-standard-2.f21e6b48.quote");
    const PUBLIC_C4_F21E: &[u8] = include_bytes!("../../../seat/image/gcp-2026-12-11/devnet-public.c4-standard-2.f21e6b48.quote");
    let split = |q: &[u8]| {
        let q = Quote::parse(q).unwrap();
        (pqtlsn_crypto::hex(&binding::image(&HostSha, &q)), pqtlsn_crypto::hex(&binding::platform(&HostSha, &q)))
    };
    let test_image = "34d86d709e1742ebfae4a4d36f6fc7cf536497cfdf4e86d1b62882af57831145";
    let c4_f21e = "4b804665513c118e154d351f96d043bb78837b21c2a0f1eb6350f2a7340979c4";
    assert_eq!(split(C3_F21E), (test_image.into(), "c650051e98b170cf1a0620c308d2aa6f82c0e45f6e985c9cbc84efd415be6542".into()));
    assert_eq!(split(C4_8FD7), (test_image.into(), "4b2fa09feed8ea84e87361155ad7aebff43024d1fb1c169f6716ff5b813ff22e".into()));
    assert_eq!(split(C4_F21E), (test_image.into(), c4_f21e.into()));
    assert_eq!(split(PUBLIC_C4_F21E), ("6f96088cefebe1ce26bd2131928a70eca3afa21f829c353732a7872d7db674c8".into(), c4_f21e.into()));
}
