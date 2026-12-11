//! The checker on real Intel TDX quotes with Intel's collateral for them.
//!
//! Vectors (copied from `tee-verify-core`'s tests): `tdx_quote` and `tdx_quote_outdated` with their
//! collateral are Phala-Network/dcap-qvl's test vectors, for which `dcap-qvl` 0.5 reports
//! `UpToDate` (FMSPC B0C06F000000) and `OutOfDate` (FMSPC 90C06F000000); `chutes_tdx_quote.bin` is a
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

/// 2025-07-01T00:00:00Z, inside the up-to-date quote's collateral and CRLs.
const NOW_UPTODATE: i64 = 1_751_328_000;
/// 2026-03-01T00:00:00Z, inside the outdated quote's.
const NOW_OUTDATED: i64 = 1_772_323_200;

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
    assert_eq!(a.measurement, binding::measurement(&HostSha, &q));
    assert_eq!(a.quote_digest, HostSha.hashv(&[q.signed]));
    // The level's date (2024-03-13, the TDX module's and the platform's level here).
    assert_eq!(a.tcb_date, 1_710_288_000);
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
    assert_eq!(Quote::parse(OUTDATED).unwrap().version, 5);
    assert!(matches!(host::check_quote(OUTDATED, &c, NOW_OUTDATED, &own_report_data(OUTDATED)), Err(Error::Tcb(_))));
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
