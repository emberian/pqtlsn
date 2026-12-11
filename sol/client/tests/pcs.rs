//! The PCS collateral fetcher offline, on one real response set recorded from Intel's PCS on
//! 2026-12-10 for the FMSPC of Phala's quote (`tests/data/pcs-2026-12-10/FETCHED` says how): the
//! cutter takes the signed documents out as served, and every check the program makes on a post
//! (`pqtlsn_attest::host::hold`) accepts them at the fetch date and refuses a one-byte change.
//!
//! The recording was made with no `update` parameter on the TCB info and QE identity URLs, so it
//! is Intel's `standard` evaluation set (`tcbEvaluationDataNumber` 20), not the `early` set the
//! client asks for by default (`pcs::TcbSet`). Nothing here reads the network.

use pqtlsn_attest::host::CollateralV3;
use pqtlsn_sol_client::pcs::{self, CaType, Responses, Served, TcbSet};

const FMSPC: [u8; 6] = [0xb0, 0xc0, 0x6f, 0, 0, 0];
/// 2026-12-10T21:32:12Z, the fetch.
const FETCHED: i64 = 1_796_938_332;
const QUOTE: &[u8] = include_bytes!("../../../crates/pqtlsn-attest/tests/data/tdx_quote");

fn served(body: &[u8], chain: &str) -> Served {
    Served { body: body.to_vec(), issuer_chain: chain.trim().to_string() }
}

fn responses() -> Responses {
    Responses {
        tcb_info: served(include_bytes!("data/pcs-2026-12-10/tcb.json"), include_str!("data/pcs-2026-12-10/tcb.issuer-chain")),
        qe_identity: served(include_bytes!("data/pcs-2026-12-10/qe_identity.json"), include_str!("data/pcs-2026-12-10/qe_identity.issuer-chain")),
        pck_crl: served(include_bytes!("data/pcs-2026-12-10/pckcrl.der"), include_str!("data/pcs-2026-12-10/pckcrl.issuer-chain")),
        root_crl: include_bytes!("data/pcs-2026-12-10/root_crl.der").to_vec(),
    }
}

#[test]
fn recorded_pcs_responses_hold_at_their_fetch_date() {
    assert_eq!(pcs::platform(QUOTE, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap(), (FMSPC, CaType::Platform));
    let c = pcs::assemble(&responses()).unwrap();
    // The cut is a byte range of the response, not a re-serialization.
    let body = std::str::from_utf8(include_bytes!("data/pcs-2026-12-10/tcb.json")).unwrap();
    assert!(body.starts_with("{\"tcbInfo\":") && body[11..].starts_with(&c.tcb_info));
    println!(
        "tcbInfo {} B, enclaveIdentity {} B, PCK CRL {} B, root CRL {} B",
        c.tcb_info.len(),
        c.qe_identity.len(),
        c.pck_crl.len(),
        c.root_ca_crl.len()
    );
    let root = pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY;
    pcs::hold(&c, &FMSPC, CaType::Platform, FETCHED, &root).unwrap();
    // dcap-qvl's JSON form reads back the same collateral.
    let again = CollateralV3::from_json(&c.to_json()).unwrap();
    assert_eq!(again.tcb_info, c.tcb_info);
    pcs::hold(&again, &FMSPC, CaType::Platform, FETCHED, &root).unwrap();
    // The wrong CA type, or another FMSPC, is refused.
    assert!(pcs::hold(&c, &FMSPC, CaType::Processor, FETCHED, &root).is_err());
    assert!(pcs::hold(&c, &[0xb0, 0xc0, 0x6f, 0, 0, 1], CaType::Platform, FETCHED, &root).is_err());
}

#[test]
fn a_one_byte_change_in_a_signed_body_is_refused() {
    let root = pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY;
    // "tcbEvaluationDataNumber":20 -> 21 inside tcbInfo.
    let mut r = responses();
    let at = r.tcb_info.body.windows(26).position(|w| w == b"\"tcbEvaluationDataNumber\":").unwrap() + 27;
    r.tcb_info.body[at] ^= 1;
    let c = pcs::assemble(&r).unwrap();
    assert!(pcs::hold(&c, &FMSPC, CaType::Platform, FETCHED, &root).is_err());
    // A byte of the QE identity's body.
    let mut r = responses();
    let at = r.qe_identity.body.windows(9).position(|w| w == b"\"version\"").unwrap() + 10;
    r.qe_identity.body[at] ^= 1;
    assert!(pcs::hold(&pcs::assemble(&r).unwrap(), &FMSPC, CaType::Platform, FETCHED, &root).is_err());
    // A byte of the PCK CRL.
    let mut r = responses();
    let n = r.pck_crl.body.len();
    r.pck_crl.body[n - 100] ^= 1;
    assert!(pcs::hold(&pcs::assemble(&r).unwrap(), &FMSPC, CaType::Platform, FETCHED, &root).is_err());
}

#[test]
fn the_cutter_refuses_lookalikes() {
    assert_eq!(pcs::cut_member(r#"{"a":"{\"tcbInfo\":1}","tcbInfo" : {"x":[1,"}"]} }"#, "tcbInfo").unwrap(), r#"{"x":[1,"}"]}"#);
    assert!(pcs::cut_member(r#"{"a":{"tcbInfo":{}}}"#, "tcbInfo").is_err());
    assert!(pcs::cut_member(r#"{"tcbInfo":{},"tcbInfo":{}}"#, "tcbInfo").is_err());
}

/// The recording is the `standard` set (no `update` parameter), number 20; the client's default
/// is `early`, and both documents' URLs carry the set.
#[test]
fn the_recording_is_the_standard_set_and_the_default_is_early() {
    let c = pcs::assemble(&responses()).unwrap();
    assert_eq!(pcs::tcb_eval(&c), Ok(20));
    assert_eq!(TcbSet::default(), TcbSet::Early);
    assert_eq!(
        pcs::tcb_urls(&FMSPC, TcbSet::default()),
        (
            "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=B0C06F000000&update=early".to_string(),
            "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity?update=early".to_string()
        )
    );
    assert!(pcs::tcb_urls(&FMSPC, TcbSet::Standard).0.ends_with("&update=standard"));
    assert_eq!((TcbSet::parse("early"), TcbSet::parse("standard")), (Ok(TcbSet::Early), Ok(TcbSet::Standard)));
    assert!(TcbSet::parse("").is_err());
}
