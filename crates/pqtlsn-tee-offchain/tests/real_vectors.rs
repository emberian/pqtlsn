//! Real hardware documents under the real vendor roots: a captured AWS Nitro Enclaves document
//! (from `tee-verify-core`) and an Azure SEV-SNP report (Microsoft's `az-snp-vtpm`) with its VCEK
//! from AMD's KDS. Both pass the vendor's chain and signature. The SNP report does not bind a
//! pqtlsn seat and is refused at the binding. The Nitro document comes from an enclave in debug
//! mode (PCR0..2 zero), and a seat check refuses it for that before the binding (which it would
//! fail as well: its `user_data` is 32 bytes).

use pqtlsn_tee_offchain::seat::{self, Details, Pins, Policy, Refusal, SeatRefusal, PLATFORM_NITRO, PLATFORM_SNP};
use pqtlsn_tee_offchain::snp::{self, SnpPolicy, SnpProduct, SnpTrust};
use pqtlsn_tee_offchain::{nitro, TcbStatus, TcbVersion, VerifyTime};
use sha2::{Digest, Sha256};

const NITRO: &[u8] = include_bytes!("data/nitro_att.bin");
const AZURE_HCL: &[u8] = include_bytes!("data/azure_hcl_report_snp.bin");
const AZURE_VCEK: &[u8] = include_bytes!("data/azure_snp_vcek_kds.der");

/// 2026-12-10 00:00 UTC: inside the KDS VCEK's validity (2026-12-09 22:40:22 to 2033-12-09).
const NOW: i64 = 1_796_860_800;

fn seat_binding() -> [u8; 64] {
    pqtlsn_attest::binding::report_data(&pqtlsn_attest::host::HostSha, &[0x50; 32], &[0x47; 32], &[0x4b; 40], &[0x1c; 32], &[0; 32])
}

/// The Azure SNP document in pqtlsn's form: the report (bytes 32..1216 of the HCL report), then
/// its VCEK.
fn azure_doc() -> (Vec<u8>, [u8; snp::REPORT_LEN]) {
    let report: [u8; snp::REPORT_LEN] = AZURE_HCL[32..32 + snp::REPORT_LEN].try_into().unwrap();
    (seat::snp_document(&report, AZURE_VCEK), report)
}

/// The TCB the Azure VCEK certifies (bootloader 3, TEE 0, SNP 8, microcode 115), as a floor.
fn azure_tcb() -> TcbVersion {
    TcbVersion { fmc: 0, bootloader: 3, tee: 0, snp: 8, microcode: 0x73 }
}

fn nitro_policy(rep: &nitro::NitroVerifiedReport) -> Policy {
    Policy { time: VerifyTime::at((rep.timestamp_ms / 1000) as i64 + 10), snp_min_tcb: None, amd_crls: Vec::new() }
}

#[test]
fn real_nitro_document_passes_the_aws_chain_and_is_refused_as_a_debug_enclave() {
    let rep = nitro::verify_nitro_core(NITRO).expect("the real document verifies under AWS Nitro Root G1");
    let policy = nitro_policy(&rep);
    // The live path (chain valid at the document's time and the verifier's clock) passes too.
    nitro::verify_nitro(NITRO, &[nitro::aws_nitro_root_der()], policy.time).expect("live verification");
    // The fold is SHA-256(PCR0 ‖ PCR1 ‖ PCR2), computed here independently.
    let mut h = Sha256::new();
    for i in 0..3u8 {
        h.update(&rep.pcrs[&i]);
    }
    let fold: [u8; 32] = h.finalize().into();
    assert_eq!(seat::measurement_nitro(&rep.pcr0, &rep.pcr1, &rep.pcr2), fold);
    assert_eq!(rep.folded_measurement, fold);
    assert_eq!(rep.user_data.as_deref(), Some(&[0xab; 32][..]));
    // An enclave in debug mode: every PCR the fold covers is zero.
    assert_eq!((rep.pcr0, rep.pcr1, rep.pcr2), ([0; 48], [0; 48], [0; 48]));

    let pins = Pins { measurements: vec![fold], pcrs: vec![(0, rep.pcr0)], ..Pins::default() };
    assert_eq!(seat::verify_document(PLATFORM_NITRO, NITRO, &seat_binding(), &pins, &policy).err(), Some(Refusal::DebugEnclave));
    // Its user_data is 32 bytes: no seat's 64-byte binding is it.
    assert_ne!(rep.user_data.as_deref(), Some(&seat_binding()[..]));

    // Refused before the binding: tampered, stale, or as the other platform.
    let mut bad = NITRO.to_vec();
    bad[NITRO.len() / 2] ^= 0xff;
    assert!(matches!(seat::verify_document(PLATFORM_NITRO, &bad, &seat_binding(), &pins, &policy), Err(Refusal::Vendor(_))));
    let stale = Policy { time: VerifyTime::at(policy.time.now_unix + 7200), ..policy.clone() };
    assert!(matches!(seat::verify_document(PLATFORM_NITRO, NITRO, &seat_binding(), &pins, &stale), Err(Refusal::Vendor(_))));
    let snp_policy = Policy { snp_min_tcb: Some(TcbVersion::ZERO), ..policy };
    assert!(matches!(seat::verify_document(PLATFORM_SNP, NITRO, &seat_binding(), &pins, &snp_policy), Err(Refusal::Vendor(_))));
}

#[test]
fn real_azure_snp_report_passes_amds_milan_chain_and_is_refused_at_the_binding() {
    let (doc, report) = azure_doc();
    let milan = SnpTrust::for_product(SnpProduct::Milan).unwrap();
    assert_eq!(seat::snp_product(AZURE_VCEK).unwrap(), SnpProduct::Milan);

    // The vendor step alone: chain, signature, VCEK corroboration, launch policy.
    let v = snp::verify_snp_evidence(
        &report,
        AZURE_VCEK,
        &milan.ask_der,
        &milan.ark_der,
        std::slice::from_ref(&milan.ark_der),
        &[],
        &SnpPolicy::new(azure_tcb(), 0),
        Some(SnpProduct::Milan),
        NOW,
    )
    .expect("the real Azure report verifies under AMD's Milan ARK");
    assert_eq!(v.vcek.tcb, azure_tcb());
    assert_eq!((v.report.vmpl, v.report.version), (0, 2));
    assert_eq!(v.report.measurement[..], report[0x90..0xc0]);
    assert_eq!(&v.report.report_data[32..], &[0u8; 32][..], "Azure's HCL binds 32 bytes: SHA-256 of its runtime data");

    let launch: [u8; 48] = report[0x90..0xc0].try_into().unwrap();
    let pins = Pins { measurements: vec![seat::measurement_snp(&launch)], ..Pins::default() };
    let policy = Policy { time: VerifyTime::at(NOW), snp_min_tcb: Some(azure_tcb()), amd_crls: Vec::new() };
    assert_eq!(seat::verify_document(PLATFORM_SNP, &doc, &seat_binding(), &pins, &policy).err(), Some(Refusal::Binding));

    // With the bytes it does bind as the expectation, the later steps run on real data:
    // the measurement pin, then the TCB floor.
    let own = v.report.report_data;
    let ok = seat::verify_document(PLATFORM_SNP, &doc, &own, &pins, &policy).expect("its own binding, its own measurement");
    assert_eq!((ok.measurement, ok.tcb), (seat::measurement_snp(&launch), TcbStatus::MetPolicy));
    assert!(matches!(ok.details, Details::Snp(_)));
    let wrong = Pins { snp_launch: vec![[0; 48]], ..Pins::default() };
    assert_eq!(seat::verify_document(PLATFORM_SNP, &doc, &own, &wrong, &policy).err(), Some(Refusal::Measurement));
    let floor = TcbVersion { tee: 1, ..azure_tcb() };
    let strict = Policy { snp_min_tcb: Some(floor), ..policy.clone() };
    assert_eq!(seat::verify_document(PLATFORM_SNP, &doc, &own, &pins, &strict).err(), Some(Refusal::TcbBelowFloor { certified: azure_tcb(), floor }));

    // Refused before the binding: a tampered measurement, a VCEK outside its validity, a VCEK
    // whose AMD signature is broken (a byte near its end flipped).
    let mut bad = doc.clone();
    bad[0x90] ^= 1;
    assert!(matches!(seat::verify_document(PLATFORM_SNP, &bad, &own, &pins, &policy), Err(Refusal::Vendor(_))));
    let early = Policy { time: VerifyTime::at(1_765_324_800), ..policy.clone() };
    assert!(matches!(seat::verify_document(PLATFORM_SNP, &doc, &own, &pins, &early), Err(Refusal::Vendor(_))));
    let mut other = AZURE_VCEK.to_vec();
    let at = other.len() - 100;
    other[at] ^= 1;
    let other_doc = seat::snp_document(&report, &other);
    assert!(matches!(seat::verify_document(PLATFORM_SNP, &other_doc, &own, &pins, &policy), Err(Refusal::Vendor(_))));
}

#[test]
fn a_document_whose_digest_is_not_the_records_is_refused() {
    use pqtlsn_sol_wire::account::seat as st;
    use pqtlsn_sol_wire::attest_doc::record as rc;
    let rep = nitro::verify_nitro_core(NITRO).unwrap();
    let addr = [0x5e; 32];
    let mut s = vec![0u8; st::LEN];
    s[..8].copy_from_slice(&st::MAGIC);
    s[st::GENESIS..st::GENESIS + 32].copy_from_slice(&[0x47; 32]);
    s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(&[0x4b; 40]);
    s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    s[st::LINK_KEY..st::LINK_KEY + 32].copy_from_slice(&[0x1c; 32]);
    let mut r = vec![0u8; rc::LEN];
    r[..8].copy_from_slice(&rc::MAGIC);
    r[rc::SEAT..rc::SEAT + 32].copy_from_slice(&addr);
    r[rc::PLATFORM] = PLATFORM_NITRO;
    r[rc::PK..rc::PK + 40].copy_from_slice(&[0x4b; 40]);
    r[rc::LINK_KEY_HASH..rc::LINK_KEY_HASH + 32].copy_from_slice(&[0x1c; 32]);
    let mut digest: [u8; 32] = Sha256::digest(NITRO).into();
    digest[0] ^= 1;
    r[rc::DOC_DIGEST..rc::DOC_DIGEST + 32].copy_from_slice(&digest);
    r[rc::URI_LEN] = 5;
    r[rc::URI..rc::URI + 5].copy_from_slice(b"x:doc");
    let pins = Pins { measurements: vec![rep.folded_measurement], ..Pins::default() };
    let policy = nitro_policy(&rep);
    let got = seat::verify_seat(&[0x50; 32], &addr, &s, &r, 0, NITRO, &pins, &policy, None);
    assert_eq!(got.err(), Some(SeatRefusal::Digest { record: digest, document: Sha256::digest(NITRO).into() }));
    // The record naming the real digest: the document is checked, and refused (a debug enclave).
    r[rc::DOC_DIGEST] ^= 1;
    let got = seat::verify_seat(&[0x50; 32], &addr, &s, &r, 0, NITRO, &pins, &policy, None);
    assert_eq!(got.err(), Some(SeatRefusal::Document(Refusal::DebugEnclave)));
}
