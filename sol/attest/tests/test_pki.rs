//! The test PKI's quotes through the same checker: the accept path end to end, and each refusal the
//! real vectors cannot show (a revoked PCK or signer, a debug TD or QE, an out-of-date platform at
//! launch or now, host-set fields, old or oversized collateral, Intel's root).

use pqtlsn_attest::collateral::{self, Ca};
use pqtlsn_attest::host::{self, HostP256, HostSha};
use pqtlsn_attest::quote::Quote;
use pqtlsn_attest::test_pki::{self, Spec};
use pqtlsn_attest::x509::{self, Crl};
use pqtlsn_attest::{binding, precompile, verify, Error, Sha256, P256, TEST_ROOT_KEY};

const NOW: i64 = 1_750_000_000 + 86_400;

fn bound() -> ([u8; 64], Spec) {
    let rd = binding::report_data(&HostSha, &[1; 32], &[2; 32], &[3; 40], &[4; 32], &[6; 32]);
    (rd, Spec { report_data: rd, ..Spec::default() })
}

fn run(spec: &Spec) -> Result<verify::Attested, Error> {
    let (q, c) = test_pki::make(spec);
    host::check_quote_under(&q, &c, NOW, &spec.report_data, &TEST_ROOT_KEY)
}

fn svn(a: u8, b: u8, c: u8) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[..3].copy_from_slice(&[a, b, c]);
    s
}

#[test]
fn test_root_is_the_pinned_constant() {
    assert_eq!(test_pki::root_key(), TEST_ROOT_KEY);
}

#[test]
fn accepted_under_the_test_root_with_its_claims() {
    let (_, spec) = bound();
    let spec = Spec { mrowner: [0x77; 48], ..spec };
    let a = run(&spec).unwrap();
    assert_eq!(a.status, pqtlsn_attest::STATUS_UP_TO_DATE);
    assert_eq!((a.evidence, a.algorithm), (1, 1));
    // The two hashes, written out: every launch field but MROWNER, the image's and the platform's.
    let image = HostSha.hashv(&[b"pqtlsn/image/v3", &spec.rtmr[1], &spec.rtmr[2], &spec.rtmr3, &spec.mrconfigid, &spec.mrownerconfig]);
    let platform = HostSha.hashv(&[b"pqtlsn/platform/v3", &spec.mrtd, &spec.rtmr[0], &spec.td_attributes, &spec.xfam]);
    assert_eq!((a.image, a.platform), (image, platform));
    assert_eq!(a.mrowner, [0x77; 48]);
    assert_eq!(a.fmspc, test_pki::FMSPC);
    assert_eq!(a.ppid_hash, HostSha.hashv(&[&[9u8; 16]]));
    assert_eq!((a.pck_ca, a.sgx_type, a.platform_flags), (collateral::CA_PLATFORM, 1, x509::FLAGS_PRESENT | x509::FLAG_SMT));
    assert_eq!((a.tcb_eval, a.collateral_issued), (17, spec.issued));
}

#[test]
fn refused_under_intels_root() {
    let (rd, spec) = bound();
    let (q, c) = test_pki::make(&spec);
    assert_eq!(host::check_quote(&q, &c, NOW, &rd).err(), Some(Error::Mismatch("PCK chain does not end at the Intel root")));
}

#[test]
fn refusals() {
    let (rd, base) = bound();
    let run = |spec: Spec| run(&spec).err();
    assert_eq!(run(Spec { revoke_pck: true, ..base.clone() }), Some(Error::Revoked));
    assert_eq!(run(Spec { status: "OutOfDate", ..base.clone() }), Some(Error::Tcb("TCB status worse than accepted")));
    assert_eq!(run(Spec { status: "SWHardeningNeeded", ..base.clone() }), None);
    assert_eq!(run(Spec { td_attributes: [1, 0, 0, 0x10, 0, 0, 0, 0], ..base.clone() }), Some(Error::Attributes("debug TD")));
    assert_eq!(run(Spec { td_attributes: [0; 8], ..base.clone() }), Some(Error::Attributes("SEPT_VE_DISABLE not set")));
    assert_eq!(run(Spec { qe_attributes: 0x13, ..base.clone() }), Some(Error::Attributes("debug QE")));
    // A quote bound to another link key, or to another slot hash, is refused for this binding.
    for other in [
        binding::report_data(&HostSha, &[1; 32], &[2; 32], &[3; 40], &[5; 32], &[6; 32]),
        binding::report_data(&HostSha, &[1; 32], &[2; 32], &[3; 40], &[4; 32], &[7; 32]),
        [0; 64],
    ] {
        let (q, c) = test_pki::make(&Spec { report_data: other, ..base.clone() });
        assert_eq!(host::check_quote_under(&q, &c, NOW, &rd, &TEST_ROOT_KEY).err(), Some(Error::Binding));
    }
}

/// Every TD attribute bit but SEPT_VE_DISABLE (required), PKS, KL and PERFMON refuses the TD.
#[test]
fn td_attribute_bits() {
    let (_, base) = bound();
    for bit in 0..64u32 {
        let attrs = ((1u64 << 28) | (1u64 << bit)).to_le_bytes();
        let got = run(&Spec { td_attributes: attrs, ..base.clone() });
        if matches!(bit, 28 | 30 | 31 | 63) {
            assert!(got.is_ok(), "bit {bit}");
        } else {
            assert!(matches!(got, Err(Error::Attributes(_))), "bit {bit}: {got:?}");
        }
    }
}

/// Review A8: each launch field changes the image or the platform, the one it belongs to and not
/// the other; MROWNER changes neither, and is reported.
#[test]
fn launch_fields_are_in_the_image_or_the_platform() {
    let (_, base) = bound();
    let a = run(&base).unwrap();
    let (image, platform) = (a.image, a.platform);
    let image_side = [
        Spec { rtmr: [base.rtmr[0], [0x5a; 48], base.rtmr[2]], ..base.clone() },
        Spec { rtmr: [base.rtmr[0], base.rtmr[1], [0x5a; 48]], ..base.clone() },
        Spec { rtmr3: [1; 48], ..base.clone() },
        Spec { mrconfigid: [1; 48], ..base.clone() },
        Spec { mrownerconfig: [1; 48], ..base.clone() },
    ];
    for spec in &image_side {
        let got = run(spec).unwrap();
        assert!(got.image != image && got.platform == platform, "{spec:?}");
    }
    let platform_side = [
        Spec { mrtd: [0x5a; 48], ..base.clone() },
        Spec { rtmr: [[0x5a; 48], base.rtmr[1], base.rtmr[2]], ..base.clone() },
        Spec { xfam: [0xe7, 0x02, 0x06, 0, 0, 0, 0, 1], ..base.clone() },
        Spec { td_attributes: [0, 0, 0, 0x50, 0, 0, 0, 0], ..base.clone() },
    ];
    for spec in &platform_side {
        let got = run(spec).unwrap();
        assert!(got.image == image && got.platform != platform, "{spec:?}");
    }
    let owned = run(&Spec { mrowner: [1; 48], ..base.clone() }).unwrap();
    assert_eq!((owned.image, owned.platform), (image, platform));
    assert_eq!(owned.mrowner, [1; 48]);
}

/// Review A5: a TD 1.5 report's current TCB (TEE_TCB_SVN2) is appraised. The TCB info's top level
/// asks TDX component 2 to be 2; a platform below it falls to the OutOfDate level.
#[test]
fn td15_current_tcb_is_appraised() {
    let (_, base) = bound();
    let base = Spec { level_tdx: svn(0, 0, 2), modules: vec![(1, vec![(4, "UpToDate"), (2, "OutOfDate")])], ..base };
    // Launched and running on the top level.
    let ok = run(&Spec { tee_tcb_svn2: Some(svn(4, 1, 2)), ..base.clone() }).unwrap();
    assert_eq!(ok.status, pqtlsn_attest::STATUS_UP_TO_DATE);
    // Launched on the top level, now below it (platform component, then module ISVSVN).
    for now in [svn(4, 1, 1), svn(3, 1, 2)] {
        assert_eq!(
            run(&Spec { tee_tcb_svn2: Some(now), ..base.clone() }).err(),
            Some(Error::Tcb("the TD's current TCB (TEE_TCB_SVN2) is worse than accepted"))
        );
    }
    // Launched below it, updated since: Intel's "relaunch advised".
    assert_eq!(
        run(&Spec { tee_tcb_svn: svn(4, 1, 1), tee_tcb_svn2: Some(svn(4, 1, 2)), ..base.clone() }).err(),
        Some(Error::Tcb("the TD was launched on an out-of-date TCB: relaunch it"))
    );
    // A current TCB whose module version the TCB info does not know cannot be appraised.
    assert!(matches!(run(&Spec { tee_tcb_svn2: Some(svn(4, 2, 2)), ..base.clone() }), Err(Error::Mismatch(_))));
    // A TD 1.0 report has no current TCB, and the same launch TCBs decide alone.
    assert!(run(&base).is_ok());
    assert!(run(&Spec { tee_tcb_svn: svn(4, 1, 1), ..base.clone() }).is_err());
    // The status functions, on Intel's table.
    use pqtlsn_attest::*;
    assert_eq!(relaunch(STATUS_OUT_OF_DATE, STATUS_UP_TO_DATE), STATUS_TD_RELAUNCH_ADVISED);
    assert_eq!(relaunch(STATUS_OUT_OF_DATE, STATUS_CONFIGURATION_NEEDED), STATUS_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED);
    assert_eq!(relaunch(STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED, STATUS_SW_HARDENING_NEEDED), STATUS_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED);
    assert_eq!(relaunch(STATUS_OUT_OF_DATE, STATUS_OUT_OF_DATE), STATUS_OUT_OF_DATE);
    assert_eq!(relaunch(STATUS_UP_TO_DATE, STATUS_OUT_OF_DATE), STATUS_UP_TO_DATE);
    assert_eq!(converge(STATUS_SW_HARDENING_NEEDED, STATUS_OUT_OF_DATE), STATUS_OUT_OF_DATE);
    assert_eq!(converge(STATUS_CONFIGURATION_AND_SW_HARDENING_NEEDED, STATUS_OUT_OF_DATE), STATUS_OUT_OF_DATE_CONFIGURATION_NEEDED);
    assert_eq!(converge(STATUS_UP_TO_DATE, STATUS_REVOKED), STATUS_REVOKED);
    assert_eq!(converge(STATUS_UP_TO_DATE, STATUS_CONFIGURATION_NEEDED), STATUS_UP_TO_DATE);
}

/// As Intel's QVL: with a module version above 0, TDX components 0 and 1 are the module
/// identity's to judge, not the platform level's; with version 0 the level judges them.
#[test]
fn tdx_components_0_and_1_belong_to_the_module_identity() {
    let (_, base) = bound();
    let base = Spec { level_tdx: svn(9, 0, 2), ..base };
    assert_eq!(run(&base).unwrap().status, 0, "ISVSVN 4 of module TDX_01 is not held to the level's component 0");
    assert_eq!(run(&Spec { tee_tcb_svn: svn(4, 0, 2), ..base.clone() }).err(), Some(Error::Tcb("TCB status worse than accepted")));
    assert!(run(&Spec { tee_tcb_svn: svn(9, 0, 2), ..base.clone() }).is_ok());
    // A module version with no identity in the TCB info is refused, also when it lists none.
    assert_eq!(run(&Spec { modules: vec![], ..base.clone() }).err(), Some(Error::Mismatch("no TDX module identity for the module's version")));
    // A module below every level of its identity is refused; on an OutOfDate level it is OutOfDate.
    assert_eq!(
        run(&Spec { modules: vec![(1, vec![(5, "UpToDate")])], ..base.clone() }).err(),
        Some(Error::Tcb("TDX module ISVSVN below every level"))
    );
    assert_eq!(
        run(&Spec { modules: vec![(1, vec![(5, "UpToDate"), (4, "OutOfDate")])], ..base.clone() }).err(),
        Some(Error::Tcb("TCB status worse than accepted"))
    );
}

/// Statuses Intel's QVL does not take in a TDX module level or a QE identity level are refused
/// when the document is parsed; a QE that needs configuration does not change the platform's
/// status, an out-of-date one does.
#[test]
fn component_statuses() {
    let (_, base) = bound();
    assert_eq!(
        run(&Spec { modules: vec![(1, vec![(4, "SWHardeningNeeded")])], ..base.clone() }).err(),
        Some(Error::Malformed("TDX module TCB status"))
    );
    assert_eq!(run(&Spec { qe_status: "SWHardeningNeeded", ..base.clone() }).err(), Some(Error::Malformed("QE identity TCB status")));
    assert_eq!(run(&Spec { qe_status: "ConfigurationNeeded", ..base.clone() }).unwrap().status, 0);
    assert_eq!(run(&Spec { qe_status: "OutOfDate", ..base.clone() }).err(), Some(Error::Tcb("TCB status worse than accepted")));
    assert_eq!(run(&Spec { qe_status: "Revoked", ..base.clone() }).err(), Some(Error::Tcb("TCB status worse than accepted")));
}

/// The advisories of the matched levels are kept, each once; a name that is not INTEL-SA-n, or
/// more than fit, marks the set incomplete.
#[test]
fn advisories_of_the_matched_levels() {
    let (_, base) = bound();
    let a = run(&Spec {
        status: "SWHardeningNeeded",
        level_advisories: vec!["INTEL-SA-01312", "INTEL-SA-01313"],
        qe_advisories: vec!["INTEL-SA-01312"],
        ..base.clone()
    })
    .unwrap();
    assert_eq!((a.advisories.ids(), a.advisories.incomplete), (&[1312u16, 1313][..], false));
    let a = run(&Spec { level_advisories: vec!["INTEL-DOC-00001", "INTEL-SA-00042"], ..base.clone() }).unwrap();
    assert_eq!((a.advisories.ids(), a.advisories.incomplete), (&[42u16][..], true));
    let many: Vec<String> = (0..20).map(|i| format!("INTEL-SA-{:05}", 100 + i)).collect();
    let many: Vec<&'static str> = many.into_iter().map(|s| &*s.leak()).collect();
    let a = run(&Spec { level_advisories: many, ..base.clone() }).unwrap();
    assert_eq!((a.advisories.ids().len(), a.advisories.incomplete), (16, true));
    assert!(run(&base).unwrap().advisories.ids().is_empty());
}

/// Review A3: collateral taken under a TCB Signing certificate that the root CRL has revoked
/// since (or that has expired) no longer counts, and no longer blocks its replacement.
#[test]
fn a_revoked_signer_ends_its_collateral() {
    let (rd, base) = bound();
    let (q, c) = test_pki::make(&base);
    let (leaf, ca, _) = test_pki::certs(&q, &c);
    let held = host::hold(&c, &ca, NOW, &TEST_ROOT_KEY).unwrap();
    let quote = Quote::parse(&q).unwrap();
    let check = |col: &verify::Collateral<'_>, now: i64| verify::check(&quote, &leaf, col, now, &rd, &HostSha, &HostP256).map(|_| ());
    assert_eq!(check(&held.collateral().unwrap(), NOW), Ok(()));
    // The same held documents under a later root CRL that revokes serial 3, TCB Signing.
    let (_, revoking) = test_pki::make(&Spec { root_revokes: vec![3], ..base.clone() });
    let later = Crl::parse(&revoking.root_ca_crl).unwrap();
    later.check(x509::CN_ROOT, &TEST_ROOT_KEY, NOW, &HostP256).unwrap();
    let col = verify::Collateral { root_crl: later, ..held.collateral().unwrap() };
    assert_eq!(check(&col, NOW), Err(Error::Revoked));
    // Posting under it is refused too.
    assert_eq!(host::hold(&revoking, &ca, NOW, &TEST_ROOT_KEY).err(), Some(Error::Revoked));
    // A signer of another kind (here the PCK CA's record) is not a collateral signer.
    let col = verify::Collateral { tcb_signer: held.collateral().unwrap().pck_ca, ..held.collateral().unwrap() };
    assert_eq!(check(&col, NOW), Err(Error::Mismatch("collateral signer is not TCB Signing")));
    // Replacement: an older or lower-numbered document replaces a held one only once the held
    // one's signer is unusable.
    let signer = Ca::new(&held.tcb_signing).unwrap();
    let clean = held.collateral().unwrap().root_crl;
    assert!(collateral::replaces(true, &signer, NOW, &clean));
    assert!(!collateral::replaces(false, &signer, NOW, &clean));
    assert!(collateral::replaces(false, &signer, NOW, &later), "revoked");
    assert!(collateral::replaces(false, &signer, NOW + 500 * 86_400, &clean), "expired");
}

/// What a stolen signing key could post to outlast or outrank Intel's own documents is refused:
/// a validity longer than Intel issues, an evaluation number beyond any Intel will reach.
#[test]
fn collateral_is_bounded() {
    let (_, base) = bound();
    assert_eq!(run(&Spec { validity_s: 36 * 86_400, ..base.clone() }).err(), Some(Error::Malformed("collateral validity longer than Intel issues")));
    assert_eq!(
        run(&Spec { eval: pqtlsn_attest::MAX_TCB_EVAL + 1, ..base.clone() }).err(),
        Some(Error::Malformed("TCB evaluation number beyond what Intel issues"))
    );
    assert!(run(&Spec { eval: pqtlsn_attest::MAX_TCB_EVAL, validity_s: 35 * 86_400, ..base.clone() }).is_ok());
    // Seven days after issue it is too old to register against, though valid for 30.
    let (q, c) = test_pki::make(&base);
    let at = |now| host::check_quote_under(&q, &c, now, &base.report_data, &TEST_ROOT_KEY).map(|_| ());
    assert_eq!(at(base.issued + 7 * 86_400), Ok(()));
    assert_eq!(at(base.issued + 7 * 86_400 + 1), Err(Error::Expired("collateral older than the accepted age")));
}

/// CVE-2026-22696 and its neighbours: the QE identity and the CRLs are authenticated, by the
/// signer the TCB info has.
#[test]
fn qe_identity_and_crls_are_authenticated() {
    let (rd, base) = bound();
    let (q, good) = test_pki::make(&base);
    let check = |c: &host::CollateralV3| host::check_quote_under(&q, c, NOW, &rd, &TEST_ROOT_KEY).err();
    // One byte of the QE identity (its ISVSVN level 4 -> 5).
    let mut c = test_pki::make(&base).1;
    c.qe_identity = c.qe_identity.replacen("\"isvsvn\":4", "\"isvsvn\":0", 1);
    assert_eq!(check(&c), Some(Error::Signature("collateral")));
    // A QE identity validly signed by a key that is not the TCB Signing key of the chain.
    let (_, other) = test_pki::make(&Spec { tcb_key: 0x77, ..base.clone() });
    let mut c = test_pki::make(&base).1;
    (c.qe_identity, c.qe_identity_signature) = (other.qe_identity.clone(), other.qe_identity_signature);
    assert_eq!(check(&c), Some(Error::Signature("collateral")));
    c.qe_identity_issuer_chain = other.qe_identity_issuer_chain.clone();
    assert_eq!(check(&c), Some(Error::Mismatch("QE identity signed by another key")));
    // A CRL with one byte changed; a CRL of another issuer.
    let mut c = test_pki::make(&base).1;
    let n = c.pck_crl.len();
    c.pck_crl[n - 1] ^= 1;
    assert_eq!(check(&c), Some(Error::Signature("CRL")));
    let mut c = test_pki::make(&base).1;
    c.pck_crl = c.root_ca_crl.clone();
    assert_eq!(check(&c), Some(Error::Mismatch("CRL issuer")));
    let mut c = test_pki::make(&base).1;
    let n = c.root_ca_crl.len();
    c.root_ca_crl[n - 1] ^= 1;
    assert_eq!(check(&c), Some(Error::Signature("CRL")));
    assert_eq!(check(&good), None);
}

/// A document is read once, from the bytes that were signed: a field given twice is refused
/// (whichever a second reader would have taken), and a level with fewer or more than 16
/// components is refused, so no comparison runs over a shorter list.
#[test]
fn collateral_documents_have_one_reading() {
    let (_, base) = bound();
    let doc = test_pki::make(&base).1.tcb_info;
    let parse = |d: &str| {
        let mut out = [0u8; collateral::tcb_info::LEN];
        collateral::parse_tcb_info(d.as_bytes(), &mut out)
    };
    assert_eq!(parse(&doc), Ok(()));
    let dup = |key: &str, value: &str| format!("{},\"{key}\":{value}}}", &doc[..doc.len() - 1]);
    assert_eq!(parse(&dup("issueDate", "\"2030-01-01T00:00:00Z\"")), Err(Error::Malformed("duplicate field")));
    assert_eq!(parse(&dup("tcbEvaluationDataNumber", "99")), Err(Error::Malformed("duplicate field")));
    let levels = &doc[doc.find("\"tcbLevels\":[{\"tcb\":{\"sgx").unwrap()..doc.len() - 1];
    assert_eq!(parse(&format!("{},{levels}}}", &doc[..doc.len() - 1])), Err(Error::Malformed("duplicate field")));
    let one = "{\"svn\":0},";
    let at = doc.find("\"tdxtcbcomponents\":[").unwrap() + "\"tdxtcbcomponents\":[".len();
    let fewer = format!("{}{}", &doc[..at], &doc[at + one.len()..]);
    assert_eq!(parse(&fewer), Err(Error::Malformed("TCB level incomplete")));
    let more = format!("{}{one}{}", &doc[..at], &doc[at..]);
    assert_eq!(parse(&more), Err(Error::Malformed("more than 16 TCB components")));
    let twice = doc.replacen(
        "\"tcbStatus\":\"UpToDate\"}",
        "\"tcbStatus\":\"UpToDate\",\"advisoryIDs\":[\"INTEL-SA-00001\"],\"advisoryIDs\":[\"INTEL-SA-00002\"]}",
        1,
    );
    assert_eq!(parse(&twice), Err(Error::Malformed("advisory IDs")));
}

#[test]
fn low_s_signatures_verify_and_are_low() {
    for i in 0u8..32 {
        let (pk, sig) = test_pki::sign_with(0x66, &[i]);
        let low = precompile::low_s(&sig);
        assert!(HostP256.verify(&pk, &[i], &low));
        assert_eq!(precompile::low_s(&low), low);
    }
}
