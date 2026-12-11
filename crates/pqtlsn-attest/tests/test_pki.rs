//! The test PKI's quotes through the same checker: the accept path end to end, and each refusal the
//! real vectors cannot show (a revoked PCK, a debug TD, an out-of-date platform, Intel's root).

use pqtlsn_attest::host::{self, HostP256, HostSha};
use pqtlsn_attest::quote::Quote;
use pqtlsn_attest::test_pki::{self, Spec};
use pqtlsn_attest::{binding, precompile, Error, P256, TEST_ROOT_KEY};

const NOW: i64 = 1_750_000_000 + 86_400;

fn bound() -> ([u8; 64], Spec) {
    let rd = binding::report_data(&HostSha, &[1; 32], &[2; 32], &[3; 40], &[4; 32]);
    (rd, Spec { report_data: rd, ..Spec::default() })
}

#[test]
fn test_root_is_the_pinned_constant() {
    assert_eq!(test_pki::root_key(), TEST_ROOT_KEY);
}

#[test]
fn accepted_under_the_test_root_with_its_measurement() {
    let (rd, spec) = bound();
    let (q, c) = test_pki::make(&spec);
    let a = host::check_quote_under(&q, &c, NOW, &rd, &TEST_ROOT_KEY).unwrap();
    assert_eq!(a.status, pqtlsn_attest::STATUS_UP_TO_DATE);
    assert_eq!(a.measurement, binding::measurement(&HostSha, &Quote::parse(&q).unwrap()));
    assert_eq!(a.fmspc, test_pki::FMSPC);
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
    let run = |spec: Spec| {
        let (q, c) = test_pki::make(&spec);
        host::check_quote_under(&q, &c, NOW, &rd, &TEST_ROOT_KEY).err()
    };
    assert_eq!(run(Spec { revoke_pck: true, ..base.clone() }), Some(Error::Revoked));
    assert_eq!(run(Spec { status: "OutOfDate", ..base.clone() }), Some(Error::Tcb("TCB status worse than accepted")));
    assert_eq!(run(Spec { status: "SWHardeningNeeded", ..base.clone() }), None);
    assert_eq!(run(Spec { td_attributes: [1, 0, 0, 0x10, 0, 0, 0, 0], ..base.clone() }), Some(Error::Attributes("debug TD")));
    assert_eq!(run(Spec { td_attributes: [0; 8], ..base.clone() }), Some(Error::Attributes("SEPT_VE_DISABLE not set")));
    assert_eq!(run(Spec { report_data: [0; 64], ..base.clone() }), Some(Error::Binding));
    // A quote bound to another key (one Jorts root bit) is refused for this seat.
    let other = binding::report_data(&HostSha, &[1; 32], &[2; 32], &[3; 40], &[5; 32]);
    let (q, c) = test_pki::make(&Spec { report_data: other, ..base.clone() });
    assert_eq!(host::check_quote_under(&q, &c, NOW, &rd, &TEST_ROOT_KEY).err(), Some(Error::Binding));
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
