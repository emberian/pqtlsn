//! pqtlsn's check of an off-chain attested seat's document (AMD SEV-SNP, AWS Nitro Enclaves).
//!
//! The order of the checks is fixed, and a refusal names the stage that refused
//! ([`Refusal`]):
//!
//! 1. **Vendor**: the document verifies under the vendor's pinned root (AMD's ARK for the product
//!    the VCEK names; the AWS Nitro Enclaves Root G1), at the verifier's clock, with the launch
//!    policy checks of [`crate::snp`] (no DEBUG, no migration agent, VMPL 0, the VCEK
//!    corroborating `REPORTED_TCB` and `CHIP_ID`) or the Nitro freshness and chain checks of
//!    [`crate::nitro`]. A Nitro enclave in debug mode reports all-zero PCRs and is refused here
//!    ([`Refusal::DebugEnclave`]).
//! 2. **Binding**: SNP's `REPORT_DATA` (64 bytes) or Nitro's `user_data` (exactly 64 bytes) is
//!    the seat's binding, `pqtlsn_attest::binding::report_data(program, genesis, jorts_pk,
//!    link_key_hash)`: the same 64 bytes a TDX quote binds.
//! 3. **Measurement**: the measurement is one the caller pins ([`Pins`]). With no pin at all the
//!    check refuses: a document that verifies says only "some code on genuine hardware".
//! 4. **TCB** (SNP): the TCB the VCEK certifies meets the caller's floor. Nitro has none.
//!
//! The measurement a consumer pins, per platform:
//!
//! * **SNP**: `SHA-256(MEASUREMENT)` ([`measurement_snp`]), the fold of the 48-byte launch
//!   digest the AMD secure processor computed over the guest's initial memory and vCPU state. It
//!   covers what the hypervisor loaded *before launch*: the firmware (OVMF) and the initial VMSAs
//!   (so the vCPU count and CPU model). Under **measured direct boot** (OVMF built with the
//!   hashes table, QEMU `kernel-hashes=on`) the firmware holds SHA-256 hashes of the kernel,
//!   initrd and command line and refuses to boot others, so the launch digest names the seat
//!   image too. On a cloud that boots its own firmware and measures the rest into a vTPM (GCP
//!   `n2d` SNP; Azure's paravisor), the launch digest names **only the cloud's firmware**: the seat
//!   image is attested by the cloud's vTPM, which this crate does not verify, so such a document
//!   says nothing about the code serving as the seat.
//! * **Nitro**: `SHA-256(PCR0 ‖ PCR1 ‖ PCR2)` ([`measurement_nitro`]): PCR0 is the SHA-384 of the
//!   enclave image file, PCR1 of its Linux kernel and bootstrap, PCR2 of its application. PCR3
//!   (the parent's IAM role), PCR4 (the parent instance) and PCR8 (the image's signing
//!   certificate) are not in the fold; a caller may still pin any PCR by index.

use sha2::{Digest, Sha256};

use crate::nitro::{self, NitroVerifiedReport};
use crate::snp::{self, SnpPolicy, SnpProduct, SnpTrust, SnpVerified, TcbVersion};
use crate::types::{TcbStatus, VerifyTime};
use crate::x509_chain;

pub use pqtlsn_sol_wire::attest_doc::{PLATFORM_NITRO, PLATFORM_SNP};

/// The SNP document: the 1,184-byte report, then the VCEK certificate (DER). The ASK and ARK
/// are not in it: they are the verifier's pinned roots.
#[must_use]
pub fn snp_document(report: &[u8; snp::REPORT_LEN], vcek_der: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(report.len() + vcek_der.len());
    d.extend_from_slice(report);
    d.extend_from_slice(vcek_der);
    d
}

/// The SNP measurement a consumer pins: `SHA-256(MEASUREMENT)`.
#[must_use]
pub fn measurement_snp(launch: &[u8; snp::MEASUREMENT_LEN]) -> [u8; 32] {
    Sha256::digest(launch).into()
}

/// The Nitro measurement a consumer pins: `SHA-256(PCR0 ‖ PCR1 ‖ PCR2)`.
#[must_use]
pub fn measurement_nitro(pcr0: &[u8; 48], pcr1: &[u8; 48], pcr2: &[u8; 48]) -> [u8; 32] {
    nitro::fold_pcrs(pcr0, pcr1, pcr2)
}

/// What the caller accepts. Every kind of pin given must hold (an empty kind is not checked);
/// within a kind, any listed value is accepted. At least one pin must be given.
#[derive(Clone, Debug, Default)]
pub struct Pins {
    /// Folded measurements ([`measurement_snp`], [`measurement_nitro`]).
    pub measurements: Vec<[u8; 32]>,
    /// SNP: raw 48-byte launch measurements.
    pub snp_launch: Vec<[u8; 48]>,
    /// Nitro: `(index, value)`; for every index named, the document's PCR must be a listed value.
    pub pcrs: Vec<(u8, [u8; 48])>,
}

impl Pins {
    fn is_empty(&self) -> bool {
        self.measurements.is_empty() && self.snp_launch.is_empty() && self.pcrs.is_empty()
    }
}

/// How a document is judged, beside its pins.
#[derive(Clone, Debug)]
pub struct Policy {
    /// The verifier's clock (Unix seconds) and the largest Nitro document age accepted.
    pub time: VerifyTime,
    /// SNP: the lowest TCB (as the VCEK certifies it) accepted. There is no default: take it from
    /// AMD's current security bulletin for the product.
    pub snp_min_tcb: Option<TcbVersion>,
    /// SNP: AMD CRLs (DER) to check the ASK (ARK-issued) against. AMD's KDS serves the ARK's at
    /// `https://kdsintf.amd.com/vcek/v1/<product>/crl`. Without one, revocation is not checked
    /// and [`Verified::amd_crl_checked`] says so.
    pub amd_crls: Vec<Vec<u8>>,
}

/// Which check refused a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The caller gave no measurement pin.
    NoPin,
    /// The platform byte is neither [`PLATFORM_SNP`] nor [`PLATFORM_NITRO`].
    Platform(u8),
    /// SNP without a TCB floor.
    NoTcbFloor,
    /// The document does not verify under the vendor's root, or breaks the launch policy.
    Vendor(String),
    /// Nitro: the enclave runs in debug mode (PCR0..2 all zero), so its parent can read its memory
    /// and the attestation vouches for nothing. The chain and signature verified.
    DebugEnclave,
    /// The document does not bind the seat's report data.
    Binding,
    /// The measurement is not one the caller pins.
    Measurement,
    /// SNP: the VCEK certifies a TCB below the floor.
    TcbBelowFloor { certified: TcbVersion, floor: TcbVersion },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPin => write!(f, "no measurement pinned: a verified document alone says only \"some code on genuine hardware\""),
            Self::Platform(p) => write!(f, "platform {p} is not an off-chain platform (2 = SNP, 3 = Nitro)"),
            Self::NoTcbFloor => write!(f, "SNP needs a TCB floor (bootloader:tee:snp:microcode[:fmc]) from AMD's security bulletin"),
            Self::Vendor(e) => write!(f, "vendor verification: {e}"),
            Self::DebugEnclave => write!(f, "a Nitro enclave in debug mode (PCR0..2 zero): its parent can read its memory"),
            Self::Binding => write!(f, "the document does not bind this seat (program, genesis, Jorts key, link key)"),
            Self::Measurement => write!(f, "the measurement is not one pinned"),
            Self::TcbBelowFloor { certified, floor } => write!(f, "the VCEK certifies TCB {certified:?}, below the floor {floor:?}"),
        }
    }
}

impl std::error::Error for Refusal {}

/// A document that passed every check.
#[derive(Clone, Debug)]
pub struct Verified {
    pub platform: u8,
    /// The folded measurement ([`measurement_snp`] or [`measurement_nitro`]).
    pub measurement: [u8; 32],
    pub report_data: [u8; 64],
    pub tcb: TcbStatus,
    /// Whether an AMD CRL was checked (always `false` for Nitro: AWS publishes none).
    pub amd_crl_checked: bool,
    pub details: Details,
}

#[derive(Clone, Debug)]
pub enum Details {
    Snp(Box<SnpVerified>),
    Nitro(Box<NitroVerifiedReport>),
}

/// The SNP product line a VCEK names in its issuer (`CN=SEV-Milan` and so on). A VLEK (`CN=SEV-VLEK`,
/// AWS's) is refused: this verifier accepts VCEK-signed reports only.
pub fn snp_product(vcek_der: &[u8]) -> Result<SnpProduct, String> {
    let cert = x509_chain::parse_cert(vcek_der)?;
    let cn = cert.issuer().iter_common_name().next().and_then(|c| c.as_str().ok()).ok_or("the VCEK's issuer has no common name")?.to_string();
    match cn.as_str() {
        "SEV-Milan" => Ok(SnpProduct::Milan),
        "SEV-Genoa" => Ok(SnpProduct::Genoa),
        "SEV-Turin" => Ok(SnpProduct::Turin),
        other => Err(format!("the VCEK's issuer is {other:?}, not an AMD ASK this verifier pins (SEV-Milan, SEV-Genoa, SEV-Turin)")),
    }
}

/// Step 1 for SNP, under explicit roots: the vendor check alone.
fn vendor_snp(doc: &[u8], trust: &SnpTrust, policy: &Policy) -> Result<SnpVerified, Refusal> {
    if doc.len() <= snp::REPORT_LEN {
        return Err(Refusal::Vendor(format!("an SNP document is the {}-byte report and the VCEK", snp::REPORT_LEN)));
    }
    let (report, vcek) = doc.split_at(snp::REPORT_LEN);
    let floor = policy.snp_min_tcb.ok_or(Refusal::NoTcbFloor)?;
    snp::verify_snp_evidence(
        report,
        vcek,
        &trust.ask_der,
        &trust.ark_der,
        std::slice::from_ref(&trust.ark_der),
        &policy.amd_crls,
        &SnpPolicy::new(floor, 0),
        Some(trust.product),
        policy.time.now_unix,
    )
    .map_err(|e| Refusal::Vendor(e.to_string()))
}

/// Step 1 for Nitro, under explicit roots.
fn vendor_nitro(doc: &[u8], anchors: &[Vec<u8>], policy: &Policy) -> Result<NitroVerifiedReport, Refusal> {
    let rep = nitro::verify_nitro(doc, anchors, policy.time).map_err(|e| Refusal::Vendor(e.to_string()))?;
    if [rep.pcr0, rep.pcr1, rep.pcr2].iter().all(|p| p.iter().all(|&b| b == 0)) {
        return Err(Refusal::DebugEnclave);
    }
    Ok(rep)
}

/// Check a seat's document: `platform` ([`PLATFORM_SNP`] or [`PLATFORM_NITRO`]), the document's
/// bytes, the 64 bytes it must bind, the pins and the policy. Under the vendors' real roots.
pub fn verify_document(platform: u8, doc: &[u8], expected_report_data: &[u8; 64], pins: &Pins, policy: &Policy) -> Result<Verified, Refusal> {
    match platform {
        PLATFORM_SNP => {
            if doc.len() <= snp::REPORT_LEN {
                return Err(Refusal::Vendor(format!("an SNP document is the {}-byte report and the VCEK", snp::REPORT_LEN)));
            }
            let product = snp_product(&doc[snp::REPORT_LEN..]).map_err(Refusal::Vendor)?;
            let trust = SnpTrust::for_product(product).map_err(Refusal::Vendor)?;
            verify_document_under(platform, doc, expected_report_data, pins, policy, &Roots::Snp(trust))
        }
        PLATFORM_NITRO => verify_document_under(platform, doc, expected_report_data, pins, policy, &Roots::Nitro(vec![nitro::aws_nitro_root_der()])),
        p => Err(Refusal::Platform(p)),
    }
}

/// The roots a document is checked under: the vendors' in [`verify_document`]; a test's own in a
/// test of the steps after the vendor's (`synthetic`), which proves nothing about hardware.
#[derive(Clone, Debug)]
pub enum Roots {
    Snp(SnpTrust),
    Nitro(Vec<Vec<u8>>),
}

/// [`verify_document`] under explicit roots.
pub fn verify_document_under(
    platform: u8,
    doc: &[u8],
    expected_report_data: &[u8; 64],
    pins: &Pins,
    policy: &Policy,
    roots: &Roots,
) -> Result<Verified, Refusal> {
    if pins.is_empty() {
        return Err(Refusal::NoPin);
    }
    match (platform, roots) {
        (PLATFORM_SNP, Roots::Snp(trust)) => {
            let v = vendor_snp(doc, trust, policy)?;
            if v.report.report_data != *expected_report_data {
                return Err(Refusal::Binding);
            }
            let measurement = measurement_snp(&v.report.measurement);
            if !pins.pcrs.is_empty()
                || (!pins.measurements.is_empty() && !pins.measurements.contains(&measurement))
                || (!pins.snp_launch.is_empty() && !pins.snp_launch.contains(&v.report.measurement))
            {
                return Err(Refusal::Measurement);
            }
            if v.tcb.is_refusal() {
                let floor = policy.snp_min_tcb.ok_or(Refusal::NoTcbFloor)?;
                return Err(Refusal::TcbBelowFloor { certified: v.vcek.tcb, floor });
            }
            Ok(Verified {
                platform,
                measurement,
                report_data: v.report.report_data,
                tcb: v.tcb,
                amd_crl_checked: !policy.amd_crls.is_empty(),
                details: Details::Snp(Box::new(v)),
            })
        }
        (PLATFORM_NITRO, Roots::Nitro(anchors)) => {
            let rep = vendor_nitro(doc, anchors, policy)?;
            if rep.user_data.as_deref() != Some(&expected_report_data[..]) {
                return Err(Refusal::Binding);
            }
            let measurement = rep.folded_measurement;
            let pcr_ok = |idx: u8| {
                let allowed: Vec<&[u8; 48]> = pins.pcrs.iter().filter(|(i, _)| *i == idx).map(|(_, v)| v).collect();
                allowed.is_empty() || rep.pcrs.get(&idx).is_some_and(|got| allowed.iter().any(|a| a[..] == got[..]))
            };
            if !pins.snp_launch.is_empty()
                || (!pins.measurements.is_empty() && !pins.measurements.contains(&measurement))
                || !pins.pcrs.iter().all(|(i, _)| pcr_ok(*i))
            {
                return Err(Refusal::Measurement);
            }
            Ok(Verified {
                platform,
                measurement,
                report_data: *expected_report_data,
                tcb: rep.tcb,
                amd_crl_checked: false,
                details: Details::Nitro(Box::new(rep)),
            })
        }
        (p, _) if p != PLATFORM_SNP && p != PLATFORM_NITRO => Err(Refusal::Platform(p)),
        _ => Err(Refusal::Vendor("the roots given are not this platform's".into())),
    }
}

/// The full reader's check against the chain: the record (`pqtlsn_sol_wire::attest_doc`) of a
/// live seat whose current key it names, a document whose SHA-256 is the record's, and that
/// document verified by [`verify_document_under`] against the binding of the seat's key, its
/// genesis, `program` and the record's link key hash. `slot` is the chain's current slot.
#[allow(clippy::too_many_arguments)]
pub fn verify_seat(
    program: &[u8; 32],
    seat_address: &[u8; 32],
    seat_data: &[u8],
    record_data: &[u8],
    slot: u64,
    doc: &[u8],
    pins: &Pins,
    policy: &Policy,
    roots: Option<&Roots>,
) -> Result<Verified, SeatRefusal> {
    use pqtlsn_sol_wire::account::seat as st;
    let claim = pqtlsn_sol_wire::attest_doc::claimed_document(seat_address, seat_data, record_data, slot).ok_or(SeatRefusal::Record)?;
    let digest: [u8; 32] = Sha256::digest(doc).into();
    if digest != *claim.doc_digest {
        return Err(SeatRefusal::Digest { record: *claim.doc_digest, document: digest });
    }
    let genesis: [u8; 32] = seat_data[st::GENESIS..st::GENESIS + 32].try_into().map_err(|_| SeatRefusal::Record)?;
    // No slot hash: nothing on-chain checks an off-chain document, so its age is the record's.
    let expected = pqtlsn_attest::binding::report_data(&pqtlsn_attest::host::HostSha, program, &genesis, claim.pk, claim.link_key_hash, &[0; 32]);
    match roots {
        None => verify_document(claim.platform, doc, &expected, pins, policy),
        Some(r) => verify_document_under(claim.platform, doc, &expected, pins, policy, r),
    }
    .map_err(SeatRefusal::Document)
}

/// Why [`verify_seat`] refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeatRefusal {
    /// No record of this seat naming its current key, or the seat is expired or closed.
    Record,
    /// The document fetched is not the one the record names.
    Digest {
        record: [u8; 32],
        document: [u8; 32],
    },
    Document(Refusal),
}

impl std::fmt::Display for SeatRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Record => write!(f, "no live document record names this seat's current key"),
            Self::Digest { record, document } => {
                write!(f, "the document's SHA-256 is {}, the record names {}", hex_lower(document), hex_lower(record))
            }
            Self::Document(r) => write!(f, "{r}"),
        }
    }
}

impl std::error::Error for SeatRefusal {}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    //! The steps after the vendor's, on evidence a synthetic root signs (`crate::synthetic`): it
    //! verifies only under that root, so these tests say nothing about hardware. The real
    //! vendors' documents are `tests/real_vectors.rs`.
    use super::*;
    use crate::synthetic;
    use pqtlsn_sol_wire::account::seat as st;
    use pqtlsn_sol_wire::attest_doc::record as rc;

    const PROGRAM: [u8; 32] = [0x50; 32];
    const GENESIS: [u8; 32] = [0x47; 32];
    const PK: [u8; 40] = [0x4b; 40];
    const LINK: [u8; 32] = [0x1c; 32];
    const NOW: i64 = 1_765_000_000;

    fn binding(pk: &[u8; 40]) -> [u8; 64] {
        pqtlsn_attest::binding::report_data(&pqtlsn_attest::host::HostSha, &PROGRAM, &GENESIS, pk, &LINK, &[0; 32])
    }

    fn seat_account(pk: &[u8; 40]) -> Vec<u8> {
        let mut s = vec![0u8; st::LEN];
        s[..8].copy_from_slice(&st::MAGIC);
        s[st::GENESIS..st::GENESIS + 32].copy_from_slice(&GENESIS);
        s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(pk);
        s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        s[st::LINK_KEY..st::LINK_KEY + 32].copy_from_slice(&LINK);
        s
    }

    fn record(seat: &[u8; 32], platform: u8, doc: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; rc::LEN];
        r[..8].copy_from_slice(&rc::MAGIC);
        r[rc::SEAT..rc::SEAT + 32].copy_from_slice(seat);
        r[rc::PLATFORM] = platform;
        r[rc::PK..rc::PK + 40].copy_from_slice(&PK);
        r[rc::LINK_KEY_HASH..rc::LINK_KEY_HASH + 32].copy_from_slice(&LINK);
        r[rc::DOC_DIGEST..rc::DOC_DIGEST + 32].copy_from_slice(&Sha256::digest(doc));
        let uri = b"https://example.org/seat.doc";
        r[rc::URI_LEN] = uri.len() as u8;
        r[rc::URI..rc::URI + uri.len()].copy_from_slice(uri);
        r
    }

    fn policy() -> Policy {
        Policy { time: VerifyTime::at(NOW), snp_min_tcb: Some(synthetic::DEFAULT_SYNTH_SNP_TCB), amd_crls: Vec::new() }
    }

    #[test]
    fn nitro_seat_accepted_under_its_root_and_refused_at_each_step() {
        let p = synthetic::pki(&rcgen::PKCS_ECDSA_P384_SHA384, "seat-nitro", false);
        let pcr0 = [7u8; 48];
        let doc = synthetic::nitro_doc(&p, pcr0, &binding(&PK), NOW as u64 * 1000, &[&p.root, &p.int]);
        let roots = Roots::Nitro(vec![p.root.clone()]);
        let m = measurement_nitro(&pcr0, &[1u8; 48], &[2u8; 48]);
        let seat = [0x5e; 32];
        let (s, r) = (seat_account(&PK), record(&seat, PLATFORM_NITRO, &doc));
        let pins = Pins { measurements: vec![m], ..Pins::default() };
        let v = verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pins, &policy(), Some(&roots)).expect("accepted");
        assert_eq!((v.platform, v.measurement, v.report_data), (PLATFORM_NITRO, m, binding(&PK)));

        let by_pcr = Pins { pcrs: vec![(0, pcr0), (2, [2u8; 48])], ..Pins::default() };
        verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &by_pcr, &policy(), Some(&roots)).expect("accepted by PCR pins");
        let wrong_pcr = Pins { pcrs: vec![(1, [9u8; 48])], ..Pins::default() };
        assert_eq!(
            verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &wrong_pcr, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::Measurement))
        );
        let wrong_m = Pins { measurements: vec![[0; 32]], ..Pins::default() };
        assert_eq!(
            verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &wrong_m, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::Measurement))
        );
        assert_eq!(
            verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &Pins::default(), &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::NoPin))
        );
        // Under AWS's real root the synthetic chain is refused at the vendor step.
        assert!(matches!(verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pins, &policy(), None), Err(SeatRefusal::Document(Refusal::Vendor(_)))));
        // Another program: the binding differs.
        assert_eq!(
            verify_seat(&[0x51; 32], &seat, &s, &r, 0, &doc, &pins, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::Binding))
        );
        // The seat rotated its key: the record no longer speaks for it.
        assert_eq!(
            verify_seat(&PROGRAM, &seat, &seat_account(&[0x4c; 40]), &r, 0, &doc, &pins, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Record)
        );
        // A record for another seat.
        assert_eq!(verify_seat(&PROGRAM, &[0x5f; 32], &s, &r, 0, &doc, &pins, &policy(), Some(&roots)).err(), Some(SeatRefusal::Record));
        // A seat account naming another link key: the document does not speak for it (Kimi money F8).
        let mut other_link = s.clone();
        other_link[st::LINK_KEY] ^= 1;
        assert_eq!(verify_seat(&PROGRAM, &seat, &other_link, &r, 0, &doc, &pins, &policy(), Some(&roots)).err(), Some(SeatRefusal::Record));
        // A document whose digest is not the record's.
        let other = synthetic::nitro_doc(&p, pcr0, &binding(&PK), NOW as u64 * 1000 + 1, &[&p.root, &p.int]);
        assert!(matches!(verify_seat(&PROGRAM, &seat, &s, &r, 0, &other, &pins, &policy(), Some(&roots)), Err(SeatRefusal::Digest { .. })));
        // A document binding the right bytes in only 32 of them.
        let short = synthetic::nitro_doc(&p, pcr0, &binding(&PK)[..32], NOW as u64 * 1000, &[&p.root, &p.int]);
        let r_short = record(&seat, PLATFORM_NITRO, &short);
        assert_eq!(
            verify_seat(&PROGRAM, &seat, &s, &r_short, 0, &short, &pins, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::Binding))
        );
        // Stale: past the freshness window.
        let late = Policy { time: VerifyTime::at(NOW + 7200), ..policy() };
        assert!(matches!(verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pins, &late, Some(&roots)), Err(SeatRefusal::Document(Refusal::Vendor(_)))));
    }

    #[test]
    fn nitro_debug_enclave_refused() {
        let p = synthetic::pki(&rcgen::PKCS_ECDSA_P384_SHA384, "seat-nitro-dbg", false);
        let rd = binding(&PK);
        let doc = synthetic::nitro_doc_full(&p, [0; 48], [0; 48], [0; 48], Some(&rd), None, None, NOW as u64 * 1000, &[&p.root, &p.int]);
        let pins = Pins { measurements: vec![measurement_nitro(&[0; 48], &[0; 48], &[0; 48])], ..Pins::default() };
        let got = verify_document_under(PLATFORM_NITRO, &doc, &rd, &pins, &policy(), &Roots::Nitro(vec![p.root.clone()]));
        assert_eq!(got.err(), Some(Refusal::DebugEnclave));
    }

    #[test]
    fn snp_seat_accepted_under_its_root_and_refused_at_each_step() {
        let b = synthetic::build_snp_pki_bundle(SnpProduct::Milan, synthetic::DEFAULT_SYNTH_SNP_TCB, synthetic::default_synth_chip_id(), None, false);
        let trust = SnpTrust { ark_der: b.pki.root.clone(), ask_der: b.pki.int.clone(), product: SnpProduct::Milan, crls: Vec::new() };
        let roots = Roots::Snp(trust);
        let launch = [0x3d; 48];
        let report: [u8; snp::REPORT_LEN] = synthetic::snp_report(&b.pki, launch, binding(&PK), 2).try_into().unwrap();
        let doc = snp_document(&report, &b.pki.leaf);
        let seat = [0x5e; 32];
        let (s, r) = (seat_account(&PK), record(&seat, PLATFORM_SNP, &doc));
        let pins = Pins { measurements: vec![measurement_snp(&launch)], ..Pins::default() };
        let v = verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pins, &policy(), Some(&roots)).expect("accepted");
        assert_eq!((v.platform, v.measurement, v.tcb, v.amd_crl_checked), (PLATFORM_SNP, Sha256::digest(launch).into(), TcbStatus::MetPolicy, false));
        let raw = Pins { snp_launch: vec![launch], ..Pins::default() };
        verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &raw, &policy(), Some(&roots)).expect("accepted by the raw launch digest");
        let wrong = Pins { snp_launch: vec![[0x3e; 48]], ..Pins::default() };
        assert_eq!(
            verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &wrong, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::Measurement))
        );
        let pcr = Pins { pcrs: vec![(0, [0; 48])], ..Pins::default() };
        assert_eq!(
            verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pcr, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::Measurement))
        );
        let high = TcbVersion { microcode: synthetic::DEFAULT_SYNTH_SNP_TCB.microcode + 1, ..synthetic::DEFAULT_SYNTH_SNP_TCB };
        let strict = Policy { snp_min_tcb: Some(high), ..policy() };
        assert!(matches!(
            verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pins, &strict, Some(&roots)),
            Err(SeatRefusal::Document(Refusal::TcbBelowFloor { .. }))
        ));
        let none = Policy { snp_min_tcb: None, ..policy() };
        assert_eq!(verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pins, &none, Some(&roots)).err(), Some(SeatRefusal::Document(Refusal::NoTcbFloor)));
        assert_eq!(
            verify_seat(&[0x51; 32], &seat, &s, &r, 0, &doc, &pins, &policy(), Some(&roots)).err(),
            Some(SeatRefusal::Document(Refusal::Binding))
        );
        // The synthetic VCEK's issuer is no AMD ASK: refused under the real roots.
        assert!(matches!(verify_seat(&PROGRAM, &seat, &s, &r, 0, &doc, &pins, &policy(), None), Err(SeatRefusal::Document(Refusal::Vendor(_)))));
        // A tampered report body: its signature fails (the record names the tampered document).
        let mut bad = doc.clone();
        bad[0x90] ^= 1;
        let r_bad = record(&seat, PLATFORM_SNP, &bad);
        assert!(matches!(
            verify_seat(&PROGRAM, &seat, &s, &r_bad, 0, &bad, &pins, &policy(), Some(&roots)),
            Err(SeatRefusal::Document(Refusal::Vendor(_)))
        ));
        // The document checked as the other platform.
        assert!(verify_document_under(PLATFORM_NITRO, &doc, &binding(&PK), &pins, &policy(), &roots).is_err());
    }
}
