//! Accepting an answer from ANY attested seat, by what it runs rather than by who it is: meant to
//! be copied. A consumer that does not want to name seat keys pins a policy instead ([`AttestWant`]:
//! a root, the images and the platforms it accepts, how patched the machine must be and by which of
//! Intel's evaluations, the advisories it will not live with, perhaps where the seat runs, and
//! until when it takes classical attestation at all) and calls [`check_attested`] on the request,
//! from its own `Use`.
//!
//! What a pass means: the Jorts key that signed the answer's release was made inside an Intel TDX
//! trust domain running an image the consumer listed (`pqtlsn_attest::binding::image`: what the
//! seat image's build fixes) on a platform it listed (`binding::platform`: the firmware, the VM's
//! configuration and ACPI tables, the host's TD settings), on a machine whose TCB Intel rated at
//! least as good as the policy asks, as checked by the sol-pqtlsn program against Intel-signed
//! collateral at a registration at most two days before the commitment landed. The program copied
//! that registration's appraisal into the request at `Commit`
//! (`pqtlsn_sol_wire::attest::attested_answer` says why that holds with no record, no seat account
//! and no clock). It is a fact about the answer: the seat's owner expiring or closing the seat
//! afterwards, its record closing, or time passing does not undo it, so an answer this accepts once
//! it accepts for as long as the request is there. A consumer stops taking the answers of a platform
//! it no longer trusts, old ones included, by its policy: an image or a platform dropped,
//! [`AttestWant::min_tcb_date`] or [`AttestWant::min_tcb_eval`] raised.
//!
//! Images and platforms are separate lists, and an answer needs both: a release adds one image for
//! every platform, a firmware roll one platform for every image. There is no "any platform": the
//! firmware writes the registers the image is measured by while it boots, so firmware a host chose
//! could write a listed image's values while booting other code, and RTMR0 (the host's ACPI tables)
//! would be unpinned too. Intel's TCB floors judge the TDX module, the microcode and the quoting
//! enclave, never the firmware.
//!
//! What it does not mean (Intel and the cloud's firmware are trusted; physical attacks and side
//! channels; the attestation signatures are classical, hence [`AttestWant::classical_until`]) is in
//! `docs/DESIGN.md`, "Attested seats".
//!
//! The root is part of the policy and has no default: [`pqtlsn_sol_wire::attest::INTEL_ROOT`] for
//! real TDX. [`pqtlsn_sol_wire::attest::TEST_ROOT`] accepts seats a test PKI vouched for, whose
//! private key is public: it proves the plumbing, never a TEE.

use pqtlsn_sol_wire::attest::{self as wa, Attested};

/// What the consumer accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestWant<'a> {
    /// SHA-256 of the root key the attestation must have been verified under.
    pub root: [u8; 32],
    /// The images it accepts (`seat/image/RELEASES.json`'s image entries) and the platforms it
    /// accepts them on (its platform entries), of the definitions [`wa::MEASUREMENT_VERSION`]: an
    /// appraisal of another version is refused whatever its bytes.
    pub images: &'a [[u8; 32]],
    pub platforms: &'a [[u8; 32]],
    /// The oldest TCB date it accepts (Unix seconds): Intel's date of the matched TCB level.
    pub min_tcb_date: i64,
    /// Require Intel's `UpToDate`; otherwise `SWHardeningNeeded` passes too.
    pub up_to_date_only: bool,
    /// The lowest `tcbEvaluationDataNumber` it accepts: which of Intel's evaluations judged the
    /// machine. Intel's `standard` set trails its `early` one by a year; a consumer that wants
    /// the current bar names the current number (20 was `standard` on 2026-12-10). `0`: any.
    pub min_tcb_eval: u32,
    /// Advisories (`n` of `INTEL-SA-n`) it does not accept on the machine's matched TCB levels.
    /// If this list is not empty, an appraisal whose advisory list is incomplete (more apply than
    /// it holds, or one is not an `INTEL-SA` number) is refused too: the list could hide one.
    pub refused_advisories: &'a [u16],
    /// Pin where a seat runs. Each list: empty accepts any; otherwise the appraisal's value must
    /// be listed. The processor family (FMSPC); the one machine (SHA-256 of its PPID, which
    /// Intel's PCK certificate names); `MROWNER`, a label the host sets (Google Cloud sets one per
    /// instance), which tells an honest cloud's instances apart but which a host can give another
    /// TD it launches, so it is no proof of one instance.
    pub fmspcs: &'a [[u8; 6]],
    pub ppid_hashes: &'a [[u8; 32]],
    pub mrowners: &'a [[u8; 48]],
    /// The consumer's own date (Unix seconds) after which it stops accepting classically attested
    /// seats: an appraisal whose chain is ECDSA P-256 ([`wa::ALG_ECDSA_P256_SHA256`]) and whose
    /// registration is after it is refused. `i64::MAX`: never.
    pub classical_until: i64,
}

/// Why [`check_attested`] refused. The numbers are the example's error codes (`Custom(10 + n)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Refusal {
    /// The request was not released, or its seat had no appraisal under this root when it was
    /// committed.
    NotAttested = 0,
    /// Attested, but not on Intel TDX.
    Tee = 1,
    /// An appraisal of another definition than the consumer's lists are of.
    MeasurementVersion = 2,
    /// An image the consumer does not list.
    Image = 3,
    /// A listed image, on a platform the consumer does not list.
    Platform = 4,
    /// TCB status or date below the policy.
    Tcb = 5,
    /// Judged by an older evaluation of Intel's than the policy asks.
    TcbEval = 6,
    /// An advisory the policy refuses, or an incomplete advisory list under a policy that refuses
    /// any.
    Advisory = 7,
    /// Not on a processor family, a machine or an instance the policy lists.
    Fmspc = 8,
    PpidHash = 9,
    Mrowner = 10,
    /// Classically attested, registered after the consumer stopped accepting that.
    Classical = 11,
}

/// Whether the answer of the request `request_data` came from a seat attested as `want` asks, by
/// the appraisal `Commit` copied into the request. The caller has checked that the request account
/// is the sol-pqtlsn program's, at its address. No record, no seat account and no clock:
/// `pqtlsn_sol_wire::attest::attested_answer`.
pub fn check_attested<'a>(request_data: &'a [u8], want: &AttestWant<'_>) -> Result<Attested<'a>, Refusal> {
    let a = wa::attested_answer(request_data, &want.root).ok_or(Refusal::NotAttested)?;
    if a.tee != wa::TEE_TDX {
        return Err(Refusal::Tee);
    }
    if a.measurement_version != wa::MEASUREMENT_VERSION {
        return Err(Refusal::MeasurementVersion);
    }
    if !want.images.contains(a.image) {
        return Err(Refusal::Image);
    }
    if !want.platforms.contains(a.platform) {
        return Err(Refusal::Platform);
    }
    let worst = if want.up_to_date_only { 0 } else { 1 };
    if a.status > worst || a.tcb_date < want.min_tcb_date {
        return Err(Refusal::Tcb);
    }
    if a.tcb_eval < want.min_tcb_eval {
        return Err(Refusal::TcbEval);
    }
    if !want.refused_advisories.is_empty() && (a.advisories_incomplete || a.advisory_ids().any(|id| want.refused_advisories.contains(&id))) {
        return Err(Refusal::Advisory);
    }
    if !want.fmspcs.is_empty() && !want.fmspcs.contains(a.fmspc) {
        return Err(Refusal::Fmspc);
    }
    if !want.ppid_hashes.is_empty() && !want.ppid_hashes.contains(a.ppid_hash) {
        return Err(Refusal::PpidHash);
    }
    if !want.mrowners.is_empty() && !want.mrowners.contains(a.mrowner) {
        return Err(Refusal::Mrowner);
    }
    if a.algorithm == wa::ALG_ECDSA_P256_SHA256 && a.unix > want.classical_until {
        return Err(Refusal::Classical);
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_wire::account::request as rq;
    use pqtlsn_sol_wire::attest::appraisal as ap;

    const SEAT: [u8; 32] = [2; 32];
    const IMG: [u8; 32] = [0xab; 32];
    const PLAT: [u8; 32] = [0xcd; 32];
    const REGISTERED: i64 = 1_800_000_000;

    /// A fulfilled request of `SEAT` whose appraisal block `Commit` filled.
    fn request() -> [u8; rq::HEAD_LEN] {
        let mut r = [0u8; rq::HEAD_LEN];
        r[..8].copy_from_slice(&rq::MAGIC);
        r[rq::STATE] = rq::FULFILLED;
        r[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
        let a = &mut r[rq::APPRAISAL..rq::APPRAISAL + ap::LEN];
        a[ap::TEE] = wa::TEE_TDX;
        (a[ap::EVIDENCE], a[ap::ALGORITHM], a[ap::MEASUREMENT_VERSION]) = (1, wa::ALG_ECDSA_P256_SHA256, wa::MEASUREMENT_VERSION);
        a[ap::IMAGE..ap::IMAGE + 32].copy_from_slice(&IMG);
        a[ap::PLATFORM..ap::PLATFORM + 32].copy_from_slice(&PLAT);
        a[ap::TCB_DATE..ap::TCB_DATE + 8].copy_from_slice(&1_710_288_000i64.to_le_bytes());
        a[ap::TCB_EVAL..ap::TCB_EVAL + 4].copy_from_slice(&20u32.to_le_bytes());
        a[ap::UNIX..ap::UNIX + 8].copy_from_slice(&REGISTERED.to_le_bytes());
        a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&wa::INTEL_ROOT);
        a[ap::FMSPC..ap::FMSPC + 6].copy_from_slice(&[0xb0, 0xc0, 0x6f, 0, 0, 0]);
        a[ap::PPID_HASH..ap::PPID_HASH + 32].copy_from_slice(&[0x50; 32]);
        a[ap::MROWNER..ap::MROWNER + 48].copy_from_slice(&[0x60; 48]);
        r
    }

    fn set(r: &mut [u8], at: usize, b: &[u8]) {
        r[rq::APPRAISAL + at..rq::APPRAISAL + at + b.len()].copy_from_slice(b);
    }

    fn want<'a>(images: &'a [[u8; 32]], platforms: &'a [[u8; 32]]) -> AttestWant<'a> {
        AttestWant {
            root: wa::INTEL_ROOT,
            images,
            platforms,
            min_tcb_date: 1_700_000_000,
            up_to_date_only: true,
            min_tcb_eval: 0,
            refused_advisories: &[],
            fmspcs: &[],
            ppid_hashes: &[],
            mrowners: &[],
            classical_until: i64::MAX,
        }
    }

    const IS: [[u8; 32]; 2] = [[0; 32], IMG];
    const PS: [[u8; 32]; 2] = [[0; 32], PLAT];

    #[test]
    fn accepts_a_listed_image_on_a_listed_platform_and_refuses_the_rest() {
        let mut r = request();
        assert!(check_attested(&r, &want(&IS, &PS)).is_ok());
        assert_eq!(check_attested(&r, &want(&[[0; 32]], &PS)).unwrap_err(), Refusal::Image, "a listed platform, an unlisted image");
        assert_eq!(check_attested(&r, &want(&IS, &[[0; 32]])).unwrap_err(), Refusal::Platform, "a listed image, an unlisted platform");
        assert_eq!(check_attested(&r, &want(&[PLAT], &[IMG])).unwrap_err(), Refusal::Image, "the lists are not one pool");
        assert_eq!(check_attested(&r, &AttestWant { root: wa::TEST_ROOT, ..want(&IS, &PS) }).unwrap_err(), Refusal::NotAttested);
        set(&mut r, ap::STATUS, &[1]);
        assert_eq!(check_attested(&r, &want(&IS, &PS)).unwrap_err(), Refusal::Tcb, "SWHardeningNeeded under UpToDate only");
        assert!(check_attested(&r, &AttestWant { up_to_date_only: false, ..want(&IS, &PS) }).is_ok());
        set(&mut r, ap::STATUS, &[0]);
        assert_eq!(check_attested(&r, &AttestWant { min_tcb_date: 1_720_000_000, ..want(&IS, &PS) }).unwrap_err(), Refusal::Tcb);
    }

    /// The verdict is the commitment's: a request its seat never released is no answer, a request
    /// whose seat was not attested (a zero block) has no appraisal, and no clock is read.
    #[test]
    fn an_answer_is_its_requests_appraisal_whatever_the_clock_says() {
        let mut r = request();
        r[rq::STATE] = rq::COMMITTED;
        assert_eq!(check_attested(&r, &want(&IS, &PS)).unwrap_err(), Refusal::NotAttested, "not released");
        r[rq::STATE] = rq::FULFILLED;
        r[rq::APPRAISAL..rq::APPRAISAL + ap::LEN].fill(0);
        assert_eq!(check_attested(&r, &want(&IS, &PS)).unwrap_err(), Refusal::NotAttested, "a seat that was not attested");
    }

    #[test]
    fn measurement_version() {
        let mut r = request();
        set(&mut r, ap::MEASUREMENT_VERSION, &[2]);
        assert_eq!(check_attested(&r, &want(&IS, &PS)).unwrap_err(), Refusal::MeasurementVersion, "the same bytes under the old definition");
        set(&mut r, ap::MEASUREMENT_VERSION, &[4]);
        assert_eq!(check_attested(&r, &want(&IS, &PS)).unwrap_err(), Refusal::MeasurementVersion);
    }

    #[test]
    fn tcb_evaluation_number() {
        let r = request();
        assert!(check_attested(&r, &AttestWant { min_tcb_eval: 20, ..want(&IS, &PS) }).is_ok());
        assert_eq!(check_attested(&r, &AttestWant { min_tcb_eval: 21, ..want(&IS, &PS) }).unwrap_err(), Refusal::TcbEval);
    }

    #[test]
    fn advisories() {
        let mut r = request();
        set(&mut r, ap::N_ADVISORIES, &[2]);
        set(&mut r, ap::ADVISORIES, &[0x20, 0x05, 0x2a, 0x00]); // 1312, 42
        assert!(check_attested(&r, &want(&IS, &PS)).is_ok(), "a policy that refuses none");
        assert!(check_attested(&r, &AttestWant { refused_advisories: &[1313, 7], ..want(&IS, &PS) }).is_ok());
        assert_eq!(check_attested(&r, &AttestWant { refused_advisories: &[7, 42], ..want(&IS, &PS) }).unwrap_err(), Refusal::Advisory);
        // An incomplete list could hide a refused one; a policy that refuses none does not care.
        set(&mut r, ap::N_ADVISORIES, &[2 | ap::ADVISORIES_INCOMPLETE]);
        assert_eq!(check_attested(&r, &AttestWant { refused_advisories: &[1313], ..want(&IS, &PS) }).unwrap_err(), Refusal::Advisory);
        assert!(check_attested(&r, &want(&IS, &PS)).is_ok());
    }

    #[test]
    fn where_a_seat_runs() {
        let r = request();
        let (f, p, o) = ([0xb0, 0xc0, 0x6f, 0, 0, 0], [0x50; 32], [0x60; 48]);
        let pinned = AttestWant { fmspcs: &[[0; 6], f], ppid_hashes: &[p], mrowners: &[[1; 48], o], ..want(&IS, &PS) };
        assert!(check_attested(&r, &pinned).is_ok());
        assert_eq!(check_attested(&r, &AttestWant { fmspcs: &[[0; 6]], ..pinned }).unwrap_err(), Refusal::Fmspc);
        assert_eq!(check_attested(&r, &AttestWant { ppid_hashes: &[[0x51; 32]], ..pinned }).unwrap_err(), Refusal::PpidHash);
        assert_eq!(check_attested(&r, &AttestWant { mrowners: &[[1; 48]], ..pinned }).unwrap_err(), Refusal::Mrowner);
    }

    #[test]
    fn classical_attestation_ends_on_the_consumers_date() {
        let mut r = request();
        assert!(check_attested(&r, &AttestWant { classical_until: REGISTERED, ..want(&IS, &PS) }).is_ok(), "registered on the last second");
        assert_eq!(check_attested(&r, &AttestWant { classical_until: REGISTERED - 1, ..want(&IS, &PS) }).unwrap_err(), Refusal::Classical);
        // An appraisal under another algorithm is not classical: the date does not refuse it.
        set(&mut r, ap::ALGORITHM, &[2]);
        assert!(check_attested(&r, &AttestWant { classical_until: REGISTERED - 1, ..want(&IS, &PS) }).is_ok());
    }
}
