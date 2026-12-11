//! Accepting an answer from ANY attested seat, by what it runs rather than by who it is: meant to
//! be copied. A consumer that does not want to name seat keys pins a policy instead ([`AttestWant`]:
//! a root, the measurements it accepts, how patched the platform must be and by which of Intel's
//! evaluations, the advisories it will not live with, how fresh Intel's verdict and the
//! registration must be, perhaps where the seat runs, and until when it takes classical
//! attestation at all) and calls [`check_attested`] on the answer's seat and that seat's
//! attestation account (`pqtlsn_sol_wire::attest`), from its own `Use`.
//!
//! What a pass means: the seat's current Jorts key, the one that signed the release, was made
//! inside an Intel TDX trust domain whose measurement (`pqtlsn_attest::binding::measurement`,
//! version 2: firmware, machine shape, seat image and the launch settings the host chose) is one
//! the consumer listed, on a platform whose TCB Intel rated at least as good as the policy asks,
//! as checked by the sol-pqtlsn program against Intel-signed collateral when the seat registered,
//! at most two days ago (the program's period; [`AttestWant::max_age_s`] may ask for less). What
//! it does not mean (Intel and the cloud's firmware are trusted; physical attacks and side
//! channels; the attestation signatures are classical, hence [`AttestWant::classical_until`]) is in
//! `docs/DESIGN.md`, "Attested seats".
//!
//! The root is part of the policy and has no default: [`pqtlsn_sol_wire::attest::INTEL_ROOT`] for
//! real TDX. [`pqtlsn_sol_wire::attest::TEST_ROOT`] accepts seats a test PKI vouched for, whose
//! private key is public: it proves the plumbing, never a TEE.

use pqtlsn_sol_wire::attest::{self as wa, attestation as at, Attested};

/// What the consumer accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestWant<'a> {
    /// SHA-256 of the root key the attestation must have been verified under.
    pub root: [u8; 32],
    /// The measurements it accepts (each a published (firmware, machine shape, image, launch
    /// settings) tuple), of the definition [`wa::MEASUREMENT_VERSION`]: a record of another
    /// version is refused whatever its bytes.
    pub measurements: &'a [[u8; 32]],
    /// The oldest TCB date it accepts (Unix seconds): Intel's date of the matched TCB level.
    pub min_tcb_date: i64,
    /// Require Intel's `UpToDate`; otherwise `SWHardeningNeeded` passes too.
    pub up_to_date_only: bool,
    /// The lowest `tcbEvaluationDataNumber` it accepts: which of Intel's evaluations judged the
    /// platform. Intel's `standard` set trails its `early` one by a year; a consumer that wants
    /// the current bar names the current number (20 was `standard` on 2026-12-10). `0`: any.
    pub min_tcb_eval: u32,
    /// Advisories (`n` of `INTEL-SA-n`) it does not accept on the platform's matched TCB levels.
    /// If this list is not empty, a record whose advisory list is incomplete (more apply than it
    /// holds, or one is not an `INTEL-SA` number) is refused too: the list could hide one.
    pub refused_advisories: &'a [u16],
    /// How old Intel's verdict may be, in seconds from the record's `collateral_issued` (the
    /// oldest issue date of the TCB info, QE identity and PCK CRL the quote was checked against)
    /// to `now`. The program lets collateral be 7 days old at registration and a registration
    /// count two days, so 9 days pass everything it admits; `u32::MAX`: any.
    pub max_collateral_age_s: u32,
    /// Pin where a seat runs. Each list: empty accepts any; otherwise the record's value must be
    /// listed. The platform's family (FMSPC); the one machine (SHA-256 of its PPID, which Intel's
    /// PCK certificate names: the platform pin); `MROWNER`, a label the host sets (Google Cloud
    /// sets one per instance), which tells an honest cloud's instances apart but which a host can
    /// give another TD it launches, so it is no proof of one instance.
    pub fmspcs: &'a [[u8; 6]],
    pub ppid_hashes: &'a [[u8; 32]],
    pub mrowners: &'a [[u8; 48]],
    /// The consumer's own date (Unix seconds) after which it stops accepting classically attested
    /// seats: a record whose chain is ECDSA P-256 ([`wa::ALG_ECDSA_P256_SHA256`]) and that was
    /// registered after it is refused. `i64::MAX`: never.
    pub classical_until: i64,
    /// The oldest registration it accepts, in seconds before `now`. The program's own bound is
    /// two days (`pqtlsn_attest::ATTESTATION_PERIOD_S`); this may be tighter.
    pub max_age_s: u32,
}

/// Why [`check_attested`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The seat or attestation account is not the sol-pqtlsn program's, or not at its address.
    Account,
    /// No attestation of this seat's current key under this root that still counts, or the seat
    /// is not live.
    NotAttested,
    /// Attested, but not on Intel TDX.
    Platform,
    /// A measurement the consumer does not list.
    Measurement,
    /// TCB status or date below the policy.
    Tcb,
    /// Registered longer ago than the policy allows.
    Stale,
    /// A measurement of another definition than the consumer's list is of.
    MeasurementVersion,
    /// Judged by an older evaluation of Intel's than the policy asks.
    TcbEval,
    /// An advisory the policy refuses, or an incomplete advisory list under a policy that refuses
    /// any.
    Advisory,
    /// Intel's verdict (the collateral's issue date) is older than the policy allows.
    CollateralAge,
    /// Not on a platform family, a machine or an instance the policy lists.
    Fmspc,
    PpidHash,
    Mrowner,
    /// Classically attested, registered after the consumer stopped accepting that.
    Classical,
}

/// The seat whose address is `seat_address` (the answer's), given its account `(owner, data)` and
/// its attestation account `(owner, address, data)`, at `slot` and Unix `now`, under `want`.
/// `attestation_address` must be the program's PDA `[ATTEST_SEED, seat]`, which the caller
/// derives (`find_program_address`, a syscall this module does not make) and passes as
/// `expected_attestation`.
#[allow(clippy::too_many_arguments)]
pub fn check_attested<'a>(
    sol_program: &[u8; 32],
    seat_address: &[u8; 32],
    (seat_owner, seat_data): (&[u8; 32], &[u8]),
    (att_owner, att_address, att_data): (&[u8; 32], &[u8; 32], &'a [u8]),
    expected_attestation: &[u8; 32],
    slot: u64,
    now: i64,
    want: &AttestWant<'_>,
) -> Result<Attested<'a>, Refusal> {
    if seat_owner != sol_program || att_owner != sol_program || att_address != expected_attestation {
        return Err(Refusal::Account);
    }
    // The seat's current key, under this root, registered at most two days before `now`.
    let a = wa::attested_seat(seat_address, seat_data, att_data, slot, now, &want.root).ok_or(Refusal::NotAttested)?;
    if a.platform != wa::PLATFORM_TDX {
        return Err(Refusal::Platform);
    }
    if a.measurement_version != wa::MEASUREMENT_VERSION {
        return Err(Refusal::MeasurementVersion);
    }
    if !want.measurements.iter().any(|m| m == a.measurement) {
        return Err(Refusal::Measurement);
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
    // A verdict dated after `now` is no verdict yet.
    let verdict_age = now.checked_sub(a.collateral_issued).filter(|&d| d >= 0).ok_or(Refusal::CollateralAge)?;
    if verdict_age > i64::from(want.max_collateral_age_s) {
        return Err(Refusal::CollateralAge);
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
    // `attested_seat` refused a registration after `now`.
    if now.saturating_sub(a.unix) > i64::from(want.max_age_s) {
        return Err(Refusal::Stale);
    }
    debug_assert_eq!(att_data.len(), at::LEN);
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_wire::account::seat as st;

    const PROG: [u8; 32] = [1; 32];
    const SEAT: [u8; 32] = [2; 32];
    const ATT: [u8; 32] = [3; 32];
    const M: [u8; 32] = [0xab; 32];
    const REGISTERED: i64 = 1_800_000_000;
    const NOW: i64 = REGISTERED + 100;

    fn accounts() -> ([u8; st::LEN], [u8; at::LEN]) {
        let mut s = [0u8; st::LEN];
        s[..8].copy_from_slice(&st::MAGIC);
        s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(&[9; 40]);
        s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&1_000u64.to_le_bytes());
        let mut a = [0u8; at::LEN];
        a[..8].copy_from_slice(&at::MAGIC);
        a[at::SEAT..at::SEAT + 32].copy_from_slice(&SEAT);
        a[at::PK..at::PK + 40].copy_from_slice(&[9; 40]);
        a[at::PLATFORM] = wa::PLATFORM_TDX;
        (a[at::EVIDENCE], a[at::ALGORITHM], a[at::MEASUREMENT_VERSION]) = (1, wa::ALG_ECDSA_P256_SHA256, wa::MEASUREMENT_VERSION);
        a[at::MEASUREMENT..at::MEASUREMENT + 32].copy_from_slice(&M);
        a[at::TCB_DATE..at::TCB_DATE + 8].copy_from_slice(&1_710_288_000i64.to_le_bytes());
        a[at::TCB_EVAL..at::TCB_EVAL + 4].copy_from_slice(&20u32.to_le_bytes());
        a[at::UNIX..at::UNIX + 8].copy_from_slice(&REGISTERED.to_le_bytes());
        a[at::VALID_UNTIL..at::VALID_UNTIL + 8].copy_from_slice(&(REGISTERED + 172_800).to_le_bytes());
        a[at::COLLATERAL_ISSUED..at::COLLATERAL_ISSUED + 8].copy_from_slice(&(REGISTERED - 3_600).to_le_bytes());
        a[at::ROOT..at::ROOT + 32].copy_from_slice(&wa::INTEL_ROOT);
        a[at::FMSPC..at::FMSPC + 6].copy_from_slice(&[0xb0, 0xc0, 0x6f, 0, 0, 0]);
        a[at::PPID_HASH..at::PPID_HASH + 32].copy_from_slice(&[0x50; 32]);
        a[at::MROWNER..at::MROWNER + 48].copy_from_slice(&[0x60; 48]);
        (s, a)
    }

    fn want(ms: &[[u8; 32]]) -> AttestWant<'_> {
        AttestWant {
            root: wa::INTEL_ROOT,
            measurements: ms,
            min_tcb_date: 1_700_000_000,
            up_to_date_only: true,
            min_tcb_eval: 0,
            refused_advisories: &[],
            max_collateral_age_s: u32::MAX,
            fmspcs: &[],
            ppid_hashes: &[],
            mrowners: &[],
            classical_until: i64::MAX,
            max_age_s: 86_400,
        }
    }

    fn check_at<'a>(s: &[u8], a: &'a [u8], now: i64, w: &AttestWant<'_>) -> Result<Attested<'a>, Refusal> {
        check_attested(&PROG, &SEAT, (&PROG, s), (&PROG, &ATT, a), &ATT, 10, now, w)
    }

    fn check<'a>(s: &[u8], a: &'a [u8], w: &AttestWant<'_>) -> Result<Attested<'a>, Refusal> {
        check_at(s, a, NOW, w)
    }

    #[test]
    fn accepts_a_listed_measurement_and_refuses_the_rest() {
        let (s, mut a) = accounts();
        let ms = [[0u8; 32], M];
        assert!(check(&s, &a, &want(&ms)).is_ok());
        assert_eq!(check(&s, &a, &want(&[[0u8; 32]])).unwrap_err(), Refusal::Measurement);
        assert_eq!(check(&s, &a, &AttestWant { root: wa::TEST_ROOT, ..want(&ms) }).unwrap_err(), Refusal::NotAttested);
        a[at::STATUS] = 1;
        assert_eq!(check(&s, &a, &want(&ms)).unwrap_err(), Refusal::Tcb, "SWHardeningNeeded under UpToDate only");
        assert!(check(&s, &a, &AttestWant { up_to_date_only: false, ..want(&ms) }).is_ok());
        a[at::STATUS] = 0;
        assert_eq!(check(&s, &a, &AttestWant { min_tcb_date: 1_720_000_000, ..want(&ms) }).unwrap_err(), Refusal::Tcb);
        assert_eq!(check(&s, &a, &AttestWant { max_age_s: 99, ..want(&ms) }).unwrap_err(), Refusal::Stale);
        assert!(check(&s, &a, &AttestWant { max_age_s: 100, ..want(&ms) }).is_ok());
        let e = check_attested(&PROG, &SEAT, (&PROG, &s), (&[7; 32], &ATT, &a), &ATT, 10, NOW, &want(&ms));
        assert_eq!(e.unwrap_err(), Refusal::Account, "an attestation another program wrote");
        let e = check_attested(&PROG, &SEAT, (&PROG, &s), (&PROG, &[4; 32], &a), &ATT, 10, NOW, &want(&ms));
        assert_eq!(e.unwrap_err(), Refusal::Account, "not the seat's attestation PDA");
    }

    /// The program's two days end a registration whatever the policy's own age says.
    #[test]
    fn a_lapsed_registration_is_not_attested() {
        let (s, a) = accounts();
        let ms = [M];
        let w = AttestWant { max_age_s: u32::MAX, ..want(&ms) };
        assert!(check_at(&s, &a, REGISTERED + 172_800, &w).is_ok());
        assert_eq!(check_at(&s, &a, REGISTERED + 172_801, &w).unwrap_err(), Refusal::NotAttested);
        assert_eq!(check_at(&s, &a, REGISTERED - 1, &w).unwrap_err(), Refusal::NotAttested, "registered in the future");
    }

    #[test]
    fn measurement_version() {
        let (s, mut a) = accounts();
        let ms = [M];
        a[at::MEASUREMENT_VERSION] = 1;
        assert_eq!(check(&s, &a, &want(&ms)).unwrap_err(), Refusal::MeasurementVersion, "the same bytes under the old definition");
        a[at::MEASUREMENT_VERSION] = 3;
        assert_eq!(check(&s, &a, &want(&ms)).unwrap_err(), Refusal::MeasurementVersion);
    }

    #[test]
    fn tcb_evaluation_number() {
        let (s, a) = accounts();
        let ms = [M];
        assert!(check(&s, &a, &AttestWant { min_tcb_eval: 20, ..want(&ms) }).is_ok());
        assert_eq!(check(&s, &a, &AttestWant { min_tcb_eval: 21, ..want(&ms) }).unwrap_err(), Refusal::TcbEval);
    }

    #[test]
    fn advisories() {
        let (s, mut a) = accounts();
        let ms = [M];
        a[at::N_ADVISORIES] = 2;
        a[at::ADVISORIES..at::ADVISORIES + 4].copy_from_slice(&[0x20, 0x05, 0x2a, 0x00]); // 1312, 42
        assert!(check(&s, &a, &want(&ms)).is_ok(), "a policy that refuses none");
        assert!(check(&s, &a, &AttestWant { refused_advisories: &[1313, 7], ..want(&ms) }).is_ok());
        assert_eq!(check(&s, &a, &AttestWant { refused_advisories: &[7, 42], ..want(&ms) }).unwrap_err(), Refusal::Advisory);
        // An incomplete list could hide a refused one; a policy that refuses none does not care.
        a[at::N_ADVISORIES] = 2 | at::ADVISORIES_INCOMPLETE;
        assert_eq!(check(&s, &a, &AttestWant { refused_advisories: &[1313], ..want(&ms) }).unwrap_err(), Refusal::Advisory);
        assert!(check(&s, &a, &want(&ms)).is_ok());
    }

    #[test]
    fn collateral_age() {
        let (s, mut a) = accounts();
        let ms = [M];
        // Issued 3,600 s before registration, read 100 s after it.
        assert!(check(&s, &a, &AttestWant { max_collateral_age_s: 3_700, ..want(&ms) }).is_ok());
        assert_eq!(check(&s, &a, &AttestWant { max_collateral_age_s: 3_699, ..want(&ms) }).unwrap_err(), Refusal::CollateralAge);
        a[at::COLLATERAL_ISSUED..at::COLLATERAL_ISSUED + 8].copy_from_slice(&(NOW + 1).to_le_bytes());
        assert_eq!(check(&s, &a, &want(&ms)).unwrap_err(), Refusal::CollateralAge, "issued after now");
    }

    #[test]
    fn where_a_seat_runs() {
        let (s, a) = accounts();
        let ms = [M];
        let (f, p, o) = ([0xb0, 0xc0, 0x6f, 0, 0, 0], [0x50; 32], [0x60; 48]);
        let pinned = AttestWant { fmspcs: &[[0; 6], f], ppid_hashes: &[p], mrowners: &[[1; 48], o], ..want(&ms) };
        assert!(check(&s, &a, &pinned).is_ok());
        assert_eq!(check(&s, &a, &AttestWant { fmspcs: &[[0; 6]], ..pinned }).unwrap_err(), Refusal::Fmspc);
        assert_eq!(check(&s, &a, &AttestWant { ppid_hashes: &[[0x51; 32]], ..pinned }).unwrap_err(), Refusal::PpidHash);
        assert_eq!(check(&s, &a, &AttestWant { mrowners: &[[1; 48]], ..pinned }).unwrap_err(), Refusal::Mrowner);
    }

    #[test]
    fn classical_attestation_ends_on_the_consumers_date() {
        let (s, mut a) = accounts();
        let ms = [M];
        assert!(check(&s, &a, &AttestWant { classical_until: REGISTERED, ..want(&ms) }).is_ok(), "registered on the last second");
        assert_eq!(check(&s, &a, &AttestWant { classical_until: REGISTERED - 1, ..want(&ms) }).unwrap_err(), Refusal::Classical);
        // A record under another algorithm is not classical: the date does not refuse it.
        a[at::ALGORITHM] = 2;
        assert!(check(&s, &a, &AttestWant { classical_until: REGISTERED - 1, ..want(&ms) }).is_ok());
    }
}
