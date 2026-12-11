//! Accepting an answer from ANY attested seat, by what it runs rather than by who it is: meant to
//! be copied. A consumer that does not want to name seat keys pins a policy instead (a root, the
//! measurements it accepts, the oldest TCB date, perhaps UpToDate only, how old a registration
//! may be) and calls [`check_attested`] on the answer's seat and that seat's attestation account
//! (`pqtlsn_sol_wire::attest`), from its own `Use`.
//!
//! What a pass means: the seat's current Jorts key, the one that signed the release, was made
//! inside an Intel TDX trust domain whose measurement (firmware, machine shape and seat image,
//! `SHA-256(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`) is one the consumer listed, on a platform whose TCB
//! Intel rated at least as good as the policy asks, as checked by the sol-pqtlsn program against
//! Intel-signed collateral when the seat registered. What it does not mean (Intel and the cloud's
//! firmware are trusted; physical attacks and side channels; the attestation signatures are
//! classical; an existing record is not re-checked when Intel's collateral changes, hence
//! [`AttestWant::max_age_s`]) is in `docs/DESIGN.md`, "Attested seats".
//!
//! The root is part of the policy and has no default: [`pqtlsn_sol_wire::attest::INTEL_ROOT`] for
//! real TDX. [`pqtlsn_sol_wire::attest::TEST_ROOT`] accepts seats a test PKI vouched for, whose
//! private key is public: it proves the plumbing, never a TEE.

use pqtlsn_sol_wire::attest::{self as wa, attestation as at, Attested};

/// What the consumer accepts.
#[derive(Clone, Copy, Debug)]
pub struct AttestWant<'a> {
    /// SHA-256 of the root key the attestation must have been verified under.
    pub root: [u8; 32],
    /// The measurements it accepts (each a published (firmware, machine shape, image) tuple).
    pub measurements: &'a [[u8; 32]],
    /// The oldest TCB date it accepts (Unix seconds): Intel's date of the matched TCB level.
    pub min_tcb_date: i64,
    /// Require Intel's `UpToDate`; otherwise `SWHardeningNeeded` passes too.
    pub up_to_date_only: bool,
    /// The oldest registration it accepts, in seconds before `now`: the program checked the quote
    /// against the collateral held at registration and never re-checks it.
    pub max_age_s: u32,
}

/// Why [`check_attested`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The seat or attestation account is not the sol-pqtlsn program's, or not at its address.
    Account,
    /// No attestation of this seat's current key under this root, or the seat is not live.
    NotAttested,
    /// Attested, but not on Intel TDX.
    Platform,
    /// A measurement the consumer does not list.
    Measurement,
    /// TCB status or date below the policy.
    Tcb,
    /// Registered longer ago than the policy allows (or in the future).
    Stale,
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
    let a = wa::attested_seat(seat_address, seat_data, att_data, slot, &want.root).ok_or(Refusal::NotAttested)?;
    if a.platform != wa::PLATFORM_TDX {
        return Err(Refusal::Platform);
    }
    if !want.measurements.iter().any(|m| m == a.measurement) {
        return Err(Refusal::Measurement);
    }
    let worst = if want.up_to_date_only { 0 } else { 1 };
    if a.status > worst || a.tcb_date < want.min_tcb_date {
        return Err(Refusal::Tcb);
    }
    let age = now.checked_sub(a.unix).filter(|&d| d >= 0).ok_or(Refusal::Stale)?;
    if age > i64::from(want.max_age_s) {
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
        a[at::MEASUREMENT..at::MEASUREMENT + 32].copy_from_slice(&M);
        a[at::TCB_DATE..at::TCB_DATE + 8].copy_from_slice(&1_710_288_000i64.to_le_bytes());
        a[at::UNIX..at::UNIX + 8].copy_from_slice(&1_800_000_000i64.to_le_bytes());
        a[at::ROOT..at::ROOT + 32].copy_from_slice(&wa::INTEL_ROOT);
        (s, a)
    }

    fn want(ms: &[[u8; 32]]) -> AttestWant<'_> {
        AttestWant { root: wa::INTEL_ROOT, measurements: ms, min_tcb_date: 1_700_000_000, up_to_date_only: true, max_age_s: 86_400 }
    }

    fn check<'a>(s: &[u8], a: &'a [u8], w: &AttestWant<'_>) -> Result<Attested<'a>, Refusal> {
        check_attested(&PROG, &SEAT, (&PROG, s), (&PROG, &ATT, a), &ATT, 10, 1_800_000_100, w)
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
        let e = check_attested(&PROG, &SEAT, (&PROG, &s), (&[7; 32], &ATT, &a), &ATT, 10, 1_800_000_100, &want(&ms));
        assert_eq!(e.unwrap_err(), Refusal::Account, "an attestation another program wrote");
        let e = check_attested(&PROG, &SEAT, (&PROG, &s), (&PROG, &[4; 32], &a), &ATT, 10, 1_800_000_100, &want(&ms));
        assert_eq!(e.unwrap_err(), Refusal::Account, "not the seat's attestation PDA");
    }
}
