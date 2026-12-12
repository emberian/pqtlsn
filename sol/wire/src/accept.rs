//! Whose answers an application built on sol-pqtlsn takes: the seats and the provers it accepts.
//!
//! A seat is accepted by its address, or by what it runs: an attested seat ([`crate::attest`])
//! whose record names a listed measurement, on a platform Intel appraised at least as well as the
//! floors ask. Each attested seat counts as itself. A TD seat is a new address with a new record at
//! every boot, and it is accepted by its measurement with no list edited anywhere; nothing groups
//! seats, so each one that shows up counts, and is paid, as one more.
//!
//! A prover is accepted by the request's submitter (`account::request::SUBMITTER`, the key that
//! committed). An empty prover list accepts anyone: an answer is then as good as its seat alone.
//! Listing a measurement trusts every machine that runs that image: seats accepted by measurement
//! tolerate a fault of one machine, not a break of the TEE or of the image, and one operator may
//! run several. Who must act together to forge an answer, for each choice of lists, is
//! `docs/DESIGN.md`'s trust table.
//!
//! The lists' wire form, which the applications' instructions share: `n_seats u8, n_seats x 32,
//! n_measurements u8, n_measurements x 32, floors (`[`Floors::LEN`]`), n_provers u8, n_provers x
//! 32`, at most [`MAX_LISTED`] entries over the three lists (so that an instruction carrying them
//! fits a transaction beside its other terms), none twice in its list, and at least one seat or
//! measurement.

use crate::attest::{self, Attested};

/// The most entries over the three lists.
pub const MAX_LISTED: usize = 8;

/// What an attested seat's platform must be appraised at, at least.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Floors {
    /// The highest Intel TCB status taken (`attest::attestation::STATUS`): 0 `UpToDate` only, 1
    /// `SWHardeningNeeded` too.
    pub max_status: u8,
    /// The lowest `tcbEvaluationDataNumber` of the record's appraisal.
    pub min_tcb_eval: u32,
    /// The earliest TCB date (Unix seconds) of the platform's matched levels.
    pub min_tcb_date: i64,
}

impl Floors {
    pub const LEN: usize = 13;

    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut o = [0u8; Self::LEN];
        o[0] = self.max_status;
        o[1..5].copy_from_slice(&self.min_tcb_eval.to_le_bytes());
        o[5..13].copy_from_slice(&self.min_tcb_date.to_le_bytes());
        o
    }

    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b = b.get(..Self::LEN)?;
        Some(Self {
            max_status: b[0],
            min_tcb_eval: u32::from_le_bytes(b[1..5].try_into().ok()?),
            min_tcb_date: i64::from_le_bytes(b[5..13].try_into().ok()?),
        })
    }
}

/// What a seat's attestation record said of it when an answer of it was taken: an application
/// keeps it beside the answer, so that its lists and floors apply to the answer later without the
/// record. A record never says worse of its TD later (`attest::REGISTER_ATTESTED_SEAT`), so this is
/// the appraisal at the answer's time or a worse one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Appraisal {
    pub measurement: [u8; 32],
    pub tcb_date: i64,
    pub tcb_eval: u32,
    pub status: u8,
}

impl Appraisal {
    /// The appraisal of the seat that released `request_data`'s answer, from its record
    /// `record_data` verified under `root` ([`attest::attested_answer`]; the caller has checked
    /// both accounts are the base program's and the record is at the PDA of the request's seat): a
    /// TDX record of the measurement definition [`attest::MEASUREMENT_VERSION`], or none.
    #[must_use]
    pub fn of_answer(request_data: &[u8], record_data: &[u8], root: &[u8; 32]) -> Option<Self> {
        Self::of(&attest::attested_answer(request_data, record_data, root)?)
    }

    /// The appraisal of the facts `a` (of [`attest::attested_seat`], for a keeper choosing a seat).
    #[must_use]
    pub fn of(a: &Attested<'_>) -> Option<Self> {
        (a.platform == attest::PLATFORM_TDX && a.measurement_version == attest::MEASUREMENT_VERSION).then_some(Self {
            measurement: *a.measurement,
            tcb_date: a.tcb_date,
            tcb_eval: a.tcb_eval,
            status: a.status,
        })
    }

    #[must_use]
    pub fn meets(&self, f: &Floors) -> bool {
        self.status <= f.max_status && self.tcb_eval >= f.min_tcb_eval && self.tcb_date >= f.min_tcb_date
    }

    /// Bytes of [`Self::keep`]: `attested u8, status u8, 0 0, tcb_eval u32, tcb_date i64,
    /// measurement (32)`, all zero for a seat with no attestation.
    pub const KEPT_LEN: usize = 48;

    /// The appraisal (or its absence) as an account keeps it beside an answer.
    #[must_use]
    pub fn keep(a: Option<&Self>) -> [u8; Self::KEPT_LEN] {
        let mut o = [0u8; Self::KEPT_LEN];
        if let Some(a) = a {
            o[0] = 1;
            o[1] = a.status;
            o[4..8].copy_from_slice(&a.tcb_eval.to_le_bytes());
            o[8..16].copy_from_slice(&a.tcb_date.to_le_bytes());
            o[16..48].copy_from_slice(&a.measurement);
        }
        o
    }

    /// What [`Self::keep`] wrote: `None` for a seat with no attestation (or short bytes).
    #[must_use]
    pub fn kept(b: &[u8]) -> Option<Self> {
        let b = b.get(..Self::KEPT_LEN)?;
        (b[0] != 0).then(|| Self {
            measurement: b[16..48].try_into().unwrap_or([0; 32]),
            tcb_date: i64::from_le_bytes(b[8..16].try_into().unwrap_or([0; 8])),
            tcb_eval: u32::from_le_bytes(b[4..8].try_into().unwrap_or([0; 4])),
            status: b[1],
        })
    }
}

/// Why [`Accept`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Neither a listed address nor an attested seat.
    Seat,
    /// Attested, under a measurement not listed.
    Measurement,
    /// A listed measurement, on a platform appraised below the floors.
    Floor,
    /// The submitter is not a listed prover.
    Prover,
}

/// The lists an application accepts answers by, each a run of 32-byte entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accept<'a> {
    pub seats: &'a [u8],
    pub measurements: &'a [u8],
    pub floors: Floors,
    pub provers: &'a [u8],
}

/// Whether `list` (32-byte entries) holds `x`.
#[must_use]
pub fn listed(list: &[u8], x: &[u8; 32]) -> bool {
    list.chunks_exact(32).any(|e| e == x)
}

/// Whether no 32-byte entry of `list` is there twice.
#[must_use]
pub fn distinct(list: &[u8]) -> bool {
    list.chunks_exact(32).enumerate().all(|(i, a)| list.chunks_exact(32).take(i).all(|b| a != b))
}

impl<'a> Accept<'a> {
    /// The lists at the front of `d`, and the rest of `d`; `None` if malformed or refused (more
    /// than [`MAX_LISTED`] entries, an entry twice in its list, no seat and no measurement).
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<(Self, &'a [u8])> {
        fn list(d: &[u8]) -> Option<(&[u8], &[u8])> {
            let (&n, rest) = d.split_first()?;
            let n = 32 * usize::from(n);
            (rest.len() >= n).then(|| rest.split_at(n))
        }
        let (seats, d) = list(d)?;
        let (measurements, d) = list(d)?;
        let floors = Floors::from_bytes(d)?;
        let (provers, rest) = list(&d[Floors::LEN..])?;
        let a = Self { seats, measurements, floors, provers };
        a.valid().then_some((a, rest))
    }

    /// The rules [`Self::parse`] applies to lists read back from an account.
    #[must_use]
    pub fn valid(&self) -> bool {
        let n = (self.seats.len() + self.measurements.len() + self.provers.len()) / 32;
        n <= MAX_LISTED
            && (self.seats.len() + self.measurements.len()) >= 32
            && [self.seats, self.measurements, self.provers].iter().all(|l| l.len() % 32 == 0 && distinct(l))
    }

    /// Bytes of the wire form.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        3 + self.seats.len() + self.measurements.len() + Floors::LEN + self.provers.len()
    }

    /// The wire form into `out`; its length, or `None` if `out` is too short.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        let mut at = 0;
        let mut put = |b: &[u8]| -> Option<()> {
            out.get_mut(at..at + b.len())?.copy_from_slice(b);
            at += b.len();
            Some(())
        };
        put(&[(self.seats.len() / 32) as u8])?;
        put(self.seats)?;
        put(&[(self.measurements.len() / 32) as u8])?;
        put(self.measurements)?;
        put(&self.floors.to_bytes())?;
        put(&[(self.provers.len() / 32) as u8])?;
        put(self.provers)?;
        Some(at)
    }

    /// Whether `seat` is accepted: a listed address, or a seat whose record's `appraisal` (if it
    /// has one) names a listed measurement and meets the floors.
    pub fn seat(&self, seat: &[u8; 32], appraisal: Option<&Appraisal>) -> Result<(), Refusal> {
        if listed(self.seats, seat) {
            return Ok(());
        }
        let a = appraisal.ok_or(Refusal::Seat)?;
        if !listed(self.measurements, &a.measurement) {
            return Err(Refusal::Measurement);
        }
        if !a.meets(&self.floors) {
            return Err(Refusal::Floor);
        }
        Ok(())
    }

    /// Whether `submitter` is accepted: anyone if no prover is listed.
    pub fn prover(&self, submitter: &[u8; 32]) -> Result<(), Refusal> {
        if self.provers.is_empty() || listed(self.provers, submitter) {
            Ok(())
        } else {
            Err(Refusal::Prover)
        }
    }

    /// [`Self::seat`], then [`Self::prover`]: whether an answer of `seat`, committed by
    /// `submitter`, is accepted.
    pub fn answer(&self, seat: &[u8; 32], submitter: &[u8; 32], appraisal: Option<&Appraisal>) -> Result<(), Refusal> {
        self.seat(seat, appraisal)?;
        self.prover(submitter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(seats: &[[u8; 32]], ms: &[[u8; 32]], f: Floors, provers: &[[u8; 32]]) -> [u8; 512] {
        let (s, m, p) = (seats.concat(), ms.concat(), provers.concat());
        let mut out = [0u8; 512];
        Accept { seats: &s, measurements: &m, floors: f, provers: &p }.write(&mut out).unwrap();
        out
    }

    #[test]
    fn the_wire_form_reads_back_and_its_rules_hold() {
        let f = Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 1_700_000_000 };
        let d = wire(&[[1; 32]], &[[2; 32], [3; 32]], f, &[[4; 32]]);
        let (a, rest) = Accept::parse(&d).unwrap();
        assert_eq!((a.seats.len(), a.measurements.len(), a.floors, a.provers), (32, 64, f, &[4u8; 32][..]));
        assert_eq!(rest.len(), 512 - a.encoded_len());
        let nine: [[u8; 32]; 9] = core::array::from_fn(|i| [i as u8 + 1; 32]);
        assert!(Accept::parse(&wire(&nine[..4], &nine[4..8], f, &nine[8..])).is_none(), "nine entries");
        assert!(Accept::parse(&wire(&[], &[], f, &[[4; 32]])).is_none(), "no seat and no measurement");
        assert!(Accept::parse(&wire(&[], &[[2; 32], [2; 32]], f, &[])).is_none(), "twice");
        assert!(Accept::parse(&wire(&[], &[[2; 32]], f, &[])).is_some(), "measurements alone");
        assert!(Accept::parse(&d[..a.encoded_len() - 1]).is_none(), "truncated");
    }

    #[test]
    fn an_appraisal_kept_reads_back_and_none_is_none() {
        let a = Appraisal { measurement: [6; 32], tcb_date: -3, tcb_eval: 17, status: 1 };
        assert_eq!(Appraisal::kept(&Appraisal::keep(Some(&a))), Some(a));
        assert_eq!(Appraisal::kept(&Appraisal::keep(None)), None);
        assert_eq!(Appraisal::kept(&[1; 47]), None, "short");
    }

    #[test]
    fn a_seat_is_accepted_by_address_or_by_a_listed_measurement_over_the_floors_and_a_prover_if_listed() {
        let f = Floors { max_status: 0, min_tcb_eval: 17, min_tcb_date: 1_000 };
        let d = wire(&[[1; 32]], &[[2; 32]], f, &[]);
        let (a, _) = Accept::parse(&d).unwrap();
        let good = Appraisal { measurement: [2; 32], tcb_date: 1_000, tcb_eval: 17, status: 0 };
        assert_eq!(a.seat(&[1; 32], None), Ok(()), "by address");
        assert_eq!(a.seat(&[9; 32], Some(&good)), Ok(()), "a seat nobody listed, by its measurement");
        assert_eq!(a.seat(&[9; 32], None), Err(Refusal::Seat));
        assert_eq!(a.seat(&[9; 32], Some(&Appraisal { measurement: [3; 32], ..good })), Err(Refusal::Measurement));
        for worse in [Appraisal { status: 1, ..good }, Appraisal { tcb_eval: 16, ..good }, Appraisal { tcb_date: 999, ..good }] {
            assert_eq!(a.seat(&[9; 32], Some(&worse)), Err(Refusal::Floor));
        }
        assert_eq!(a.prover(&[7; 32]), Ok(()), "no prover listed: anyone");
        let d = wire(&[[1; 32]], &[], f, &[[5; 32]]);
        let (a, _) = Accept::parse(&d).unwrap();
        assert_eq!(a.answer(&[1; 32], &[5; 32], None), Ok(()));
        assert_eq!(a.answer(&[1; 32], &[6; 32], None), Err(Refusal::Prover));
    }
}
