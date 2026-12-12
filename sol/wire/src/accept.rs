//! Whose answers an application built on sol-pqtlsn takes: the seats and the provers it accepts.
//!
//! A seat is accepted by its address, or by what it runs: an attested seat ([`crate::attest`])
//! whose appraisal names a listed image on a listed platform, appraised by Intel at least as well
//! as the floors ask. A TD seat is a new address with a new record at every boot, and it is accepted
//! by its image and platform with no list edited anywhere.
//!
//! **Image and platform.** The image (`pqtlsn_attest::binding::image`) is what the seat image's
//! build fixes: the same on every platform, computed from the build alone. The platform
//! (`pqtlsn_attest::binding::platform`) is the TD's firmware, the VM's configuration and ACPI tables
//! and the host's TD settings: observable only from a boot. A seat is accepted iff its image is
//! listed AND its platform is listed AND it meets the floors, so a release adds one image entry for
//! all platforms and a firmware roll adds one platform entry for all images. There is no "any
//! platform": the firmware writes the registers the image is measured by while it boots, so with
//! an unlisted firmware the image pin proves nothing, and the host's ACPI tables would be unpinned
//! too. Intel's TCB floors cover the TDX module, the CPU's microcode and the quoting enclave, never
//! the firmware. Lists hold images and platforms together or neither.
//!
//! **What a seat counts as** ([`Accept::seat`]): wherever an application counts seats (a quorum, a
//! seat counted once per entry or side), a seat listed by address counts as its address (the lister
//! vouches that its listed seats are distinct), and a seat accepted by its image counts as its
//! machine: the SHA-256 of the PPID Intel's PCK certificate names ([`Appraisal::ppid_hash`]). One
//! TDX VM runs several seat identities under one image, so two attested seats of one machine
//! count once. A quorum of attested seats counts machines; independence of operators comes from
//! the prover list.
//!
//! A prover is accepted by the request's submitter (`account::request::SUBMITTER`, the key that
//! committed). An empty prover list accepts anyone: an answer is then as good as its seat alone.
//! Listing an image trusts every machine that runs it on a listed platform: seats accepted by image
//! tolerate a fault of one machine, not a break of the TEE, of the image or of a listed platform's
//! firmware, and one operator may run several. Who must act together to forge an answer, for each
//! choice of lists, is `docs/DESIGN.md`'s trust table.
//!
//! The lists' wire form, which the applications' instructions share: `n_seats u8, n_seats x 32,
//! n_images u8, n_images x 32, n_platforms u8, n_platforms x 32, floors (`[`Floors::LEN`]`),
//! n_provers u8, n_provers x 32`. At most [`MAX_SEATS`] seats and [`MAX_LISTED`] entries over the
//! four lists, none twice in its list, images and platforms both listed or both empty, and at
//! least one seat or image.
//!
//! An account keeps its lists in this same form, sized to what they hold: the account's last
//! bytes, after everything at a fixed offset. A reader finds them at the account's fixed length and
//! nowhere else; no account reserves room for entries it does not list. The program that owns the
//! account writes them only after [`Accept::parse`] took them, and reads them back with
//! [`Accept::kept`] (split by their counts, the rules not checked again); bytes nobody vouches for
//! are read with [`Accept::exact`]. [`MAX_LEN`] bounds them for a client sizing an account before
//! it knows the lists.

use crate::attest::{self, Attested};

/// The most entries over the four lists: the most at which the list-changing instructions an
/// authority sends are one legacy transaction (1,232 bytes) with their largest other terms and their
/// compute limit and price instructions. The tightest is the sentry's `Init` (eight pinned keys, a
/// 64-byte name): 634 + 32 bytes an entry, so 18 entries and not 19; its `SetTerms`, re-sent at
/// every release and firmware roll (`pqtlsn-sol measurements follow`), is 66 bytes shorter
/// (`sol/client/tests/releases.rs` `max_lists_fit_one_legacy_transaction`). Creations whose other
/// terms are larger (an escrow payment's, a lockfile attestation's) take a v1 transaction (4,096 bytes)
/// at their largest terms with or without lists.
pub const MAX_LISTED: usize = 18;

/// The most seats listed by address: applications index them in 8-bit maps (a feeds sponsorship's
/// pinned slots, an escrow payment's neutral seats).
pub const MAX_SEATS: usize = 8;

/// The longest wire form: four counts, the floors and [`MAX_LISTED`] entries.
pub const MAX_LEN: usize = 4 + Floors::LEN + 32 * MAX_LISTED;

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

/// What a seat's appraisal said of it when an answer of it was committed (the request's copy,
/// `account::request::APPRAISAL`): an application keeps it beside the answer, so that its lists and
/// floors apply to the answer later without the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Appraisal {
    /// `pqtlsn_attest::binding::image` and `binding::platform`.
    pub image: [u8; 32],
    pub platform: [u8; 32],
    pub tcb_date: i64,
    pub tcb_eval: u32,
    pub status: u8,
    /// The machine: SHA-256 of its PPID (`attest::appraisal::PPID_HASH`), the same for every seat
    /// identity of one TDX host. What a seat accepted by its image counts as.
    pub ppid_hash: [u8; 32],
}

impl Appraisal {
    /// The appraisal the answer of `request_data` was committed under (the request's copy,
    /// [`attest::attested_answer`]; the caller has checked the request is the base program's),
    /// verified under `root`: a TDX appraisal of the definitions [`attest::MEASUREMENT_VERSION`],
    /// or none.
    #[must_use]
    pub fn of_answer(request_data: &[u8], root: &[u8; 32]) -> Option<Self> {
        Self::of(&attest::attested_answer(request_data, root)?)
    }

    /// The appraisal of the facts `a` (of [`attest::attested_seat`], for a keeper choosing a seat).
    #[must_use]
    pub fn of(a: &Attested<'_>) -> Option<Self> {
        (a.tee == attest::TEE_TDX && a.measurement_version == attest::MEASUREMENT_VERSION).then_some(Self {
            image: *a.image,
            platform: *a.platform,
            tcb_date: a.tcb_date,
            tcb_eval: a.tcb_eval,
            status: a.status,
            ppid_hash: *a.ppid_hash,
        })
    }

    #[must_use]
    pub fn meets(&self, f: &Floors) -> bool {
        self.status <= f.max_status && self.tcb_eval >= f.min_tcb_eval && self.tcb_date >= f.min_tcb_date
    }

    /// Bytes of [`Self::keep`]: `attested u8, status u8, 0 0, tcb_eval u32, tcb_date i64, image
    /// (32), platform (32), ppid_hash (32)`, all zero for a seat with no attestation.
    pub const KEPT_LEN: usize = 112;

    /// The appraisal (or its absence) as an account keeps it beside an answer.
    #[must_use]
    pub fn keep(a: Option<&Self>) -> [u8; Self::KEPT_LEN] {
        let mut o = [0u8; Self::KEPT_LEN];
        if let Some(a) = a {
            o[0] = 1;
            o[1] = a.status;
            o[4..8].copy_from_slice(&a.tcb_eval.to_le_bytes());
            o[8..16].copy_from_slice(&a.tcb_date.to_le_bytes());
            o[16..48].copy_from_slice(&a.image);
            o[48..80].copy_from_slice(&a.platform);
            o[80..112].copy_from_slice(&a.ppid_hash);
        }
        o
    }

    /// What [`Self::keep`] wrote: `None` for a seat with no attestation (or short bytes).
    #[must_use]
    pub fn kept(b: &[u8]) -> Option<Self> {
        let b = b.get(..Self::KEPT_LEN)?;
        (b[0] != 0).then(|| Self {
            image: b[16..48].try_into().unwrap_or([0; 32]),
            platform: b[48..80].try_into().unwrap_or([0; 32]),
            tcb_date: i64::from_le_bytes(b[8..16].try_into().unwrap_or([0; 8])),
            tcb_eval: u32::from_le_bytes(b[4..8].try_into().unwrap_or([0; 4])),
            status: b[1],
            ppid_hash: b[80..112].try_into().unwrap_or([0; 32]),
        })
    }
}

/// Why [`Accept`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Neither a listed address nor an attested seat.
    Seat,
    /// Attested, of an image not listed.
    Image,
    /// A listed image, on a platform not listed.
    Platform,
    /// A listed image on a listed platform, appraised below the floors.
    Floor,
    /// The submitter is not a listed prover.
    Prover,
}

/// The lists an application accepts answers by, each a run of 32-byte entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accept<'a> {
    pub seats: &'a [u8],
    pub images: &'a [u8],
    pub platforms: &'a [u8],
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
    /// The lists at the front of `d`, and the rest of `d`; `None` if malformed or refused ([`Self::valid`]).
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<(Self, &'a [u8])> {
        Self::split(d).filter(|(a, _)| a.valid())
    }

    /// The lists at the front of `d` by their counts, and the rest; no rule checked: what a program
    /// reads of lists it wrote after [`Self::parse`] took them, followed by other bytes of its own
    /// (an escrow payment's attested evidence).
    #[must_use]
    #[inline(never)]
    pub fn split(d: &'a [u8]) -> Option<(Self, &'a [u8])> {
        fn list(d: &[u8]) -> Option<(&[u8], &[u8])> {
            let (&n, rest) = d.split_first()?;
            let n = 32 * usize::from(n);
            (rest.len() >= n).then(|| rest.split_at(n))
        }
        let (seats, d) = list(d)?;
        let (images, d) = list(d)?;
        let (platforms, d) = list(d)?;
        let floors = Floors::from_bytes(d)?;
        let (provers, rest) = list(&d[Floors::LEN..])?;
        Some((Self { seats, images, platforms, floors, provers }, rest))
    }

    /// The lists that are the whole of `d`, checked as [`Self::parse`] checks them; `None` for
    /// anything else (what `parse` refuses, or bytes after the lists).
    #[must_use]
    pub fn exact(d: &'a [u8]) -> Option<Self> {
        Self::parse(d).and_then(|(a, rest)| rest.is_empty().then_some(a))
    }

    /// The lists that are the whole of `d`, as the program owning the account wrote them after
    /// [`Self::parse`] took them: split by their counts, the rules not checked again (a read, not
    /// a decision about untrusted bytes). `None` unless `d` is exactly lists' bytes.
    #[must_use]
    pub fn kept(d: &'a [u8]) -> Option<Self> {
        Self::split(d).and_then(|(a, rest)| rest.is_empty().then_some(a))
    }

    /// The rules [`Self::parse`] applies: at most [`MAX_SEATS`] seats and [`MAX_LISTED`] entries
    /// over the four lists, none twice in its list, images and platforms both listed or both empty
    /// (an image accepted on no platform, or a platform for no image, accepts nothing: a list
    /// half-written), and at least one seat or image.
    #[must_use]
    pub fn valid(&self) -> bool {
        let lists = [self.seats, self.images, self.platforms, self.provers];
        let n = lists.iter().map(|l| l.len()).sum::<usize>() / 32;
        n <= MAX_LISTED
            && self.seats.len() <= 32 * MAX_SEATS
            && self.images.is_empty() == self.platforms.is_empty()
            && (self.seats.len() + self.images.len()) >= 32
            && lists.iter().all(|l| l.len() % 32 == 0 && distinct(l))
    }

    /// Bytes of the wire form.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        4 + self.seats.len() + self.images.len() + self.platforms.len() + Floors::LEN + self.provers.len()
    }

    /// The wire form into `out`; its length, or `None` if `out` is too short.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        /// `b` at `at` in `out`; the end. One body for every part (a program's code is paid for).
        #[inline(never)]
        fn put(out: &mut [u8], at: usize, b: &[u8]) -> Option<usize> {
            let end = at.checked_add(b.len())?;
            out.get_mut(at..end)?.copy_from_slice(b);
            Some(end)
        }
        let mut at = 0;
        for l in [self.seats, self.images, self.platforms] {
            at = put(out, at, &[(l.len() / 32) as u8])?;
            at = put(out, at, l)?;
        }
        let at = put(out, at, &self.floors.to_bytes())?;
        let at = put(out, at, &[(self.provers.len() / 32) as u8])?;
        put(out, at, self.provers)
    }

    /// Whether `seat` is accepted, and what it counts as (module docs): a listed address counts as
    /// itself; a seat whose `appraisal` (if it has one) names a listed image on a listed platform
    /// and meets the floors counts as its machine, [`Appraisal::ppid_hash`]. Every rule that counts
    /// seats (a quorum, once per entry or side) counts this value.
    pub fn seat(&self, seat: &[u8; 32], appraisal: Option<&Appraisal>) -> Result<[u8; 32], Refusal> {
        if listed(self.seats, seat) {
            return Ok(*seat);
        }
        let a = appraisal.ok_or(Refusal::Seat)?;
        if !listed(self.images, &a.image) {
            return Err(Refusal::Image);
        }
        if !listed(self.platforms, &a.platform) {
            return Err(Refusal::Platform);
        }
        if !a.meets(&self.floors) {
            return Err(Refusal::Floor);
        }
        Ok(a.ppid_hash)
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
    /// `submitter`, is accepted, and what its seat counts as.
    pub fn answer(&self, seat: &[u8; 32], submitter: &[u8; 32], appraisal: Option<&Appraisal>) -> Result<[u8; 32], Refusal> {
        let counts_as = self.seat(seat, appraisal)?;
        self.prover(submitter)?;
        Ok(counts_as)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type L<'a> = &'a [[u8; 32]];

    fn wire(seats: L, images: L, platforms: L, f: Floors, provers: L) -> [u8; 1024] {
        let (s, i, pl, p) = (seats.concat(), images.concat(), platforms.concat(), provers.concat());
        let mut out = [0u8; 1024];
        Accept { seats: &s, images: &i, platforms: &pl, floors: f, provers: &p }.write(&mut out).unwrap();
        out
    }

    #[test]
    fn the_wire_form_reads_back_and_its_rules_hold() {
        let f = Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 1_700_000_000 };
        let d = wire(&[[1; 32]], &[[2; 32], [3; 32]], &[[5; 32]], f, &[[4; 32]]);
        let (a, rest) = Accept::parse(&d).unwrap();
        assert_eq!((a.seats.len(), a.images.len(), a.platforms, a.floors, a.provers), (32, 64, &[5u8; 32][..], f, &[4u8; 32][..]));
        assert_eq!(rest.len(), 1024 - a.encoded_len());
        let e: [[u8; 32]; 19] = core::array::from_fn(|i| [i as u8 + 1; 32]);
        assert!(Accept::parse(&wire(&e[..4], &e[4..11], &e[11..18], f, &e[18..])).is_none(), "nineteen entries");
        let eighteen = wire(&e[..4], &e[4..11], &e[11..16], f, &e[16..18]);
        let (full, _) = Accept::parse(&eighteen).unwrap();
        assert_eq!(full.encoded_len(), MAX_LEN, "eighteen entries are the longest form");
        assert!(Accept::parse(&wire(&e[..9], &[], &[], f, &[])).is_none(), "nine seats");
        assert!(Accept::parse(&wire(&e[..8], &[], &[], f, &[])).is_some(), "eight seats");
        assert!(Accept::parse(&wire(&[], &[], &[], f, &[[4; 32]])).is_none(), "no seat and no image");
        assert!(Accept::parse(&wire(&[], &[[2; 32], [2; 32]], &[[5; 32]], f, &[])).is_none(), "an image twice");
        assert!(Accept::parse(&wire(&[], &[[2; 32]], &[[5; 32], [5; 32]], f, &[])).is_none(), "a platform twice");
        assert!(Accept::parse(&wire(&[], &[[2; 32]], &[[5; 32]], f, &[])).is_some(), "an image on a platform alone");
        assert!(Accept::parse(&wire(&[], &[[2; 32]], &[[2; 32]], f, &[])).is_some(), "one value in two lists is two entries");
        assert!(Accept::parse(&wire(&[[1; 32]], &[[2; 32]], &[], f, &[])).is_none(), "an image on no platform");
        assert!(Accept::parse(&wire(&[[1; 32]], &[], &[[5; 32]], f, &[])).is_none(), "a platform for no image");
        assert!(Accept::parse(&wire(&[], &[], &[[5; 32]], f, &[])).is_none(), "platforms alone");
        assert!(Accept::parse(&d[..a.encoded_len() - 1]).is_none(), "truncated");
        assert_eq!(Accept::exact(&d[..a.encoded_len()]), Some(a), "an account's tail of exactly the lists");
        assert_eq!(Accept::exact(&d[..a.encoded_len() + 1]), None, "a byte after the lists");
        assert_eq!(Accept::kept(&d[..a.encoded_len()]), Some(a));
        assert_eq!(Accept::kept(&d[..a.encoded_len() + 1]), None, "kept lists end the account");
        let twice = wire(&[], &[[2; 32], [2; 32]], &[[5; 32]], f, &[]);
        let n = 4 + 3 * 32 + Floors::LEN;
        assert!(Accept::exact(&twice[..n]).is_none(), "an entry twice");
        assert!(Accept::kept(&twice[..n]).is_some(), "kept lists are split, not judged again");
    }

    #[test]
    fn an_appraisal_kept_reads_back_and_none_is_none() {
        let a = Appraisal { image: [6; 32], platform: [7; 32], tcb_date: -3, tcb_eval: 17, status: 1, ppid_hash: [8; 32] };
        assert_eq!(Appraisal::kept(&Appraisal::keep(Some(&a))), Some(a));
        assert_eq!(Appraisal::kept(&Appraisal::keep(None)), None);
        assert_eq!(Appraisal::kept(&[1; Appraisal::KEPT_LEN - 1]), None, "short");
    }

    #[test]
    fn a_seat_is_accepted_by_address_or_by_a_listed_image_on_a_listed_platform_over_the_floors() {
        let f = Floors { max_status: 0, min_tcb_eval: 17, min_tcb_date: 1_000 };
        let (img, other_img, plat, other_plat) = ([2; 32], [3; 32], [0x20; 32], [0x30; 32]);
        let d = wire(&[[1; 32]], &[img], &[plat], f, &[]);
        let (a, _) = Accept::parse(&d).unwrap();
        let good = Appraisal { image: img, platform: plat, tcb_date: 1_000, tcb_eval: 17, status: 0, ppid_hash: [0x99; 32] };
        assert_eq!(a.seat(&[1; 32], None), Ok([1; 32]), "by address: counts as itself");
        assert_eq!(a.seat(&[1; 32], Some(&good)), Ok([1; 32]), "listed and attested: still its address");
        assert_eq!(a.seat(&[9; 32], Some(&good)), Ok([0x99; 32]), "a seat nobody listed, by its image and platform: counts as its machine");
        assert_eq!(a.seat(&[9; 32], None), Err(Refusal::Seat));
        assert_eq!(a.seat(&[9; 32], Some(&Appraisal { image: other_img, ..good })), Err(Refusal::Image), "a listed platform, an unlisted image");
        assert_eq!(
            a.seat(&[9; 32], Some(&Appraisal { platform: other_plat, ..good })),
            Err(Refusal::Platform),
            "a listed image, an unlisted platform"
        );
        assert_eq!(a.seat(&[9; 32], Some(&Appraisal { image: plat, platform: img, ..good })), Err(Refusal::Image), "the lists are not one pool");
        for worse in [Appraisal { status: 1, ..good }, Appraisal { tcb_eval: 16, ..good }, Appraisal { tcb_date: 999, ..good }] {
            assert_eq!(a.seat(&[9; 32], Some(&worse)), Err(Refusal::Floor));
        }
        // Two images and two platforms accept every pairing: lists grow as images + platforms.
        let d = wire(&[], &[img, other_img], &[plat, other_plat], f, &[]);
        let (a2, _) = Accept::parse(&d).unwrap();
        for (i, p) in [(img, plat), (img, other_plat), (other_img, plat), (other_img, other_plat)] {
            assert_eq!(a2.seat(&[9; 32], Some(&Appraisal { image: i, platform: p, ..good })), Ok([0x99; 32]));
        }
        assert_eq!(a.prover(&[7; 32]), Ok(()), "no prover listed: anyone");
        let d = wire(&[[1; 32]], &[], &[], f, &[[5; 32]]);
        let (a, _) = Accept::parse(&d).unwrap();
        assert_eq!(a.answer(&[1; 32], &[5; 32], None), Ok([1; 32]));
        assert_eq!(a.answer(&[1; 32], &[6; 32], None), Err(Refusal::Prover));
        assert_eq!(a.seat(&[9; 32], Some(&good)), Err(Refusal::Image), "no image listed: attested seats are not taken");
    }

    /// Two seat identities of one machine (one TDX VM, one PPID) count as one; two machines as two;
    /// two listed addresses as two whatever they run.
    #[test]
    fn attested_seats_count_by_machine_and_listed_ones_by_address() {
        let f = Floors::default();
        let d = wire(&[[1; 32], [2; 32]], &[[7; 32]], &[[8; 32]], f, &[]);
        let (a, _) = Accept::parse(&d).unwrap();
        let on = |ppid: u8| Appraisal { image: [7; 32], platform: [8; 32], ppid_hash: [ppid; 32], ..Appraisal::default() };
        let distinct = |seats: &[([u8; 32], Option<Appraisal>); 2]| {
            let ids = seats.map(|(s, ap)| a.seat(&s, ap.as_ref()).unwrap());
            if ids[0] == ids[1] {
                1
            } else {
                2
            }
        };
        assert_eq!(distinct(&[([0x31; 32], Some(on(5))), ([0x32; 32], Some(on(5)))]), 1, "two identities of one machine");
        assert_eq!(distinct(&[([0x31; 32], Some(on(5))), ([0x32; 32], Some(on(6)))]), 2, "two machines");
        assert_eq!(distinct(&[([1; 32], Some(on(5))), ([2; 32], Some(on(5)))]), 2, "two listed seats, one machine: the lister vouches");
    }
}
