//! What a request's fees must cover: the one rule by which a seat admits a session
//! (`pqtlsn_sol_seat::chain::check_seat_fee`, at its hello), a prover daemon takes a request
//! (`servable`), and a requester's client and the escrow page choose the fees they offer by
//! default.
//!
//! A party's floor for a request is its session term, `base` (under the response check the greater
//! of `base` and `checked`), plus `per_kb` for each started KiB of a pool request's template
//! ([`request::TEMPLATE_LEN`]; a self request stores none). Operators set their own [`Floors`] in
//! their profiles; [`Floors::SEAT`] and [`Floors::PROVER`] are the stock ones, which a profile that
//! names none gets and which a client offers for a seat or prover it knows no floors of.
//!
//! **Where the stock floors come from** (docs/DESIGN.md §10, "Fees"). Every term is a measured
//! cost priced at the rate the stock session fee already implies:
//! - The baseline session: two parties, the authenticated engine, a plain GET, a three-record
//!   response, no check: 132 MB of traffic with base OT and preprocessing; 191 MB with the check
//!   (`RESPONSE_CHECK_STUDY_2026-12-11.md` §2.1, `pqtlsn-mpc` `tests/respcheck_study.rs`).
//! - A request's bytes: 163 AND gates a byte, measured as 5.7 MB online and 16 MB of
//!   preprocessing per kB under the authenticated engine (a 10.2 kB joint request: 58.1 MB online,
//!   166 MB offline; `LARGE_REQUESTS_UNDER_CHAIN_ORDER_2026-12-09.md` §3), so 22 MB a KiB, a sixth
//!   of the baseline session.
//! - The stock session fees (300 DREGG for a seat, 2,000 DREGG for a prover) price the baseline.
//!   So `checked = base × 191 / 132` and `per_kb = base × 22 / 132 = base / 6`, each rounded to two
//!   significant figures: a seat's 434 is 430 and 50.0 is 50; a prover's 2,894 is 2,900 and 333
//!   is 330.
//!
//! What the floors leave out, and why:
//! - The engine. The per-KiB term prices pool templates only, and a pool request allows only the
//!   authenticated engine unless its requester's client writes otherwise (none does), so the
//!   authenticated rate is the rate.
//! - The response. Under the check each response record costs both parties (about 86.5k AND gates
//!   and 14.8 MB for a small record, up to about 24 MB for a full 16 KiB one), and the prover pays
//!   for its upload, its `Commit` and the opening in SOL. A request states no response cap: every
//!   response is bounded by the program's [`request::MAX_BUFFER`], the same for all requests, so
//!   no term can tell one request's response from another's before the session; the session fees
//!   cover a typical response.

use crate::account::request;

/// One DREGG in base units (6 decimals).
pub const DREGG: u64 = 1_000_000;

/// The bytes the per-KiB term counts in.
pub const KIB: u64 = 1024;

/// A party's least fees (DREGG base units): what a seat's entry or a prover's section of a profile
/// holds as `min_fee`, `min_fee_checked` and `min_fee_per_kb`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floors {
    /// The least fee for a session without the response check.
    pub base: u64,
    /// The least fee for a session under the response check; the greater of it and `base` applies.
    pub checked: u64,
    /// Added for each started KiB of a pool request's template.
    pub per_kb: u64,
}

/// What of a request its fees price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    /// Bytes of a pool request's template ([`request::TEMPLATE_LEN`]); 0 for a self request.
    pub template_len: usize,
    /// Under the response check ([`request::CHECK_TAGS`]).
    pub checked: bool,
}

impl Asked {
    /// What the request account `data` asks; `None` unless it is a request account's.
    #[must_use]
    pub fn of_request(data: &[u8]) -> Option<Self> {
        let check = request::check(data)?;
        let len = u16::from_le_bytes([data[request::TEMPLATE_LEN], data[request::TEMPLATE_LEN + 1]]);
        Some(Self { template_len: usize::from(len), checked: check & request::CHECK_TAGS != 0 })
    }

    /// The started KiB of its template.
    #[must_use]
    pub const fn kib(&self) -> u64 {
        (self.template_len as u64).div_ceil(KIB)
    }
}

/// A floor and how it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floor {
    /// The session term: `base`, or under the check the greater of `base` and `checked`.
    pub session: u64,
    /// Whether `checked` set the session term (the request is checked and `checked > base`).
    pub by_checked: bool,
    /// The template's started KiB, and what each adds.
    pub kib: u64,
    pub per_kb: u64,
    /// `session + kib × per_kb`, saturating.
    pub total: u64,
}

impl Floors {
    /// A seat's stock floors: 300 DREGG a session, 430 under the check, 50 a started KiB.
    pub const SEAT: Self = Self { base: 300 * DREGG, checked: 430 * DREGG, per_kb: 50 * DREGG };
    /// A prover's stock floors: 2,000 DREGG a session, 2,900 under the check, 330 a started KiB.
    pub const PROVER: Self = Self { base: 2_000 * DREGG, checked: 2_900 * DREGG, per_kb: 330 * DREGG };
    /// No floor: any fee, 0 included.
    pub const NONE: Self = Self { base: 0, checked: 0, per_kb: 0 };

    /// The least fee for a request asking `a`.
    #[must_use]
    pub const fn floor(&self, a: Asked) -> Floor {
        let by_checked = a.checked && self.checked > self.base;
        let session = if by_checked { self.checked } else { self.base };
        let kib = a.kib();
        Floor { session, by_checked, kib, per_kb: self.per_kb, total: session.saturating_add(self.per_kb.saturating_mul(kib)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stock floors are the measured costs priced at the stock session fee (the module's
    /// derivation): the baseline authenticated session 132 MB, 191 MB with the check (study §2.1),
    /// 22 MB a KiB of request (LR §3: 5.7 MB online and 16 MB offline per kB), each ratio applied to
    /// the base and rounded to two significant figures.
    #[test]
    fn the_stock_floors_are_the_measured_costs_at_the_stock_session_fee() {
        let (baseline_mb, checked_mb, per_kib_mb) = (132u64, 191u64, 22u64);
        let two_figures = |v: u64| {
            let mut scale = 1;
            while v / scale >= 100 {
                scale *= 10;
            }
            (v + scale / 2) / scale * scale
        };
        for f in [Floors::SEAT, Floors::PROVER] {
            let b = f.base / DREGG;
            assert_eq!(f.checked, two_figures(b * checked_mb / baseline_mb) * DREGG, "{f:?}: checked");
            assert_eq!(f.per_kb, two_figures(b * per_kib_mb / baseline_mb) * DREGG, "{f:?}: per KiB");
        }
        assert_eq!((Floors::SEAT.base, Floors::PROVER.base), (300 * DREGG, 2_000 * DREGG), "the stock session fees");
    }

    /// The session term is the base, under the check the greater of base and checked, and each
    /// started KiB adds `per_kb`.
    #[test]
    fn a_floor_is_its_session_term_and_its_started_kib() {
        let f = Floors { base: 10, checked: 25, per_kb: 3 };
        let at = |template_len, checked| f.floor(Asked { template_len, checked }).total;
        assert_eq!([at(0, false), at(1, false), at(1024, false), at(1025, false)], [10, 13, 13, 16]);
        assert_eq!([at(0, true), at(12_296, true)], [25, 25 + 13 * 3]);
        let low = Floors { checked: 5, ..f };
        assert!(!low.floor(Asked { template_len: 0, checked: true }).by_checked, "a checked floor below the base: the base");
        assert_eq!(low.floor(Asked { template_len: 0, checked: true }).total, 10);
        assert_eq!(Floors { base: u64::MAX, ..f }.floor(Asked { template_len: 2048, checked: false }).total, u64::MAX);
    }

    /// A 12 kB pool template's stock floors are well above a 1 kB template's: an offer made for
    /// the one is refused for the other, by both parties.
    #[test]
    fn a_twelve_kilobyte_template_costs_its_kilobytes() {
        let (one, twelve) = (Asked { template_len: 120, checked: true }, Asked { template_len: 12_296, checked: true });
        for f in [Floors::SEAT, Floors::PROVER] {
            assert_eq!(f.floor(twelve).total - f.floor(one).total, 12 * f.per_kb);
        }
        assert_eq!((Floors::SEAT.floor(one).total, Floors::PROVER.floor(one).total), (480 * DREGG, 3_230 * DREGG));
    }

    #[test]
    fn a_request_account_is_read_for_its_template_and_check() {
        let mut d = [0u8; request::HEAD_LEN];
        d[..8].copy_from_slice(&request::MAGIC);
        d[request::TEMPLATE_LEN..request::TEMPLATE_LEN + 2].copy_from_slice(&12_296u16.to_le_bytes());
        d[request::CHECK] = request::CHECK_TAGS | request::CHECK_CLOSE;
        assert_eq!(Asked::of_request(&d), Some(Asked { template_len: 12_296, checked: true }));
        d[request::CHECK] = 0;
        assert_eq!(Asked::of_request(&d).map(|a| a.checked), Some(false));
        assert_eq!(Asked::of_request(&d[..100]), None);
    }
}
