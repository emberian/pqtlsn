//! Browser WASM tab seat policy helpers shared between `seat/wasm` (`wasm32-unknown-unknown`) and
//! native unit tests:
//!
//! - [`browser_floors`]: derives suite-indexed batch and response floor terms from [`Floors::SEAT`]
//!   whenever a tab seat is priced (`min_seat_fee > 0` or `min_seat_fee_checked > 0`), while
//!   keeping all floors `0` when the user explicitly configures a free `0`-DREGG tab seat.
//! - [`browser_limits`] & [`browser_admission`]: bounds `NotaryLimits` and peak session memory to
//!   fit a 32-bit `wasm32` Web Worker safely so an oversized session is refused cleanly at hello.

use pqtlsn_mpc::daemon::Admission;
use pqtlsn_mpc::release::DeferredSeat;
use pqtlsn_mpc::remote::NotaryLimits;
use pqtlsn_mpc::session::response_ceiling;
use pqtlsn_sol_wire::account::request;
use pqtlsn_sol_wire::fees::{Floors, SuiteFloors};
use pqtlsn_wire::table::Transport;
use std::sync::Arc;

/// Peak session memory budget for a single browser Web Worker (`2,048 MiB` = 2 GiB), leaving
/// headroom inside the 32-bit `wasm32-unknown-unknown` 4 GiB address space (`--max-memory=4294967296`)
/// for linear memory growth, allocator fragmentation, and JS host buffers.
pub const BROWSER_MEMORY_BUDGET: usize = 2_048 << 20;

/// Maximum requests per session a browser tab seat admits (down from desktop `MAX_REQUESTS = 32`).
pub const BROWSER_MAX_REQUESTS: u8 = 4;

/// Maximum single request record length a browser tab seat preprocesses (`4 KiB`, down from desktop
/// `MAX_REQUEST_RECORD = 16,383` B whose preprocessing takes ~1.3 GiB on its own).
pub const BROWSER_MAX_REQUEST_LEN: usize = 4 * 1024;

/// Maximum response record limit a chain-ordered browser tab seat admits (down from desktop
/// `LARGEST_RECORDS = 256` / `u32::MAX`).
pub const BROWSER_MAX_RESPONSE_RECORDS: u32 = 64;

/// Maximum declared response bytes a chain-ordered browser tab seat admits (`32 KiB`, matching
/// `request::default_limits(4).1`, down from desktop `MAX_BUFFER = 66,580` B).
pub const BROWSER_MAX_RESPONSE_BYTES: u32 = request::default_limits(BROWSER_MAX_REQUESTS).1;

/// Maximum framed response length a chain-ordered browser tab seat carries: the relay ceiling of
/// [`BROWSER_MAX_RESPONSE_RECORDS`] and [`BROWSER_MAX_RESPONSE_BYTES`].
#[must_use]
pub fn browser_max_response_len() -> usize {
    response_ceiling(BROWSER_MAX_RESPONSE_RECORDS, BROWSER_MAX_RESPONSE_BYTES)
}

/// Fee floor arguments passed to the browser WASM seat (`seat/wasm`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BrowserFeeArgs {
    pub min_seat_fee: u64,
    pub min_seat_fee_checked: u64,
    pub min_seat_fee_per_kb: u64,
    pub min_seat_fee_checked_aes128: Option<u64>,
    pub min_seat_fee_per_request: Option<u64>,
    pub min_seat_fee_per_response_record: Option<u64>,
    pub min_seat_fee_per_response_record_aes128: Option<u64>,
    pub min_seat_fee_per_response_kb: Option<u64>,
    pub min_seat_fee_per_response_kb_aes128: Option<u64>,
}

/// Scale `term` by `num / den` preserving exact stock identity (`num == den => term`), rounding up
/// above stock (`num > den => result > term`), and staying strictly below stock but non-zero below
/// stock (`0 < num < den => 1 <= result < term` when `term > 1`).
const fn scale_term(term: u64, num: u64, den: u64) -> u64 {
    if term == 0 || num == 0 {
        return 0;
    }
    if num == den {
        return term;
    }
    let prod = (term as u128) * (num as u128);
    let den = den as u128;
    let scaled = if num > den as u64 {
        prod.div_ceil(den)
    } else {
        let q = prod / den;
        if q == 0 {
            1
        } else {
            q
        }
    };
    if scaled > u64::MAX as u128 {
        u64::MAX
    } else {
        scaled as u64
    }
}

const fn opt_or(opt: Option<u64>, fallback: u64) -> u64 {
    match opt {
        Some(v) => v,
        None => fallback,
    }
}

/// Build the browser tab seat's [`Floors`] from `a`:
/// - When both `min_seat_fee` and `min_seat_fee_checked` are `0` (a free tab seat, e.g. an escrow
///   party's own seat or local tests), every unoverridden derived term stays `0`.
/// - When either is non-zero (a priced tab seat), unoverridden `per_request`,
///   `per_response_record`, and `per_response_kb` terms across both cipher suites are scaled
///   proportionally from [`Floors::SEAT`] (and `by_suite[1].checked` scales proportionally when
///   `min_seat_fee_checked > 0` and `min_seat_fee_checked_aes128` is omitted), preventing large
///   batch or multi-`Open` responses from being underpriced at a flat 1-request fee and keeping
///   ChaCha20-Poly1305 and AES-128-GCM floors consistent (`floors_one_suite` clean).
#[must_use]
pub const fn browser_floors(a: &BrowserFeeArgs) -> Floors {
    let stock = Floors::SEAT;
    let (num, den) = if a.min_seat_fee > 0 {
        (a.min_seat_fee, stock.base)
    } else if a.min_seat_fee_checked > 0 {
        (a.min_seat_fee_checked, stock.by_suite[0].checked)
    } else {
        (0, 1)
    };
    let per_request = opt_or(a.min_seat_fee_per_request, scale_term(stock.per_request, num, den));
    let chacha = SuiteFloors {
        checked: a.min_seat_fee_checked,
        per_response_record: opt_or(a.min_seat_fee_per_response_record, scale_term(stock.by_suite[0].per_response_record, num, den)),
        per_response_kb: opt_or(a.min_seat_fee_per_response_kb, scale_term(stock.by_suite[0].per_response_kb, num, den)),
    };
    let aes_checked = opt_or(
        a.min_seat_fee_checked_aes128,
        if a.min_seat_fee_checked > 0 { scale_term(stock.by_suite[1].checked, a.min_seat_fee_checked, stock.by_suite[0].checked) } else { 0 },
    );
    let aes = SuiteFloors {
        checked: aes_checked,
        per_response_record: opt_or(a.min_seat_fee_per_response_record_aes128, scale_term(stock.by_suite[1].per_response_record, num, den)),
        per_response_kb: opt_or(a.min_seat_fee_per_response_kb_aes128, scale_term(stock.by_suite[1].per_response_kb, num, den)),
    };
    Floors { base: a.min_seat_fee, per_kb: a.min_seat_fee_per_kb, per_request, by_suite: [chacha, aes] }
}

/// Safe `wasm32` Web Worker [`NotaryLimits`] for the browser tab seat:
/// - Caps `max_requests` ([`BROWSER_MAX_REQUESTS`]) and `max_request_len` ([`BROWSER_MAX_REQUEST_LEN`])
///   for all sessions.
/// - For chain-ordered (`deferred.is_some()`) browser seats, also bounds `max_response_records`
///   ([`BROWSER_MAX_RESPONSE_RECORDS`]) and `max_response_len` ([`browser_max_response_len`]).
///   Relayed sessions (`deferred.is_none()`) keep the default unchecked response ceiling while
///   [`browser_admission`] refuses any checked session whose peak memory exceeds [`BROWSER_MEMORY_BUDGET`].
#[must_use]
pub fn browser_limits(deferred: Option<Arc<dyn DeferredSeat>>, transport: Transport) -> NotaryLimits {
    let mut limits =
        NotaryLimits { max_request_len: BROWSER_MAX_REQUEST_LEN, max_requests: BROWSER_MAX_REQUESTS, transport, ..NotaryLimits::default() };
    if deferred.is_some() {
        limits.max_response_records = BROWSER_MAX_RESPONSE_RECORDS;
        limits.max_response_len = browser_max_response_len();
    }
    limits.deferred = deferred;
    limits
}

/// Single-session [`Admission`] capped at [`BROWSER_MEMORY_BUDGET`] so `serve_notary_link_admitted`
/// rejects oversized sessions at hello before allocating OT/preprocessing in `wasm32` linear memory.
#[must_use]
pub fn browser_admission() -> Arc<Admission> {
    Admission::new(1, BROWSER_MEMORY_BUDGET)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
    use pqtlsn_mpc::daemon::{beyond_budget, session_memory};
    use pqtlsn_mpc::session::{Config, Engine, Mode, ResponseCheck};
    use pqtlsn_sol_wire::fees::{Asked, DREGG};

    /// Mirror of `sol/client/src/profile.rs::one_suite_floors` to verify suite consistency without
    /// pulling in `pqtlsn-sol-client`.
    fn has_one_suite_mismatch(f: &Floors, stock: &Floors) -> bool {
        let [(fc, sc), (fa, sa)] = [(f.by_suite[0], stock.by_suite[0]), (f.by_suite[1], stock.by_suite[1])];
        (fc.checked != sc.checked && fa.checked == sa.checked)
            || (fc.per_response_record != sc.per_response_record && fa.per_response_record == sa.per_response_record)
            || (fc.per_response_kb != sc.per_response_kb && fa.per_response_kb == sa.per_response_kb)
    }

    #[test]
    fn free_tab_seat_keeps_all_floors_zero() {
        assert_eq!(browser_floors(&BrowserFeeArgs::default()), Floors::NONE);
        let with_kb = BrowserFeeArgs { min_seat_fee_per_kb: 1_000_000, ..BrowserFeeArgs::default() };
        assert_eq!(browser_floors(&with_kb), Floors { per_kb: 1_000_000, ..Floors::NONE });
    }

    #[test]
    fn stock_priced_tab_seat_matches_floors_seat_exactly() {
        let f = browser_floors(&BrowserFeeArgs {
            min_seat_fee: Floors::SEAT.base,
            min_seat_fee_checked: Floors::SEAT.by_suite[0].checked,
            min_seat_fee_per_kb: Floors::SEAT.per_kb,
            ..BrowserFeeArgs::default()
        });
        assert_eq!(f, Floors::SEAT);
        assert!(!has_one_suite_mismatch(&f, &Floors::SEAT));
    }

    #[test]
    fn priced_tab_seat_prices_large_batches_and_stays_suite_consistent() {
        let base_only = browser_floors(&BrowserFeeArgs { min_seat_fee: 67 * DREGG, ..BrowserFeeArgs::default() });
        assert_eq!(base_only.per_request, Floors::SEAT.per_request);
        assert_eq!(base_only.by_suite[0].per_response_record, Floors::SEAT.by_suite[0].per_response_record);
        assert_eq!(base_only.by_suite[1].per_response_record, Floors::SEAT.by_suite[1].per_response_record);
        assert_eq!(base_only.by_suite[0].per_response_kb, Floors::SEAT.by_suite[0].per_response_kb);
        assert_eq!(base_only.by_suite[1].per_response_kb, Floors::SEAT.by_suite[1].per_response_kb);
        assert!(!has_one_suite_mismatch(&base_only, &Floors::SEAT));

        // A large 32-request / 256-record / 64 KiB checked request is priced far above the flat
        // single-request session fee under both cipher suites.
        for suite in pqtlsn_sol_wire::fees::SUITES {
            let plain = base_only.floor(Asked { suite, ..Asked::plain(true) }).total;
            let huge = base_only
                .floor(Asked { requests: 32, max_records: request::LARGEST_RECORDS, max_bytes: request::MAX_BUFFER, suite, ..Asked::plain(true) })
                .total;
            assert!(huge > plain * 5, "suite {suite}: huge={huge} plain={plain}");
        }

        // Half-priced, double-priced, and 1-base-unit-off edges never leave AES-128-GCM stuck at stock.
        for (fee, checked) in [
            (33_500_000, 54_000_000),
            (134_000_000, 216_000_000),
            (67 * DREGG - 1, 108 * DREGG - 1),
            (67 * DREGG + 1, 108 * DREGG + 1),
            (1, 0),
            (0, 50 * DREGG),
        ] {
            let f = browser_floors(&BrowserFeeArgs { min_seat_fee: fee, min_seat_fee_checked: checked, ..BrowserFeeArgs::default() });
            assert!(!has_one_suite_mismatch(&f, &Floors::SEAT), "mismatch for fee={fee} checked={checked}: {f:?}");
            assert!(f.per_request > 0);
            assert!(f.by_suite[0].per_response_record > 0 && f.by_suite[1].per_response_record > 0);
            assert!(f.by_suite[0].per_response_kb > 0 && f.by_suite[1].per_response_kb > 0);
        }
    }

    #[test]
    fn browser_limits_and_admission_allow_normal_sessions_and_refuse_huge_ones() {
        let adm = browser_admission();
        let make = |engine, suite, check, requests, req_len, recs, bytes| {
            let mut cfg = Config::new(NamedGroup::X25519MlKem768, suite, Mode::TwoParty);
            cfg.engine = engine;
            cfg.response_check = check;
            cfg.requests = requests;
            cfg.max_request_len = req_len;
            cfg.max_response_records = recs;
            cfg.max_response_bytes = bytes;
            cfg.max_response_len = if recs == u32::MAX { pqtlsn_mpc::session::MAX_RESPONSE_LEN } else { response_ceiling(recs, bytes) };
            cfg
        };

        // Normal single-request chain sessions (both engines, both suites, checked) fit cleanly.
        let (def_recs, def_bytes) = request::default_limits(1);
        for engine in [Engine::Asymmetric, Engine::Authenticated] {
            for suite in [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes128GcmSha256] {
                let cfg = make(engine, suite, ResponseCheck::TagsAndClose, 1, 512, u32::from(def_recs), def_bytes);
                assert!(cfg.requests <= BROWSER_MAX_REQUESTS);
                assert!(cfg.max_request_len <= BROWSER_MAX_REQUEST_LEN);
                assert!(cfg.max_response_records <= BROWSER_MAX_RESPONSE_RECORDS);
                assert!(cfg.max_response_len <= browser_max_response_len());
                assert!(adm.never_admits(&cfg).is_none(), "{engine:?} {suite:?}: {} MiB", session_memory(&cfg) >> 20);
            }
        }

        // Standard relayed (non-chain) unchecked sessions fit cleanly under the memory cap.
        for engine in [Engine::Asymmetric, Engine::Authenticated] {
            let relayed = make(engine, CipherSuite::ChaCha20Poly1305Sha256, ResponseCheck::Off, 1, 512, u32::MAX, u32::MAX);
            assert!(adm.never_admits(&relayed).is_none(), "relayed {engine:?}: {} MiB", session_memory(&relayed) >> 20);
        }

        // Rogue huge sessions are refused either by NotaryLimits or by BROWSER_MEMORY_BUDGET.
        let limits_relayed = browser_limits(None, Transport::WebTransport);
        assert_eq!(limits_relayed.max_requests, BROWSER_MAX_REQUESTS);
        assert_eq!(limits_relayed.max_request_len, BROWSER_MAX_REQUEST_LEN);
        assert_eq!(limits_relayed.max_response_len, pqtlsn_mpc::session::MAX_RESPONSE_LEN);

        // Rogue checked 16 MiB AES-128-GCM relayed session is refused at hello by memory budget.
        let rogue_gcm = make(Engine::Asymmetric, CipherSuite::Aes128GcmSha256, ResponseCheck::TagsAndClose, 1, 512, u32::MAX, u32::MAX);
        assert!(beyond_budget(&rogue_gcm, BROWSER_MEMORY_BUDGET).is_some());

        // Rogue 32-request or 256-record/64 KiB chain session exceeds BROWSER_MAX_* and budget.
        let rogue_batch = make(
            Engine::Authenticated,
            CipherSuite::ChaCha20Poly1305Sha256,
            ResponseCheck::TagsAndClose,
            32,
            512,
            u32::from(request::LARGEST_RECORDS),
            request::MAX_BUFFER,
        );
        assert!(rogue_batch.requests > BROWSER_MAX_REQUESTS);
        assert!(rogue_batch.max_response_records > BROWSER_MAX_RESPONSE_RECORDS);
        assert!(rogue_batch.max_response_len > browser_max_response_len());
        assert!(beyond_budget(&rogue_batch, BROWSER_MEMORY_BUDGET).is_some());
    }
}
