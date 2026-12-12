//! What a request's fees must cover: the one rule by which a seat admits a session
//! (`pqtlsn_sol_seat::chain::check_seat_fee`, at its hello), a prover daemon takes a request
//! (`servable`), and a requester's client and the escrow page choose the fees they offer by
//! default.
//!
//! A party's floor for a request is the sum of:
//! - its session term, `base` (under the response check the greater of `base` and `checked`),
//!   which covers one request record and the expected response ([`ALLOWANCE_RECORDS`] records,
//!   [`ALLOWANCE_KIB`] KiB: the limits a request declares by default, [`request::default_limits`]);
//! - `per_kb` for each started KiB of a pool request's template list ([`request::TEMPLATE_LEN`]; a
//!   self request stores none);
//! - `per_request` for each request after the first ([`request::N_REQUESTS`]): its own request
//!   record, encrypted and tag-checked in the computation;
//! - under the check, `per_response_record` for each record the response limit allows beyond the
//!   allowance ([`request::MAX_RESPONSE_RECORDS`]): the check costs both parties per record;
//! - `per_response_kb` for each started KiB the byte limit allows beyond the allowance
//!   ([`request::MAX_RESPONSE_BYTES`]).
//!
//! The response terms price what the request's declared limits allow, which bound what a session
//! for it can cost: a single request of the default limits pays its session term alone, and one
//! that asks for more pays for what it asks (one that declares none is stored with the largest
//! limits, and pays for them). Operators set their own [`Floors`] in their profiles; [`Floors::SEAT`] and
//! [`Floors::PROVER`] are the stock ones, which a profile that names none gets and which a client
//! offers for a seat or prover it knows no floors of.
//!
//! **Where the stock floors come from** (docs/DESIGN.md §10, "Fees"). The session and template
//! floors are the owner's choice (seat 67 DREGG, prover 69, 4.2 a KiB of template, 2026-12-12), set
//! above what [`cost`] models; the checked floors add the model's check surcharge, and the batch and
//! response terms are the model's. [`cost`] is a model of what each party's work costs it in USD,
//! plus a margin, in DREGG at an assumed market cap. Every term is a measured resource priced by
//! that model:
//! - The baseline session: two parties, the authenticated engine, a plain GET, a three-record
//!   response, no check: 132 MB of traffic with base OT and preprocessing; 191 MB with the check
//!   (`RESPONSE_CHECK_STUDY_2026-12-11.md` §2.1, `pqtlsn-mpc` `tests/respcheck_study.rs`). Each
//!   party's session term also carries its Solana transactions for the request ([`cost::Flow`]).
//! - A request's bytes: 163 AND gates a byte, measured as 5.7 MB online and 16 MB of
//!   preprocessing per kB under the authenticated engine (a 10.2 kB joint request: 58.1 MB online,
//!   166 MB offline; `LARGE_REQUESTS_UNDER_CHAIN_ORDER_2026-12-09.md` §3), so 22 MB a KiB.
//! - A further request record, a further response record under the check and a further KiB of
//!   response under the check: [`PER_REQUEST_KB`], [`PER_RESPONSE_RECORD_KB`] and
//!   [`PER_RESPONSE_KIB_KB`], measured in two-party sessions of 1, 4, 10 and 22 requests
//!   (`BATCH_BUILD_2026-12-12.md` §3: 21.3 MB, 12.6 MB and 0.62 MB, the authenticated engine,
//!   `tags+close`); a
//!   prover's further KiB of response also carries the SOL of uploading and opening it
//!   ([`cost::PROVER_LAMPORTS_PER_RESPONSE_KIB`]).
//!
//! What the floors leave out, and why:
//! - The engine. The per-KiB term prices pool templates only, and a pool request allows only the
//!   authenticated engine unless its requester's client writes otherwise (none does), so the
//!   authenticated rate is the rate.
//! - A machine's idle hours. A floor prices the share of a machine a session occupies while it
//!   runs; an operator whose machine waits for work most of the day prices that in its own floors.

use crate::account::request;

/// One DREGG in base units (6 decimals).
pub const DREGG: u64 = 1_000_000;

/// The bytes the per-KiB terms count in.
pub const KIB: u64 = 1024;
/// Response records the session term covers: a single request's default record limit.
pub const ALLOWANCE_RECORDS: u64 = request::default_limits(1).0 as u64;
/// Started KiB of response records the session term covers: a single request's default byte limit.
pub const ALLOWANCE_KIB: u64 = (request::default_limits(1).1 as u64).div_ceil(KIB);

/// What one more request record costs a session, kB of traffic (its encryption and its tag check).
pub const PER_REQUEST_KB: u64 = 21_300;
/// What one more response record costs a checked session, kB of traffic.
pub const PER_RESPONSE_RECORD_KB: u64 = 12_600;
/// What one more KiB of response costs a checked session, kB of traffic.
pub const PER_RESPONSE_KIB_KB: u64 = 620;

/// A party's least fees (DREGG base units): what a seat's entry or a prover's section of a profile
/// holds as `min_fee`, `min_fee_checked` and `min_fee_per_kb`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floors {
    /// The least fee for a session without the response check.
    pub base: u64,
    /// The least fee for a session under the response check; the greater of it and `base` applies.
    pub checked: u64,
    /// Added for each started KiB of a pool request's template list.
    pub per_kb: u64,
    /// Added for each request after the first.
    pub per_request: u64,
    /// Under the response check, added for each record the record limit allows beyond
    /// [`ALLOWANCE_RECORDS`].
    pub per_response_record: u64,
    /// Added for each started KiB the byte limit allows beyond [`ALLOWANCE_KIB`].
    pub per_response_kb: u64,
}

/// What of a request its fees price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    /// Bytes of a pool request's template ([`request::TEMPLATE_LEN`]); 0 for a self request.
    pub template_len: usize,
    /// Under the response check ([`request::CHECK_TAGS`]).
    pub checked: bool,
    /// Requests the session sends ([`request::N_REQUESTS`]).
    pub requests: u8,
    /// The response limits ([`request::MAX_RESPONSE_RECORDS`], [`request::MAX_RESPONSE_BYTES`]).
    pub max_records: u16,
    pub max_bytes: u32,
}

impl Asked {
    /// What the request account `data` asks; `None` unless it is a request account's.
    #[must_use]
    pub fn of_request(data: &[u8]) -> Option<Self> {
        let check = request::check(data)?;
        let len = u16::from_le_bytes([data[request::TEMPLATE_LEN], data[request::TEMPLATE_LEN + 1]]);
        let at = request::MAX_RESPONSE_BYTES;
        Some(Self {
            template_len: usize::from(len),
            checked: check & request::CHECK_TAGS != 0,
            requests: data[request::N_REQUESTS],
            max_records: u16::from_le_bytes([data[request::MAX_RESPONSE_RECORDS], data[request::MAX_RESPONSE_RECORDS + 1]]),
            max_bytes: u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]),
        })
    }

    /// What `CreateRequest` terms ask, read as the program will store them; `None` for limits the
    /// program refuses ([`crate::ix::CreateRequest::limits`]). `template_len` is the length of the
    /// pool request's template list (0 for a self request).
    #[must_use]
    pub const fn of_terms(c: &crate::ix::CreateRequest<'_>, template_len: usize) -> Option<Self> {
        match c.limits() {
            Some((max_records, max_bytes)) => {
                Some(Self { template_len, checked: c.check & request::CHECK_TAGS != 0, requests: c.n_requests, max_records, max_bytes })
            }
            None => None,
        }
    }

    /// A single request with a self request's template and the expected response's limits: what
    /// every floor's session term alone covers.
    #[must_use]
    pub const fn plain(checked: bool) -> Self {
        Self { template_len: 0, checked, requests: 1, max_records: ALLOWANCE_RECORDS as u16, max_bytes: (ALLOWANCE_KIB * KIB) as u32 }
    }

    /// The started KiB of its template.
    #[must_use]
    pub const fn kib(&self) -> u64 {
        (self.template_len as u64).div_ceil(KIB)
    }

    /// Requests after the first.
    #[must_use]
    pub const fn extra_requests(&self) -> u64 {
        (self.requests as u64).saturating_sub(1)
    }

    /// Records the record limit allows beyond the allowance, counted under the check only.
    #[must_use]
    pub const fn extra_records(&self) -> u64 {
        if self.checked {
            (self.max_records as u64).saturating_sub(ALLOWANCE_RECORDS)
        } else {
            0
        }
    }

    /// Started KiB the byte limit allows beyond the allowance.
    #[must_use]
    pub const fn extra_kib(&self) -> u64 {
        (self.max_bytes as u64).div_ceil(KIB).saturating_sub(ALLOWANCE_KIB)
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
    /// Requests after the first, and what each adds.
    pub extra_requests: u64,
    pub per_request: u64,
    /// Response records beyond the allowance (under the check), and what each adds.
    pub extra_records: u64,
    pub per_response_record: u64,
    /// Started KiB of response beyond the allowance, and what each adds.
    pub extra_kib: u64,
    pub per_response_kb: u64,
    /// The session term and every count times its rate, saturating.
    pub total: u64,
}

impl Floors {
    /// A seat's stock floors, the owner's choice above the modeled cost ([`cost::stock`] of
    /// [`cost::SEAT`], which models 28 DREGG a session and 4.1 a KiB): 67 DREGG a session, 78 under
    /// the check (the model's 11 DREGG check surcharge on top), 4.2 a started KiB of template, and
    /// the model's 3.9 a further request, 2.3 a further response record, 0.12 a further KiB of
    /// response.
    pub const SEAT: Self = cost::stock(&cost::SEAT, 67 * DREGG, 4_200_000);
    /// A prover's stock floors, the owner's choice above the modeled cost ([`cost::stock`] of
    /// [`cost::PROVER`], which models 32 DREGG a session and 4.1 a KiB): 69 DREGG a session, 80
    /// under the check, 4.2 a started KiB of template, and the model's 3.9 a further request, 2.3
    /// a further response record, 1.5 a further KiB of response.
    pub const PROVER: Self = cost::stock(&cost::PROVER, 69 * DREGG, 4_200_000);
    /// No floor: any fee, 0 included.
    pub const NONE: Self = Self { base: 0, checked: 0, per_kb: 0, per_request: 0, per_response_record: 0, per_response_kb: 0 };

    /// The least fee for a request asking `a`.
    #[must_use]
    pub const fn floor(&self, a: Asked) -> Floor {
        let by_checked = a.checked && self.checked > self.base;
        let session = if by_checked { self.checked } else { self.base };
        let (kib, extra_requests, extra_records, extra_kib) = (a.kib(), a.extra_requests(), a.extra_records(), a.extra_kib());
        let total = session
            .saturating_add(self.per_kb.saturating_mul(kib))
            .saturating_add(self.per_request.saturating_mul(extra_requests))
            .saturating_add(self.per_response_record.saturating_mul(extra_records))
            .saturating_add(self.per_response_kb.saturating_mul(extra_kib));
        Floor {
            session,
            by_checked,
            kib,
            per_kb: self.per_kb,
            extra_requests,
            per_request: self.per_request,
            extra_records,
            per_response_record: self.per_response_record,
            extra_kib,
            per_response_kb: self.per_response_kb,
            total,
        }
    }
}

/// What a party's work costs it, and the floors that follow (docs/DESIGN.md §10, "Fees"). Every
/// input is a named constant: when a price moves, change it, and the stock floors (and the test
/// that pins them) follow. Inputs marked **assumption** are prices nobody here measured or read;
/// the rest are read (the supply, from mainnet) or measured (traffic, compute units, rent).
///
/// A term's cost to a party, in USD: the traffic it sends (its share of the session's traffic, at
/// an egress price), the share of its machine the session occupies for as long as it runs (time in
/// proportion to traffic, from the baseline session's), and for a session term its Solana
/// transactions, priority fees, rent it leaves for good and the yield forgone on rent it holds
/// ([`Flow`]). Times one plus the margin, in DREGG at [`MCAP_USD`] over [`DREGG_SUPPLY`], rounded
/// up to two significant figures ([`floors`]).
pub mod cost {
    use super::{Floors, DREGG, PER_REQUEST_KB, PER_RESPONSE_KIB_KB, PER_RESPONSE_RECORD_KB};

    /// DREGG's supply in whole tokens: `getTokenSupply` of the mint
    /// (`XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump`) on mainnet at slot 480,457,016
    /// (2026-12-11): 999,829,731.65073, 6 decimals.
    pub const DREGG_SUPPLY: u64 = 999_829_731;
    /// The market cap the floors are priced at, USD. **Assumption** (the owner's, 2026-12-11).
    pub const MCAP_USD: u64 = 500_000;
    /// SOL's price, USD. **Assumption.**
    pub const SOL_USD: u64 = 150;
    /// Internet egress, thousandths of a USD a GB (10^9 bytes): $0.12, GCP's premium tier for the
    /// first TiB a month from North America. **Assumption** (list price, not re-read; ingress is
    /// not billed).
    pub const EGRESS_MILLI_USD_PER_GB: u64 = 120;
    /// The part of a session's traffic each party sends, percent. **Assumption**: the two send
    /// about the same (the response check is symmetric, study §2.1; nothing measured splits the
    /// rest by direction).
    pub const EGRESS_SHARE_PCT: u64 = 50;
    /// The baseline session's traffic, kB: two parties, the authenticated engine, no check (study
    /// §2.1).
    pub const SESSION_KB: u64 = 132_000;
    /// The same session under the response check, kB (study §2.1).
    pub const CHECKED_KB: u64 = 191_000;
    /// A started KiB of request template, kB (22 MB a KiB: 5.7 MB online and 16 MB offline a kB).
    pub const TEMPLATE_KIB_KB: u64 = 22_000;
    /// The baseline session's time over a network, seconds: the devnet readings took 6.5 to 9.4 s
    /// (5.3 to 5.5 s with both parties in one process, study §2.1). A term's time is in proportion
    /// to its traffic.
    pub const SESSION_S: u64 = 10;
    /// Solana's fee a signature, lamports.
    pub const BASE_FEE_LAMPORTS: u64 = 5_000;
    /// The priority fee every transaction is priced at, micro-lamports a compute unit asked: the
    /// least a seat's release carries (docs/DESIGN.md §3).
    pub const PRIORITY_MICROLAMPORTS_PER_CU: u64 = 10_000;
    /// The yield forgone on SOL held as rent, percent a year (staking). **Assumption.**
    pub const FLOAT_APR_PCT: u64 = 7;
    /// How long a flow holds its rent before it comes back, seconds (an hour: the parties' own
    /// software settles and closes at once; a request waits on its deadline at worst).
    pub const FLOAT_HOLD_S: u64 = 3_600;
    /// The margin on cost, percent. **Assumption** (a choice).
    pub const MARGIN_PCT: u64 = 50;
    /// A prover's SOL a KiB of response beyond the allowance: its upload (5,000 lamports a v1
    /// transaction of about 3.9 kB of writes) and its opening at the costlier of the suites the
    /// program opens, since the fee is fixed before the session picks one: AES-128-GCM, 116 compute
    /// units a byte with one query at the priority fee (`ix::opener_cu`), and 5,000 lamports an
    /// `Open` of 6,976 bytes (`ix::open_budget(SUITE_AES_128_GCM, 5)`).
    pub const PROVER_LAMPORTS_PER_RESPONSE_KIB: u64 =
        1024 * BASE_FEE_LAMPORTS / 3_900 + 1024 * 116 * PRIORITY_MICROLAMPORTS_PER_CU / 1_000_000 + 1024 * BASE_FEE_LAMPORTS / 6_976;

    /// The machine a party runs sessions on.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Machine {
        /// Its price, millionths of a USD an hour.
        pub micro_usd_per_hour: u64,
        /// Authenticated sessions it carries at once.
        pub sessions: u64,
    }

    /// What a party sends to the chain for one request, and the rent it leaves or holds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Flow {
        /// Transactions it signs (one signature each).
        pub transactions: u64,
        /// Compute units its transactions ask, in all.
        pub cu: u64,
        /// Rent it leaves on the chain for good, lamports.
        pub rent_left: u64,
        /// Rent it holds for the flow and gets back, lamports.
        pub rent_held: u64,
        /// SOL a further KiB of response costs it (uploading and opening), lamports.
        pub per_response_kib: u64,
    }

    /// A party: its machine and its flow.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Party {
        pub machine: Machine,
        pub flow: Flow,
    }

    /// A seat: GCP `c4-standard-2` TDX on demand, us-central1, $0.0969 an hour, the cheapest TDX
    /// shape (docs/RUNNING_AN_ATTESTED_SEAT.md), carrying 3 authenticated sessions (its 5,632 MiB
    /// pool at 1,447 MiB a session); one transaction, its release with the first `Open`, asking
    /// 200,000 compute units (the two measure 60k to 180k for a small response, and the client
    /// asks its simulated units with a margin); a key record's rent (350,200 lamports) for every
    /// 1,024 endorsements its key signs.
    pub const SEAT: Party = Party {
        machine: Machine { micro_usd_per_hour: 96_900, sessions: 3 },
        flow: Flow { transactions: 1, cu: 200_000, rent_left: 350_200 / 1_024, rent_held: 0, per_response_kib: 0 },
    };

    /// A prover: about 2 GB for an authenticated session, GCP `e2-medium` (2 shared vCPUs, 4 GB)
    /// on demand, us-central1, $0.03351 an hour (**assumption**: any machine with 2 GB), one
    /// session at a time; three transactions (its upload with `Commit`, which a small response
    /// fits in, then `Settle`, then `CloseBuffer`) asking 200,000 compute units in all (`Commit`
    /// 67k to 105k, the settlement 28k); the response buffer's rent held, 4,441,875 lamports for a
    /// small response (`SOL_WASTE_AUDIT_2026-12-12.md` §1a).
    pub const PROVER: Party = Party {
        machine: Machine { micro_usd_per_hour: 33_510, sessions: 1 },
        flow: Flow { transactions: 3, cu: 200_000, rent_left: 0, rent_held: 4_441_875, per_response_kib: PROVER_LAMPORTS_PER_RESPONSE_KIB },
    };

    /// What a party's flow costs it, lamports: signatures, priority fees, the rent it leaves, and
    /// the yield forgone on the rent it holds.
    #[must_use]
    pub const fn flow_lamports(f: &Flow) -> u64 {
        let held = (f.rent_held as u128 * FLOAT_APR_PCT as u128 * FLOAT_HOLD_S as u128 / (100 * 31_536_000)) as u64;
        f.transactions * BASE_FEE_LAMPORTS + f.cu * PRIORITY_MICROLAMPORTS_PER_CU / 1_000_000 + f.rent_left + held
    }

    /// What `kb` of session traffic and `lamports` of SOL cost party `p`, billionths of a USD: its
    /// egress, its machine's share for the time, and the SOL.
    #[must_use]
    pub const fn nano_usd(p: &Party, kb: u64, lamports: u64) -> u128 {
        let (kb, lamports) = (kb as u128, lamports as u128);
        // $0.001 a GB is 1 nano-USD a kB.
        let egress = kb * EGRESS_SHARE_PCT as u128 / 100 * EGRESS_MILLI_USD_PER_GB as u128;
        let millis = kb * SESSION_S as u128 * 1_000 / SESSION_KB as u128;
        let machine = millis * p.machine.micro_usd_per_hour as u128 * 1_000 / 3_600_000 / p.machine.sessions as u128;
        // A lamport is a billionth of a SOL.
        egress + machine + lamports * SOL_USD as u128
    }

    /// A cost in billionths of a USD, with the margin, in DREGG base units at [`MCAP_USD`] over
    /// [`DREGG_SUPPLY`], rounded up to two significant figures.
    #[must_use]
    pub const fn dregg(nano_usd: u128) -> u64 {
        let with_margin = nano_usd * (100 + MARGIN_PCT as u128) / 100;
        // USD a DREGG is MCAP / SUPPLY; a DREGG is `DREGG` base units; a USD is 10^9 nano-USD.
        let base = with_margin * DREGG_SUPPLY as u128 * DREGG as u128 / (MCAP_USD as u128 * 1_000_000_000);
        let base = if base > u64::MAX as u128 { u64::MAX } else { base as u64 };
        let mut scale = 1;
        while base / scale >= 100 {
            scale *= 10;
        }
        base.div_ceil(scale) * scale
    }

    /// The floor for a term of `kb` of traffic and `lamports` of SOL, for party `p`.
    #[must_use]
    pub const fn term(p: &Party, kb: u64, lamports: u64) -> u64 {
        dregg(nano_usd(p, kb, lamports))
    }

    /// Stock floors at a session floor `base` and a template floor `per_kb` chosen above the model's
    /// (the owner's, `Floors::SEAT` and `Floors::PROVER`): the checked floor is `base` plus the
    /// model's check surcharge (its checked floor less its session floor), every other term the
    /// model's. A choice below the modeled cost does not compile.
    #[must_use]
    pub const fn stock(p: &Party, base: u64, per_kb: u64) -> Floors {
        let m = floors(p);
        assert!(base >= m.base && per_kb >= m.per_kb, "a stock floor below the modeled cost");
        Floors { base, checked: base + (m.checked - m.base), per_kb, ..m }
    }

    /// Party `p`'s modeled floors: each session term its traffic and its flow; each other term its
    /// traffic, and a KiB of response also its SOL.
    #[must_use]
    pub const fn floors(p: &Party) -> Floors {
        let flow = flow_lamports(&p.flow);
        Floors {
            base: term(p, SESSION_KB, flow),
            checked: term(p, CHECKED_KB, flow),
            per_kb: term(p, TEMPLATE_KIB_KB, 0),
            per_request: term(p, PER_REQUEST_KB, 0),
            per_response_record: term(p, PER_RESPONSE_RECORD_KB, 0),
            per_response_kb: term(p, PER_RESPONSE_KIB_KB, p.flow.per_response_kib),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The modeled floors ([`cost::floors`]) are pinned here, so a moved input changes them only
    /// with this test and docs/DESIGN.md §10's table; the stock floors are the owner's session and
    /// template floors above them, the checked floor the model's surcharge above the session one. One term recomputed by hand: a seat's
    /// session is 66 MB sent at $0.12 a GB ($0.00792), a third of a $0.0969-an-hour machine for
    /// 10 s ($0.0000897), and 7,341 lamports at $150 a SOL ($0.00110): $0.00911, $0.01367 with the
    /// margin, 27.3 DREGG at $0.000500 a DREGG, 28 at two figures rounded up.
    #[test]
    fn the_stock_floors_are_the_cost_model_at_its_prices() {
        let d = |whole: u64, tenths: u64| whole * DREGG + tenths * DREGG / 100;
        assert_eq!(
            Floors::SEAT,
            Floors { base: d(67, 0), checked: d(78, 0), per_kb: d(4, 20), ..cost::floors(&cost::SEAT) },
            "the owner's seat floors"
        );
        assert_eq!(
            Floors::PROVER,
            Floors { base: d(69, 0), checked: d(80, 0), per_kb: d(4, 20), ..cost::floors(&cost::PROVER) },
            "the owner's prover floors"
        );
        assert_eq!(
            cost::floors(&cost::SEAT),
            Floors {
                base: d(28, 0),
                checked: d(39, 0),
                per_kb: d(4, 10),
                per_request: d(3, 90),
                per_response_record: d(2, 30),
                per_response_kb: d(0, 12)
            }
        );
        assert_eq!(
            cost::floors(&cost::PROVER),
            Floors {
                base: d(32, 0),
                checked: d(43, 0),
                per_kb: d(4, 10),
                per_request: d(3, 90),
                per_response_record: d(2, 30),
                per_response_kb: d(1, 60)
            }
        );
        assert_eq!(cost::flow_lamports(&cost::SEAT.flow), 5_000 + 2_000 + 341);
        assert_eq!(cost::flow_lamports(&cost::PROVER.flow), 15_000 + 2_000 + 35);
        assert_eq!(cost::PROVER_LAMPORTS_PER_RESPONSE_KIB, 1_312 + 1_187 + 733);
        assert_eq!(crate::ix::open_budget(crate::account::request::SUITE_AES_128_GCM, 5), 6_976);
        let seat_session = cost::nano_usd(&cost::SEAT, cost::SESSION_KB, cost::flow_lamports(&cost::SEAT.flow));
        assert_eq!(seat_session, 7_920_000 + 89_722 + 1_101_150);
        // 27.33 DREGG before rounding: $0.0136 at $0.000500085 a DREGG.
        let raw = seat_session * 150 / 100 * u128::from(cost::DREGG_SUPPLY) * u128::from(DREGG) / (u128::from(cost::MCAP_USD) * 1_000_000_000);
        assert_eq!(raw / 10_000, 2_732);
        // Rounding is up, to two significant figures.
        assert_eq!([cost::dregg(0), cost::dregg(1)], [0, 1]);
    }

    /// Egress dominates a session's cost, a term of nothing costs nothing, and a USD of cost is
    /// 1.5 USD with the margin, 2,999.5 DREGG at the assumed cap: 3,000 rounded up.
    #[test]
    fn a_floor_is_made_of_its_prices() {
        let seat = cost::nano_usd(&cost::SEAT, cost::SESSION_KB, cost::flow_lamports(&cost::SEAT.flow));
        let egress = u128::from(cost::SESSION_KB) / 2 * u128::from(cost::EGRESS_MILLI_USD_PER_GB);
        assert!(egress * 10 > seat * 8, "egress is over 80% of a seat's session cost");
        assert_eq!(cost::term(&cost::SEAT, 0, 0), 0);
        assert_eq!(cost::dregg(1_000_000_000), 3_000 * DREGG);
    }

    /// The session term is the base, under the check the greater of base and checked, and each
    /// started KiB adds `per_kb`.
    #[test]
    fn a_floor_is_its_session_term_and_its_started_kib() {
        let f = Floors { base: 10, checked: 25, per_kb: 3, ..Floors::NONE };
        let at = |template_len, checked| f.floor(Asked { template_len, ..Asked::plain(checked) }).total;
        assert_eq!([at(0, false), at(1, false), at(1024, false), at(1025, false)], [10, 13, 13, 16]);
        assert_eq!([at(0, true), at(12_296, true)], [25, 25 + 13 * 3]);
        let low = Floors { checked: 5, ..f };
        assert!(!low.floor(Asked::plain(true)).by_checked, "a checked floor below the base: the base");
        assert_eq!(low.floor(Asked::plain(true)).total, 10);
        assert_eq!(Floors { base: u64::MAX, ..f }.floor(Asked { template_len: 2048, ..Asked::plain(false) }).total, u64::MAX);
    }

    /// The allowance is a single request's default limits, the expected response (3 records,
    /// 4,418 framed bytes: 5 started KiB), and a request of them pays the session term alone.
    #[test]
    fn the_allowance_is_the_default_limits_of_one_request() {
        assert_eq!((ALLOWANCE_RECORDS, ALLOWANCE_KIB), (3, 5));
        assert_eq!(request::default_limits(1), (3, 5 * 1024));
        let (max_records, max_bytes) = request::default_limits(1);
        for f in [Floors::SEAT, Floors::PROVER] {
            let fl = f.floor(Asked { max_records, max_bytes, ..Asked::plain(true) });
            assert_eq!((fl.extra_records, fl.extra_kib, fl.total), (0, 0, f.checked), "{f:?}");
        }
        assert_eq!(request::default_limits(4), (12, 20 * 1024));
        assert_eq!(request::default_limits(32), (96, request::MAX_BUFFER), "within the largest");
    }

    /// A batch pays per request after the first, per response record beyond the allowance under
    /// the check only, and per KiB of response beyond the allowance; a single request with the
    /// expected response's limits pays the session term alone (the control).
    #[test]
    fn a_batch_and_its_limits_add_their_terms() {
        let f = Floors { base: 100, checked: 150, per_kb: 0, per_request: 7, per_response_record: 11, per_response_kb: 2 };
        assert_eq!(f.floor(Asked::plain(true)).total, 150);
        assert_eq!(f.floor(Asked::plain(false)).total, 100);
        let batch = Asked { requests: 22, max_records: 70, max_bytes: 66_000, ..Asked::plain(true) };
        let fl = f.floor(batch);
        assert_eq!((fl.extra_requests, fl.extra_records, fl.extra_kib), (21, 67, 65 - 5));
        assert_eq!(fl.total, 150 + 21 * 7 + 67 * 11 + 60 * 2);
        let unchecked = f.floor(Asked { checked: false, ..batch });
        assert_eq!((unchecked.extra_records, unchecked.total), (0, 100 + 21 * 7 + 60 * 2), "records cost nothing without the check");
        // Within the allowance: nothing more.
        assert_eq!(f.floor(Asked { max_records: 1, max_bytes: 100, ..Asked::plain(true) }).total, 150);
    }

    /// An undeclared limit is the largest, and its floor the largest limits' (R11): far above a
    /// request that declares the expected response.
    #[test]
    fn an_undeclared_limit_floors_as_the_largest() {
        let largest = Asked { max_records: request::LARGEST_RECORDS, max_bytes: request::MAX_BUFFER, ..Asked::plain(true) };
        for f in [Floors::SEAT, Floors::PROVER] {
            let declared = f.floor(Asked::plain(true)).total;
            let undeclared = f.floor(largest).total;
            assert_eq!(undeclared - declared, (256 - 3) * f.per_response_record + (66_580u64.div_ceil(1024) - 5) * f.per_response_kb);
            // Far above: at the stock floors about eight times (seat 671 against 82 DREGG).
            assert!(undeclared > 5 * declared, "{f:?}");
        }
    }

    /// A 12 kB pool template's stock floors are well above a 1 kB template's: an offer made for
    /// the one is refused for the other, by both parties.
    #[test]
    fn a_twelve_kilobyte_template_costs_its_kilobytes() {
        let (one, twelve) = (Asked { template_len: 120, ..Asked::plain(true) }, Asked { template_len: 12_296, ..Asked::plain(true) });
        for f in [Floors::SEAT, Floors::PROVER] {
            assert_eq!(f.floor(twelve).total - f.floor(one).total, 12 * f.per_kb);
        }
        assert_eq!((Floors::SEAT.floor(one).total, Floors::PROVER.floor(one).total), (82_200_000, 84_200_000));
    }

    #[test]
    fn a_request_account_is_read_for_its_template_check_count_and_limits() {
        let mut d = [0u8; request::HEAD_LEN];
        d[..8].copy_from_slice(&request::MAGIC);
        d[request::TEMPLATE_LEN..request::TEMPLATE_LEN + 2].copy_from_slice(&12_296u16.to_le_bytes());
        d[request::CHECK] = request::CHECK_TAGS | request::CHECK_CLOSE;
        d[request::N_REQUESTS] = 22;
        d[request::MAX_RESPONSE_RECORDS..request::MAX_RESPONSE_RECORDS + 2].copy_from_slice(&70u16.to_le_bytes());
        d[request::MAX_RESPONSE_BYTES..request::MAX_RESPONSE_BYTES + 4].copy_from_slice(&66_000u32.to_le_bytes());
        assert_eq!(Asked::of_request(&d), Some(Asked { template_len: 12_296, checked: true, requests: 22, max_records: 70, max_bytes: 66_000 }));
        d[request::CHECK] = 0;
        assert_eq!(Asked::of_request(&d).map(|a| a.checked), Some(false));
        assert_eq!(Asked::of_request(&d[..100]), None);
    }
}
