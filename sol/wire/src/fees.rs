//! What a request's fees must cover: the one rule by which a seat admits a session
//! (`pqtlsn_sol_seat::chain::check_seat_fee`, at its hello), a prover daemon takes a request
//! (`servable`), and a requester's client and the escrow page choose the fees they offer by
//! default.
//!
//! A party's floor for a request is the sum of:
//! - its session term, `base` (under the response check the greater of `base` and `checked`),
//!   which covers one request record and what a single request of the default limits can commit
//!   ([`ALLOWANCE_RECORDS`] records, [`ALLOWANCE_KIB`] KiB: the limits a request declares by
//!   default, [`request::default_limits`], and the record that crosses them), and under the check
//!   the [`MAX_FOLLOWED_KEY_UPDATES`] server `KeyUpdate`s the check follows at most;
//! - `per_kb` for each started KiB of a pool request's template list ([`request::TEMPLATE_LEN`]; a
//!   self request stores none);
//! - `per_request` for each request after the first ([`request::N_REQUESTS`]): its own request
//!   record, encrypted and tag-checked in the computation;
//! - under the check, `per_response_record` for each record the response limit allows beyond the
//!   allowance ([`request::MAX_RESPONSE_RECORDS`]): the check costs both parties per record;
//! - `per_response_kb` for each started KiB the request lets a prover commit beyond the allowance:
//!   the byte limit ([`request::MAX_RESPONSE_BYTES`]) and the record that crosses it
//!   ([`committed_kib`], the basis the seat books and the relay is sized by). It carries the KiB's
//!   traffic, and opening it on-chain at one generous rate ([`cost::OPEN_LAMPORTS_PER_KIB`]),
//!   whatever the suite, the queries and the records: the stock client finds each `Open`'s budget
//!   by simulating it, so no constant decides whether opening succeeds, only what it is paid.
//!
//! The response terms price what the request's declared limits allow, which bound what a session
//! for it can cost: a single request of the default limits pays its session term alone, and one
//! that asks for more pays for what it asks (one that declares none is stored with the largest
//! limits, and pays for them). Operators set their own [`Floors`] in their profiles;
//! [`Floors::SEAT`] and [`Floors::PROVER`] are the stock ones, which a profile that names none gets
//! and which a client offers for a seat or prover it knows no floors of.
//!
//! **Where the stock floors come from** (docs/DESIGN.md §10, "Fees"). The session and template
//! floors are the owner's choice (seat 67 DREGG, prover 69, 4.2 a KiB of template, 2026-12-12), set
//! above what [`cost`] models; the checked floors add the model's check surcharge, and the
//! further-request, response-record and response-KiB terms are the model's. [`cost`] is a model
//! of what each party's work costs it in USD, plus a margin, in DREGG at an assumed market cap. Every term is a measured
//! resource priced by that model:
//! - The baseline session: two parties, the authenticated engine, a plain GET, a three-record
//!   response, no check: 132 MB of traffic with base OT and preprocessing; 191 MB with the check
//!   (`RESPONSE_CHECK_STUDY_2026-12-11.md` §2.1, `pqtlsn-mpc` `tests/respcheck_study.rs`). Each
//!   party's session term also carries its Solana transactions for the request ([`cost::Flow`]),
//!   the traffic of the KiB between the expected response and the allowance ([`EXPECTED_KIB`],
//!   [`ALLOWANCE_KIB`]), and under the check the records between them ([`EXPECTED_RECORDS`], the
//!   allowance's and the one that crosses it).
//! - The suite: a request declares it ([`request::SUITE`], chosen from the requester's probe of
//!   the server: AES-128-GCM for a checked request whose server completes it, whose check costs
//!   less in every term), and the check's terms are its own ([`SuiteFloors`], [`SUITES`] order).
//!   Measured on bb2 (2026-12-12) in whole two-party sessions of the authenticated engine under
//!   `tags+close` against the stand-in answering under each suite, each pair differing in one
//!   thing (`pqtlsn-mpc` `tests/two_party.rs`, `checked_fee_terms_under_both_suites`): a further
//!   response record of an answer [`PER_RESPONSE_RECORD_KB`] (18,070 kB, 486 under AES-128-GCM),
//!   a further KiB [`PER_RESPONSE_KIB_KB`] (604, 419), a followed server `KeyUpdate`
//!   [`KEY_UPDATE_KB`] (37,079, 30,487), a checked seven-record session [`CHECKED_SEVEN_KB`]
//!   (235.8 MB, 147.9; what AES-128-GCM's checked baseline is derived by, [`cost::checked_kb`]).
//! - A request's bytes: 163 AND gates a byte, measured as 5.7 MB online and 16 MB of
//!   preprocessing per kB under the authenticated engine (a 10.2 kB joint request: 58.1 MB online,
//!   166 MB offline; `LARGE_REQUESTS_UNDER_CHAIN_ORDER_2026-12-09.md` §3), so 22 MB a KiB.
//! - A further request record: [`PER_REQUEST_KB`], measured in two-party sessions of 1, 4, 10 and
//!   22 requests (`BATCH_BUILD_2026-12-12.md` §3: 21.3 MB, the authenticated engine,
//!   `tags+close`). A further KiB of response also carries the SOL of opening it
//!   ([`cost::OPEN_LAMPORTS_PER_KIB`], one rate whatever the suite), on both parties' floors: the
//!   prover opens what pays it, and a released request nobody opens settles paying nobody
//!   (docs/DESIGN.md §4), so the seat may have to open the whole response itself. A prover's also
//!   carries uploading it ([`cost::UPLOAD_LAMPORTS_PER_KIB`]).
//!
//! What the floors leave out, and why:
//! - The engine. The per-KiB term prices pool templates only, and a pool request allows only the
//!   authenticated engine unless its requester's client writes otherwise (none does), so the
//!   authenticated rate is the rate.
//! - A machine's idle hours. A floor prices the share of a machine a session occupies while it
//!   runs; an operator whose machine waits for work most of the day prices that in its own floors.
//! - Opening the allowance. The opening rate prices what a request asks beyond the default limits;
//!   what the session term covers is opened within the owner's session floors: an 8 KiB JSON answer
//!   with one query opens in one or two `Open`s (crates.io-shaped bodies, 132 CU a byte: about
//!   16,000 lamports, 7 DREGG with the margin), while at the opening rate the allowance's 25 KiB
//!   would be priced at 350,000 lamports, more than the whole stock session floor.

use crate::account::request;
pub use pqtlsn_wire::check::MAX_FOLLOWED_KEY_UPDATES;

/// One DREGG in base units (6 decimals).
pub const DREGG: u64 = 1_000_000;

/// The bytes the per-KiB terms count in.
pub const KIB: u64 = 1024;
/// Started KiB of response records a request lets a prover commit under a byte limit of
/// `max_bytes`: the limit and the record that crosses it ([`pqtlsn_wire::records::committed_ceiling`],
/// the bytes the seat books and the relay is sized by, `pqtlsn_mpc::session::response_ceiling`).
#[must_use]
pub const fn committed_kib(max_bytes: u32) -> u64 {
    pqtlsn_wire::records::committed_ceiling(max_bytes).div_ceil(KIB)
}
/// Response records the session term covers: a single request's default record limit.
pub const ALLOWANCE_RECORDS: u64 = request::default_limits(1).0 as u64;
/// Started KiB of response records the session term covers: what a single request of the default
/// byte limit can commit ([`committed_kib`]: 8 KiB and the record that crosses them).
pub const ALLOWANCE_KIB: u64 = committed_kib(request::default_limits(1).1);
/// Started KiB of the expected response ([`pqtlsn_wire::records::EXPECTED_RESPONSE_BYTES`]): what
/// the baseline session's measurement carried.
pub const EXPECTED_KIB: u64 = (pqtlsn_wire::records::EXPECTED_RESPONSE_BYTES as u64).div_ceil(KIB);
/// Records of the expected response ([`pqtlsn_wire::records::EXPECTED_RESPONSE`]): what the
/// baseline session's measurement carried, and what a checked session's preprocessing makes.
pub const EXPECTED_RECORDS: u64 = pqtlsn_wire::records::EXPECTED_RESPONSE.len() as u64;

/// What one more request record costs a session, kB of traffic (its encryption and its tag check).
pub const PER_REQUEST_KB: u64 = 21_300;

/// The suites a request may declare ([`request::SUITE`]), in the order the check's terms are
/// indexed by ([`suite_index`]): ChaCha20-Poly1305, then AES-128-GCM.
pub const SUITES: [u8; 2] = [request::SUITE_CHACHA20_POLY1305, request::SUITE_AES_128_GCM];

/// The index of the suite byte `suite` in [`SUITES`] (AES-128-GCM's, or ChaCha20-Poly1305's for
/// every other byte: the program refuses a request declaring another).
#[must_use]
pub const fn suite_index(suite: u8) -> usize {
    if suite == request::SUITE_AES_128_GCM {
        1
    } else {
        0
    }
}

/// The response check's terms by the declared suite ([`SUITES`] order), kB of traffic: whole
/// two-party sessions, preprocessing included, the authenticated engine, `tags+close`, against the
/// stand-in server answering under each suite, each pair differing in one thing (bb2, 2026-12-12,
/// `pqtlsn-mpc` `tests/two_party.rs`, `checked_fee_terms_under_both_suites`). What one more
/// response record of an answer costs: its answer in 13 records against 5, the same bytes (18,070
/// kB under ChaCha20-Poly1305, 486 under AES-128-GCM, whose record check is AND-cheap). The 12,600
/// kB this term held before came from batch sessions (`BATCH_BUILD_2026-12-12.md` §3: sessions of
/// 1, 4, 10 and 22 requests, the slope over records spread across answers); a seat pays for the
/// records of one answer, which this measures.
pub const PER_RESPONSE_RECORD_KB: [u64; 2] = [18_070, 486];
/// What one more KiB of response costs a checked session, kB of traffic, by the declared suite
/// ([`PER_RESPONSE_RECORD_KB`]'s run): an answer of 32,000 body bytes against the stand-in's
/// short one, each in two records.
pub const PER_RESPONSE_KIB_KB: [u64; 2] = [604, 419];
/// What one followed server `KeyUpdate` costs a checked session, kB of traffic, by the declared
/// suite ([`PER_RESPONSE_RECORD_KB`]'s run): two updates against none over the same seven
/// records (the next secret and its key and IV in the computation, and the segment of the check
/// it starts).
pub const KEY_UPDATE_KB: [u64; 2] = [37_079, 30_487];
/// A whole checked session of the stand-in's short answer in seven records, kB of traffic, by the
/// declared suite ([`PER_RESPONSE_RECORD_KB`]'s run: `cut 5`): 235.8 MB under ChaCha20-Poly1305,
/// 147.9 MB under AES-128-GCM. What the two suites' baselines differ by ([`cost::checked_kb`]).
pub const CHECKED_SEVEN_KB: [u64; 2] = [235_800, 147_900];

/// A party's least fees (DREGG base units): what a seat's entry or a prover's section of a profile
/// holds as `min_fee`, `min_fee_per_kb`, `min_fee_per_request` and, for each suite a request may
/// declare, the check's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floors {
    /// The least fee for a session without the response check.
    pub base: u64,
    /// Added for each started KiB of a pool request's template list.
    pub per_kb: u64,
    /// Added for each request after the first.
    pub per_request: u64,
    /// The terms that depend on the suite the request declares, in [`SUITES`] order.
    pub by_suite: [SuiteFloors; 2],
}

/// A party's least fees that depend on the suite a request declares (the response check's cost,
/// and a KiB's traffic under it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteFloors {
    /// The least fee for a session under the response check; the greater of it and `base` applies.
    pub checked: u64,
    /// Under the response check, added for each record the record limit allows beyond
    /// [`ALLOWANCE_RECORDS`].
    pub per_response_record: u64,
    /// Added for each started KiB the request lets a prover commit beyond [`ALLOWANCE_KIB`].
    pub per_response_kb: u64,
}

impl Floors {
    /// The terms of the suite byte `suite` ([`suite_index`]).
    #[must_use]
    pub const fn of_suite(&self, suite: u8) -> SuiteFloors {
        self.by_suite[suite_index(suite)]
    }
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
    /// The suite it declares ([`request::SUITE`]), whose check terms price it.
    pub suite: u8,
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
            suite: data[request::SUITE],
        })
    }

    /// What `CreateRequest` terms ask, read as the program will store them; `None` for limits the
    /// program refuses ([`crate::ix::CreateRequest::limits`]). `template_len` is the length of the
    /// pool request's template list (0 for a self request).
    #[must_use]
    pub const fn of_terms(c: &crate::ix::CreateRequest<'_>, template_len: usize) -> Option<Self> {
        match c.limits() {
            Some((max_records, max_bytes)) => Some(Self {
                template_len,
                checked: c.check & request::CHECK_TAGS != 0,
                requests: c.n_requests,
                max_records,
                max_bytes,
                suite: c.suite,
            }),
            None => None,
        }
    }

    /// A single request with a self request's template and the default limits, declaring
    /// ChaCha20-Poly1305 (the costlier suite to check): what every floor's session term alone
    /// covers.
    #[must_use]
    pub const fn plain(checked: bool) -> Self {
        let (max_records, max_bytes) = request::default_limits(1);
        Self { template_len: 0, checked, requests: 1, max_records, max_bytes, suite: request::SUITE_CHACHA20_POLY1305 }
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

    /// Started KiB the request lets a prover commit beyond the allowance ([`committed_kib`]).
    #[must_use]
    pub const fn extra_kib(&self) -> u64 {
        committed_kib(self.max_bytes).saturating_sub(ALLOWANCE_KIB)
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
    /// The suite whose terms priced it ([`SUITES`]: the request's declared one), which names the
    /// profile keys its check terms are read from.
    pub suite: u8,
    /// The session term and every count times its rate, saturating.
    pub total: u64,
}

impl Floors {
    /// A seat's stock floors, the owner's choice above the modeled cost ([`cost::stock`] of
    /// [`cost::SEAT`]; `the_stock_floors_are_the_cost_model_at_its_prices` pins every number):
    /// 67 DREGG a session, the model's check surcharge on top under the check, 4.2 a started KiB of
    /// template, and the model's further request, response record and KiB of response (its
    /// opening included: the seat may have to open the whole response itself).
    pub const SEAT: Self = cost::stock(&cost::SEAT, 67 * DREGG, 4_200_000);
    /// A prover's stock floors, the owner's choice above the modeled cost ([`cost::stock`] of
    /// [`cost::PROVER`]): 69 DREGG a session, the model's check surcharge on top under the check,
    /// 4.2 a started KiB of template, and the model's every other term.
    pub const PROVER: Self = cost::stock(&cost::PROVER, 69 * DREGG, 4_200_000);
    /// No floor: any fee, 0 included.
    pub const NONE: Self = {
        let none = SuiteFloors { checked: 0, per_response_record: 0, per_response_kb: 0 };
        Self { base: 0, per_kb: 0, per_request: 0, by_suite: [none, none] }
    };

    /// The least fee for a request asking `a`: its declared suite's check terms.
    #[must_use]
    pub const fn floor(&self, a: Asked) -> Floor {
        let t = self.of_suite(a.suite);
        let by_checked = a.checked && t.checked > self.base;
        let session = if by_checked { t.checked } else { self.base };
        let (kib, extra_requests, extra_records, extra_kib) = (a.kib(), a.extra_requests(), a.extra_records(), a.extra_kib());
        let total = session
            .saturating_add(self.per_kb.saturating_mul(kib))
            .saturating_add(self.per_request.saturating_mul(extra_requests))
            .saturating_add(t.per_response_record.saturating_mul(extra_records))
            .saturating_add(t.per_response_kb.saturating_mul(extra_kib));
        Floor {
            session,
            by_checked,
            kib,
            per_kb: self.per_kb,
            extra_requests,
            per_request: self.per_request,
            extra_records,
            per_response_record: t.per_response_record,
            extra_kib,
            per_response_kb: t.per_response_kb,
            suite: SUITES[suite_index(a.suite)],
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
    use super::{
        Floors, SuiteFloors, ALLOWANCE_KIB, ALLOWANCE_RECORDS, CHECKED_SEVEN_KB, DREGG, EXPECTED_KIB, EXPECTED_RECORDS, KEY_UPDATE_KB,
        MAX_FOLLOWED_KEY_UPDATES, PER_REQUEST_KB, PER_RESPONSE_KIB_KB, PER_RESPONSE_RECORD_KB,
    };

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
    /// The same session under the response check, kB, ChaCha20-Poly1305 (study §2.1).
    pub const CHECKED_KB: u64 = 191_000;

    /// The baseline session under the response check, kB, by the declared suite (`crate::fees::SUITES`
    /// order): ChaCha20-Poly1305's measured [`CHECKED_KB`]; AES-128-GCM's that less what AES-128-GCM
    /// saves on a whole seven-record session ([`CHECKED_SEVEN_KB`]) beyond what it saves on the
    /// four records past the baseline's three ([`PER_RESPONSE_RECORD_KB`]): 191,000 − 87,900 +
    /// 4 × 17,584 = 173,436.
    #[must_use]
    pub const fn checked_kb(i: usize) -> u64 {
        let seven = CHECKED_SEVEN_KB[0] - CHECKED_SEVEN_KB[i];
        let four = 4 * (PER_RESPONSE_RECORD_KB[0] - PER_RESPONSE_RECORD_KB[i]);
        CHECKED_KB - seven + four
    }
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

    /// What opening a byte of response on-chain is priced at, compute units: one generous rate
    /// whatever the suite, the queries and the records. The costliest body measured is JSON arrays
    /// nested 30 deep, four answers of 3 kB under AES-128-GCM with eight queries: 884.1 units a
    /// ciphertext byte over its whole `Open`s, their fixed costs included (LiteSVM,
    /// `sol/program/tests/attribution.rs`,
    /// `the_client_s_simulated_budget_opens_any_response_under_the_cap`, 2026-12-12; the same body
    /// with one query 200.0, crates.io-shaped bodies 131.8 and 530.3); this is 13% above it. A
    /// record's own cost, at most 8,443 units (`a_record_s_open_cost_is_measured`), over the 22
    /// bytes a record holds at least is 384 a byte, within it too.
    pub const OPEN_CU_PER_BYTE: u64 = 1_000;
    /// The units one `Open` uses at most: the stock client picks each `Open`'s budget to fill 95% of
    /// a transaction's 1.4 million (`pqtlsn_sol_seat::opening::TARGET_CU`, which pins it).
    pub const OPEN_TX_CU: u64 = 1_330_000;
    /// SOL a KiB of response costs to open, lamports: its [`OPEN_CU_PER_BYTE`] units at the priority
    /// fee and its share of the `Open`s' signatures at [`OPEN_TX_CU`] units each (10,240 + 3,850).
    /// On both parties' floors (the seat may have to open what nobody else does).
    pub const OPEN_LAMPORTS_PER_KIB: u64 =
        1024 * OPEN_CU_PER_BYTE * PRIORITY_MICROLAMPORTS_PER_CU / 1_000_000 + (1024 * OPEN_CU_PER_BYTE * BASE_FEE_LAMPORTS).div_ceil(OPEN_TX_CU);
    /// A prover's SOL to upload a KiB of response: 5,000 lamports a v1 transaction of about 3.9 kB
    /// of writes.
    pub const UPLOAD_LAMPORTS_PER_KIB: u64 = 1024 * BASE_FEE_LAMPORTS / 3_900;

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
        /// SOL a further KiB of response costs it (opening, and a prover's upload), lamports.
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
    /// asks its simulated units with a margin); a key record's rent (350,200 lamports) over 1,024 endorsements (a tab's
    /// whole key; a seat process's has 65,536 leaves, so this overstates its share); and the `Open`s after its first, which it sends when
    /// nobody else has (an unopened release pays it nothing): a further KiB of response costs it
    /// the opening ([`OPEN_LAMPORTS_PER_KIB`]), not the upload.
    pub const SEAT: Party = Party {
        machine: Machine { micro_usd_per_hour: 96_900, sessions: 3 },
        flow: Flow { transactions: 1, cu: 200_000, rent_left: 350_200 / 1_024, rent_held: 0, per_response_kib: OPEN_LAMPORTS_PER_KIB },
    };

    /// A prover: about 2 GB for an authenticated session, GCP `e2-medium` (2 shared vCPUs, 4 GB)
    /// on demand, us-central1, $0.03351 an hour (**assumption**: any machine with 2 GB), one
    /// session at a time; three transactions (its upload with `Commit`, which a small response
    /// fits in, then `Settle`, then `CloseBuffer`) asking 200,000 compute units in all (`Commit`
    /// 67k to 105k, the settlement 28k); the response buffer's rent held, 4,441,875 lamports for a
    /// small response (`SOL_WASTE_AUDIT_2026-12-12.md` §1a); and the `Open`s after the seat's first,
    /// which it sends to be paid.
    pub const PROVER: Party = Party {
        machine: Machine { micro_usd_per_hour: 33_510, sessions: 1 },
        flow: Flow {
            transactions: 3,
            cu: 200_000,
            rent_left: 0,
            rent_held: 4_441_875,
            per_response_kib: UPLOAD_LAMPORTS_PER_KIB + OPEN_LAMPORTS_PER_KIB,
        },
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
    /// (the owner's, `Floors::SEAT` and `Floors::PROVER`): each suite's checked floor is `base` plus
    /// the model's check surcharge under it (its checked floor less its session floor), every other
    /// term the model's. A choice below the modeled cost does not compile.
    #[must_use]
    pub const fn stock(p: &Party, base: u64, per_kb: u64) -> Floors {
        let m = floors(p);
        assert!(base >= m.base && per_kb >= m.per_kb, "a stock floor below the modeled cost");
        let [c, a] = m.by_suite;
        Floors {
            base,
            per_kb,
            per_request: m.per_request,
            by_suite: [SuiteFloors { checked: base + (c.checked - m.base), ..c }, SuiteFloors { checked: base + (a.checked - m.base), ..a }],
        }
    }

    /// The traffic of what the session term covers past the measured baseline, kB, under the suite
    /// of index `i` (`crate::fees::SUITES`): the KiB between the expected response and the allowance
    /// ([`EXPECTED_KIB`], [`ALLOWANCE_KIB`]: the default byte limit and the record that crosses it)
    /// at the per-KiB rate, and under the check the records between them ([`EXPECTED_RECORDS`]; the
    /// default record limit and the record that crosses it) at the suite's per-record rate. The
    /// KiB at ChaCha20-Poly1305's rate (the costlier) under either suite, so the unchecked session
    /// term, which knows no suite, is below each checked one by that suite's check alone.
    #[must_use]
    pub const fn allowance_kb(checked: bool, i: usize) -> u64 {
        let kib = (ALLOWANCE_KIB - EXPECTED_KIB) * PER_RESPONSE_KIB_KB[0];
        if checked {
            kib + (ALLOWANCE_RECORDS + 1 - EXPECTED_RECORDS) * PER_RESPONSE_RECORD_KB[i]
        } else {
            kib
        }
    }

    /// Party `p`'s modeled check terms under the suite of index `i`.
    const fn suite_floors(p: &Party, i: usize) -> SuiteFloors {
        let flow = flow_lamports(&p.flow);
        SuiteFloors {
            checked: term(p, checked_kb(i) + allowance_kb(true, i) + MAX_FOLLOWED_KEY_UPDATES as u64 * KEY_UPDATE_KB[i], flow),
            per_response_record: term(p, PER_RESPONSE_RECORD_KB[i], 0),
            per_response_kb: term(p, PER_RESPONSE_KIB_KB[i], p.flow.per_response_kib),
        }
    }

    /// Party `p`'s modeled floors: each session term its traffic and its flow, with the allowance
    /// past the baseline ([`allowance_kb`]), and under the check the [`MAX_FOLLOWED_KEY_UPDATES`]
    /// server `KeyUpdate`s the check may follow; each other term its traffic, and a KiB of response
    /// also its SOL.
    #[must_use]
    pub const fn floors(p: &Party) -> Floors {
        let flow = flow_lamports(&p.flow);
        Floors {
            base: term(p, SESSION_KB + allowance_kb(false, 0), flow),
            per_kb: term(p, TEMPLATE_KIB_KB, 0),
            per_request: term(p, PER_REQUEST_KB, 0),
            by_suite: [suite_floors(p, 0), suite_floors(p, 1)],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn d(whole: u64, hundredths: u64) -> u64 {
        whole * DREGG + hundredths * DREGG / 100
    }

    const CHACHA: u8 = request::SUITE_CHACHA20_POLY1305;
    const AES: u8 = request::SUITE_AES_128_GCM;

    fn terms(checked: u64, per_response_record: u64, per_response_kb: u64) -> SuiteFloors {
        SuiteFloors { checked, per_response_record, per_response_kb }
    }

    /// The modeled floors ([`cost::floors`]) are pinned here, so a moved input changes them only
    /// with this test and docs/DESIGN.md §10's table; the stock floors are the owner's session and
    /// template floors above them, each suite's checked floor the model's surcharge under it above
    /// the session one. One term recomputed by hand: a seat's session is the baseline's 132 MB and
    /// the 20 KiB of allowance past the expected response (12.1 MB at ChaCha20-Poly1305's 604 kB a
    /// KiB), half of it sent at $0.12 a GB ($0.008645), a third of a $0.0969-an-hour machine for
    /// 10.9 s, and 7,341 lamports of its own flow at $150 a SOL ($0.0011): 29.5 DREGG with the
    /// margin, 30 at two figures rounded up.
    #[test]
    fn the_stock_floors_are_the_cost_model_at_its_prices() {
        let (ms, mp) = (cost::floors(&cost::SEAT), cost::floors(&cost::PROVER));
        assert_eq!(
            Floors::SEAT,
            Floors {
                base: d(67, 0),
                per_kb: d(4, 20),
                by_suite: [SuiteFloors { checked: d(108, 0), ..ms.by_suite[0] }, SuiteFloors { checked: d(86, 0), ..ms.by_suite[1] }],
                ..ms
            },
            "the owner's seat floors"
        );
        assert_eq!(
            Floors::PROVER,
            Floors {
                base: d(69, 0),
                per_kb: d(4, 20),
                by_suite: [SuiteFloors { checked: d(110, 0), ..mp.by_suite[0] }, SuiteFloors { checked: d(88, 0), ..mp.by_suite[1] }],
                ..mp
            },
            "the owner's prover floors"
        );
        assert_eq!(
            ms,
            Floors {
                base: d(30, 0),
                per_kb: d(4, 10),
                per_request: d(3, 90),
                by_suite: [terms(d(71, 0), d(3, 30), d(6, 50)), terms(d(49, 0), 89_000, d(6, 50))]
            }
        );
        assert_eq!(
            mp,
            Floors {
                base: d(34, 0),
                per_kb: d(4, 10),
                per_request: d(3, 90),
                by_suite: [terms(d(75, 0), d(3, 30), d(7, 10)), terms(d(53, 0), 89_000, d(7, 10))]
            }
        );
        assert_eq!(cost::flow_lamports(&cost::SEAT.flow), 5_000 + 2_000 + 341);
        assert_eq!(cost::flow_lamports(&cost::PROVER.flow), 15_000 + 2_000 + 35);
        // Opening a KiB: 1,024,000 units at the priority fee, and 1,024,000 / 1,330,000 of an
        // `Open`'s signature; a prover's upload besides.
        assert_eq!(cost::OPEN_LAMPORTS_PER_KIB, 10_240 + 3_850);
        assert_eq!((cost::SEAT.flow.per_response_kib, cost::PROVER.flow.per_response_kib), (14_090, 1_312 + 14_090));
        // AES-128-GCM's checked baseline from ChaCha20-Poly1305's and the two suites' measured runs.
        assert_eq!((cost::checked_kb(0), cost::checked_kb(1)), (191_000, 191_000 - 87_900 + 4 * 17_584));
        let seat_session = cost::nano_usd(&cost::SEAT, cost::SESSION_KB + cost::allowance_kb(false, 0), cost::flow_lamports(&cost::SEAT.flow));
        let raw = seat_session * 150 / 100 * u128::from(cost::DREGG_SUPPLY) * u128::from(DREGG) / (u128::from(cost::MCAP_USD) * 1_000_000_000);
        assert_eq!(raw / 1_000_000, 29, "29.x DREGG before rounding");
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

    /// The session term is the base, under the check the greater of base and the declared suite's
    /// checked floor, and each started KiB adds `per_kb`.
    #[test]
    fn a_floor_is_its_session_term_and_its_started_kib() {
        let f = Floors { base: 10, per_kb: 3, by_suite: [terms(25, 0, 0), terms(20, 0, 0)], ..Floors::NONE };
        let at = |template_len, checked| f.floor(Asked { template_len, ..Asked::plain(checked) }).total;
        assert_eq!([at(0, false), at(1, false), at(1024, false), at(1025, false)], [10, 13, 13, 16]);
        assert_eq!([at(0, true), at(12_296, true)], [25, 25 + 13 * 3]);
        assert_eq!(f.floor(Asked { suite: AES, ..Asked::plain(true) }).total, 20, "the declared suite's checked floor");
        assert_eq!(f.floor(Asked { suite: AES, ..Asked::plain(false) }).total, 10, "unchecked: the base, whatever the suite");
        let low = Floors { by_suite: [terms(5, 0, 0), terms(5, 0, 0)], ..f };
        assert!(!low.floor(Asked::plain(true)).by_checked, "a checked floor below the base: the base");
        assert_eq!(low.floor(Asked::plain(true)).total, 10);
        assert_eq!(Floors { base: u64::MAX, ..f }.floor(Asked { template_len: 2048, ..Asked::plain(false) }).total, u64::MAX);
    }

    /// The default limits answer what the servers measured send: an api.weather.gov observation (4
    /// records, 5,738 bytes) within them, and an 8 KiB answer from crates.io (records of at most
    /// 1,400 bytes: a ticket, the head, five body records, `close_notify`) whole with its
    /// `close_notify` the record that crosses them, as `Commit` takes; one record fewer (the
    /// control) and its last body record would cross instead. The allowance is what a single
    /// request of them can commit: 7 records, and 8 KiB with the record that crosses them (24,837
    /// bytes: 25 started KiB); a request of them pays the session term alone: the owner's 67 and 69
    /// DREGG unchecked, and its suite's checked floor under the check.
    #[test]
    fn the_allowance_is_the_default_limits_of_one_request() {
        use pqtlsn_wire::records::{over_limit, Over};
        let (records, bytes) = request::default_limits(1);
        assert_eq!((records, bytes), (request::DEFAULT_RESPONSE_RECORDS, request::DEFAULT_RESPONSE_BYTES));
        assert_eq!((records, bytes), (7, 8 * 1024));
        let weather = [271usize, 271, 5_172, 24];
        assert_eq!(weather.iter().sum::<usize>(), 5_738);
        assert_eq!(over_limit(weather, u32::from(records), bytes), Over::Within);
        let crates = [223usize, 1_023, 1_400, 1_400, 1_400, 1_400, 1_322, 24];
        assert_eq!(crates.iter().sum::<usize>(), 8 * 1024);
        assert_eq!(over_limit(crates, u32::from(records), bytes), Over::Crossed { at: 7 }, "close_notify crosses");
        assert_eq!(over_limit(crates, u32::from(records) - 1, bytes), Over::Past, "a body record crosses, close_notify is past it");
        assert_eq!((ALLOWANCE_RECORDS, ALLOWANCE_KIB, EXPECTED_KIB, EXPECTED_RECORDS), (7, 25, 5, 3));
        assert_eq!(pqtlsn_wire::records::committed_ceiling(bytes), 8 * 1024 + 16_645);
        for (f, base) in [(Floors::SEAT, d(67, 0)), (Floors::PROVER, d(69, 0))] {
            for suite in SUITES {
                let fl = f.floor(Asked { suite, ..Asked::plain(true) });
                assert_eq!((fl.extra_records, fl.extra_kib, fl.total), (0, 0, f.of_suite(suite).checked), "{f:?}");
                assert_eq!(f.floor(Asked { suite, ..Asked::plain(false) }).total, base);
            }
            assert_eq!(f.per_kb, d(4, 20));
        }
        assert_eq!(request::default_limits(4), (28, 32 * 1024));
        assert_eq!(request::default_limits(32), (224, request::MAX_BUFFER), "within the largest");
    }

    /// A batch pays per request after the first, per response record beyond the allowance under
    /// the check only, and per KiB beyond it of what the limit lets a prover commit, at its
    /// declared suite's rates; a single request with the default limits pays the session term
    /// alone (the control).
    #[test]
    fn a_batch_and_its_limits_add_their_terms() {
        let f = Floors { base: 100, per_kb: 0, per_request: 7, by_suite: [terms(150, 11, 2), terms(120, 1, 1)] };
        assert_eq!(f.floor(Asked::plain(true)).total, 150);
        assert_eq!(f.floor(Asked::plain(false)).total, 100);
        let batch = Asked { requests: 22, max_records: 70, max_bytes: 66_000, ..Asked::plain(true) };
        let fl = f.floor(batch);
        // 66,000 bytes and the 16,645 of the crossing record: 81 started KiB.
        let (records, kib) = (70 - ALLOWANCE_RECORDS, 81 - ALLOWANCE_KIB);
        assert_eq!((fl.extra_requests, fl.extra_records, fl.extra_kib), (21, records, kib));
        assert_eq!(fl.total, 150 + 21 * 7 + records * 11 + kib * 2);
        assert_eq!(f.floor(Asked { suite: AES, ..batch }).total, 120 + 21 * 7 + records + kib, "AES-128-GCM's rates");
        let unchecked = f.floor(Asked { checked: false, ..batch });
        assert_eq!((unchecked.extra_records, unchecked.total), (0, 100 + 21 * 7 + kib * 2), "the check's record term goes, the bytes' stays");
        // Within the allowance: nothing more.
        assert_eq!(f.floor(Asked { max_records: 1, max_bytes: 100, ..Asked::plain(true) }).total, 150);
    }

    /// An undeclared limit is the largest, and its floor the largest limits' (R11): far above a
    /// request that declares the default limits, under either suite.
    #[test]
    fn an_undeclared_limit_floors_as_the_largest() {
        for suite in SUITES {
            let largest = Asked { max_records: request::LARGEST_RECORDS, max_bytes: request::MAX_BUFFER, suite, ..Asked::plain(true) };
            for f in [Floors::SEAT, Floors::PROVER] {
                let t = f.of_suite(suite);
                let declared = f.floor(Asked { suite, ..Asked::plain(true) }).total;
                let undeclared = f.floor(largest).total;
                let kib = (66_580u64 + 16_645).div_ceil(1024) - ALLOWANCE_KIB;
                assert_eq!(undeclared - declared, (256 - ALLOWANCE_RECORDS) * t.per_response_record + kib * t.per_response_kb);
                assert!(undeclared > 2 * declared, "{f:?} {suite}");
            }
        }
    }

    /// A 12 kB pool template's stock floors are well above a 1 kB template's: an offer made for
    /// the one is refused for the other, by both parties.
    #[test]
    fn a_twelve_kilobyte_template_costs_its_kilobytes() {
        let (one, twelve) = (Asked { template_len: 120, ..Asked::plain(true) }, Asked { template_len: 12_296, ..Asked::plain(true) });
        for f in [Floors::SEAT, Floors::PROVER] {
            assert_eq!(f.floor(twelve).total - f.floor(one).total, 12 * f.per_kb);
            assert_eq!(f.floor(one).total, f.of_suite(CHACHA).checked + d(4, 20));
        }
    }

    /// Review W4 F2: the record that crosses the byte limit is priced. A checked request of three
    /// records and a one-byte limit lets a prover commit one record of 16,645 bytes past it
    /// (`over_limit`'s `Crossed`), which the seat books and the relay carries; its fee is priced on
    /// those 16,646 bytes: within the 25 KiB the session term covers, whose traffic the model
    /// prices past the measured 5 KiB of the expected response. A limit of 64 KiB pays for 64 KiB
    /// and the crossing record. The basis is the program's: the largest limit's is what `Commit`
    /// takes.
    #[test]
    fn the_record_that_crosses_the_byte_limit_is_priced() {
        use pqtlsn_wire::records::committed_ceiling;
        let tiny = Asked { max_records: 3, max_bytes: 1, ..Asked::plain(true) };
        assert_eq!(committed_ceiling(tiny.max_bytes), 16_646);
        assert!(committed_kib(tiny.max_bytes) * KIB >= 16_645 && committed_kib(tiny.max_bytes) <= ALLOWANCE_KIB);
        for p in [cost::SEAT, cost::PROVER] {
            let flow = cost::flow_lamports(&p.flow);
            assert_eq!(ALLOWANCE_KIB - EXPECTED_KIB, 20);
            assert_eq!(cost::floors(&p).base, cost::term(&p, cost::SESSION_KB + 20 * PER_RESPONSE_KIB_KB[0], flow));
            assert!(cost::floors(&p).base > cost::term(&p, cost::SESSION_KB, flow), "the allowance past the expected response is priced");
        }
        let big = Asked { max_records: 3, max_bytes: 64 * 1024, ..Asked::plain(true) };
        assert_eq!(Floors::SEAT.floor(big).extra_kib, (64 * 1024 + 16_645u64).div_ceil(1024) - ALLOWANCE_KIB);
        assert_eq!(committed_ceiling(request::MAX_BUFFER), u64::from(request::MAX_COMMITTED));
    }

    /// Under the check the session term covers, at the declared suite's rates, the records the
    /// default limit lets a prover commit past the expected response (the allowance's four and the
    /// one that crosses it) and the [`MAX_FOLLOWED_KEY_UPDATES`] (two) server `KeyUpdate`s the
    /// check follows at most (Review W4 F1): the stock checked floor's surcharge over the session
    /// floor is the model's, which covers the check, those records and two updates (within a DREGG
    /// of the two-figure rounding). AES-128-GCM's check costs less in every term, so its checked
    /// floor is below ChaCha20-Poly1305's.
    #[test]
    fn a_checked_floor_covers_its_records_and_two_followed_key_updates() {
        assert_eq!(MAX_FOLLOWED_KEY_UPDATES, 2);
        for i in 0..2 {
            assert_eq!(
                (cost::allowance_kb(true, i), cost::allowance_kb(false, i)),
                ((7 + 1 - 3) * PER_RESPONSE_RECORD_KB[i] + 20 * PER_RESPONSE_KIB_KB[0], 20 * PER_RESPONSE_KIB_KB[0])
            );
            const {
                assert!(
                    PER_RESPONSE_RECORD_KB[1] < PER_RESPONSE_RECORD_KB[0]
                        && PER_RESPONSE_KIB_KB[1] < PER_RESPONSE_KIB_KB[0]
                        && KEY_UPDATE_KB[1] < KEY_UPDATE_KB[0]
                )
            };
            let two = MAX_FOLLOWED_KEY_UPDATES as u64 * KEY_UPDATE_KB[i];
            for (p, f) in [(cost::SEAT, Floors::SEAT), (cost::PROVER, Floors::PROVER)] {
                let flow = cost::flow_lamports(&p.flow);
                let (m, t) = (cost::floors(&p), f.by_suite[i]);
                assert_eq!(m.by_suite[i].checked, cost::term(&p, cost::checked_kb(i) + cost::allowance_kb(true, i) + two, flow));
                assert_eq!(t.checked - f.base, m.by_suite[i].checked - m.base);
                let check_records_and_updates = cost::term(&p, cost::checked_kb(i) - cost::SESSION_KB + 5 * PER_RESPONSE_RECORD_KB[i] + two, 0);
                assert!(t.checked - f.base + DREGG >= check_records_and_updates, "{f:?}: {check_records_and_updates}");
            }
        }
        for f in [Floors::SEAT, Floors::PROVER] {
            assert!(f.of_suite(AES).checked < f.of_suite(CHACHA).checked);
            assert!(f.of_suite(AES).per_response_record < f.of_suite(CHACHA).per_response_record);
        }
    }

    /// Opening is one flat rate a KiB beyond the allowance, the same whatever the suite, the
    /// queries and the records, on both floors: an unchecked request of 256 records floors as its
    /// twin of one record, and a further KiB adds its traffic and [`cost::OPEN_LAMPORTS_PER_KIB`]
    /// (and the prover's upload). The rate is above the costliest body measured (884.1 units a byte)
    /// by at least 10%, and above a record's own cost spread over the least bytes a record holds.
    #[test]
    fn opening_is_one_rate_a_kib_whatever_the_suite_queries_and_records() {
        let one = Asked { max_records: 1, ..Asked::plain(false) };
        let many = Asked { max_records: request::LARGEST_RECORDS, ..one };
        for (p, f) in [(cost::SEAT, Floors::SEAT), (cost::PROVER, Floors::PROVER)] {
            assert_eq!(f.floor(many).total, f.floor(one).total);
            for i in 0..2 {
                assert_eq!(f.by_suite[i].per_response_kb, cost::term(&p, PER_RESPONSE_KIB_KB[i], p.flow.per_response_kib));
            }
        }
        assert_eq!(cost::PROVER.flow.per_response_kib - cost::SEAT.flow.per_response_kib, cost::UPLOAD_LAMPORTS_PER_KIB);
        // 10% above the costliest body; a record's own units over its least 22 bytes.
        const { assert!(cost::OPEN_CU_PER_BYTE * 10_000 >= 8_841 * 1_100 && cost::OPEN_CU_PER_BYTE * 22 >= 8_443) };
    }

    #[test]
    fn a_request_account_is_read_for_its_template_check_count_limits_and_suite() {
        let mut d = [0u8; request::HEAD_LEN];
        d[..8].copy_from_slice(&request::MAGIC);
        d[request::TEMPLATE_LEN..request::TEMPLATE_LEN + 2].copy_from_slice(&12_296u16.to_le_bytes());
        d[request::CHECK] = request::CHECK_TAGS | request::CHECK_CLOSE;
        d[request::N_REQUESTS] = 22;
        d[request::SUITE] = AES;
        d[request::MAX_RESPONSE_RECORDS..request::MAX_RESPONSE_RECORDS + 2].copy_from_slice(&70u16.to_le_bytes());
        d[request::MAX_RESPONSE_BYTES..request::MAX_RESPONSE_BYTES + 4].copy_from_slice(&66_000u32.to_le_bytes());
        assert_eq!(
            Asked::of_request(&d),
            Some(Asked { template_len: 12_296, checked: true, requests: 22, max_records: 70, max_bytes: 66_000, suite: AES })
        );
        d[request::CHECK] = 0;
        assert_eq!(Asked::of_request(&d).map(|a| a.checked), Some(false));
        assert_eq!(Asked::of_request(&d[..100]), None);
    }
}
