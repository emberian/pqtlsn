//! `pqtlsn-sol status`: whether a deployment is healthy, read from the chain and from the daemons'
//! own state, as one verdict an operator or a cron job acts on (`docs/OPERATING.md`).
//!
//! What is watched comes from the profile: its seats (`seats.<name>.account`), its keypair, its
//! prover's bond, and its `[status]` table ([`Watch`]): the owners whose every seat counts (an
//! attested seat gets a new account at each boot and each new key, so it is found by its owner),
//! more seats, the Intel platforms whose collateral the program must hold, wallets with their
//! floors, and the daemons' PID files and logs on this machine.
//!
//! Every check gives a [`Finding`] of a [`Level`]; the verdict is the worst of them, and the exit
//! status 0 (healthy), 1 (a warning) or 2 (failing), so `pqtlsn-sol status || notify` works. Each
//! finding's `code` is stable and documented in `docs/OPERATING.md`. Nothing here writes to the
//! chain.

use crate::ctx::Ctx;
use crate::net::addr;
use crate::profile::Res;
use pqtlsn_attest::collateral as col;
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::attest as wa;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

// --- What is watched (the profile's `[status]`) --------------------------------------------------

/// The profile's `[status]` table. Everything is optional: with none, the profile's own seats,
/// keypair and prover are watched.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    /// Owners (base58) whose every seat is watched: an attested seat's account is made at its boot
    /// and at each new key, so its owner is what stays.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    /// More seats (base58) beside the profile's own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seats: Vec<String>,
    /// Intel platforms whose collateral the program must hold: an FMSPC in hex, with
    /// `:processor` when its PCK certificates come from the PCK Processor CA (default: the
    /// Platform CA). The platforms of the watched attested seats are added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fmspc: Vec<String>,
    /// A RELEASED request still unopened this many slots after its release end is stuck
    /// (default [`STUCK_SLOTS`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stuck_slots: Option<u64>,
    /// Wallets and their floors.
    #[serde(default, rename = "wallet", skip_serializing_if = "Vec::is_empty")]
    pub wallets: Vec<WalletWatch>,
    /// Daemons on this machine.
    #[serde(default, rename = "daemon", skip_serializing_if = "Vec::is_empty")]
    pub daemons: Vec<DaemonWatch>,
}

/// A wallet: warned below `min_sol` SOL or `min_dregg` DREGG, failing below a fifth of
/// `min_sol` (about 2,000 signatures at the default floor).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletWatch {
    pub name: String,
    pub address: String,
    #[serde(default = "default_min_sol")]
    pub min_sol: f64,
    #[serde(default)]
    pub min_dregg: f64,
}

fn default_min_sol() -> f64 {
    DEFAULT_MIN_SOL
}

/// The SOL floor of a wallet that names none: 0.05 SOL, 10,000 signatures at 5,000 lamports.
pub const DEFAULT_MIN_SOL: f64 = 0.05;

/// What a daemon is: the word its command line must hold ([`DaemonKind::expect`]) and the log
/// events that count as its errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonKind {
    Seat,
    Supervisor,
    Prover,
    Keeper,
    Relay,
    Collateral,
    Other,
}

impl DaemonKind {
    /// What the process's command line holds when its PID file names it.
    #[must_use]
    pub const fn expect(self) -> &'static str {
        match self {
            Self::Seat => "seat",
            Self::Supervisor => "supervise",
            Self::Prover => "prover",
            Self::Keeper => "keep",
            Self::Relay => "relay",
            Self::Collateral => "collateral",
            Self::Other => "",
        }
    }
}

/// A daemon on this machine: its PID file (the process must be running, and its command line hold
/// `expect`), its log (warned when quiet for `stale_s`, and on error lines in the last hour).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonWatch {
    pub name: String,
    pub kind: DaemonKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
}

/// Default [`Watch::stuck_slots`]: 900 slots, six minutes at 400 ms. A seat's release carries the
/// first `Open` and its requester or prover opens the rest at once.
pub const STUCK_SLOTS: u64 = 900;

// --- Findings ------------------------------------------------------------------------------------

/// How bad a finding is. The verdict is the worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

impl Level {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warning",
            Self::Fail => "failing",
        }
    }

    /// The exit status: 0, 1, 2.
    #[must_use]
    pub const fn exit(self) -> u8 {
        self as u8
    }
}

/// One thing that is not as it should be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    /// Stable, documented in `docs/OPERATING.md`.
    pub code: &'static str,
    /// What it is about (an address, a daemon's name, a collateral item).
    pub subject: String,
    pub detail: String,
}

fn warn(code: &'static str, subject: impl Into<String>, detail: impl Into<String>) -> Finding {
    Finding { level: Level::Warn, code, subject: subject.into(), detail: detail.into() }
}

fn fail(code: &'static str, subject: impl Into<String>, detail: impl Into<String>) -> Finding {
    Finding { level: Level::Fail, code, subject: subject.into(), detail: detail.into() }
}

// --- Time ----------------------------------------------------------------------------------------

/// The chain's time when the snapshot was taken, and its slot length.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub slot: u64,
    pub unix: i64,
    /// Milliseconds a slot, measured (`getRecentPerformanceSamples`) or the typical
    /// (`timing::TYPICAL_SLOT_MS`).
    pub slot_ms: u64,
}

impl Now {
    /// `slots` from now as seconds at the measured slot length.
    #[must_use]
    pub fn secs(&self, slots: u64) -> u64 {
        slots.saturating_mul(self.slot_ms) / 1000
    }
}

/// `s` seconds as a person reads it: `3 d 4 h`, `5 h 12 min`, `40 s`.
#[must_use]
pub fn span(s: i64) -> String {
    let (neg, s) = (s < 0, s.unsigned_abs());
    let t = if s >= 86_400 {
        format!("{} d {} h", s / 86_400, s % 86_400 / 3600)
    } else if s >= 3600 {
        format!("{} h {} min", s / 3600, s % 3600 / 60)
    } else if s >= 60 {
        format!("{} min", s / 60)
    } else {
        format!("{s} s")
    };
    if neg {
        format!("{t} ago")
    } else {
        t
    }
}

fn iso(unix: i64) -> String {
    crate::out::iso_date(u64::try_from(unix).unwrap_or(0))
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn i64_at(d: &[u8], at: usize) -> i64 {
    d.get(at..at + 8).map_or(0, |b| i64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
}

fn a32(d: &[u8], at: usize) -> Address {
    d.get(at..at + 32).map_or([0; 32], |b| b.try_into().expect("32 bytes"))
}

// --- Seats ---------------------------------------------------------------------------------------

/// The attestation record of an attested seat, as status reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub valid_until: i64,
    /// When the record was last registered (its appraisal's time).
    pub registered: i64,
    pub endpoint: String,
    pub fmspc: [u8; 6],
    /// 1 the PCK Platform CA, 2 the Processor CA.
    pub pck_ca: u8,
    pub status: u8,
    pub image: [u8; 32],
}

impl Record {
    /// The record of attestation account bytes `d`, if it is one.
    #[must_use]
    pub fn of(d: &[u8]) -> Option<Self> {
        use wa::{appraisal as ap, attestation as at};
        let a = wa::record_appraisal(d)?;
        let raw = &d[at::ENDPOINT..at::ENDPOINT + 64];
        let endpoint = String::from_utf8_lossy(&raw[..raw.iter().position(|&b| b == 0).unwrap_or(64)]).into_owned();
        Some(Self {
            valid_until: i64_at(d, at::VALID_UNTIL),
            registered: i64_at(a, ap::UNIX),
            endpoint,
            fmspc: a[ap::FMSPC..ap::FMSPC + 6].try_into().expect("6 bytes"),
            pck_ca: a[ap::PCK_CA],
            status: a[ap::STATUS],
            image: a[ap::IMAGE..ap::IMAGE + 32].try_into().expect("32 bytes"),
        })
    }
}

/// A seat as status reads it from its account (and its attestation record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatState {
    pub address: Address,
    /// Its name in the profile, or how it was found (`owner <address>`, `[status] seats`).
    pub name: String,
    pub owner: Address,
    pub expiry: u64,
    pub height: usize,
    pub leaves_used: usize,
    /// The seat account's `ATTESTED_UNTIL` (0 for a seat never attested).
    pub attested_until: u32,
    pub record: Option<Record>,
    /// The `host:port` it is reached at (the profile's `tcp`, or the attestation's endpoint hint).
    pub endpoint: Option<String>,
}

impl SeatState {
    /// The seat of account bytes `d` at `address`, if they are a seat's.
    #[must_use]
    pub fn of(address: Address, name: String, d: &[u8], att: Option<&[u8]>, endpoint: Option<String>) -> Option<Self> {
        let height = st::height_of(d)?;
        let leaves = pqtlsn_sol_wire::jorts::leaves(height);
        let bitmap = &d[st::LEAVES..st::LEAVES + leaves.div_ceil(8)];
        let record = att.and_then(Record::of);
        let endpoint = endpoint.or_else(|| record.as_ref().map(|r| r.endpoint.clone()).filter(|e| !e.is_empty()));
        Some(Self {
            address,
            name,
            owner: a32(d, st::OWNER),
            expiry: u64_at(d, st::EXPIRY),
            height,
            leaves_used: bitmap.iter().map(|b| b.count_ones() as usize).sum(),
            attested_until: u32_at(d, st::ATTESTED_UNTIL),
            record,
            endpoint,
        })
    }

    #[must_use]
    pub const fn attested(&self) -> bool {
        self.attested_until != 0
    }

    #[must_use]
    pub fn leaves(&self) -> usize {
        pqtlsn_sol_wire::jorts::leaves(self.height)
    }
}

/// What the requests on-chain say of one seat ([`Requests`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeatRequests {
    /// Release ends of the requests committed with it and not released.
    pub committed_release_ends: Vec<u64>,
    /// Requests that struck it within the last day (opened again since).
    pub struck_recently: usize,
}

/// A seat's role among its owner's seats: an attested identity is replaced by a successor at the
/// same endpoint (a new key, a reboot), and the one registered last at an endpoint is current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A plain seat, or the current identity at its endpoint.
    Current,
    /// An attested seat whose endpoint a later registration took: retired, waiting to be closed.
    Superseded,
}

/// Wall time below which a plain seat's key expiry warns: a week, counted at the fastest slot.
pub const EXPIRY_WARN_S: u64 = 7 * 86_400;
/// An attested seat's registration warns when it counts for less than this: renewals every 12
/// hours leave about 36.
pub const ATTESTED_WARN_S: i64 = 86_400;

/// The findings of one seat and its report row. `probe` is the TCP probe's result (`None`: not
/// probed).
#[must_use]
pub fn seat_findings(s: &SeatState, role: Role, req: &SeatRequests, now: &Now, probe: Option<Result<(), String>>) -> (Value, Vec<Finding>) {
    use pqtlsn_sol_wire::timing;
    let mut f = Vec::new();
    let subject = format!("seat {} ({})", base58(&s.address), s.name);
    let slots_left = s.expiry.saturating_sub(now.slot);
    let left = s.leaves().saturating_sub(s.leaves_used);
    let current = role == Role::Current;
    let closable = crate::attested_seat::closable(&req.committed_release_ends, now.slot);
    if current {
        if now.slot > s.expiry {
            f.push(fail("seat_expired", &subject, format!("its key expired at slot {} ({} slots ago)", s.expiry, now.slot - s.expiry)));
        } else if !s.attested() && slots_left.saturating_mul(timing::FASTEST_SLOT_MS) / 1000 < EXPIRY_WARN_S {
            f.push(warn(
                "seat_expiring",
                &subject,
                format!(
                    "its key expires at slot {} (in {slots_left} slots, at least {})",
                    s.expiry,
                    span((slots_left * timing::FASTEST_SLOT_MS / 1000) as i64)
                ),
            ));
        }
        if left == 0 {
            let detail = format!("all {} leaves of its key are taken", s.leaves());
            f.push(if s.attested() {
                warn("seat_key_spent", &subject, detail + "; its supervisor starts a successor")
            } else {
                fail("seat_key_spent", &subject, detail)
            });
        } else if !s.attested() && left * 10 < s.leaves() {
            f.push(warn("seat_leaves_low", &subject, format!("{left} of {} leaves left", s.leaves())));
        }
        if s.attested() {
            let until = i64::from(s.attested_until);
            if until <= now.unix {
                f.push(fail(
                    "seat_attestation_lapsed",
                    &subject,
                    format!(
                        "its attestation lapsed at {} ({}): no Commit takes its endorsement until a registration lands",
                        iso(until),
                        span(until - now.unix)
                    ),
                ));
            } else if until - now.unix < ATTESTED_WARN_S {
                f.push(warn(
                    "seat_attestation_short",
                    &subject,
                    format!(
                        "its attestation counts until {} ({} left); renewals every 12 h leave about 36 h: a renewal has not landed",
                        iso(until),
                        span(until - now.unix)
                    ),
                ));
            }
        }
        if let Some(Err(e)) = &probe {
            f.push(fail("seat_unreachable", &subject, format!("{}: {e}", s.endpoint.as_deref().unwrap_or("?"))));
        }
    } else if closable {
        f.push(warn(
            "seat_unclosed",
            &subject,
            "a later identity serves its endpoint and nothing it endorsed can still be released: its supervisor's closer closes it within 5 minutes (or `pqtlsn-sol seat close` with the owner's keypair)",
        ));
    }
    if req.struck_recently > 0 {
        f.push(warn(
            "seat_struck",
            &subject,
            format!("struck from {} request(s) in the last day: it endorsed and did not release in time", req.struck_recently),
        ));
    }
    let mut row = json!({
        "address": base58(&s.address),
        "name": s.name,
        "owner": base58(&s.owner),
        "role": if current { "current" } else { "superseded" },
        "expiry_slot": s.expiry,
        "expiry_slots_left": slots_left,
        "expiry_in_s": now.secs(slots_left),
        "leaves": s.leaves(),
        "leaves_used": s.leaves_used,
        "leaves_left": left,
        "attested_until_unix": s.attested_until,
        "committed_unreleased": req.committed_release_ends.len(),
        "struck_last_day": req.struck_recently,
        "endpoint": s.endpoint,
        "reachable": probe.as_ref().map(Result::is_ok),
    });
    if let Some(r) = &s.record {
        row["record"] = json!({
            "valid_until_unix": r.valid_until,
            "registered_unix": r.registered,
            "fmspc": pqtlsn_crypto::hex(&r.fmspc),
            "tcb_status": r.status,
            "image": pqtlsn_crypto::hex(&r.image),
        });
    }
    (row, f)
}

/// Each seat's role among the seats of its owner: of the attested seats that share an endpoint,
/// the one registered last is current, the others superseded. A seat with no record, or no
/// endpoint, is current.
#[must_use]
pub fn roles(seats: &[SeatState]) -> Vec<Role> {
    seats
        .iter()
        .map(|s| match &s.record {
            Some(r) if !r.endpoint.is_empty() => {
                let later = seats.iter().any(|o| {
                    o.address != s.address
                        && o.owner == s.owner
                        && o.record.as_ref().is_some_and(|q| q.endpoint == r.endpoint && (q.registered, o.address) > (r.registered, s.address))
                });
                if later {
                    Role::Superseded
                } else {
                    Role::Current
                }
            }
            _ => Role::Current,
        })
        .collect()
}

/// An owner none of whose seats can serve now: none current, unexpired, and (if attested) with a
/// registration that counts.
#[must_use]
pub fn owner_findings(owner: &Address, seats: &[SeatState], roles: &[Role], now: &Now) -> Vec<Finding> {
    let serving = seats
        .iter()
        .zip(roles)
        .any(|(s, r)| s.owner == *owner && *r == Role::Current && now.slot <= s.expiry && (!s.attested() || i64::from(s.attested_until) > now.unix));
    if serving {
        Vec::new()
    } else {
        vec![fail(
            "owner_no_live_seat",
            format!("owner {}", base58(owner)),
            "no seat of this owner can serve now (none, all expired, or every attestation lapsed)",
        )]
    }
}

// --- Requests ------------------------------------------------------------------------------------

/// How much of each request account status reads: the head through [`rq::ATTEMPT`].
pub const REQUEST_SLICE: usize = rq::ATTEMPT + 4;

/// The requests on-chain that concern the watched seats and wallets.
#[derive(Clone, Debug, Default)]
pub struct Requests {
    pub seen: usize,
    /// What the requests say of each watched seat.
    pub per_seat: std::collections::BTreeMap<Address, SeatRequests>,
    pub stuck: Vec<Value>,
    pub findings: Vec<Finding>,
}

/// One request head (the first [`REQUEST_SLICE`] bytes), against the watched seats and
/// requesters: stuck findings and per-seat facts into `out`.
pub fn request_findings(address: &Address, d: &[u8], now: &Now, stuck_slots: u64, seats: &[Address], requesters: &[Address], out: &mut Requests) {
    if d.len() < REQUEST_SLICE || d[..8] != rq::MAGIC {
        return;
    }
    out.seen += 1;
    let state = d[rq::STATE];
    let serving = a32(d, rq::SEAT);
    let requester = a32(d, rq::REQUESTER);
    let ours_seat = serving != [0; 32] && seats.contains(&serving);
    let ours = ours_seat || requesters.contains(&requester);
    let end = rq::release_end(u64_at(d, rq::COMMIT_BY));
    let n = usize::from(d[rq::N_SEATS]).min(rq::MAX_SEATS);
    let opened = u64_at(d, rq::OPENED_SLOT);
    for i in 0..n {
        let s = a32(d, rq::SEATS + 32 * i);
        if !seats.contains(&s) {
            continue;
        }
        let e = out.per_seat.entry(s).or_default();
        if d[rq::STRUCK] & (1 << i) != 0 && opened.saturating_add(pqtlsn_sol_wire::timing::DAY_SLOTS) >= now.slot {
            e.struck_recently += 1;
        }
    }
    if state == rq::COMMITTED && serving != [0; 32] {
        if seats.contains(&serving) {
            out.per_seat.entry(serving).or_default().committed_release_ends.push(end);
        }
        if now.slot > end && ours {
            let subject = format!("request {}", base58(address));
            let detail =
                format!("COMMITTED and not released by its release end, slot {end} ({} slots ago); seat {}", now.slot - end, base58(&serving));
            out.findings.push(if ours_seat { fail("request_unreleased", subject, detail) } else { warn("request_unreleased", subject, detail) });
            out.stuck.push(json!({"request": base58(address), "state": "COMMITTED", "release_end": end, "seat": base58(&serving)}));
        }
    }
    if state == rq::RELEASED && ours && now.slot > end.saturating_add(stuck_slots) {
        let subject = format!("request {}", base58(address));
        let past = now.slot - end;
        let settles_unopened = end.saturating_add(rq::OPEN_GRACE);
        let detail = format!(
            "RELEASED and not opened to its conclusion {past} slots after its release end (slot {end}); at slot {settles_unopened} it settles unopened and pays nobody; `pqtlsn-sol request open {}` finishes it",
            base58(address)
        );
        out.findings.push(if past > rq::OPEN_GRACE / 2 {
            fail("request_unopened", subject, detail)
        } else {
            warn("request_unopened", subject, detail)
        });
        out.stuck.push(json!({"request": base58(address), "state": "RELEASED", "release_end": end, "seat": base58(&serving)}));
    }
}

// --- Collateral ----------------------------------------------------------------------------------

/// One collateral document the program holds, by its dates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Doc {
    /// `TCB info 00806f050000`, `QE identity`, `PCK CRL (platform)`, `root CRL`.
    pub label: String,
    pub account: Address,
    /// Its issue date (a CRL's thisUpdate); `None` if the account is missing or unreadable.
    pub issued: Option<i64>,
    pub next_update: Option<i64>,
    /// Whether the program's age bound applies (every document but the root CRL).
    pub aged: bool,
}

/// Collateral older than this has gone a keeper round past its refresh: a keeper posts a document
/// once the chain's copy is `attest::REFRESH_AGE_S` (3 days) old, at its next round, and rounds are
/// at most `KEEP_EVERY_S` (12 hours) apart.
#[must_use]
pub fn collateral_due_age() -> i64 {
    crate::attest::REFRESH_AGE_S + crate::collateral::KEEP_EVERY_S as i64
}

/// The findings of the documents a registration is checked against, and their report rows.
#[must_use]
pub fn collateral_findings(docs: &[Doc], now: &Now) -> (Value, Vec<Finding>) {
    let max_age = pqtlsn_attest::MAX_COLLATERAL_AGE_S;
    let mut f = Vec::new();
    let mut rows = Vec::new();
    let mut next_post: Option<i64> = None;
    let mut lapses: Option<i64> = None;
    for d in docs {
        let subject = format!("{} {}", d.label, base58(&d.account));
        let Some(issued) = d.issued else {
            f.push(fail("collateral_missing", &subject, "the program holds no such document: registrations on this platform are refused"));
            rows.push(json!({"item": d.label, "account": base58(&d.account), "held": false}));
            continue;
        };
        let age = now.unix - issued;
        let mut row = json!({"item": d.label, "account": base58(&d.account), "held": true, "issued_unix": issued, "age_s": age});
        if let Some(n) = d.next_update {
            row["next_update_unix"] = json!(n);
            if now.unix > n {
                f.push(fail("collateral_stale", &subject, format!("past its nextUpdate {}: the program refuses it", iso(n))));
            } else if !d.aged && n - now.unix < 7 * 86_400 {
                f.push(warn("collateral_due", &subject, format!("its nextUpdate is {} ({} left)", iso(n), span(n - now.unix))));
            }
        }
        if d.aged {
            let due = issued + crate::attest::REFRESH_AGE_S;
            let lapse = issued + max_age;
            row["refresh_at_unix"] = json!(due);
            row["refused_from_unix"] = json!(lapse);
            next_post = Some(next_post.map_or(due, |n| n.min(due)));
            lapses = Some(lapses.map_or(lapse, |l| l.min(lapse)));
            if age > max_age {
                f.push(fail(
                    "collateral_stale",
                    &subject,
                    format!(
                        "issued {} ({} old), over the program's {} days: every registration on this platform is refused",
                        iso(issued),
                        span(age),
                        max_age / 86_400
                    ),
                ));
            } else if age > collateral_due_age() {
                f.push(warn(
                    "collateral_due",
                    &subject,
                    format!(
                        "issued {} ({} old): a keeper posts Intel's reissue at 3 days, so none has run since; registrations are refused from {} ({} from now)",
                        iso(issued),
                        span(age),
                        iso(lapse),
                        span(lapse - now.unix)
                    ),
                ));
            }
        }
        rows.push(row);
    }
    (json!({"items": rows, "next_post_due_unix": next_post, "refused_from_unix": lapses}), f)
}

/// The documents a registration on platform `(fmspc, pck_ca)` is checked against, read from the
/// program's accounts: its TCB info, the QE identity, its PCK CA's CRL and the root CRL.
pub fn platform_docs(chain: &crate::net::Chain, platforms: &[([u8; 6], u8)]) -> Res<Vec<Doc>> {
    use crate::attest::{ca_address, crl_address, qe_address, tcb_address};
    let program = chain.base_program();
    let cas = chain.program_accounts(&program, json!([{"memcmp": {"offset": 0, "bytes": base58(&wa::ca::MAGIC)}}]))?;
    let ca_of = |kind: u8| {
        cas.iter().find_map(|(a, d)| {
            let r = d.get(wa::ca::RECORD..wa::ca::RECORD + wa::ca::RECORD_LEN)?;
            let ca = col::Ca::new(r).ok()?;
            (ca.kind() == kind && *a == ca_address(&program, &ca.key())).then_some(*a)
        })
    };
    let mut docs: Vec<(String, Address, u8)> = Vec::new();
    let mut kinds: Vec<u8> = Vec::new();
    for (fmspc, pck) in platforms {
        docs.push((format!("TCB info {}", pqtlsn_crypto::hex(fmspc)), tcb_address(&program, fmspc), 4));
        if !kinds.contains(pck) {
            kinds.push(*pck);
        }
    }
    if !platforms.is_empty() {
        docs.push(("QE identity".into(), qe_address(&program), 5));
        for k in &kinds {
            let label = format!("PCK CRL ({})", if *k == col::CA_PROCESSOR { "processor" } else { "platform" });
            match ca_of(*k) {
                Some(ca) => docs.push((label, crl_address(&program, &ca), 3)),
                // No CA of that kind held: its CRL cannot be either.
                None => docs.push((label, [0; 32], 0)),
            }
        }
        docs.push(("root CRL".into(), crl_address(&program, &wa::ROOT_ISSUER), 2));
    }
    let accounts = chain.accounts(&docs.iter().map(|(_, a, _)| *a).collect::<Vec<_>>())?;
    Ok(docs
        .into_iter()
        .zip(accounts)
        .map(|((label, account, kind), acc)| {
            let data = acc.filter(|a| a.owner == program).map(|a| a.data);
            let (issued, next_update) = data.as_deref().and_then(|d| doc_dates(kind, d)).map_or((None, None), |(i, n)| (Some(i), Some(n)));
            Doc { label, account, issued, next_update, aged: kind != 2 }
        })
        .collect())
}

/// `(issued, next_update)` of a held document's account bytes: kind 2/3 a CRL, 4 a TCB info, 5
/// the QE identity.
#[must_use]
pub fn doc_dates(kind: u8, d: &[u8]) -> Option<(i64, i64)> {
    match kind {
        2 | 3 => {
            if d.get(..8)? != wa::crl::MAGIC {
                return None;
            }
            let n = usize::from(u16::from_le_bytes(d.get(wa::crl::DER_LEN..wa::crl::DER)?.try_into().ok()?));
            let c = pqtlsn_attest::x509::Crl::parse(d.get(wa::crl::DER..wa::crl::DER + n)?).ok()?;
            Some((c.this_update, c.next_update))
        }
        4 => {
            if d.get(..8)? != wa::tcb::MAGIC {
                return None;
            }
            let t = col::TcbInfo::new(d.get(wa::tcb::BODY..)?).ok()?;
            Some((t.issue(), t.next_update()))
        }
        5 => {
            if d.get(..8)? != wa::qe::MAGIC {
                return None;
            }
            let q = col::QeIdentity::new(d.get(wa::qe::BODY..)?).ok()?;
            Some((q.issue(), q.next_update()))
        }
        _ => None,
    }
}

/// `00806f050000` or `00806f050000:processor` as `(fmspc, pck_ca)`.
pub fn parse_platform(s: &str) -> Res<([u8; 6], u8)> {
    let (f, ca) = s.split_once(':').unwrap_or((s, "platform"));
    let fmspc = pqtlsn_crypto::parse_hex_array::<6>(f).ok_or_else(|| format!("status.fmspc {s}: 12 hex digits"))?;
    let ca = match ca {
        "platform" => col::CA_PLATFORM,
        "processor" => col::CA_PROCESSOR,
        _ => return Err(format!("status.fmspc {s}: the CA is platform or processor")),
    };
    Ok((fmspc, ca))
}

// --- Wallets -------------------------------------------------------------------------------------

/// The findings of one wallet with `lamports` and `dregg` (base units; `None`: no DREGG account).
#[must_use]
pub fn wallet_findings(w: &WalletWatch, lamports: u64, dregg: Option<u64>) -> (Value, Vec<Finding>) {
    let min = (w.min_sol * 1e9) as u64;
    let min_dregg = (w.min_dregg * 1e6) as u64;
    let subject = format!("wallet {} ({})", w.address, w.name);
    let sol = lamports as f64 / 1e9;
    let mut f = Vec::new();
    if lamports < min / 5 {
        f.push(fail("wallet_empty", &subject, format!("{sol:.4} SOL, under a fifth of its floor {} SOL: its transactions stop soon", w.min_sol)));
    } else if lamports < min {
        f.push(warn("wallet_low", &subject, format!("{sol:.4} SOL, under its floor {} SOL", w.min_sol)));
    }
    if min_dregg > 0 && dregg.unwrap_or(0) < min_dregg {
        f.push(warn(
            "wallet_low_dregg",
            &subject,
            format!("{} DREGG, under its floor {}", crate::out::dregg(dregg.unwrap_or(0)), crate::out::dregg(min_dregg)),
        ));
    }
    (json!({"name": w.name, "address": w.address, "lamports": lamports, "dregg": dregg, "min_sol": w.min_sol, "min_dregg": w.min_dregg}), f)
}

// --- Daemons -------------------------------------------------------------------------------------

/// The log events that count as a daemon's errors (besides any line with an `error` field):
/// a seat or supervisor that cannot register, read the chain, read the host's input or fetch
/// Intel's collateral.
pub const ERROR_EVENTS: &[&str] =
    &["register_refused", "chain_unread", "host_input_missing", "closer_unready", "collateral_unfetched", "collateral_refused", "identity_crashed"];

/// What status saw of a daemon on this machine.
#[derive(Clone, Debug, Default)]
pub struct DaemonSeen {
    /// The PID its file names, and that process's command line (`None`: no such process).
    pub pid: Option<(u32, Option<String>)>,
    /// Why the PID file could not be read.
    pub pid_error: Option<String>,
    /// The log's last modification (Unix seconds) and its tail.
    pub log: Option<(i64, String)>,
    pub log_error: Option<String>,
}

/// The findings of one daemon at Unix time `now`.
#[must_use]
pub fn daemon_findings(d: &DaemonWatch, seen: &DaemonSeen, now: i64) -> (Value, Vec<Finding>) {
    let subject = format!("daemon {}", d.name);
    let mut f = Vec::new();
    let expect = d.expect.clone().unwrap_or_else(|| d.kind.expect().to_string());
    let mut alive = None;
    if d.pid_file.is_some() {
        match (&seen.pid, &seen.pid_error) {
            (_, Some(e)) => f.push(fail("daemon_down", &subject, e.clone())),
            (Some((pid, None)), _) => f.push(fail("daemon_down", &subject, format!("its PID file names {pid}, and no such process runs"))),
            (Some((pid, Some(cmd))), _) if !cmd.contains(&expect) => {
                f.push(fail("daemon_down", &subject, format!("its PID file names {pid}, which runs `{cmd}`, not a {expect} process (a PID reused)")));
            }
            (Some((pid, Some(_))), _) => alive = Some(*pid),
            (None, None) => f.push(fail("daemon_down", &subject, "no PID")),
        }
    }
    let mut row = json!({"name": d.name, "kind": d.kind, "pid": alive, "running": d.pid_file.as_ref().map(|_| alive.is_some())});
    if let Some(e) = &seen.log_error {
        f.push(warn("daemon_quiet", &subject, e.clone()));
    }
    if let Some((mtime, tail)) = &seen.log {
        row["log_written_unix"] = json!(mtime);
        if let Some(stale) = d.stale_s {
            if now - mtime > stale as i64 {
                f.push(warn("daemon_quiet", &subject, format!("its log was last written {}, more than {} ago", iso(*mtime), span(stale as i64))));
            }
        }
        let lines: Vec<Value> = tail.lines().filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok()).filter(Value::is_object).collect();
        let recent = |v: &Value| v["t"].as_i64().is_none_or(|t| now * 1000 - t <= 3_600_000);
        if d.kind != DaemonKind::Relay {
            let errors: Vec<&Value> = lines
                .iter()
                .filter(|v| {
                    recent(v) && (v.get("error").is_some_and(|e| !e.is_null()) || v["ev"].as_str().is_some_and(|e| ERROR_EVENTS.contains(&e)))
                })
                .collect();
            if let Some(last) = errors.last() {
                let what = last["ev"].as_str().or(last["event"].as_str()).unwrap_or("error");
                let why = last["error"].as_str().unwrap_or("");
                f.push(warn("daemon_errors", &subject, format!("{} error line(s) in its log's last hour; the last: {what} {why}", errors.len())));
            }
            row["errors_last_hour"] = json!(errors.len());
        } else {
            let (r, rf) = relay_findings(&subject, &lines, now);
            row["relay"] = r;
            f.extend(rf);
        }
    }
    (row, f)
}

/// The relay's egress budget from its log lines (`pqtlsn_cli::relay_host`'s events, each stamped
/// `t` in milliseconds): the day's budget from its last `start`, the bytes sent today from its
/// last `spliced` of this UTC day. New sessions are refused once what is spent and a session's cap
/// pass the budget.
#[must_use]
pub fn relay_findings(subject: &str, lines: &[Value], now: i64) -> (Value, Vec<Finding>) {
    let start = lines.iter().rev().find(|v| v["event"] == "start");
    let budget = start.and_then(|v| v["egress_per_day"].as_u64());
    let cap = start.and_then(|v| v["session_cap"].as_u64()).unwrap_or(0);
    let today = now.div_euclid(86_400);
    let spent = lines
        .iter()
        .rev()
        .find(|v| v["event"] == "spliced")
        .filter(|v| v["t"].as_i64().is_some_and(|t| t.div_euclid(86_400_000) == today))
        .and_then(|v| v["egress_spent_today"].as_u64())
        .unwrap_or(0);
    let mut f = Vec::new();
    if let Some(b) = budget {
        if spent.saturating_add(cap) > b {
            f.push(fail("relay_budget_spent", subject, format!("{spent} of {b} bytes sent today: new sessions are refused until 00:00 UTC")));
        } else if spent.saturating_mul(10) >= b.saturating_mul(8) {
            f.push(warn("relay_budget_low", subject, format!("{spent} of {b} bytes sent today (80% or more)")));
        }
    }
    (json!({"egress_per_day": budget, "egress_spent_today": spent, "session_cap": cap}), f)
}

/// What this machine says of daemon `d`: its PID file's process and its log's tail.
#[must_use]
pub fn look_at(d: &DaemonWatch) -> DaemonSeen {
    let mut seen = DaemonSeen::default();
    if let Some(p) = &d.pid_file {
        match std::fs::read_to_string(p)
            .map_err(|e| format!("{}: {e}", p.display()))
            .and_then(|t| t.trim().parse::<u32>().map_err(|_| format!("{}: not a PID", p.display())))
        {
            Ok(pid) => seen.pid = Some((pid, command_line(pid))),
            Err(e) => seen.pid_error = Some(e),
        }
    }
    if let Some(l) = &d.log {
        match tail(l, 64 * 1024) {
            Ok(x) => seen.log = Some(x),
            Err(e) => seen.log_error = Some(e),
        }
    }
    seen
}

/// The command line of process `pid` (`None`: no such process). Read, never signalled: from
/// `/proc` on Linux, `ps` on macOS, and on Windows (which has neither) the process's
/// `Win32_Process` CIM instance, by PowerShell.
#[must_use]
pub fn command_line(pid: u32) -> Option<String> {
    if cfg!(windows) {
        let query = format!("(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine");
        let o = std::process::Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &query]).output().ok()?;
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        return (o.status.success() && !s.is_empty()).then_some(s);
    }
    if let Ok(b) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let s = String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string();
        return (!s.is_empty()).then_some(s);
    }
    if std::path::Path::new("/proc/self").exists() {
        return None;
    }
    // No procfs (macOS): ps.
    let o = std::process::Command::new("ps").args(["-p", &pid.to_string(), "-o", "command="]).output().ok()?;
    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
    (o.status.success() && !s.is_empty()).then_some(s)
}

/// The last `max` bytes of the file at `p` (from a line start) and its modification time.
fn tail(p: &std::path::Path, max: u64) -> Res<(i64, String)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let meta = f.metadata().map_err(|e| format!("{}: {e}", p.display()))?;
    let mtime = meta.modified().ok().and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
    let len = meta.len();
    f.seek(SeekFrom::Start(len.saturating_sub(max))).map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    f.read_to_end(&mut b).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&b).into_owned();
    let text = if len > max { text.split_once('\n').map_or(String::new(), |(_, r)| r.to_string()) } else { text };
    Ok((mtime, text))
}

/// Whether `endpoint` (`host:port`) accepts a TCP connection within `timeout`.
pub fn probe(endpoint: &str, timeout: Duration) -> Result<(), String> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = endpoint.to_socket_addrs().map_err(|e| format!("resolve: {e}"))?.collect();
    let mut last = "no address".to_string();
    for a in addrs {
        match std::net::TcpStream::connect_timeout(&a, timeout) {
            Ok(_) => return Ok(()),
            Err(e) => last = format!("{a}: {e}"),
        }
    }
    Err(last)
}

// --- The whole report ----------------------------------------------------------------------------

/// What `status` found.
#[derive(Clone, Debug)]
pub struct Report {
    pub profile: String,
    pub now: Now,
    pub seats: Vec<Value>,
    pub collateral: Value,
    pub wallets: Vec<Value>,
    pub requests: Value,
    pub daemons: Vec<Value>,
    pub findings: Vec<Finding>,
}

impl Report {
    #[must_use]
    pub fn verdict(&self) -> Level {
        self.findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok)
    }

    /// One line a finding: `WARNING wallet_low wallet … : …`.
    #[must_use]
    pub fn summary(&self) -> Vec<String> {
        let mut f: Vec<&Finding> = self.findings.iter().collect();
        f.sort_by_key(|f| std::cmp::Reverse(f.level));
        f.iter().map(|f| format!("{} {} {}: {}", f.level.name().to_uppercase(), f.code, f.subject, f.detail)).collect()
    }

    #[must_use]
    pub fn json(&self) -> Value {
        json!({
            "verdict": self.verdict().name(),
            "exit": self.verdict().exit(),
            "profile": self.profile,
            "slot": self.now.slot,
            "unix": self.now.unix,
            "slot_ms": self.now.slot_ms,
            "findings": self.findings.iter().map(|f| json!({"level": f.level.name(), "code": f.code, "subject": f.subject, "detail": f.detail})).collect::<Vec<_>>(),
            "seats": self.seats,
            "collateral": self.collateral,
            "wallets": self.wallets,
            "requests": self.requests,
            "daemons": self.daemons,
        })
    }

    /// The report as prose lines.
    #[must_use]
    pub fn prose(&self) -> Vec<String> {
        let mut l = vec![format!(
            "{}  {}  slot {}  ({} ms a slot)  {}",
            self.profile,
            iso(self.now.unix),
            self.now.slot,
            self.now.slot_ms,
            self.verdict().name().to_uppercase()
        )];
        for s in &self.seats {
            let mut line = format!(
                "seat {} ({}, {})  key expires in {} slots (~{})  leaves {} of {} used",
                s["address"].as_str().unwrap_or(""),
                s["name"].as_str().unwrap_or(""),
                s["role"].as_str().unwrap_or(""),
                s["expiry_slots_left"],
                span(s["expiry_in_s"].as_i64().unwrap_or(0)),
                s["leaves_used"],
                s["leaves"]
            );
            if let Some(u) = s["attested_until_unix"].as_i64().filter(|u| *u != 0) {
                line.push_str(&format!("  attested until {}", iso(u)));
            }
            if let Some(t) = s["last_activity_unix"].as_i64() {
                line.push_str(&format!("  last transaction {}", iso(t)));
            }
            if let Some(t) = s["last_release_unix"].as_i64() {
                line.push_str(&format!("  last release {}", iso(t)));
            }
            if let Some(r) = s["reachable"].as_bool() {
                line.push_str(if r { "  reachable" } else { "  UNREACHABLE" });
            }
            l.push(line);
        }
        if let Some(items) = self.collateral["items"].as_array() {
            for c in items {
                if c["held"] == true {
                    l.push(format!(
                        "collateral {}  issued {} ({} old){}",
                        c["item"].as_str().unwrap_or(""),
                        iso(c["issued_unix"].as_i64().unwrap_or(0)),
                        span(c["age_s"].as_i64().unwrap_or(0)),
                        c["refused_from_unix"].as_i64().map_or(String::new(), |r| format!("  refused from {}", iso(r)))
                    ));
                } else {
                    l.push(format!("collateral {}  NOT HELD", c["item"].as_str().unwrap_or("")));
                }
            }
            if let Some(n) = self.collateral["next_post_due_unix"].as_i64() {
                l.push(format!("collateral next post due {} (a keeper posts once a document is 3 days old)", iso(n)));
            }
        }
        for w in &self.wallets {
            l.push(format!(
                "wallet {} ({})  {:.4} SOL{}",
                w["address"].as_str().unwrap_or(""),
                w["name"].as_str().unwrap_or(""),
                w["lamports"].as_u64().unwrap_or(0) as f64 / 1e9,
                w["dregg"].as_u64().map_or(String::new(), |d| format!("  {} DREGG", crate::out::dregg(d)))
            ));
        }
        l.push(format!("requests  {} read, {} stuck", self.requests["seen"], self.requests["stuck"].as_array().map_or(0, Vec::len)));
        for d in &self.daemons {
            l.push(format!(
                "daemon {} ({})  {}{}",
                d["name"].as_str().unwrap_or(""),
                d["kind"].as_str().unwrap_or(""),
                match d["running"].as_bool() {
                    Some(true) => format!("running (PID {})", d["pid"]),
                    Some(false) => "NOT RUNNING".to_string(),
                    None => "no PID file".to_string(),
                },
                d["log_written_unix"].as_i64().map_or(String::new(), |t| format!("  log written {}", iso(t)))
            ));
            if let Some(r) = d.get("relay").filter(|r| !r.is_null()) {
                l.push(format!("  relay egress today {} of {} bytes", r["egress_spent_today"], r["egress_per_day"]));
            }
        }
        if self.findings.is_empty() {
            l.push("healthy".into());
        } else {
            l.push("findings:".into());
            l.extend(self.summary().into_iter().map(|s| format!("  {s}")));
        }
        l
    }
}

/// Options of one look.
#[derive(Clone, Debug)]
pub struct Opts {
    /// Probe each current seat's endpoint over TCP.
    pub probe: bool,
    pub probe_timeout: Duration,
    /// Read each seat's newest transactions for its last release.
    pub history: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Self { probe: true, probe_timeout: Duration::from_secs(5), history: true }
    }
}

/// The measured slot length (`getRecentPerformanceSamples`), or the typical one.
fn slot_ms(chain: &crate::net::Chain) -> u64 {
    let typical = pqtlsn_sol_wire::timing::TYPICAL_SLOT_MS;
    let Ok(v) = chain.call("getRecentPerformanceSamples", json!([6])) else { return typical };
    let (mut slots, mut secs) = (0u64, 0u64);
    for s in v.as_array().into_iter().flatten() {
        slots += s["numSlots"].as_u64().unwrap_or(0);
        secs += s["samplePeriodSecs"].as_u64().unwrap_or(0);
    }
    (secs * 1000).checked_div(slots).unwrap_or(typical)
}

/// The newest transactions that name `seat`: the last one's time, and the last `Release`'s among
/// the newest few (`None` where the endpoint does not serve the method).
fn history(chain: &crate::net::Chain, seat: &Address) -> (Option<i64>, Option<i64>) {
    let Ok(v) = chain.call("getSignaturesForAddress", json!([base58(seat), {"limit": 10, "commitment": chain.commitment()}])) else {
        return (None, None);
    };
    let list = v.as_array().cloned().unwrap_or_default();
    let last = list.iter().find_map(|s| s["blockTime"].as_i64());
    let program = base58(&chain.base_program());
    let release = list.iter().filter(|s| s["err"].is_null()).take(5).find_map(|s| {
        let sig = s["signature"].as_str()?;
        let t = chain
            .call("getTransaction", json!([sig, {"encoding": "json", "commitment": chain.commitment(), "maxSupportedTransactionVersion": 0}]))
            .ok()?;
        let keys = t["transaction"]["message"]["accountKeys"].as_array()?;
        let is_release = t["transaction"]["message"]["instructions"].as_array()?.iter().any(|ix| {
            let p = ix["programIdIndex"].as_u64().and_then(|i| keys.get(i as usize)).and_then(Value::as_str);
            let data = ix["data"].as_str().and_then(pqtlsn_sol_seat::chain::base58_decode);
            p == Some(program.as_str()) && data.and_then(|d| d.first().copied()) == Some(pqtlsn_sol_wire::ix::RELEASE)
        });
        if is_release {
            t["blockTime"].as_i64().or(s["blockTime"].as_i64())
        } else {
            None
        }
    });
    (last, release)
}

/// The seats watched: the profile's own (with an account), `[status] seats`, and every seat of
/// each `[status] owners` key.
fn watched_seats(ctx: &Ctx, w: &Watch) -> Res<Vec<(Address, String, Option<String>)>> {
    let mut out: Vec<(Address, String, Option<String>)> = Vec::new();
    let add = |a: Address, name: String, tcp: Option<String>, out: &mut Vec<(Address, String, Option<String>)>| {
        if !out.iter().any(|(x, ..)| *x == a) {
            out.push((a, name, tcp));
        }
    };
    for (name, s) in &ctx.profile.seats {
        if let Some(acc) = &s.account {
            add(addr(&format!("seats.{name}.account"), acc)?, name.clone(), s.tcp.clone(), &mut out);
        }
    }
    for s in &w.seats {
        add(addr("status.seats", s)?, "[status] seats".into(), None, &mut out);
    }
    let program = ctx.base();
    for o in &w.owners {
        let owner = addr("status.owners", o)?;
        let found = ctx.chain.program_accounts(
            &program,
            json!([{"memcmp": {"offset": 0, "bytes": base58(&st::MAGIC)}}, {"memcmp": {"offset": st::OWNER, "bytes": base58(&owner)}}]),
        )?;
        for (a, _) in found {
            add(a, format!("owner {}", &o[..o.len().min(8)]), None, &mut out);
        }
    }
    Ok(out)
}

/// The wallets watched: `[status] wallet`, and the profile's keypair (its prover's bond as its
/// DREGG floor when it runs a prover) unless listed.
fn watched_wallets(ctx: &Ctx, w: &Watch) -> Vec<WalletWatch> {
    let mut list = w.wallets.clone();
    if let Ok(k) = ctx.keypair() {
        let a = base58(&k.address());
        if !list.iter().any(|x| x.address == a) {
            let min_dregg = ctx.profile.prover.as_ref().map_or(0.0, |p| p.max_bond as f64 / 1e6);
            list.push(WalletWatch { name: "the profile's keypair".into(), address: a, min_sol: DEFAULT_MIN_SOL, min_dregg });
        }
    }
    list
}

/// Look once: the chain, then this machine.
pub fn gather(ctx: &Ctx, w: &Watch, o: &Opts) -> Report {
    let mut findings = Vec::new();
    let now = match ctx.chain.clock() {
        Ok((slot, unix)) => Now { slot, unix, slot_ms: slot_ms(&ctx.chain) },
        Err(e) => {
            findings.push(fail("chain_unread", ctx.profile.rpc.join(" "), e));
            let unix = pcs_now();
            let mut r = Report {
                profile: ctx.name.clone(),
                now: Now { slot: 0, unix, slot_ms: 0 },
                seats: vec![],
                collateral: Value::Null,
                wallets: vec![],
                requests: Value::Null,
                daemons: vec![],
                findings,
            };
            r.findings.extend(profile_findings(&ctx.profile));
            local(w, &mut r);
            return r;
        }
    };
    let mut report = Report {
        profile: ctx.name.clone(),
        now,
        seats: vec![],
        collateral: Value::Null,
        wallets: vec![],
        requests: Value::Null,
        daemons: vec![],
        findings: vec![],
    };
    if let Err(e) = chain_part(ctx, w, o, &mut report) {
        report.findings.push(fail("chain_unread", ctx.profile.rpc.join(" "), e));
    }
    report.findings.extend(profile_findings(&ctx.profile));
    local(w, &mut report);
    report
}

/// The profile's own findings: a seat entry or prover section that writes a fee floor for
/// ChaCha20-Poly1305 alone (`crate::profile::one_suite_floors`), which leaves requests declaring
/// AES-128-GCM at the stock floor.
#[must_use]
pub fn profile_findings(p: &crate::profile::Profile) -> Vec<Finding> {
    use crate::profile::one_suite_floors_line;
    let seats = p.seats.iter().filter_map(|(n, s)| one_suite_floors_line(&s.one_suite_floors()).map(|l| (format!("seats.{n}"), l)));
    let prover = p.prover.as_ref().and_then(|x| one_suite_floors_line(&x.one_suite_floors())).map(|l| ("prover".to_string(), l));
    seats.chain(prover).map(|(subject, line)| warn("floors_one_suite", format!("profile {subject}"), line)).collect()
}

fn pcs_now() -> i64 {
    crate::pcs::unix_now()
}

/// The daemons on this machine.
fn local(w: &Watch, r: &mut Report) {
    let unix = pcs_now();
    for d in &w.daemons {
        let (row, f) = daemon_findings(d, &look_at(d), unix);
        r.daemons.push(row);
        r.findings.extend(f);
    }
}

fn chain_part(ctx: &Ctx, w: &Watch, o: &Opts, r: &mut Report) -> Res<()> {
    let now = r.now;
    let program = ctx.base();
    // Seats and their records.
    let watched = watched_seats(ctx, w)?;
    let addrs: Vec<Address> = watched.iter().map(|(a, ..)| *a).collect();
    let records: Vec<Address> = addrs.iter().map(|a| crate::attest::attestation_address(&program, a)).collect();
    let accounts = ctx.chain.accounts(&addrs)?;
    let atts = ctx.chain.accounts(&records)?;
    let mut seats = Vec::new();
    for (((a, name, tcp), acc), att) in watched.iter().zip(accounts).zip(atts) {
        let data = acc.filter(|x| x.owner == program).map(|x| x.data);
        let att = att.filter(|x| x.owner == program).map(|x| x.data);
        match data.as_deref().and_then(|d| SeatState::of(*a, name.clone(), d, att.as_deref(), tcp.clone())) {
            Some(s) => seats.push(s),
            None => r.findings.push(fail(
                "seat_missing",
                format!("seat {} ({name})", base58(a)),
                "no seat account there (closed, never created, or another cluster)",
            )),
        }
    }
    // Requests: every request head of the program, once.
    let stuck_slots = w.stuck_slots.unwrap_or(STUCK_SLOTS);
    let wallets = watched_wallets(ctx, w);
    let requesters: Vec<Address> = wallets.iter().filter_map(|x| addr("wallet", &x.address).ok()).collect();
    let heads = ctx.chain.call(
        "getProgramAccounts",
        json!([base58(&program), {"encoding": "base64", "commitment": ctx.chain.commitment(),
            "dataSlice": {"offset": 0, "length": REQUEST_SLICE},
            "filters": [{"memcmp": {"offset": 0, "bytes": base58(&rq::MAGIC)}}]}]),
    )?;
    let mut reqs = Requests::default();
    let seat_addrs: Vec<Address> = seats.iter().map(|s| s.address).collect();
    for e in heads.as_array().into_iter().flatten() {
        let Some(a) = e["pubkey"].as_str().and_then(|s| addr("pubkey", s).ok()) else { continue };
        let Some(d) = e["account"]["data"][0].as_str().and_then(|s| pqtlsn_crypto::base64_decode(s.as_bytes())) else { continue };
        request_findings(&a, &d, &now, stuck_slots, &seat_addrs, &requesters, &mut reqs);
    }
    r.requests = json!({"seen": reqs.seen, "stuck": reqs.stuck, "stuck_after_slots": stuck_slots});
    r.findings.extend(std::mem::take(&mut reqs.findings));
    // Each seat.
    let roles = roles(&seats);
    for (s, role) in seats.iter().zip(&roles) {
        let probed = (o.probe && *role == Role::Current).then(|| s.endpoint.as_deref().map(|e| probe(e, o.probe_timeout))).flatten();
        let (mut row, f) = seat_findings(s, *role, reqs.per_seat.get(&s.address).unwrap_or(&SeatRequests::default()), &now, probed);
        if o.history {
            let (last, release) = history(&ctx.chain, &s.address);
            row["last_activity_unix"] = json!(last);
            row["last_release_unix"] = json!(release);
        }
        r.seats.push(row);
        r.findings.extend(f);
    }
    for o in &w.owners {
        let owner = addr("status.owners", o)?;
        r.findings.extend(owner_findings(&owner, &seats, &roles, &now));
    }
    // Collateral: the configured platforms and those of the current attested seats.
    let mut platforms: Vec<([u8; 6], u8)> = w.fmspc.iter().map(|s| parse_platform(s)).collect::<Res<_>>()?;
    for (s, role) in seats.iter().zip(&roles) {
        if let (Some(rec), Role::Current) = (&s.record, role) {
            let p = (rec.fmspc, if rec.pck_ca == col::CA_PROCESSOR { col::CA_PROCESSOR } else { col::CA_PLATFORM });
            if !platforms.contains(&p) {
                platforms.push(p);
            }
        }
    }
    let docs = platform_docs(&ctx.chain, &platforms)?;
    let (c, f) = collateral_findings(&docs, &now);
    r.collateral = c;
    r.findings.extend(f);
    // Wallets.
    let waddrs: Vec<Address> = wallets.iter().map(|x| addr(&format!("wallet {}", x.name), &x.address)).collect::<Res<_>>()?;
    let sol = ctx.chain.accounts(&waddrs)?;
    let mint = ctx.mint()?;
    let tokens: Vec<Address> = waddrs.iter().map(|a| crate::associated_token(a, &mint)).collect();
    let dregg = ctx.chain.accounts(&tokens)?;
    for ((wl, s), t) in wallets.iter().zip(sol).zip(dregg) {
        let (row, f) = wallet_findings(wl, s.map_or(0, |a| a.lamports), t.map(|a| crate::token::amount(&a.data)));
        r.wallets.push(row);
        r.findings.extend(f);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{command_line, daemon_findings, look_at, DaemonKind, DaemonWatch, Level};

    /// A process that runs a minute, its command line marked by `61`.
    fn sleeper() -> std::process::Child {
        let mut c = if cfg!(windows) {
            let mut c = std::process::Command::new("ping");
            c.args(["-n", "61", "127.0.0.1"]);
            c
        } else {
            let mut c = std::process::Command::new("sleep");
            c.arg("61");
            c
        };
        c.stdout(std::process::Stdio::null()).spawn().unwrap()
    }

    /// A PID file's process is read by its command line while it runs (on Windows through
    /// `Win32_Process`), and once it has ended the daemon is reported down, not running.
    #[test]
    fn a_daemons_pid_is_running_while_it_runs_and_down_once_it_ended() {
        let d = std::env::temp_dir().join(format!("pqtlsn-status-pid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut child = sleeper();
        let pid = child.id();
        // On Linux, `Command::spawn` returns once `begin_new_exec` closes the O_CLOEXEC error
        // pipe, before `create_elf_tables` populates `/proc/{pid}/cmdline`; wait briefly for
        // the new image's argv to appear.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let cmd = loop {
            if let Some(cmd) = command_line(pid) {
                break cmd;
            }
            assert!(std::time::Instant::now() < deadline, "no command line for the running {pid}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert!(cmd.contains("61"), "{cmd}");
        let pid_file = d.join("seat.pid");
        std::fs::write(&pid_file, format!("{pid}\n")).unwrap();
        let w = DaemonWatch {
            name: "sleeper".into(),
            kind: DaemonKind::Other,
            pid_file: Some(pid_file),
            log: None,
            stale_s: None,
            expect: Some("61".into()),
        };
        let (row, f) = daemon_findings(&w, &look_at(&w), 0);
        assert_eq!((row["running"].as_bool(), f.len()), (Some(true), 0), "{row} {f:?}");
        // This test's own child, by the handle that started it.
        child.kill().unwrap();
        child.wait().unwrap();
        // Its handle closed too: Windows keeps a process with an open handle.
        drop(child);
        assert_eq!(command_line(pid), None, "{pid} ended");
        let (row, f) = daemon_findings(&w, &look_at(&w), 0);
        assert_eq!(row["running"].as_bool(), Some(false), "{row}");
        assert!(f.iter().any(|f| f.level == Level::Fail && f.code == "daemon_down" && f.detail.contains("no such process")), "{f:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
