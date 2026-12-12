//! Profiles: one file, `profiles.toml`, read by every `pqtlsn-sol` command, so the RPC, the
//! programs, the keypair and the commitment are written once per cluster and never on a command
//! line.
//!
//! The file is `$PQTLSN_SOL_HOME/profiles.toml` (default `~/.config/pqtlsn-sol/profiles.toml`), or
//! the file `--profiles` names. The profile is the one `--profile` names, else `PQTLSN_SOL_PROFILE`,
//! else the file's `default`. Every table refuses a key it does not know: a mistyped key is an
//! error, never a silent default.
//!
//! ```toml
//! default = "local"
//! [local]
//! cluster    = "local"
//! rpc        = ["http://127.0.0.1:18899"]
//! genesis    = "…"              # recorded by init; every command checks it against the endpoints
//! commitment = "confirmed"      # the one level every command reads AND sends at (a seat's release
//!                               # reads are finalized, always)
//! keypair    = "~/.config/pqtlsn-sol/local.json"
//! token      = "auto"           # the keypair's associated DREGG account, created by init
//! mint = "…"; builder = "…"
//! programs   = { base = "…", escrow = "…", lockfile = "…", sentry = "…", feeds = "…" }
//! [local.seats.mine]
//! account = "…"; tcp = "127.0.0.1:47910"; keys = "~/.config/pqtlsn-sol/local/seat-mine"
//! [local.seats.mine.serve]      # the notary daemon's own configuration (`pqtlsn_cli::daemon::Config`)
//! listen = "0.0.0.0:47910"
//! [local.provers]
//! mine = "…"
//! ```

use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::fees::{Asked, Floors, SuiteFloors};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub type Res<T> = Result<T, String>;

/// Which cluster a profile speaks to: what `init` checks the endpoints' genesis hash against, and
/// what decides whether the mainnet acknowledgement is needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ClusterName {
    /// A validator on this machine (`pqtlsn-sol local up`).
    Local,
    Devnet,
    Mainnet,
}

impl ClusterName {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Devnet => "devnet",
            Self::Mainnet => "mainnet",
        }
    }
}

/// The commitment a profile reads and sends at: one level, so a command never reads at one level
/// what it sent at another (the survey's J2: "not a request account" for an account sent at
/// `confirmed` and read at `finalized`). Not the seat's: a seat reads only at `finalized`
/// ([`pqtlsn_sol_seat::chain::ChainView`]), and a prover waits for its request to be finalized before
/// it reaches the seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Commitment {
    Confirmed,
    Finalized,
}

impl Commitment {
    #[must_use]
    pub const fn chain(self) -> pqtlsn_sol_seat::chain::Commitment {
        match self {
            Self::Confirmed => pqtlsn_sol_seat::chain::Commitment::Confirmed,
            Self::Finalized => pqtlsn_sol_seat::chain::Commitment::Finalized,
        }
    }
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Finalized => "finalized",
        }
    }
}

/// The programs a profile uses, base58. Only `base` is required; a command of an application
/// whose program the profile does not name says so.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Programs {
    pub base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escrow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feeds: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<String>,
}

/// One seat in the address book: its account and how a prover reaches it. A seat this machine runs
/// also has `keys` (the directory of its seeds) and `serve` (the notary daemon's configuration). A
/// seat in a trust domain (the seat image) has `serve` and `attested` and no `account` or `keys`:
/// it makes its keys and its account when it boots.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seat {
    /// The seat account (base58); absent only for an attested seat's own entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// `host:port` of the seat's daemon (TCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<String>,
    /// The relay a browser seat is reached through (`pqtlsn relay`'s prover address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// The relay's registration: the file `pqtlsn relay --registration-out` wrote (hex), read for
    /// every session (it turns when the relay's certificates do). Needed with `relay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_registration: Option<PathBuf>,
    /// How long a prover waits at the relay for this seat to prove its link key (seconds). A link
    /// whose far end presents another key is refused at its hello and the prover waits on for the
    /// seat (review V4: whoever holds the fragment, or the relay itself, must not be able to end
    /// the session), so this bounds that wait too.
    #[serde(default = "default_relay_wait_s", skip_serializing_if = "is_default_relay_wait_s")]
    pub relay_wait_s: u64,
    /// With `relay`: first ask this machine's router to open a port for the prover's own endpoint
    /// (PCP, NAT-PMP, UPnP-IGD), so the tab dials the prover with nobody in the middle; the relay is
    /// dialed at the same time and the tab's fragment names both, the prover's endpoint tried first.
    /// Off unless set: opening a port on the router is the operator's choice, never a default (a
    /// test or a local run must not touch the network's router); off, the relay alone.
    #[serde(default = "default_relay_map_ports", skip_serializing_if = "is_default_relay_map_ports")]
    pub relay_map_ports: bool,
    /// The directory holding this seat's seeds (`link.seed`, `release.seed`, the release key's
    /// journal beside it): present for a seat this machine runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<PathBuf>,
    /// The least seat fee (DREGG base units) this seat works for. The nine floors default to the
    /// stock ones ([`Floors::SEAT`]: a session, under the check, a started KiB of template, a
    /// request after the first, and a response record and a response KiB beyond the allowance):
    /// the owner's session and template floors above the cost `pqtlsn_sol_wire::fees::cost`
    /// models, the rest the model's; 0 in all nine serves any fee.
    #[serde(default = "seat_base", skip_serializing_if = "is_seat_base")]
    pub min_fee: u64,
    /// The least seat fee for a request under the response check, which costs the seat the check's
    /// share of the computation; the greater of it and `min_fee` applies there.
    #[serde(default = "seat_checked", skip_serializing_if = "is_seat_checked")]
    pub min_fee_checked: u64,
    /// Added to the least seat fee for every started KiB of a pool request's template (a
    /// session's request phase grows with it: about 22 MB of traffic a KiB under the
    /// authenticated engine).
    #[serde(default = "seat_per_kb", skip_serializing_if = "is_seat_per_kb")]
    pub min_fee_per_kb: u64,
    /// Added to the least seat fee for each request of a list after the first (each its own
    /// request record, made and checked in the computation).
    #[serde(default = "seat_per_request", skip_serializing_if = "is_seat_per_request")]
    pub min_fee_per_request: u64,
    /// Added, under the response check, for each record the declared response limit allows beyond
    /// the seven a session's floor covers (`pqtlsn_sol_wire::fees::ALLOWANCE_RECORDS`).
    #[serde(default = "seat_per_response_record", skip_serializing_if = "is_seat_per_response_record")]
    pub min_fee_per_response_record: u64,
    /// Added for each started KiB the declared response limit lets a prover commit (the limit and
    /// the record that crosses it) beyond what a session's floor covers
    /// (`pqtlsn_sol_wire::fees::ALLOWANCE_KIB`): its traffic, and opening it on-chain (the seat
    /// may have to open the whole response itself: a released request nobody opens pays nobody).
    #[serde(default = "seat_per_response_kb", skip_serializing_if = "is_seat_per_response_kb")]
    pub min_fee_per_response_kb: u64,
    /// The three terms above for a request that declares TLS_AES_128_GCM_SHA256
    /// (`pqtlsn_sol_wire::fees::SuiteFloors`), whose response check costs less; those above are
    /// for one declaring TLS_CHACHA20_POLY1305_SHA256.
    #[serde(default = "seat_checked_aes128", skip_serializing_if = "is_seat_checked_aes128")]
    pub min_fee_checked_aes128: u64,
    #[serde(default = "seat_per_response_record_aes128", skip_serializing_if = "is_seat_per_response_record_aes128")]
    pub min_fee_per_response_record_aes128: u64,
    #[serde(default = "seat_per_response_kb_aes128", skip_serializing_if = "is_seat_per_response_kb_aes128")]
    pub min_fee_per_response_kb_aes128: u64,
    /// The most SOL (lamports) `seat run` spends opening one released request to its conclusion
    /// when nobody else has (an unopened release pays the seat nothing,
    /// `crate::finish::open_cost` prices the rest before it starts): the default,
    /// [`crate::finish::SEAT_OPEN_LAMPORTS`], covers the largest request the program admits at
    /// the mainnet image's priority fee; 0 never opens.
    #[serde(default = "seat_open_lamports", skip_serializing_if = "is_seat_open_lamports")]
    pub open_lamports: u64,
    /// The notary daemon's configuration for `seat run` (the same type `pqtlsn notary serve
    /// --config` reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve: Option<pqtlsn_cli::daemon::Config>,
    /// Serve chain-ordered sessions only to these provers: the SHA3-256 (hex) of a prover's
    /// ML-DSA-87 key (the pin `prover run` prints) to the Solana address (base58) it commits
    /// with. Absent: any prover, for a request its own submitter signs for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prover_accounts: BTreeMap<String, String>,
    /// The seat in an Intel TDX trust domain: what the image pins of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested: Option<Attested>,
}

impl Default for Seat {
    fn default() -> Self {
        Self {
            account: None,
            tcp: None,
            relay: None,
            relay_registration: None,
            relay_wait_s: default_relay_wait_s(),
            relay_map_ports: default_relay_map_ports(),
            keys: None,
            min_fee: Floors::SEAT.base,
            min_fee_checked: Floors::SEAT.by_suite[0].checked,
            min_fee_per_kb: Floors::SEAT.per_kb,
            min_fee_per_request: Floors::SEAT.per_request,
            min_fee_per_response_record: Floors::SEAT.by_suite[0].per_response_record,
            min_fee_per_response_kb: Floors::SEAT.by_suite[0].per_response_kb,
            min_fee_checked_aes128: Floors::SEAT.by_suite[1].checked,
            min_fee_per_response_record_aes128: Floors::SEAT.by_suite[1].per_response_record,
            min_fee_per_response_kb_aes128: Floors::SEAT.by_suite[1].per_response_kb,
            open_lamports: seat_open_lamports(),
            serve: None,
            prover_accounts: BTreeMap::new(),
            attested: None,
        }
    }
}

impl Seat {
    /// The least fees this seat works for, by the rule every party prices with.
    #[must_use]
    pub const fn floors(&self) -> Floors {
        Floors {
            base: self.min_fee,
            per_kb: self.min_fee_per_kb,
            per_request: self.min_fee_per_request,
            by_suite: [
                SuiteFloors {
                    checked: self.min_fee_checked,
                    per_response_record: self.min_fee_per_response_record,
                    per_response_kb: self.min_fee_per_response_kb,
                },
                SuiteFloors {
                    checked: self.min_fee_checked_aes128,
                    per_response_record: self.min_fee_per_response_record_aes128,
                    per_response_kb: self.min_fee_per_response_kb_aes128,
                },
            ],
        }
    }

    /// [`one_suite_floors`] of this entry against [`Floors::SEAT`].
    #[must_use]
    pub fn one_suite_floors(&self) -> Vec<(&'static str, &'static str)> {
        one_suite_floors(&self.floors(), &Floors::SEAT)
    }
}

const fn seat_base() -> u64 {
    Floors::SEAT.base
}
const fn seat_checked() -> u64 {
    Floors::SEAT.by_suite[0].checked
}
const fn seat_per_kb() -> u64 {
    Floors::SEAT.per_kb
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_base(v: &u64) -> bool {
    *v == Floors::SEAT.base
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_checked(v: &u64) -> bool {
    *v == Floors::SEAT.by_suite[0].checked
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_per_kb(v: &u64) -> bool {
    *v == Floors::SEAT.per_kb
}
const fn prover_base() -> u64 {
    Floors::PROVER.base
}
const fn prover_checked() -> u64 {
    Floors::PROVER.by_suite[0].checked
}
const fn prover_per_kb() -> u64 {
    Floors::PROVER.per_kb
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_base(v: &u64) -> bool {
    *v == Floors::PROVER.base
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_checked(v: &u64) -> bool {
    *v == Floors::PROVER.by_suite[0].checked
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_per_kb(v: &u64) -> bool {
    *v == Floors::PROVER.per_kb
}

const fn seat_per_request() -> u64 {
    Floors::SEAT.per_request
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_per_request(v: &u64) -> bool {
    *v == Floors::SEAT.per_request
}
const fn seat_per_response_record() -> u64 {
    Floors::SEAT.by_suite[0].per_response_record
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_per_response_record(v: &u64) -> bool {
    *v == Floors::SEAT.by_suite[0].per_response_record
}
const fn seat_per_response_kb() -> u64 {
    Floors::SEAT.by_suite[0].per_response_kb
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_per_response_kb(v: &u64) -> bool {
    *v == Floors::SEAT.by_suite[0].per_response_kb
}
const fn seat_checked_aes128() -> u64 {
    Floors::SEAT.by_suite[1].checked
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_checked_aes128(v: &u64) -> bool {
    *v == Floors::SEAT.by_suite[1].checked
}
const fn seat_per_response_record_aes128() -> u64 {
    Floors::SEAT.by_suite[1].per_response_record
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_per_response_record_aes128(v: &u64) -> bool {
    *v == Floors::SEAT.by_suite[1].per_response_record
}
const fn seat_per_response_kb_aes128() -> u64 {
    Floors::SEAT.by_suite[1].per_response_kb
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_per_response_kb_aes128(v: &u64) -> bool {
    *v == Floors::SEAT.by_suite[1].per_response_kb
}
const fn seat_open_lamports() -> u64 {
    crate::finish::SEAT_OPEN_LAMPORTS
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_seat_open_lamports(v: &u64) -> bool {
    *v == crate::finish::SEAT_OPEN_LAMPORTS
}
const fn prover_per_request() -> u64 {
    Floors::PROVER.per_request
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_per_request(v: &u64) -> bool {
    *v == Floors::PROVER.per_request
}
const fn prover_per_response_record() -> u64 {
    Floors::PROVER.by_suite[0].per_response_record
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_per_response_record(v: &u64) -> bool {
    *v == Floors::PROVER.by_suite[0].per_response_record
}
const fn prover_per_response_kb() -> u64 {
    Floors::PROVER.by_suite[0].per_response_kb
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_per_response_kb(v: &u64) -> bool {
    *v == Floors::PROVER.by_suite[0].per_response_kb
}
const fn prover_checked_aes128() -> u64 {
    Floors::PROVER.by_suite[1].checked
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_checked_aes128(v: &u64) -> bool {
    *v == Floors::PROVER.by_suite[1].checked
}
const fn prover_per_response_record_aes128() -> u64 {
    Floors::PROVER.by_suite[1].per_response_record
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_per_response_record_aes128(v: &u64) -> bool {
    *v == Floors::PROVER.by_suite[1].per_response_record
}
const fn prover_per_response_kb_aes128() -> u64 {
    Floors::PROVER.by_suite[1].per_response_kb
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_prover_per_response_kb_aes128(v: &u64) -> bool {
    *v == Floors::PROVER.by_suite[1].per_response_kb
}

const fn default_relay_wait_s() -> u64 {
    120
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_relay_wait_s(v: &u64) -> bool {
    *v == default_relay_wait_s()
}

const fn default_relay_map_ports() -> bool {
    false
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_relay_map_ports(v: &bool) -> bool {
    *v == default_relay_map_ports()
}

/// A seat in an Intel TDX trust domain (`pqtlsn_sol_client::attested_seat`): at boot it makes its
/// keys in guest memory, reads the chain itself from the profile's `rpc` under `rpc_roots`, takes
/// its owner and fee payer from the host, and registers its quote before it serves. Everything here
/// is in the measured image.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attested {
    /// DER root certificates the RPC endpoints' certificates must chain to (files in the image).
    /// Required: never the general web roots.
    pub rpc_roots: Vec<PathBuf>,
    /// Where the host's input is read, the first that has it: `gce-metadata:<attribute>`,
    /// `fw_cfg:<name>` or `file:<path>`.
    #[serde(default = "default_host_input")]
    pub host_input: Vec<String>,
    /// The release key's journal: a tmpfs (guest memory), for this boot only.
    #[serde(default = "default_journal_dir")]
    pub journal_dir: PathBuf,
    /// Where quotes come from: the platform (`tsm`), or a test platform's (`test`, only in a build
    /// with the test quote device).
    #[serde(default)]
    pub quote_device: QuoteDeviceName,
    /// The test platform's file of TD registers and knobs (default its fw_cfg file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_td: Option<PathBuf>,
    /// The seat key's lifetime in slots from boot (default 17,280,000: at least 30 days).
    #[serde(default = "default_attested_expiry")]
    pub expiry_slots: u64,
}

/// [`Attested::quote_device`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuoteDeviceName {
    #[default]
    Tsm,
    Test,
}

fn default_host_input() -> Vec<String> {
    vec!["gce-metadata:pqtlsn-host".into(), "fw_cfg:opt/pqtlsn/host".into()]
}

fn default_journal_dir() -> PathBuf {
    PathBuf::from("/var/lib/pqtlsn-seat")
}

/// An attested seat key's default lifetime: at least 30 days, slots counted at the fastest
/// plausible slot (`pqtlsn_sol_wire::timing::lasting`), 17,280,000 (43 days at the 215 ms measured on
/// mainnet-beta, 120 at the slowest 600 ms).
const fn default_attested_expiry() -> u64 {
    30 * pqtlsn_sol_wire::timing::DAY_SLOTS
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// `prover run`'s own section: which requests it answers and through which seats. Everything about
/// the chain comes from the profile.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prover {
    /// The least prover fee (DREGG base units) it answers for. The nine floors default to the
    /// stock ones ([`Floors::PROVER`], made as a seat's: [`Seat::min_fee`]); 0 in all nine answers
    /// for any fee.
    #[serde(default = "prover_base", skip_serializing_if = "is_prover_base")]
    pub min_fee: u64,
    /// The least prover fee for a request under the response check (the check's share of the
    /// session is the prover's too); the greater of it and `min_fee` applies there.
    #[serde(default = "prover_checked", skip_serializing_if = "is_prover_checked")]
    pub min_fee_checked: u64,
    /// Added to the least prover fee for every started KiB of the request's template.
    #[serde(default = "prover_per_kb", skip_serializing_if = "is_prover_per_kb")]
    pub min_fee_per_kb: u64,
    /// Added to the least prover fee for each request of a list after the first (each its own
    /// request record, made and checked in the computation).
    #[serde(default = "prover_per_request", skip_serializing_if = "is_prover_per_request")]
    pub min_fee_per_request: u64,
    /// Added, under the response check, for each record the declared response limit allows beyond
    /// the seven a session's floor covers (`pqtlsn_sol_wire::fees::ALLOWANCE_RECORDS`).
    #[serde(default = "prover_per_response_record", skip_serializing_if = "is_prover_per_response_record")]
    pub min_fee_per_response_record: u64,
    /// Added for each started KiB the declared response limit lets a prover commit (the limit and
    /// the record that crosses it) beyond what a session's floor covers
    /// (`pqtlsn_sol_wire::fees::ALLOWANCE_KIB`): uploading and opening it too.
    #[serde(default = "prover_per_response_kb", skip_serializing_if = "is_prover_per_response_kb")]
    pub min_fee_per_response_kb: u64,
    /// The three terms above for a request that declares TLS_AES_128_GCM_SHA256
    /// (`pqtlsn_sol_wire::fees::SuiteFloors`), whose response check costs less; those above are
    /// for one declaring TLS_CHACHA20_POLY1305_SHA256.
    #[serde(default = "prover_checked_aes128", skip_serializing_if = "is_prover_checked_aes128")]
    pub min_fee_checked_aes128: u64,
    #[serde(default = "prover_per_response_record_aes128", skip_serializing_if = "is_prover_per_response_record_aes128")]
    pub min_fee_per_response_record_aes128: u64,
    #[serde(default = "prover_per_response_kb_aes128", skip_serializing_if = "is_prover_per_response_kb_aes128")]
    pub min_fee_per_response_kb_aes128: u64,
    /// The largest bond (DREGG base units) it posts with a commitment.
    #[serde(default = "default_max_bond")]
    pub max_bond: u64,
    /// Server names it answers for; absent: any the seats serve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<Vec<String>>,
    /// Seats (names in `seats`) it proves through; absent: every seat of the profile with a way to
    /// reach it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seats: Vec<String>,
    /// Seconds between rounds when nothing wakes it sooner (`--every-s` overrides it): a request
    /// that opens wakes the next round at once through the RPC websocket (`programSubscribe`), so
    /// this paces the chores, and the looks while the websocket is not there.
    #[serde(default = "default_poll_s")]
    pub poll_s: u64,
    /// The endpoint a seat in a browser tab dials to reach this prover; absent: it serves only the
    /// seats it dials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<ProverDirect>,
    /// The sessions it keeps prepared with its seats ahead of their requests.
    #[serde(default, skip_serializing_if = "ProverWarm::is_default")]
    pub warm: ProverWarm,
}

impl Default for Prover {
    fn default() -> Self {
        Self {
            min_fee: Floors::PROVER.base,
            min_fee_checked: Floors::PROVER.by_suite[0].checked,
            min_fee_per_kb: Floors::PROVER.per_kb,
            min_fee_per_request: Floors::PROVER.per_request,
            min_fee_per_response_record: Floors::PROVER.by_suite[0].per_response_record,
            min_fee_per_response_kb: Floors::PROVER.by_suite[0].per_response_kb,
            min_fee_checked_aes128: Floors::PROVER.by_suite[1].checked,
            min_fee_per_response_record_aes128: Floors::PROVER.by_suite[1].per_response_record,
            min_fee_per_response_kb_aes128: Floors::PROVER.by_suite[1].per_response_kb,
            max_bond: default_max_bond(),
            servers: None,
            seats: Vec::new(),
            poll_s: default_poll_s(),
            direct: None,
            warm: ProverWarm::default(),
        }
    }
}

/// `[<profile>.prover.warm]`: sessions `prover run` keeps prepared with each seat of the profile
/// that it dials (`tcp`), before any request names it (`crate::warm`): links, base OTs,
/// preprocessing, the key share and the stages garbled ahead, so a request it takes runs from its
/// handshake. A seat prepares sessions only for prover keys it lists (this profile's prover pin), or
/// against its puzzle; one that refuses is asked again later and its requests run cold meanwhile.
/// Each held session keeps its whole session's memory (`max_mb` bounds them all).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProverWarm {
    /// Sessions held per seat and per count of `requests`; 0: none.
    #[serde(default = "default_warm_sessions")]
    pub sessions: usize,
    /// The longest a session is held (seconds); 0: the seat's own limit, less half a minute.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ttl_s: u64,
    /// The most memory the held and preparing sessions keep together (MiB, each its session's
    /// booking); the session running a request comes on top.
    #[serde(default = "default_warm_max_mb")]
    pub max_mb: u64,
    /// The longest request record a held session covers (bytes): a request with a longer one runs
    /// cold.
    #[serde(default = "default_warm_max_request_len")]
    pub max_request_len: usize,
    /// The counts of requests it prepares for: a request is bound only to a session of its count.
    #[serde(default = "default_warm_requests")]
    pub requests: Vec<u8>,
    /// The key-exchange group of its sessions' key shares: `hybrid` (X25519MLKEM768), `pure`
    /// (MLKEM1024) or `mlkem768`. A request to a server that completes no handshake in it runs cold.
    #[serde(default)]
    pub group: WarmGroup,
    /// The cipher suites of its sessions, in the order it holds them: `aes128`
    /// (TLS_AES_128_GCM_SHA256, what a checked request declares where its server completes it) and
    /// `chacha20` (TLS_CHACHA20_POLY1305_SHA256, a server without AES-128-GCM, or a request that
    /// names it). With each seat a later suite is prepared only while every earlier one is held,
    /// within `max_mb` and the seat's own caps (a stock seat holds one session per prover key: the
    /// first suite). A request declaring a suite not listed runs cold.
    #[serde(default = "default_warm_suites")]
    pub suites: Vec<WarmSuite>,
}

impl Default for ProverWarm {
    fn default() -> Self {
        Self {
            sessions: default_warm_sessions(),
            ttl_s: 0,
            max_mb: default_warm_max_mb(),
            max_request_len: default_warm_max_request_len(),
            requests: default_warm_requests(),
            group: WarmGroup::default(),
            suites: default_warm_suites(),
        }
    }
}

impl ProverWarm {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The group of [`ProverWarm`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WarmGroup {
    #[default]
    Hybrid,
    Pure,
    Mlkem768,
}

impl WarmGroup {
    #[must_use]
    pub const fn group(self) -> pqtlsn_crypto::tls13::NamedGroup {
        use pqtlsn_crypto::tls13::NamedGroup;
        match self {
            Self::Hybrid => NamedGroup::X25519MlKem768,
            Self::Pure => NamedGroup::MlKem1024,
            Self::Mlkem768 => NamedGroup::MlKem768,
        }
    }
}

const fn default_warm_sessions() -> usize {
    1
}

const fn default_warm_max_mb() -> u64 {
    4096
}

/// A request record of up to 768 bytes (a GET with its headers): each byte of it costs a held
/// session about 83 KiB at both ends, and at 768 a held session and three running ones fill the
/// four places of the stock attested seat's memory.
const fn default_warm_max_request_len() -> usize {
    768
}

/// AES-128-GCM alone: a pool request is checked, and a checked request declares AES-128-GCM where
/// its server completes it (`answer::chain_suites`), and a stock seat holds one prepared session
/// for a prover key, so a second suite would only be refused there.
fn default_warm_suites() -> Vec<WarmSuite> {
    vec![WarmSuite::Aes128]
}

/// A suite of [`ProverWarm::suites`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WarmSuite {
    Aes128,
    Chacha20,
}

impl WarmSuite {
    #[must_use]
    pub const fn suite(self) -> pqtlsn_crypto::tls13::CipherSuite {
        match self {
            Self::Aes128 => pqtlsn_crypto::tls13::CipherSuite::Aes128GcmSha256,
            Self::Chacha20 => pqtlsn_crypto::tls13::CipherSuite::ChaCha20Poly1305Sha256,
        }
    }
}

fn default_warm_requests() -> Vec<u8> {
    vec![1]
}

impl Prover {
    /// The least fees it answers for, by the rule every party prices with.
    #[must_use]
    pub const fn floors(&self) -> Floors {
        Floors {
            base: self.min_fee,
            per_kb: self.min_fee_per_kb,
            per_request: self.min_fee_per_request,
            by_suite: [
                SuiteFloors {
                    checked: self.min_fee_checked,
                    per_response_record: self.min_fee_per_response_record,
                    per_response_kb: self.min_fee_per_response_kb,
                },
                SuiteFloors {
                    checked: self.min_fee_checked_aes128,
                    per_response_record: self.min_fee_per_response_record_aes128,
                    per_response_kb: self.min_fee_per_response_kb_aes128,
                },
            ],
        }
    }

    /// [`one_suite_floors`] of this section against [`Floors::PROVER`].
    #[must_use]
    pub fn one_suite_floors(&self) -> Vec<(&'static str, &'static str)> {
        one_suite_floors(&self.floors(), &Floors::PROVER)
    }
}

/// The suite-dependent floor keys: each TLS_CHACHA20_POLY1305_SHA256 key (unsuffixed, so it reads
/// as if it held for every suite) and its TLS_AES_128_GCM_SHA256 twin.
pub const SUITE_FLOOR_KEYS: [(&str, &str); 3] = [
    ("min_fee_checked", "min_fee_checked_aes128"),
    ("min_fee_per_response_record", "min_fee_per_response_record_aes128"),
    ("min_fee_per_response_kb", "min_fee_per_response_kb_aes128"),
];

/// The pairs of [`SUITE_FLOOR_KEYS`] whose unsuffixed key `floors` moves off `stock` while its
/// `_aes128` twin stays at `stock`: a request declaring AES-128-GCM is then priced at the stock
/// floor, not the one the operator wrote.
#[must_use]
pub fn one_suite_floors(floors: &Floors, stock: &Floors) -> Vec<(&'static str, &'static str)> {
    let [(fc, sc), (fa, sa)] = [(floors.by_suite[0], stock.by_suite[0]), (floors.by_suite[1], stock.by_suite[1])];
    let pairs = [
        (fc.checked != sc.checked, fa.checked == sa.checked),
        (fc.per_response_record != sc.per_response_record, fa.per_response_record == sa.per_response_record),
        (fc.per_response_kb != sc.per_response_kb, fa.per_response_kb == sa.per_response_kb),
    ];
    SUITE_FLOOR_KEYS.iter().zip(pairs).filter(|(_, (moved, kept))| *moved && *kept).map(|(k, _)| *k).collect()
}

/// What the keys [`one_suite_floors`] found mean, in one line, or `None`.
#[must_use]
pub fn one_suite_floors_line(pairs: &[(&str, &str)]) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let set: Vec<&str> = pairs.iter().map(|(c, _)| *c).collect();
    let stock: Vec<&str> = pairs.iter().map(|(_, a)| *a).collect();
    Some(format!(
        "{} set, {} at the stock floor: requests declaring AES-128-GCM are priced at the stock floor; set the _aes128 key(s) too",
        set.join(", "),
        stock.join(", ")
    ))
}

/// `[<profile>.prover.direct]`: the endpoint a seat in a browser tab dials (WebTransport on a UDP
/// port, and wss beside it), so a prover with a public address serves a tab seat with nothing in
/// the middle. `prover run` keeps it open while it runs and serves through it the pool requests
/// that name this prover and list a seat the profile has no entry for: it waits `wait_s` for the
/// link whose far end proves that seat's link key, and refuses every other at its hello. The
/// registration a tab dials (the address, the ticket and the certificate hashes) stays the same
/// while `secret` is kept, apart from the certificate hashes, which turn every six days
/// (`prover registration` prints those ahead).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProverDirect {
    /// The UDP address the WebTransport endpoint binds.
    pub bind: std::net::SocketAddr,
    /// The address tabs dial, if not the bound one (a port forwarded to this machine).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<std::net::SocketAddr>,
    /// How long it waits for the tab of a request it takes up (seconds).
    #[serde(default = "default_direct_wait_s")]
    pub wait_s: u64,
    /// The endpoint's secret file (`secret <hex>`, made on first use); default
    /// `<PQTLSN_SOL_HOME>/<profile>/prover-direct.secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<PathBuf>,
    /// A wss listener beside it, for a tab whose network blocks UDP, or reached through the
    /// operator's own proxy or tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wss: Option<ProverWss>,
    /// Behind a home router: map the WebTransport port (and the wss listener's, when tabs dial it
    /// at its IP address) by PCP, NAT-PMP or UPnP-IGD while `prover run` runs; the registration
    /// then names the router's public address (`pqtlsn_transport::portmap`). Not beside `public`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub map_ports: bool,
}

/// The wss listener of [`ProverDirect`]: where it listens, who terminates TLS (the listener, with
/// an ACME client's PEM files `fullchain` and `privkey`; or, with `behind_proxy`, a proxy on this
/// host that forwards to a loopback `bind`, reporting each browser's address in `client_header`),
/// the URL tabs dial (`url`, `wss://<host>[:port][/prefix]`; default the listener at the
/// registration's IP) and the pages that may dial it (absent: any).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProverWss {
    pub bind: std::net::SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fullchain: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privkey: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub behind_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
}

const fn default_direct_wait_s() -> u64 {
    90
}

/// The default `max_bond`: the bond (a seat fee and its 5% builders' share) of a stock seat's floor
/// for the longest checked template with the default limits declaring ChaCha20-Poly1305 (395.64 DREGG), so the stock daemon
/// serves every such request a client prices for stock seats; an honest prover's bond comes back
/// on every outcome but FAULTED. What a keeper assumes of the provers it lists unless told more
/// (`--prover-max-bond`, `cli::sentry::BatchSizing`).
#[must_use]
pub const fn default_max_bond() -> u64 {
    crate::answer::pool_bond(Floors::SEAT.floor(Asked { template_len: rq::MAX_TEMPLATE, ..Asked::plain(true) }).total)
}

fn default_poll_s() -> u64 {
    5
}

/// What `local up` started, for `local down` and for the next `local up`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Local {
    /// Where `local up` keeps the ledger, the logs and a PID file per process it started
    /// (`validator.pid`, `seat-<name>.pid`): `local down` stops exactly those processes.
    pub dir: PathBuf,
    /// The validator's RPC port.
    pub rpc_port: u16,
}

/// One profile.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub cluster: ClusterName,
    /// JSON-RPC endpoints on distinct hosts (`https://…`, or `http://127.0.0.1:port` for a
    /// validator on this machine). A client read comes from the first that answers, the next tried
    /// when one fails; a seat's reads ([`pqtlsn_sol_seat::chain::ChainView`]) are compared across
    /// them.
    pub rpc: Vec<String>,
    /// The cluster's genesis hash (base58), recorded by `init`.
    pub genesis: String,
    pub commitment: Commitment,
    /// The Solana keypair file (as `solana-keygen` writes it) that signs and pays. Absent only in
    /// an attested seat's image, whose fee payer the host gives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keypair: Option<PathBuf>,
    /// The DREGG token account fees are paid from and to: `"auto"` (the keypair's associated
    /// account) or an address.
    #[serde(default = "auto")]
    pub token: String,
    /// The DREGG mint and the builders' wallet (base58).
    pub mint: String,
    pub builder: String,
    pub programs: Programs,
    /// Micro-lamports per compute unit on every transaction.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub priority_fee: u64,
    /// Root certificates (DER or PEM files) this profile's sessions and server probes check web
    /// servers under instead of the Mozilla roots: a stand-in server's own CA on a local cluster.
    /// A seat checks under its own (`serve.roots`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_roots: Vec<PathBuf>,
    /// Written only by `init --cluster mainnet` after it printed the notice.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acknowledge_mainnet: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub seats: BTreeMap<String, Seat>,
    /// Prover keys by name (base58), for a request only one prover may commit.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prover: Option<Prover>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<Local>,
    /// What `pqtlsn-sol status` watches beyond the profile's own seats, keypair and prover
    /// (`crate::status::Watch`, `docs/OPERATING.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<crate::status::Watch>,
}

fn auto() -> String {
    "auto".into()
}

/// The whole file: `default` and every profile by name.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profiles {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(flatten)]
    pub profiles: BTreeMap<String, Profile>,
}

/// `$PQTLSN_SOL_HOME`, else `~/.config/pqtlsn-sol`, `~` being the user's home directory
/// (`std::env::home_dir`: `$HOME` on Unix, the user's profile directory on Windows, which sets no
/// `HOME`).
#[must_use]
pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("PQTLSN_SOL_HOME") {
        return PathBuf::from(h);
    }
    let user = std::env::home_dir().unwrap_or_else(|| PathBuf::from("."));
    user.join(".config").join("pqtlsn-sol")
}

/// `~/x` (and on Windows `~\x`) made absolute under the user's home directory.
#[must_use]
pub fn expand(p: &Path) -> PathBuf {
    let rest = p.to_str().and_then(|s| s.strip_prefix("~/").or_else(|| if cfg!(windows) { s.strip_prefix("~\\") } else { None }));
    match rest {
        Some(rest) => std::env::home_dir().map_or_else(|| p.to_path_buf(), |h| h.join(rest)),
        None => p.to_path_buf(),
    }
}

impl Profiles {
    /// The file at `path`; an absent file is an empty set of profiles.
    pub fn load(path: &Path) -> Res<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// The profiles in `text`. Each profile is read on its own, so an error points at the line and
    /// names the value it is about (read through the flattened map, every error would point at the
    /// file's first line).
    pub fn parse(text: &str) -> Res<Self> {
        use serde::de::IntoDeserializer;
        let doc = toml::de::DeTable::parse(text).map_err(|e| e.to_string())?;
        let mut out = Self::default();
        for (k, v) in doc.into_inner() {
            let key = k.into_inner().into_owned();
            if key == "default" {
                let at = v.span();
                match v.into_inner() {
                    toml::de::DeValue::String(s) => out.default = Some(s.into_owned()),
                    _ => return Err(format!("default (at byte {}): the name of a profile, a string", at.start)),
                }
                continue;
            }
            let p = Profile::deserialize(v.into_deserializer()).map_err(|mut e| {
                e.set_input(Some(text));
                format!("profile \"{key}\": {e}")
            })?;
            out.profiles.insert(key, p);
        }
        Ok(out)
    }

    /// Write the file (owner-only), replacing it whole through a temporary file beside it.
    pub fn save(&self, path: &Path) -> Res<()> {
        let text = toml::to_string_pretty(self).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let tmp = path.with_extension("toml.tmp");
        crate::keys::write_private(&tmp, text.as_bytes())?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The profile `name` names, else `PQTLSN_SOL_PROFILE`, else the file's default.
    pub fn select(&self, name: Option<&str>, file: &Path) -> Res<(String, &Profile)> {
        let env = std::env::var("PQTLSN_SOL_PROFILE").ok();
        let chosen =
            name.map(str::to_string).or(env).or_else(|| self.default.clone()).ok_or_else(|| {
                format!("no profile chosen and {} names no default: run `pqtlsn-sol init` (or `pqtlsn-sol local up`)", file.display())
            })?;
        let p = self.profiles.get(&chosen).ok_or_else(|| {
            let known: Vec<&str> = self.profiles.keys().map(String::as_str).collect();
            format!("profile \"{chosen}\" is not in {} (it has: {})", file.display(), if known.is_empty() { "none".into() } else { known.join(", ") })
        })?;
        Ok((chosen, p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"
default = "local"
[local]
cluster = "local"
rpc = ["http://127.0.0.1:18899"]
genesis = "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"
commitment = "confirmed"
keypair = "~/.config/pqtlsn-sol/local.json"
mint = "XkeT"
builder = "4BwR"
programs = { base = "FRCM", escrow = "3xQe" }
[local.seats.mine]
account = "HjSg"
tcp = "127.0.0.1:47910"
[local.provers]
mine = "FB5y"
"#;

    #[test]
    fn a_profile_reads_and_writes_back_the_same() {
        let p: Profiles = toml::from_str(ONE).unwrap();
        let (name, local) = p.select(None, Path::new("x")).unwrap();
        assert_eq!((name.as_str(), local.commitment, local.token.as_str()), ("local", Commitment::Confirmed, "auto"));
        assert_eq!(local.seats["mine"].tcp.as_deref(), Some("127.0.0.1:47910"));
        let again: Profiles = toml::from_str(&toml::to_string_pretty(&p).unwrap()).unwrap();
        assert_eq!(again.profiles["local"].programs, local.programs);
    }

    #[test]
    fn a_mistyped_key_is_refused_not_ignored() {
        for (from, to) in [("commitment =", "comitment ="), ("account =", "acount ="), ("escrow =", "escrw =")] {
            let bad = ONE.replacen(from, to, 1);
            assert!(toml::from_str::<Profiles>(&bad).is_err(), "{to} accepted");
        }
        let bad = ONE.replacen("\"confirmed\"", "\"processed\"", 1);
        assert!(toml::from_str::<Profiles>(&bad).is_err(), "an unknown commitment accepted");
    }

    /// A seat entry and a prover section that name no floors get the stock ones
    /// ([`Floors::SEAT`], [`Floors::PROVER`]); floors written, 0 among them, are kept through a
    /// save, and stock ones are not written out.
    #[test]
    fn floors_default_to_the_stock_ones_and_written_ones_are_kept() {
        let p: Profiles = toml::from_str(ONE).unwrap();
        assert_eq!(p.profiles["local"].seats["mine"].floors(), Floors::SEAT);
        assert_eq!(toml::from_str::<Prover>("poll_s = 5").unwrap().floors(), Floors::PROVER);
        let free = ONE.replacen("tcp = \"127.0.0.1:47910\"", "tcp = \"127.0.0.1:47910\"\nmin_fee = 0\nmin_fee_checked = 0\nmin_fee_per_kb = 0\nmin_fee_per_request = 0\nmin_fee_per_response_record = 0\nmin_fee_per_response_kb = 0\nmin_fee_checked_aes128 = 0\nmin_fee_per_response_record_aes128 = 0\nmin_fee_per_response_kb_aes128 = 0", 1);
        let p: Profiles = toml::from_str(&free).unwrap();
        assert_eq!(p.profiles["local"].seats["mine"].floors(), Floors::NONE);
        let text = toml::to_string_pretty(&p).unwrap();
        assert_eq!(toml::from_str::<Profiles>(&text).unwrap().profiles["local"].seats["mine"].floors(), Floors::NONE, "{text}");
        assert!(!toml::to_string_pretty(&Profiles::parse(ONE).unwrap()).unwrap().contains("min_fee"), "stock floors are not written");
    }

    /// A floor written for ChaCha20-Poly1305 alone (its unsuffixed key) with the AES-128-GCM twin
    /// left at stock is named; both written, either at stock, or only the twin written, is not.
    #[test]
    fn a_floor_written_for_one_suite_is_named() {
        let seat = |extra: &str| {
            Profiles::parse(&ONE.replacen("tcp = \"127.0.0.1:47910\"", &format!("tcp = \"127.0.0.1:47910\"\n{extra}"), 1)).unwrap().profiles["local"]
                .seats["mine"]
                .clone()
        };
        assert_eq!(seat("").one_suite_floors(), []);
        assert_eq!(seat("min_fee_checked = 0").one_suite_floors(), [("min_fee_checked", "min_fee_checked_aes128")]);
        assert_eq!(
            seat("min_fee_checked = 0\nmin_fee_per_response_kb = 9").one_suite_floors(),
            [("min_fee_checked", "min_fee_checked_aes128"), ("min_fee_per_response_kb", "min_fee_per_response_kb_aes128")]
        );
        assert_eq!(seat("min_fee_checked = 0\nmin_fee_checked_aes128 = 0").one_suite_floors(), []);
        assert_eq!(seat("min_fee_checked_aes128 = 0").one_suite_floors(), []);
        assert_eq!(seat(&format!("min_fee_per_response_record = {}", Floors::SEAT.by_suite[0].per_response_record)).one_suite_floors(), []);
        let prover = |t: &str| toml::from_str::<Prover>(t).unwrap();
        assert_eq!(
            prover("min_fee_per_response_record = 1").one_suite_floors(),
            [("min_fee_per_response_record", "min_fee_per_response_record_aes128")]
        );
        assert_eq!(prover("min_fee_per_response_record = 1\nmin_fee_per_response_record_aes128 = 1").one_suite_floors(), []);
        let line = one_suite_floors_line(&seat("min_fee_checked = 0").one_suite_floors()).unwrap();
        assert!(line.contains("min_fee_checked set") && line.contains("min_fee_checked_aes128 at the stock floor"), "{line}");
        assert_eq!(one_suite_floors_line(&[]), None);
    }

    /// A relayed seat's entry opens no port on the router unless it says `relay_map_ports = true`:
    /// the operator's choice, kept through a save, and the default is not written out.
    #[test]
    fn a_relayed_seat_maps_no_router_port_unless_it_says_so() {
        let relayed = ONE.replacen("tcp = \"127.0.0.1:47910\"", "relay = \"127.0.0.1:47972\"\nrelay_registration = \"/r.hex\"", 1);
        let p = Profiles::parse(&relayed).unwrap();
        assert!(!p.profiles["local"].seats["mine"].relay_map_ports, "a relayed seat maps nothing by default");
        assert!(!Seat::default().relay_map_ports);
        assert!(!toml::to_string_pretty(&p).unwrap().contains("relay_map_ports"), "the default is not written");
        let opted = Profiles::parse(&relayed.replacen("relay_registration", "relay_map_ports = true\nrelay_registration", 1)).unwrap();
        assert!(opted.profiles["local"].seats["mine"].relay_map_ports);
        let text = toml::to_string_pretty(&opted).unwrap();
        assert!(Profiles::parse(&text).unwrap().profiles["local"].seats["mine"].relay_map_ports, "{text}");
    }

    /// A wrong value is reported at its own line, with the profile it is in.
    #[test]
    fn an_error_points_at_its_line() {
        assert_eq!(Profiles::parse(ONE).unwrap().profiles["local"].seats["mine"].tcp.as_deref(), Some("127.0.0.1:47910"));
        let e = Profiles::parse(&ONE.replacen("\"confirmed\"", "\"processed\"", 1)).unwrap_err();
        assert!(e.contains("profile \"local\"") && e.contains("commitment = \"processed\"") && e.contains("line 7"), "{e}");
        let e = Profiles::parse(&ONE.replacen("account =", "acount =", 1)).unwrap_err();
        assert!(e.contains("acount"), "{e}");
        assert!(Profiles::parse("default = 3").is_err());
    }

    /// `~` is the user's own directory: `$HOME` on Unix, the profile directory on Windows (which
    /// sets no `HOME`; before, the profiles fell back to the working directory there).
    #[test]
    fn home_is_the_users_own_directory() {
        let user = PathBuf::from(std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).expect("the user's directory is set"));
        assert_eq!(expand(Path::new("~/k.json")), user.join("k.json"));
        if cfg!(windows) {
            assert_eq!(expand(Path::new("~\\k.json")), user.join("k.json"));
        }
        assert_eq!(expand(Path::new("k.json")), Path::new("k.json"));
        let want = std::env::var_os("PQTLSN_SOL_HOME").map_or_else(|| user.join(".config").join("pqtlsn-sol"), PathBuf::from);
        assert_eq!(home(), want);
    }
}
