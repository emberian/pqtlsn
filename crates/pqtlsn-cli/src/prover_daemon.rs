//! `pqtlsn prover-daemon`: a pool prover (mode B) left running.
//!
//! Every `poll_s` it first finishes the requests it claimed ([`crate::finish`]: opens a released
//! response, settles once the program takes it, closes its buffers, the orphan of a lapsed claim
//! included), then lists the program's pool requests that are open or whose claim lapsed unsealed,
//! keeps those it is willing and able to serve, claims the best one with `pqtlsn-sol claim` (a
//! claim on a lapsed request reopens it in the same instruction: this daemon is the reopener of
//! every request it could serve, and no request it could serve waits on anyone else's `Settle`),
//! and answers it with a child `pqtlsn prove --request` (session with the request's seat, upload,
//! seal, open, settle, close: see [`crate::prove`]).
//!
//! **What it owes after a restart.** The requests it must still finish are rebuilt at start (and
//! until one listing succeeds): every request of the program, in any layout it settles, whose
//! `SUBMITTER` is this key, and every `<work>/<request>/` directory (a claim that lapsed or a
//! request closed with this key's buffer left behind). So a daemon restarted after a child `prove`
//! failed past `Commit` still opens, settles and closes what it owes (system read F7).
//!
//! **What it remembers.** A request it tried and failed (its claim lost a race, or its `prove`
//! failed) is tried again after `retry_s`, at most `max_attempts` times for its own failures (lost
//! races do not count), and forgotten `forget_s` after the last try or once its deadline passed:
//! a request it failed on long ago is a request it may serve again.
//!
//! **What it serves** (each request is read back through the agreeing `RpcChain` before the
//! claim; the listing itself is only discovery):
//! - mode `MODE_POOL`, before its deadline, state OPEN or a claim that lapsed with nothing sealed;
//! - naming this prover or no prover;
//! - a prover fee of at least `min_prover_fee`, or of `min_prover_fee_on_match` if the request
//!   pays its prover only when every query matched (`rq::PAY_ON_MATCH`: the prover then carries
//!   the risk of the server's errors, which its operator prices here);
//! - under the response check (`rq::CHECK`), a bond (`rq::bond`: the seat fee and its builders'
//!   share, forfeited only if this prover commits a record its own check refused) of at most
//!   `max_bond`; default 0, which serves no checked request: the bond and the check's cost
//!   (`docs/DESIGN.md`) are its operator's to accept. The claim posts it from the keypair's DREGG
//!   account, and the session runs the check the request demands;
//! - a server in `servers` (`null` serves any) whose name resolves to public addresses only (a
//!   requester chose it: the daemon reaches no loopback, private, link-local or unique-local
//!   address for a stranger, and its `prove` dials the addresses it checked, `--public-server`);
//! - a template that is exactly the plain GET of its URL (no extra header): the prover then knows
//!   the request's bytes from the account alone;
//! - a `SERVER_ID` that is the URL's host with the pinned key (`SPKI_SHA256`), and, just before
//!   the claim, a server that presents that key now (one plain TLS 1.3 GET at the public addresses
//!   checked, its chain under the Mozilla roots): a request the program would refuse at `Commit`
//!   is neither claimed nor bonded (system read F8);
//! - a seat this daemon knows how to reach: `seats` maps a seat account to `"host:port"` (its
//!   daemon, by TCP) or to `"direct"` (a browser tab that dials this prover over WebRTC Direct, at
//!   `direct.bind`; the endpoint is bound only while a request this daemon claimed runs). Each
//!   such seat has its own DTLS certificate, kept in the directory `direct.certs` as
//!   `<seat>.cert` (made on first use), so its registration is its own and the same for every
//!   session: the daemon writes it at start to `<work>/direct-<seat>.hex` (mode 0600), and the
//!   operator gives that seat its file and no other. It is a secret: its ticket is what admits a
//!   browser, and while a request names seat B only B's ticket opens a link, so the operator of
//!   another seat this daemon serves cannot open one first (review V4, 2026-12-11: one
//!   registration was shared by every seat). With `direct.webtransport` (a UDP `ip:port`),
//!   `prove` also binds a WebTransport endpoint there and the registration carries its
//!   certificate hashes; those rotate every six days (`pqtlsn_transport::wt::EPOCH_SECS`), so the
//!   daemon rewrites the files when they change, and a seat's copy is good for at least six days
//!   after it was written.
//!
//! - or `"relay"`: a browser tab that reaches this daemon through a relay (`pqtlsn relay`, run by
//!   someone with a public address) at `relay.at`, its registration in the file `relay.registration`
//!   (the relay's `--registration-out`, re-read for every session). The daemon dials the relay out
//!   over TCP and proves its `prover_key` (needed: the relay serves the keys its operator listed).
//!   Each such seat has its own session id and ticket, kept in `<work>/relay-<seat>.pairing`, and
//!   its page fragment is written to `<work>/relay-<seat>.fragment` (mode 0600) at start and
//!   whenever the relay's registration changes: the operator gives it to that seat, a secret as the
//!   registration is.
//!
//! **What it exposes to the network.** Nothing at all with TCP seats only: it dials out (the RPC
//! endpoints, the seats, the servers). With `direct`, one UDP port while a claimed session runs;
//! it answers only a browser whose ICE ufrag carries the registration's ticket, so a stranger who
//! finds the port gets no data channel (`pqtlsn_transport::registration`); whoever does get one is
//! the seat only if it holds the link key the request's seat account names, which the session's
//! hello and sealed link require (`pqtlsn_mpc::remote::SeatKey::OnChain`). Before any claim nothing listens, so the unclaimed-link pool
//! of `pqtlsn_transport::admission` is never exposed to strangers by this daemon.
//!
//! ```json
//! { "rpc": ["https://rpc.example.org", "https://rpc2.example.net"], "program": "<base58>",
//!   "keypair": "/etc/pqtlsn-prover/prover.json", "prover_key": null, "confirmed": false, "sol_client": null,
//!   "min_prover_fee": 1000000000, "min_prover_fee_on_match": 1500000000, "max_bond": 0, "servers": ["api.kraken.com"],
//!   "seats": { "<seat base58>": "seat.example.org:47910", "<seat base58>": "direct" },
//!   "direct": { "bind": "0.0.0.0:47920", "public": null, "certs": "/var/lib/pqtlsn-prover/direct",
//!               "webtransport": "0.0.0.0:47921" },
//!   "relay": { "at": "relay.example.org:47930", "registration": "/var/lib/pqtlsn-prover/relay.hex" },
//!   "poll_s": 10, "timeout_s": 300, "retry_s": 60, "max_attempts": 3, "forget_s": 3600,
//!   "work": "/var/lib/pqtlsn-prover", "log": "-", "mainnet_public_and_upgradeable": false }
//! ```
//!
//! On mainnet the daemon refuses to start unless `mainnet_public_and_upgradeable` is `true`: its
//! operator's acknowledgement of `pqtlsn_sol_wire::cluster::MAINNET_NOTICE`, passed on to every
//! `pqtlsn-sol` and `pqtlsn prove` it runs.

use crate::finish::{chore, Chore, Role};
use pqtlsn_mpc::chain::{base58, base58_decode, base64_decode, ChainView, Endpoint};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::combos;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How a seat is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reach {
    Tcp(String),
    /// Directly: the seat's own address, which names its certificate and registration files.
    Direct([u8; 32]),
    /// Through the relay: the seat's own address, which names its pairing and fragment files.
    Relay([u8; 32]),
}

impl Reach {
    /// What runs a seat reached this way, on the table's axis: a daemon (attested or not) over
    /// TCP, a browser tab directly or through the relay.
    const fn seat_kind(&self) -> combos::SeatKind {
        match self {
            Self::Tcp(_) => combos::SeatKind::Daemon,
            Self::Direct(_) | Self::Relay(_) => combos::SeatKind::Browser,
        }
    }
}

/// The engine of every session this daemon runs: `pqtlsn prove --engine` is given it by name.
const ENGINE: combos::Engine = combos::Engine::Authenticated;

#[derive(Debug)]
struct Config {
    rpc: Vec<String>,
    program: String,
    keypair: PathBuf,
    /// The seed file of a long-term ML-DSA-87 key for the sessions (`prove --prover-key`).
    prover_key: Option<PathBuf>,
    confirmed: bool,
    sol_client: Option<PathBuf>,
    min_prover_fee: u64,
    min_prover_fee_on_match: u64,
    /// The largest bond a claim of a checked request may post (0: no checked request).
    max_bond: u64,
    servers: Option<Vec<String>>,
    seats: HashMap<[u8; 32], Reach>,
    /// `direct.bind`, `direct.public`, `direct.certs` (a directory), `direct.webtransport`.
    direct: Option<(std::net::SocketAddr, Option<std::net::SocketAddr>, PathBuf, Option<std::net::SocketAddr>)>,
    /// `relay.at` (the relay's prover port) and `relay.registration` (the file of its registration).
    relay: Option<(String, PathBuf)>,
    poll: Duration,
    timeout_s: u64,
    retry: Duration,
    max_attempts: u32,
    forget: Duration,
    work: PathBuf,
    log: Option<PathBuf>,
    /// The operator's acknowledgement of the mainnet notice.
    mainnet_ack: bool,
}

fn parse_config(text: &str) -> Result<Config, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str).map(str::to_string);
    let need = |k: &str| s(k).ok_or_else(|| format!("config: \"{k}\""));
    let rpc: Vec<String> =
        v.get("rpc").and_then(|r| r.as_array()).ok_or("config: \"rpc\" (a list)")?.iter().filter_map(|e| e.as_str().map(str::to_string)).collect();
    if rpc.is_empty() {
        return Err("config: \"rpc\" lists no endpoint".into());
    }
    let mut seats = HashMap::new();
    for (k, r) in v.get("seats").and_then(|m| m.as_object()).ok_or("config: \"seats\" (seat account -> \"host:port\" or \"direct\")")? {
        let seat: [u8; 32] = base58_decode(k).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("config: seat {k} is not a base58 address"))?;
        let reach = match r.as_str() {
            Some("direct") => Reach::Direct(seat),
            Some("relay") => Reach::Relay(seat),
            Some(a) if a.contains(':') => Reach::Tcp(a.to_string()),
            _ => return Err(format!("config: seat {k}: \"host:port\", \"direct\" or \"relay\"")),
        };
        seats.insert(seat, reach);
    }
    let direct = match v.get("direct") {
        None | Some(serde_json::Value::Null) => None,
        Some(d) => {
            let addr = |k: &str| {
                d.get(k).and_then(|x| x.as_str()).map(|x| x.parse::<std::net::SocketAddr>().map_err(|e| format!("config: direct.{k}: {e}")))
            };
            if d.get("cert").is_some() {
                return Err("config: direct.cert is replaced by direct.certs, a directory of one certificate per seat (each seat gets its own registration, <work>/direct-<seat>.hex: hand each seat its own)".into());
            }
            let cert = d.get("certs").and_then(|x| x.as_str()).ok_or(
                "config: direct.certs (the directory that keeps each direct seat's DTLS certificate, so the registration it holds stays the same)",
            )?;
            Some((addr("bind").ok_or("config: direct.bind")??, addr("public").transpose()?, PathBuf::from(cert), addr("webtransport").transpose()?))
        }
    };
    if direct.is_none() && seats.values().any(|r| matches!(r, Reach::Direct(_))) {
        return Err("config: a seat reached \"direct\" needs \"direct\": {\"bind\": ...}".into());
    }
    let relay = match v.get("relay") {
        None | Some(serde_json::Value::Null) => None,
        Some(r) => {
            let f = |k: &str| r.get(k).and_then(|x| x.as_str()).map(str::to_string).ok_or_else(|| format!("config: relay.{k}"));
            Some((f("at")?, PathBuf::from(f("registration")?)))
        }
    };
    if seats.values().any(|r| matches!(r, Reach::Relay(_))) {
        if relay.is_none() {
            return Err("config: a seat reached \"relay\" needs \"relay\": {\"at\": \"host:port\", \"registration\": FILE}".into());
        }
        if s("prover_key").is_none() {
            return Err("config: a seat reached \"relay\" needs \"prover_key\" (the relay serves the prover keys its operator listed)".into());
        }
    }
    let num = |k: &str, d: u64| v.get(k).map_or(Ok(d), |x| x.as_u64().ok_or_else(|| format!("config: \"{k}\" is a number")));
    let min_prover_fee = num("min_prover_fee", 0)?;
    Ok(Config {
        rpc,
        program: need("program")?,
        keypair: need("keypair")?.into(),
        prover_key: s("prover_key").map(PathBuf::from),
        confirmed: v.get("confirmed").and_then(serde_json::Value::as_bool).unwrap_or(false),
        mainnet_ack: v.get("mainnet_public_and_upgradeable").and_then(serde_json::Value::as_bool).unwrap_or(false),
        sol_client: s("sol_client").map(PathBuf::from),
        min_prover_fee,
        min_prover_fee_on_match: num("min_prover_fee_on_match", min_prover_fee)?,
        max_bond: num("max_bond", 0)?,
        servers: match v.get("servers") {
            None | Some(serde_json::Value::Null) => None,
            Some(l) => Some(
                l.as_array().ok_or("config: \"servers\" (a list or null)")?.iter().filter_map(|x| x.as_str().map(str::to_ascii_lowercase)).collect(),
            ),
        },
        seats,
        direct,
        relay,
        poll: Duration::from_secs(num("poll_s", 10)?.max(1)),
        timeout_s: num("timeout_s", 300)?,
        retry: Duration::from_secs(num("retry_s", 60)?),
        max_attempts: u32::try_from(num("max_attempts", 3)?).map_err(|_| "config: \"max_attempts\"")?,
        forget: Duration::from_secs(num("forget_s", 3600)?),
        work: s("work").unwrap_or_else(|| "pqtlsn-prover".into()).into(),
        log: s("log").filter(|l| l != "-").map(PathBuf::from),
    })
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    d.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn key_at(d: &[u8], at: usize) -> [u8; 32] {
    d.get(at..at + 32).and_then(|b| b.try_into().ok()).unwrap_or([0; 32])
}

/// The request's URL as stored.
fn url_of(d: &[u8]) -> Option<String> {
    let n = usize::from(u16::from_le_bytes(d.get(rq::URL_LEN..rq::URL_LEN + 2)?.try_into().ok()?));
    String::from_utf8(d.get(rq::URL..rq::URL + n.min(rq::MAX_URL))?.to_vec()).ok()
}

/// Why this daemon will not serve a request, or how it reaches the request's seat.
///
/// # Seam contract: daemon to chain
///
/// *The daemon guarantees:* it claims (and under a check bonds for) a request only after this
/// function took it: a pool request, open or a lapsed claim, before its deadline, at a fee and a
/// bond its operator accepts, whose policy the table of combinations takes
/// ([`combos::request`]) and a session of this daemon's engine serves over the request's seat
/// ([`combos::servable_by`]), whose template is the plain GET of its URL and whose server
/// identity is that URL's host with the pinned key. After a claim it sends only the chores of
/// `crate::finish` for requests it claimed.
///
/// *It assumes:* the view its endpoints agree on. A view that lies can make it claim a request
/// it cannot then commit; what it commits is still only what its session with the seat produced.
///
/// *A breach is caught by* `tests::serves_only_what_it_is_configured_and_able_to` (every
/// refusal, the table's among them, and every pool policy the program takes being servable);
/// the pool policies themselves run end to end, claim and bond included, in
/// `sol/client/tests/matrix.rs` `run`.
fn servable(c: &Config, me: &[u8; 32], d: &[u8], slot: u64) -> Result<(String, Reach), String> {
    if d.get(..8) != Some(&rq::MAGIC[..]) {
        return Err("not a request of this layout".into());
    }
    if d.len() < rq::HEAD_LEN || d[rq::MODE] != rq::MODE_POOL {
        return Err("not a pool request".into());
    }
    // The request's policy, by the one table every component decides by
    // (`pqtlsn_sol_wire::combos`): one the program takes. Whether the session this daemon runs
    // serves it over the request's seat is asked below, once the seat is known; both before the
    // claim, which under a check posts a bond.
    let policy = combos::Request::read(d).ok_or("a policy this build does not know")?;
    combos::request(&policy).map_err(|rule| rule.why().to_string())?;
    if slot >= u64_at(d, rq::DEADLINE_SLOT) {
        return Err("past its deadline".into());
    }
    // A claim that lapsed with nothing sealed is open to the next claim, which reopens it.
    let lapsed = d[rq::STATE] == rq::CLAIMED && slot > u64_at(d, rq::CLAIM_SLOT).saturating_add(u64_at(d, rq::CLAIM_WINDOW));
    if d[rq::STATE] != rq::OPEN && !lapsed {
        return Err("neither open nor a lapsed claim".into());
    }
    let named = key_at(d, rq::PROVER);
    if named != [0; 32] && named != *me {
        return Err("names another prover".into());
    }
    let fee = u64_at(d, rq::PROVER_FEE);
    let (least, terms) =
        if d[rq::PROVER_PAY] == rq::PAY_ON_MATCH { (c.min_prover_fee_on_match, " (paid only on a match)") } else { (c.min_prover_fee, "") };
    if fee < least {
        return Err(format!("prover fee {fee}{terms} below {least}"));
    }
    if rq::check(d).unwrap_or(0) & rq::CHECK_TAGS != 0 {
        let bond = rq::bond(d).unwrap_or(u64::MAX);
        if bond > c.max_bond {
            return Err(format!("a checked request: its claim posts a bond of {bond}, above max_bond {}", c.max_bond));
        }
    }
    let url_text = url_of(d).ok_or("no URL")?;
    let url = super::parse_https_url(&url_text)?;
    if c.servers.as_ref().is_some_and(|s| !s.contains(&url.host.to_ascii_lowercase())) {
        return Err(format!("server {} not served", url.host));
    }
    let (encoded, _) = super::template_encoded(&url, &[], &[], None, false)?;
    if pqtlsn_tls::request::template_digest(&encoded) != key_at(d, rq::TEMPLATE) {
        return Err("its template is not the plain GET of its URL".into());
    }
    // The statement names the URL's host and the key the server presents; the program checks it
    // against SERVER_ID at Commit.
    let id = pqtlsn_sol_wire::digest::server_id(&pqtlsn_crypto::keccak::Keccak256, url.host.as_bytes(), &key_at(d, rq::SPKI_SHA256));
    if id != Some(key_at(d, rq::SERVER_ID)) {
        return Err("its SERVER_ID is not its URL's host with its pinned key".into());
    }
    let reach = c.seats.get(&key_at(d, rq::SEAT)).cloned().ok_or("a seat this daemon cannot reach")?;
    if !combos::servable_by(&policy, ENGINE, reach.seat_kind()) {
        return Err(format!("no session of the {} engine serves its policy over this seat ({})", ENGINE.name(), reach.seat_kind().name()));
    }
    Ok((url_text, reach))
}

/// The program's requests, of every layout `Settle` takes, whose `SUBMITTER` is `me`, as one
/// endpoint lists them (addresses only): discovery, each read back through the view by its chore.
fn list_submitted(endpoint: &Endpoint, program: &str, me: &[u8; 32]) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::new();
    for layout in std::iter::once(rq::CURRENT).chain(rq::RETIRED) {
        let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "getProgramAccounts", "params": [program, {
            "encoding": "base64", "commitment": "confirmed", "dataSlice": { "offset": 0, "length": 0 },
            "filters": [ { "memcmp": { "offset": 0, "bytes": base58(&layout.magic) } },
                         { "memcmp": { "offset": rq::SUBMITTER, "bytes": base58(me) } } ] }] });
        let text = endpoint.call(&body.to_string()).map_err(|e| e.to_string())?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let list = v.get("result").and_then(|r| r.as_array()).ok_or_else(|| format!("getProgramAccounts: {}", v.get("error").unwrap_or(&v)))?;
        out.extend(list.iter().filter_map(|e| <[u8; 32]>::try_from(base58_decode(e.get("pubkey")?.as_str()?)?).ok()));
    }
    Ok(out)
}

/// The requests this daemon kept a work directory for (`<work>/<request base58>/`).
fn work_requests(work: &Path) -> Vec<[u8; 32]> {
    let Ok(dir) = std::fs::read_dir(work) else { return Vec::new() };
    dir.filter_map(|e| {
        let e = e.ok()?;
        if !e.file_type().ok()?.is_dir() {
            return None;
        }
        base58_decode(e.file_name().to_str()?)?.try_into().ok()
    })
    .collect()
}

/// The program's pool requests in `state` (address, data) as one endpoint lists them: discovery
/// only.
fn list_state(endpoint: &Endpoint, program: &str, state: u8) -> Result<Vec<([u8; 32], Vec<u8>)>, String> {
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "getProgramAccounts", "params": [program, {
        "encoding": "base64", "commitment": "confirmed",
        "filters": [ { "memcmp": { "offset": 0, "bytes": base58(&rq::MAGIC) } },
                     { "memcmp": { "offset": rq::STATE, "bytes": base58(&[state]) } },
                     { "memcmp": { "offset": rq::MODE, "bytes": base58(&[rq::MODE_POOL]) } } ] }] });
    let text = endpoint.call(&body.to_string()).map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let list = v.get("result").and_then(|r| r.as_array()).ok_or_else(|| format!("getProgramAccounts: {}", v.get("error").unwrap_or(&v)))?;
    Ok(list
        .iter()
        .filter_map(|e| {
            let key = base58_decode(e.get("pubkey")?.as_str()?)?.try_into().ok()?;
            let data = base64_decode(e.get("account")?.get("data")?.get(0)?.as_str()?)?;
            Some((key, data))
        })
        .collect())
}

struct Log(Option<std::fs::File>);

impl Log {
    fn line(&mut self, v: serde_json::Value) {
        let l = v.to_string();
        match &mut self.0 {
            Some(f) => {
                let _ = writeln!(f, "{l}");
            }
            None => eprintln!("{l}"),
        }
    }
}

/// The base58 public key of a Solana keypair file.
pub(crate) fn pubkey_of(path: &std::path::Path) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    bytes.get(32..64).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{}: a keypair is 64 bytes", path.display()))
}

pub(crate) fn prover_daemon(path: &str) -> Result<(), String> {
    let c = parse_config(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?).map_err(|e| format!("{path}: {e}"))?;
    let me = pubkey_of(&c.keypair)?;
    let commitment = if c.confirmed { pqtlsn_mpc::chain::Commitment::Confirmed } else { pqtlsn_mpc::chain::Commitment::Finalized };
    let view = super::chain_view(&c.rpc.join(","), &c.program, None, commitment)?;
    super::refuse_unacknowledged_mainnet(&view, c.mainnet_ack)
        .map_err(|e| e.replace("Pass --mainnet-public-and-upgradeable", "Set \"mainnet_public_and_upgradeable\": true in the config"))?;
    let lister = Endpoint::parse(&c.rpc[0]).map_err(|e| e.to_string())?;
    let mut log = Log(match &c.log {
        Some(p) => Some(std::fs::OpenOptions::new().create(true).append(true).open(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    });
    std::fs::create_dir_all(&c.work).map_err(|e| format!("{}: {e}", c.work.display()))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let sol_client = c.sol_client.clone().unwrap_or_else(|| exe.with_file_name(if cfg!(windows) { "pqtlsn-sol.exe" } else { "pqtlsn-sol" }));
    log.line(serde_json::json!({ "event": "start", "prover": base58(&me), "program": c.program, "seats": c.seats.len() }));
    let mut registration = HashMap::new();
    write_registration(&c, &mut registration, &mut log)?;
    let mut fragments = HashMap::new();
    write_relay_fragments(&c, &mut fragments, &mut log)?;
    let program = base58_decode(&c.program).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("config: \"program\" is not a base58 address")?;
    let sol = Sol { exe: &sol_client, rpc: super::prove::rpc_url(&c.rpc[0]), program: &c.program, keypair: &c.keypair, mainnet_ack: c.mainnet_ack };
    let mut refused: HashMap<[u8; 32], String> = HashMap::new();
    let mut tried: HashMap<[u8; 32], Tried> = HashMap::new();
    // Requests this daemon claimed, until nothing of them is its to finish; the chores that failed.
    let mut mine: HashMap<[u8; 32], u32> = HashMap::new();
    let mut resumed = false;
    loop {
        // What a previous run of this daemon claimed and did not finish (F7).
        if !resumed {
            match list_submitted(&lister, &c.program, &me) {
                Ok(keys) => {
                    let before = mine.len();
                    for k in keys.into_iter().chain(work_requests(&c.work)) {
                        mine.entry(k).or_insert(0);
                    }
                    log.line(serde_json::json!({ "event": "resumed", "requests": mine.len() - before }));
                    resumed = true;
                }
                Err(e) => log.line(serde_json::json!({ "event": "resume_list_failed", "error": e })),
            }
        }
        if let Err(e) = write_registration(&c, &mut registration, &mut log) {
            log.line(serde_json::json!({ "event": "direct_registration_failed", "error": e }));
        }
        if let Err(e) = write_relay_fragments(&c, &mut fragments, &mut log) {
            log.line(serde_json::json!({ "event": "relay_fragment_failed", "error": e }));
        }
        let slot = view.slot().unwrap_or(0);
        finish_mine(&mut mine, &view, &sol, &me, &program, slot, &mut log);
        tried.retain(|_, t| slot <= t.deadline && t.last.elapsed() < c.forget);
        let mut best: Option<(u64, [u8; 32], String, Reach)> = None;
        let mut listed = Vec::new();
        for state in [rq::OPEN, rq::CLAIMED] {
            match list_state(&lister, &c.program, state) {
                Err(e) => log.line(serde_json::json!({ "event": "list_failed", "state": state, "error": e })),
                Ok(l) => listed.extend(l),
            }
        }
        for (key, _) in listed {
            if tried.get(&key).is_some_and(|t| !t.again(c.max_attempts)) {
                continue;
            }
            // Read back through the agreeing view: the listing only says where to look.
            let d = match view.account(&key) {
                Ok(Some(d)) => d,
                _ => continue,
            };
            // The requester chose the URL: its host must resolve to public addresses only
            // (checked again, and pinned, by the child's `--public-server`).
            match servable(&c, &me, &d, slot).and_then(|(url, reach)| {
                let u = super::parse_https_url(&url)?;
                crate::public::resolve_public(&u.host, u.port).map(|_| (url, reach))
            }) {
                Ok((url, reach)) => {
                    let fee = u64_at(&d, rq::PROVER_FEE);
                    if best.as_ref().is_none_or(|b| fee > b.0) {
                        best = Some((fee, key, url, reach));
                    }
                }
                Err(why) => {
                    if refused.insert(key, why.clone()).as_deref() != Some(why.as_str()) {
                        log.line(serde_json::json!({ "event": "skip", "request": base58(&key), "why": why }));
                    }
                }
            }
        }
        if let Some((fee, key, url, reach)) = best {
            let r = base58(&key);
            let account = view.account(&key).ok().flatten();
            let deadline = account.as_ref().map_or(0, |d| u64_at(d, rq::DEADLINE_SLOT));
            let t = tried.entry(key).or_insert(Tried { failures: 0, next: Instant::now(), last: Instant::now(), deadline });
            (t.last, t.next) = (Instant::now(), Instant::now() + c.retry);
            // The server presents the pinned key now, at the public addresses checked: otherwise the
            // session could never be committed, and the claim (and its bond) would be for nothing.
            let pinned = account.as_ref().map(|d| key_at(d, rq::SPKI_SHA256));
            let presented = super::parse_https_url(&url).and_then(|mut u| {
                u.pin = crate::public::resolve_public(&u.host, u.port)?;
                super::prove::server_spki(&u, &[])
            });
            if presented.as_ref().ok() != pinned.as_ref() {
                t.failures = t.failures.saturating_add(1);
                let why = presented.map_or_else(|e| e, |_| "the server presents another key than the request pins".into());
                log.line(serde_json::json!({ "event": "skip", "request": r, "why": why }));
                continue;
            }
            log.line(serde_json::json!({ "event": "claim", "request": r, "prover_fee": fee, "url": url }));
            if sol.run("claim", &r, &[]) {
                mine.insert(key, 0);
                let work = c.work.join(&r);
                let mut cmd = std::process::Command::new(&exe);
                cmd.args(["prove", "--public-server", "--rpc", &c.rpc.join(","), "--program", &c.program, "--keypair"]).arg(&c.keypair);
                cmd.args(["--request", &r, "--url", &url, "--timeout", &c.timeout_s.to_string(), "--work"]).arg(&work);
                cmd.args(["--engine", ENGINE.name()]);
                cmd.arg("--sol-client").arg(&sol_client);
                if c.mainnet_ack {
                    cmd.arg("--mainnet-public-and-upgradeable");
                }
                if let Some(k) = &c.prover_key {
                    cmd.arg("--prover-key").arg(k);
                }
                if c.confirmed {
                    cmd.arg("--confirmed");
                }
                match &reach {
                    Reach::Tcp(addr) => {
                        cmd.args(["--seat-tcp", addr]);
                    }
                    Reach::Direct(seat) => {
                        let (bind, public, _, wt) = c.direct.clone().expect("checked at load");
                        cmd.args(["--seat-direct", &bind.to_string()]);
                        if let Some(p) = public {
                            cmd.args(["--seat-direct-public", &p.to_string()]);
                        }
                        cmd.arg("--seat-direct-cert").arg(direct_cert(&c, seat).expect("checked at load"));
                        if let Some(w) = wt {
                            cmd.args(["--seat-webtransport", &w.to_string()]);
                        }
                    }
                    Reach::Relay(seat) => {
                        let (at, registration) = c.relay.clone().expect("checked at load");
                        cmd.args(["--seat-relay", &at]).arg("--seat-relay-registration").arg(registration);
                        cmd.arg("--seat-relay-pairing").arg(relay_file(&c, seat, "pairing"));
                        cmd.arg("--fragment-out").arg(relay_file(&c, seat, "fragment"));
                    }
                }
                let out = cmd.stdin(std::process::Stdio::null()).output();
                let (ok, result) = match &out {
                    Ok(o) => (o.status.success(), serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap_or(serde_json::Value::Null)),
                    Err(_) => (false, serde_json::Value::Null),
                };
                if let Ok(o) = &out {
                    let _ = std::fs::create_dir_all(&work);
                    let _ = std::fs::write(work.join("prove.log"), &o.stderr);
                }
                if let Some(t) = tried.get_mut(&key) {
                    // Answered: never claimed again. Failed: again after `retry_s`, a bounded number
                    // of times (the claim lapses and any prover, this one included, may take it).
                    t.failures = if ok { u32::MAX } else { t.failures.saturating_add(1) };
                }
                log.line(serde_json::json!({ "event": if ok { "answered" } else { "failed" }, "request": r, "result": result }));
            } else {
                log.line(serde_json::json!({ "event": "claim_failed", "request": r }));
            }
            continue;
        }
        std::thread::sleep(c.poll);
    }
}

/// A request this daemon tried: its own failures, when it may try again, when it last did, and the
/// request's deadline (after which it is forgotten).
struct Tried {
    failures: u32,
    next: Instant,
    last: Instant,
    deadline: u64,
}

impl Tried {
    fn again(&self, max_attempts: u32) -> bool {
        self.failures < max_attempts && Instant::now() >= self.next
    }
}

/// `pqtlsn-sol` as this daemon's key runs it.
struct Sol<'a> {
    exe: &'a Path,
    rpc: String,
    program: &'a str,
    keypair: &'a Path,
    mainnet_ack: bool,
}

impl Sol<'_> {
    /// `pqtlsn-sol <cmd> --request <request> <extra>`; whether it succeeded.
    fn run(&self, cmd: &str, request: &str, extra: &[&str]) -> bool {
        std::process::Command::new(self.exe)
            .args([cmd, "--rpc", &self.rpc, "--program", self.program, "--keypair"])
            .arg(self.keypair)
            .args(["--request", request])
            .args(self.mainnet_ack.then_some("--mainnet-public-and-upgradeable"))
            .args(extra)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

/// Chores that failed this many times in a row are given up (and logged): an account the daemon
/// cannot settle against (a seat owner with no token account, say) is its operator's to look at.
const MAX_CHORE_FAILURES: u32 = 20;

/// The address of the buffer `submitter` makes for `request`:
/// `create_with_seed(submitter, buffer_seed(request), program)`.
fn buffer_address(submitter: &[u8; 32], request: &[u8; 32], program: &[u8; 32]) -> [u8; 32] {
    pqtlsn_crypto::sha2::sha256(&[&submitter[..], &rq::buffer_seed(request), &program[..]].concat())
}

/// One pass of [`crate::finish::chore`] over the requests this daemon claimed.
fn finish_mine(mine: &mut HashMap<[u8; 32], u32>, view: &dyn ChainView, sol: &Sol<'_>, me: &[u8; 32], program: &[u8; 32], slot: u64, log: &mut Log) {
    let keys: Vec<[u8; 32]> = mine.keys().copied().collect();
    for key in keys {
        let (Ok(d), Ok(buf)) = (view.account(&key), view.account(&buffer_address(me, &key, program))) else { continue };
        let r = base58(&key);
        let ok = match chore(Role::Prover, me, d.as_deref(), slot, buf.is_some()) {
            Chore::Wait => continue,
            Chore::Done => {
                mine.remove(&key);
                continue;
            }
            Chore::Open => sol.run("open", &r, &["--wait-s", "0"]),
            Chore::Settle => sol.run("settle", &r, &[]),
            Chore::CloseBuffer => sol.run("close-buffer", &r, &[]),
        };
        let failures = mine.get_mut(&key).expect("listed above");
        *failures = if ok { 0 } else { *failures + 1 };
        log.line(serde_json::json!({ "event": if ok { "finished" } else { "finish_failed" }, "request": r, "slot": slot }));
        if *failures >= MAX_CHORE_FAILURES {
            log.line(serde_json::json!({ "event": "finish_given_up", "request": r }));
            mine.remove(&key);
        }
    }
}

/// `<work>/relay-<seat>.<ext>`: a relayed seat's pairing or page fragment.
fn relay_file(c: &Config, seat: &[u8; 32], ext: &str) -> PathBuf {
    c.work.join(format!("relay-{}.{ext}", base58(seat)))
}

/// Each relayed seat's page fragment, written when it changes (the relay's registration turned):
/// its kept pairing (made on first use) and the relay's registration now.
fn write_relay_fragments(c: &Config, last: &mut HashMap<[u8; 32], String>, log: &mut Log) -> Result<(), String> {
    let Some((_, registration)) = &c.relay else { return Ok(()) };
    let reg = crate::relay_cmd::read_registration(registration)?;
    for seat in c.seats.values().filter_map(|r| if let Reach::Relay(s) = r { Some(*s) } else { None }) {
        let (session, ticket) = crate::relay_cmd::pairing(&relay_file(c, &seat, "pairing"))?;
        let frag = crate::relay_cmd::fragment(&reg, &session, &ticket);
        if last.get(&seat) != Some(&frag) {
            let out = relay_file(c, &seat, "fragment");
            super::write_private(&out, format!("{frag}\n").as_bytes())?;
            log.line(serde_json::json!({ "event": "relay_fragment", "seat": base58(&seat), "file": out }));
            last.insert(seat, frag);
        }
    }
    Ok(())
}

/// `<direct.certs>/<seat>.cert`: the DTLS certificate a seat reached directly is dialed under, its
/// own (`None` without `direct`).
fn direct_cert(c: &Config, seat: &[u8; 32]) -> Option<PathBuf> {
    c.direct.as_ref().map(|(_, _, certs, _)| certs.join(format!("{}.cert", base58(seat))))
}

/// `<work>/direct-<seat>.hex`: the registration of a seat reached directly.
fn direct_registration_file(c: &Config, seat: &[u8; 32]) -> PathBuf {
    c.work.join(format!("direct-{}.hex", base58(seat)))
}

/// Each directly reached seat's registration, written when it changes (at start, and when the
/// WebTransport certificates rotate), from its own certificate. `last`: what was last written.
fn write_registration(c: &Config, last: &mut HashMap<[u8; 32], String>, log: &mut Log) -> Result<(), String> {
    let Some((bind, public, certs, wt)) = &c.direct else { return Ok(()) };
    std::fs::create_dir_all(certs).map_err(|e| format!("{}: {e}", certs.display()))?;
    for seat in c.seats.values().filter_map(|r| if let Reach::Direct(s) = r { Some(*s) } else { None }) {
        let cert = direct_cert(c, &seat).expect("direct is set");
        let reg = super::direct_registration(&cert, public.unwrap_or(*bind), wt.map(|w| w.port()))?;
        let text = hex::encode(reg.encode());
        if last.get(&seat) != Some(&text) {
            let out = direct_registration_file(c, &seat);
            super::write_private(&out, format!("{text}\n").as_bytes())?;
            log.line(serde_json::json!({
                "event": "direct_registration", "seat": base58(&seat), "file": out, "addr": reg.addr.to_string(), "webtransport": wt.map(|w| w.port())
            }));
            last.insert(seat, text);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAT: [u8; 32] = [5; 32];

    fn config() -> Config {
        parse_config(&format!(
            r#"{{"rpc": ["127.0.0.1:8899"], "program": "11111111111111111111111111111111", "keypair": "k.json",
                "min_prover_fee": 100, "servers": ["api.kraken.com"], "seats": {{"{}": "seat.example:47910"}}}}"#,
            base58(&SEAT)
        ))
        .unwrap()
    }

    fn request(url: &str) -> Vec<u8> {
        let mut d = vec![0u8; rq::HEAD_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::OPEN;
        d[rq::MODE] = rq::MODE_POOL;
        d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&1000u64.to_le_bytes());
        d[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&100u64.to_le_bytes());
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&SEAT);
        d[rq::URL_LEN..rq::URL_LEN + 2].copy_from_slice(&(url.len() as u16).to_le_bytes());
        d[rq::URL..rq::URL + url.len()].copy_from_slice(url.as_bytes());
        let u = super::super::parse_https_url(url).unwrap();
        let (t, _) = super::super::template_encoded(&u, &[], &[], None, false).unwrap();
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&pqtlsn_tls::request::template_digest(&t));
        d[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32].copy_from_slice(&[0x5b; 32]);
        let id = pqtlsn_sol_wire::digest::server_id(&pqtlsn_crypto::keccak::Keccak256, u.host.as_bytes(), &[0x5b; 32]).unwrap();
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&id);
        d
    }

    /// System read F7: what a restarted daemon still owes is found again: the requests whose
    /// SUBMITTER is its key, of every layout Settle takes, and its work directories.
    #[test]
    fn a_restarted_daemon_finds_the_requests_it_claimed() {
        use std::io::{Read, Write};
        let me = [0x31u8; 32];
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for i in 0..=rq::RETIRED.len() {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap();
                asked.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let result = if i == 0 { format!(r#"[{{"pubkey":"{}","account":{{}}}}]"#, base58(&[7; 32])) } else { "[]".into() };
                let ok = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{ok}", ok.len()).as_bytes()).unwrap();
            }
            asked
        });
        let keys = list_submitted(&Endpoint::parse(&addr).unwrap(), "11111111111111111111111111111111", &me).unwrap();
        assert_eq!(keys, vec![[7; 32]]);
        let asked = server.join().unwrap();
        let submitter = format!(r#"{{"memcmp":{{"bytes":"{}","offset":{}}}}}"#, base58(&me), rq::SUBMITTER);
        for (q, layout) in asked.iter().zip(std::iter::once(rq::CURRENT).chain(rq::RETIRED)) {
            assert!(q.contains(&submitter), "{q}");
            assert!(q.contains(&base58(&layout.magic)), "every layout Settle takes: {q}");
        }
        let work = std::env::temp_dir().join(format!("pqtlsn-daemon-resume-{}", std::process::id()));
        std::fs::create_dir_all(work.join(base58(&[9; 32]))).unwrap();
        std::fs::create_dir_all(work.join("not-a-key")).unwrap();
        std::fs::write(work.join("registration.hex"), b"x").unwrap();
        assert_eq!(work_requests(&work), vec![[9; 32]]);
        std::fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn serves_only_what_it_is_configured_and_able_to() {
        let c = config();
        let me = [1; 32];
        let ok = request("https://api.kraken.com/0/public/Time");
        assert_eq!(servable(&c, &me, &ok, 10).unwrap().1, Reach::Tcp("seat.example:47910".into()));
        assert!(servable(&c, &me, &ok, 1000).unwrap_err().contains("deadline"));
        let mut cheap = ok.clone();
        cheap[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&99u64.to_le_bytes());
        assert!(servable(&c, &me, &cheap, 10).unwrap_err().contains("fee"));
        let mut other = ok.clone();
        other[rq::PROVER..rq::PROVER + 32].copy_from_slice(&[2; 32]);
        assert!(servable(&c, &me, &other, 10).unwrap_err().contains("another prover"));
        let mut mine = ok.clone();
        mine[rq::PROVER..rq::PROVER + 32].copy_from_slice(&me);
        assert!(servable(&c, &me, &mine, 10).is_ok());
        let mut tpl = ok.clone();
        tpl[rq::TEMPLATE] ^= 1;
        assert!(servable(&c, &me, &tpl, 10).unwrap_err().contains("template"));
        let mut seat = ok.clone();
        seat[rq::SEAT] ^= 1;
        assert!(servable(&c, &me, &seat, 10).unwrap_err().contains("seat"));
        assert!(servable(&c, &me, &request("https://example.com/x"), 10).unwrap_err().contains("not served"));
        // System read F8: a SERVER_ID of another name or key is refused before any claim.
        let mut id = ok.clone();
        id[rq::SERVER_ID] ^= 1;
        assert!(servable(&c, &me, &id, 10).unwrap_err().contains("SERVER_ID"));
        let mut spki = ok.clone();
        spki[rq::SPKI_SHA256] ^= 1;
        assert!(servable(&c, &me, &spki, 10).unwrap_err().contains("SERVER_ID"));
        let mut self_mode = ok.clone();
        self_mode[rq::MODE] = rq::MODE_SELF;
        assert!(servable(&c, &me, &self_mode, 10).is_err());
        // Paid only on a match: its own least fee.
        let strict = Config { min_prover_fee_on_match: 120, ..config() };
        let mut on_match = ok.clone();
        on_match[rq::PROVER_PAY] = rq::PAY_ON_MATCH;
        assert!(servable(&strict, &me, &ok, 10).is_ok(), "paid on any answer: the plain least fee");
        assert!(servable(&strict, &me, &on_match, 10).unwrap_err().contains("only on a match"));
        on_match[rq::PROVER_FEE..rq::PROVER_FEE + 8].copy_from_slice(&150u64.to_le_bytes());
        assert!(servable(&strict, &me, &on_match, 10).is_ok());
        // Review 2.1: a claim that lapsed unsealed is servable (the claim reopens it); one still in
        // its window, or past the deadline, is not.
        let mut claimed = ok;
        claimed[rq::STATE] = rq::CLAIMED;
        claimed[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&[3; 32]);
        claimed[rq::CLAIM_SLOT..rq::CLAIM_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
        claimed[rq::CLAIM_WINDOW..rq::CLAIM_WINDOW + 8].copy_from_slice(&50u64.to_le_bytes());
        assert!(servable(&c, &me, &claimed, 150).unwrap_err().contains("lapsed"));
        assert!(servable(&c, &me, &claimed, 151).is_ok());
        assert!(servable(&c, &me, &claimed, 1000).unwrap_err().contains("deadline"));
        claimed[rq::STATE] = rq::COMMITTED;
        assert!(servable(&c, &me, &claimed, 151).is_err());
        // A checked request: served only with a bond the operator accepts.
        let mut checked = request("https://api.kraken.com/0/public/Time");
        checked[rq::CHECK] = rq::CHECK_TAGS;
        checked[rq::SEAT_FEE..rq::SEAT_FEE + 8].copy_from_slice(&1_000u64.to_le_bytes());
        checked[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&50u64.to_le_bytes());
        assert!(servable(&c, &me, &checked, 10).unwrap_err().contains("bond of 1050"), "max_bond defaults to 0");
        assert!(servable(&Config { max_bond: 1_049, ..config() }, &me, &checked, 10).is_err());
        assert!(servable(&Config { max_bond: 1_050, ..config() }, &me, &checked, 10).is_ok());
        // The policy is the table's to judge (`pqtlsn_sol_wire::combos`), before any claim: a
        // byte no axis has, a policy the program would not have created (here a pool request
        // with a tail), and a policy no session of this daemon's engine serves over the seat.
        let ok = request("https://api.kraken.com/0/public/Time");
        let mut unknown = ok.clone();
        unknown[rq::CHECK] = rq::CHECK_CLOSE;
        assert!(servable(&c, &me, &unknown, 10).unwrap_err().contains("does not know"));
        let mut tail = ok.clone();
        tail[rq::REQUEST_SHAPE] = rq::SHAPE_PROVER_TAIL;
        assert_eq!(servable(&c, &me, &tail, 10).unwrap_err(), combos::Rule::PoolTail.why());
        for r in combos::Request::all().filter(|r| r.mode == combos::Mode::Pool && combos::request(r).is_ok()) {
            for seat in [combos::SeatKind::Daemon, combos::SeatKind::Browser] {
                assert!(combos::servable_by(&r, ENGINE, seat), "{r:?} over a {} seat: this daemon would never serve it", seat.name());
            }
        }
    }

    /// Review 2.1: a request this daemon failed on is tried again after `retry_s`, at most
    /// `max_attempts` times for its own failures, and the memory of it expires.
    #[test]
    fn a_failed_request_is_tried_again_a_bounded_number_of_times() {
        let c = config();
        assert_eq!((c.retry, c.max_attempts, c.forget, c.min_prover_fee_on_match), (Duration::from_secs(60), 3, Duration::from_secs(3600), 100));
        let now = Instant::now();
        let t = |failures: u32, next: Instant| Tried { failures, next, last: now, deadline: 0 };
        assert!(t(0, now).again(3));
        assert!(t(2, now).again(3));
        assert!(!t(3, now).again(3), "bounded");
        assert!(!t(0, now + Duration::from_secs(60)).again(3), "not before retry_s");
        assert!(!t(u32::MAX, now).again(3), "answered: never again");
        let mut tried: HashMap<[u8; 32], Tried> = HashMap::new();
        tried.insert([1; 32], Tried { failures: 3, next: now, last: now, deadline: 100 });
        tried.insert([2; 32], Tried { failures: 3, next: now, last: now, deadline: 1_000 });
        tried.retain(|_, t| 101 <= t.deadline && t.last.elapsed() < c.forget);
        assert_eq!(tried.keys().collect::<Vec<_>>(), vec![&[2; 32]], "forgotten past its deadline");
    }

    #[test]
    fn a_direct_seat_needs_a_direct_endpoint() {
        let text = format!(r#"{{"rpc": ["127.0.0.1:1"], "program": "p", "keypair": "k", "seats": {{"{}": "direct"}}}}"#, base58(&SEAT));
        assert!(parse_config(&text).unwrap_err().contains("direct"));
        // Review D1: a direct endpoint needs the directory that keeps its seats' certificates (and
        // so their tickets); the one file every seat shared is refused (review V4).
        let text = format!(
            r#"{{"rpc": ["127.0.0.1:1"], "program": "p", "keypair": "k", "seats": {{"{}": "direct"}}, "direct": {{"bind": "127.0.0.1:47920"}}}}"#,
            base58(&SEAT)
        );
        assert!(parse_config(&text).unwrap_err().contains("direct.certs"));
        let shared = text.replace(r#""bind""#, r#""cert": "d.cert", "bind""#);
        assert!(parse_config(&shared).unwrap_err().contains("replaced by direct.certs"));
    }

    /// Review V4: each seat reached directly has its own certificate and so its own registration
    /// and ticket, written to its own file and the same on the next run; the certificate `prove`
    /// is given for a request naming a seat is that seat's.
    #[test]
    fn each_direct_seat_has_its_own_registration() {
        use pqtlsn_transport::registration::Registration;
        let dir = std::env::temp_dir().join(format!("pqtlsn-daemon-direct-seats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let other = [6; 32];
        let text = format!(
            r#"{{"rpc": ["127.0.0.1:1"], "program": "p", "keypair": "k", "seats": {{"{}": "direct", "{}": "direct"}},
                "direct": {{"bind": "127.0.0.1:47920", "certs": "{}"}}, "work": "{}"}}"#,
            base58(&SEAT),
            base58(&other),
            dir.join("certs").display(),
            dir.join("work").display()
        );
        let c = parse_config(&text).unwrap();
        std::fs::create_dir_all(&c.work).unwrap();
        let read = |seat: &[u8; 32]| {
            let h = std::fs::read_to_string(direct_registration_file(&c, seat)).unwrap();
            Registration::decode(&hex::decode(h.trim()).unwrap()).unwrap()
        };
        write_registration(&c, &mut HashMap::new(), &mut Log(None)).unwrap();
        let (a, b) = (read(&SEAT), read(&other));
        assert_ne!(a.ticket, b.ticket, "one seat's registration does not open the other's sessions");
        assert_ne!(a.certhash, b.certhash);
        assert_eq!(
            super::super::direct_registration(&direct_cert(&c, &SEAT).unwrap(), a.addr, None).unwrap(),
            a,
            "prove is given this seat's certificate"
        );
        write_registration(&c, &mut HashMap::new(), &mut Log(None)).unwrap();
        assert_eq!((read(&SEAT), read(&other)), (a, b), "the same on the next run");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A relayed seat needs the relay and a long-term prover key; its fragment is written at start
    /// from the kept pairing and the relay's registration, and stays the same on the next run.
    #[test]
    fn a_relayed_seat_gets_a_kept_fragment() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-daemon-relay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let seats = format!(r#""seats": {{"{}": "relay"}}"#, base58(&SEAT));
        let base = r#""rpc": ["127.0.0.1:1"], "program": "p", "keypair": "k""#;
        assert!(parse_config(&format!("{{{base}, {seats}}}")).unwrap_err().contains("\"relay\""));
        let reg_file = dir.join("relay.hex");
        let relay = format!(r#""relay": {{"at": "relay.example:47930", "registration": "{}"}}"#, reg_file.display());
        assert!(parse_config(&format!("{{{base}, {seats}, {relay}}}")).unwrap_err().contains("prover_key"));
        let c = parse_config(&format!(r#"{{{base}, {seats}, {relay}, "prover_key": "pk", "work": "{}"}}"#, dir.display())).unwrap();
        let reg = pqtlsn_transport::registration::Registration {
            addr: "192.0.2.7:47920".parse().unwrap(),
            certhash: [1; 32],
            ticket: [2; 16],
            webtransport: None,
        };
        let reg_hex = hex::encode(reg.encode());
        std::fs::write(&reg_file, format!("{reg_hex}\n")).unwrap();
        let mut log = Log(None);
        let mut last = HashMap::new();
        write_relay_fragments(&c, &mut last, &mut log).unwrap();
        let frag = std::fs::read_to_string(relay_file(&c, &SEAT, "fragment")).unwrap();
        assert!(frag.starts_with(&format!("direct={reg_hex}&relay=")) && frag.trim_end().len() == "direct=&relay=".len() + reg_hex.len() + 128);
        let _ = std::fs::remove_file(relay_file(&c, &SEAT, "fragment"));
        write_relay_fragments(&c, &mut HashMap::new(), &mut log).unwrap();
        assert_eq!(std::fs::read_to_string(relay_file(&c, &SEAT, "fragment")).unwrap(), frag, "the same pairing on the next run");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Review D1: the registration the daemon writes at start, from its kept certificate, is the
    /// one the endpoint `prove --seat-direct-cert` binds with that certificate hands out, ticket
    /// included, on every run.
    #[test]
    fn the_daemons_registration_is_the_endpoints_on_every_run() {
        use pqtlsn_transport::admission::{Admission, Bounds};
        use pqtlsn_transport::rtc::{certificate_from_der, DirectConfig, DirectEndpoint};
        let dir = std::env::temp_dir().join(format!("pqtlsn-daemon-direct-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_file = dir.join("direct.cert");
        let _ = std::fs::remove_file(&cert_file);
        let bind: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let public: std::net::SocketAddr = "198.51.100.7:47920".parse().unwrap();
        let reg = super::super::direct_registration(&cert_file, public, None).unwrap();
        assert_eq!(super::super::direct_registration(&cert_file, public, None).unwrap(), reg, "the same file, the same registration");
        let (cert, key) = super::super::direct_certificate(&cert_file).unwrap();
        let ep = DirectEndpoint::bind(DirectConfig {
            bind,
            public: Some(public),
            cert: certificate_from_der(cert, key),
            admission: Admission::new(Bounds::default()),
        })
        .unwrap();
        assert_eq!(ep.registration(), reg);
        // With `direct.webtransport`: the endpoint `prove --seat-webtransport` binds with the same
        // file offers the hashes and ticket the daemon wrote.
        let (_, key) = super::super::direct_certificate(&cert_file).unwrap();
        let wt_public: std::net::SocketAddr = "198.51.100.7:47921".parse().unwrap();
        let with_wt = super::super::direct_registration(&cert_file, public, Some(wt_public.port())).unwrap();
        let wt = pqtlsn_transport::wt::WtEndpoint::bind(pqtlsn_transport::wt::WtConfig {
            bind,
            public: Some(wt_public),
            secret: key,
            admission: Admission::new(Bounds::default()),
        })
        .unwrap();
        assert_eq!(with_wt.webtransport, Some(wt.offer().unwrap()));
        assert_eq!(with_wt.ticket, wt.ticket());
        assert_eq!(pqtlsn_transport::registration::Registration { webtransport: None, ..with_wt }, reg);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
