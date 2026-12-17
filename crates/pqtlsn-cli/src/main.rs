//! `pqtlsn`: notarize an HTTPS request with notary seats, verify a receipt, run a notary. A thin
//! command line over the `pqtlsn_cli` library.

mod relay_cmd;

use clap::{ArgGroup, Args, Parser, Subcommand};
use pqtlsn_cli::keys::{new_seed, notary_key, parse_pin, read_seed};
use pqtlsn_cli::links::{read_roster, DirectArgs, WssFlags};
use pqtlsn_cli::notarize::{
    notarize, parse_https_url, parse_port, probe, render, write_receipt, EngineChoice, GroupChoice, Notary, Options, Request, SuiteChoice,
};
use pqtlsn_cli::{daemon, verify};
use pqtlsn_mpc::receipt::Receipt;
use pqtlsn_mpc::session::{Engine, Mode};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The package version and the commit a release build was made from (`release/build.sh` sets
/// `PQTLSN_BUILD_COMMIT`): what `pqtlsn --version` prints, to compare with `release.json`.
fn version() -> &'static str {
    match option_env!("PQTLSN_BUILD_COMMIT") {
        Some(c) if !c.is_empty() => Box::leak(format!("{} (commit {c})", env!("CARGO_PKG_VERSION")).into_boxed_str()),
        _ => concat!(env!("CARGO_PKG_VERSION"), " (not a release build)"),
    }
}

/// A post-quantum TLS 1.3 notary: one HTTPS request run as a TLS client shared with notary seats,
/// whose signed statement (a receipt) anyone verifies.
#[derive(Parser)]
#[command(name = "pqtlsn", version = version())]
struct Cli {
    /// Print one JSON object on stdout and nothing else there (progress stays on stderr).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
// Parsed once and matched by reference: the largest variant's size costs nothing.
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Notarize one HTTPS GET (or a POST with `--data`): the TLS client runs shared between this
    /// prover and the notary seats, which sign what they saw; the receipt goes to `-o`.
    Notarize(NotarizeArgs),
    /// Verify a receipt against the seat keys you pin (`--pin`; `--unpinned` only shows what it
    /// claims) and say what it attests; `--body` writes the disclosed response's body.
    Verify(VerifyArgs),
    /// Probe a server for the post-quantum groups (pure MLKEM1024, hybrid X25519MLKEM768,
    /// MLKEM768) under each cipher suite, with a plain handshake (no notary).
    Probe {
        /// `host` or `host:port` (default port 443).
        host: String,
    },
    /// Print the digest of the request template `notarize` signs for this request (give the same
    /// `--header`, `--redact-header`, `--data` and `--redact-body`); `-o` writes the template.
    Template(TemplateArgs),
    /// Run a notary.
    #[command(subcommand)]
    Notary(NotaryCmd),
    /// A relay for provers without a public address: browser seats dial it (WebTransport, or
    /// `wss://`), the provers it lists dial out to it over TCP, and it splices each seat to the
    /// prover holding its ticket, carrying the sealed session unread.
    Relay(relay_cmd::RelayArgs),
}

/// The request: a GET of the URL, or a POST of `--data`.
#[derive(Args)]
struct RequestArgs {
    /// An `https://` URL, or several on one server (up to 32), sent in order on one connection, one
    /// a second; `@FILE` reads them from a file, one a line. The headers and body go with each.
    #[arg(required = true, value_name = "URL")]
    urls: Vec<String>,
    /// An extra header as `Name: value`, or `@FILE` for a file holding that one line (a
    /// credential then stays off the command line); may be repeated.
    #[arg(long = "header", value_name = "H", value_parser = pqtlsn_cli::notarize::header_arg)]
    headers: Vec<String>,
    /// Keep this header's value from the seats (a hole in the template); it must be given with
    /// `--header`. May be repeated.
    #[arg(long = "redact-header", value_name = "NAME")]
    redact_headers: Vec<String>,
    /// Send a POST whose body is this file (with an exact `Content-Length`).
    #[arg(long, value_name = "FILE")]
    data: Option<PathBuf>,
    /// Keep the POST body from the seats (a hole in the template, any bytes of its length).
    #[arg(long, requires = "data")]
    redact_body: bool,
}

impl RequestArgs {
    fn requests(&self) -> Result<Vec<Request>, String> {
        let data = self.data.as_ref().map(|p| std::fs::read(p).map_err(|e| format!("--data {}: {e}", p.display()))).transpose()?;
        pqtlsn_cli::notarize::url_list(&self.urls)?
            .iter()
            .map(|url| {
                Ok(Request {
                    url: parse_https_url(url)?,
                    headers: self.headers.clone(),
                    redact_headers: self.redact_headers.clone(),
                    data: data.clone(),
                    redact_body: self.redact_body,
                })
            })
            .collect()
    }
}

#[derive(Args)]
#[command(group(ArgGroup::new("where").args(["notary", "notary_webtransport", "notary_relay", "quorum"])))]
struct NotarizeArgs {
    #[command(flatten)]
    request: RequestArgs,
    /// Where to write the receipt (its byte format is `pqtlsn_mpc::receipt`).
    #[arg(short = 'o', long = "out", default_value = "receipt.pqtlsn", value_name = "FILE")]
    out: PathBuf,
    /// Put the released server traffic secret in the receipt, so anyone can read the response
    /// (`pqtlsn verify --body`).
    #[arg(long)]
    disclose: bool,
    /// Put the released client traffic secret in the receipt, so anyone can read the request,
    /// its hidden bytes (a credential, a hidden body) included (`pqtlsn verify` opens it).
    #[arg(long)]
    disclose_request: bool,
    /// The notary: a seat daemon at `host:port` (`pqtlsn notary serve`). Without any `--notary*`
    /// (or `--quorum`) the notary runs in this process, as a demonstration.
    #[arg(long, value_name = "HOST:PORT")]
    notary: Option<String>,
    /// The notary is a browser tab seat that dials this prover over WebTransport: bind a UDP
    /// endpoint at `ip:port`, write the registration (address, the ticket that admits the seat,
    /// the certificate hashes: a secret for that seat) to `--registration-out`, and wait
    /// `--notary-wait` seconds for the seat.
    #[arg(long, value_name = "IP:PORT")]
    notary_webtransport: Option<SocketAddr>,
    /// The address the seat reaches, if not the bound one (a forwarded or 1:1-NATed address).
    #[arg(long, requires = "notary_webtransport", conflicts_with = "map_ports", value_name = "IP:PORT")]
    notary_webtransport_public: Option<SocketAddr>,
    /// Behind a home router: map the WebTransport port (and `--notary-wss`'s, when the seat dials
    /// it at its IP address) on the router by PCP, NAT-PMP or UPnP-IGD, put the router's public
    /// address in the registration, and remove the mappings at exit.
    #[arg(long, requires = "notary_webtransport")]
    map_ports: bool,
    /// Where `--notary-webtransport` writes the seat's link (one line, mode 0600): the
    /// registration's hex, or with `--notary-wss` the page fragment's parameters naming both;
    /// also printed on stderr.
    #[arg(long, requires = "notary_webtransport", value_name = "FILE")]
    registration_out: Option<PathBuf>,
    /// Beside WebTransport, a `wss://` listener at `ip:port` for a seat whose network blocks UDP
    /// (it admits the registration's ticket): TLS at the listener (`--wss-cert`, `--wss-key`), or
    /// at a proxy on this host (`--wss-behind-proxy`, `--wss-url`), so a prover with no public
    /// address that already has a tunnel or a web server needs no relay.
    #[arg(long, requires_all = ["notary_webtransport", "wss_tls"], value_name = "IP:PORT")]
    notary_wss: Option<SocketAddr>,
    #[command(flatten)]
    wss: WssFlags,
    /// The notary is a browser tab seat that reaches this prover through a relay (`pqtlsn relay`)
    /// at this `host:port` (its prover port): this prover dials it, so it needs no public address.
    /// Needs `--notary-relay-registration` and `--prover-key` (a key the relay's operator listed).
    /// Prints the page fragment to hand the seat (`--fragment-out`). Give `--pin`: the relay sees
    /// the fragment's ticket, so only the pinned key keeps it from answering as the seat.
    #[arg(long, requires_all = ["notary_relay_registration", "prover_key"], value_name = "HOST:PORT")]
    notary_relay: Option<String>,
    /// The relay's registration: a file holding its hex (`pqtlsn relay --registration-out`).
    #[arg(long, requires = "notary_relay", value_name = "FILE")]
    notary_relay_registration: Option<PathBuf>,
    /// Keep the relay session id and ticket in this file (made on first use), so the seat's
    /// fragment is the same on every run. Default: fresh ones.
    #[arg(long, requires = "notary_relay", value_name = "FILE")]
    notary_relay_pairing: Option<PathBuf>,
    /// Where `--notary-relay` writes the seat's page fragment (one line, mode 0600): a secret for
    /// that seat.
    #[arg(long, requires = "notary_relay", value_name = "FILE")]
    fragment_out: Option<PathBuf>,
    /// Seconds to wait for a browser seat (`--notary-webtransport`, `--notary-relay`; default 600).
    #[arg(long, value_name = "SECONDS")]
    notary_wait: Option<u64>,
    /// Run only with the notary whose ML-DSA-87 key has this SHA3-256 (hex: what `pqtlsn notary
    /// key` prints as `pin`): a far end presenting another key is refused before anything of the
    /// session is sent. Without it this prover runs with whoever answers.
    #[arg(long, value_name = "DIGEST")]
    pin: Option<String>,
    /// A quorum of `N` seats (at most four, every one computing), `T` of which must sign:
    /// `T/N`. With `--roster` the seats are the daemons it lists; without, they run in this
    /// process.
    #[arg(long, value_name = "T/N", value_parser = parse_quorum)]
    quorum: Option<(usize, usize)>,
    /// The quorum's seats (JSON: `{"threshold": t, "seats": [{"address": "host:port", "key":
    /// "<hex ML-DSA-87 key>"}]}`); `--quorum` must match it.
    #[arg(long, requires = "quorum", value_name = "FILE")]
    roster: Option<PathBuf>,
    #[arg(long, default_value = "authenticated")]
    engine: EngineChoice,
    #[arg(long, default_value = "auto")]
    group: GroupChoice,
    /// The cipher suite; the request is encrypted inside the computation under any of them.
    #[arg(long, default_value = "auto")]
    suite: SuiteChoice,
    /// Split the request at a client `KeyUpdate` before the body; this prover seals the body alone,
    /// so the receipt attests only its length. Needs `--redact-body`; a remote notary must serve it.
    #[arg(long, requires = "redact_body")]
    prover_tail: bool,
    /// The notary holds the TCP connection to the server and attests that exactly the request
    /// records reached it; the server sees the notary's address. A remote notary must serve it.
    #[arg(long)]
    notary_holds_connection: bool,
    /// A file holding the hex seed of this prover's long-term ML-DSA-87 key (its hello to the
    /// notary proves it). Default: a fresh key for the session.
    #[arg(long, value_name = "FILE")]
    prover_key: Option<PathBuf>,
    /// Print the session's phase report on stderr.
    #[arg(long)]
    report: bool,
}

/// Seconds `notarize` waits for a browser seat by default.
const NOTARY_WAIT: u64 = 600;

/// `T/N`, checked as the session's configuration checks it (`Config::check_parameters`: at most
/// four seats, `1 <= T <= N`, `2T > N`) before any server is asked anything.
fn parse_quorum(s: &str) -> Result<(usize, usize), String> {
    let (t, n) = s.split_once('/').ok_or("T/N, for example 2/3")?;
    let (t, n) = (t.parse::<usize>().map_err(|_| "T/N: T is a number")?, n.parse::<usize>().map_err(|_| "T/N: N is a number")?);
    if n < 2 {
        return Err("a quorum has at least two seats; one notary is --notary (or none: this process)".into());
    }
    let mode = Mode::Quorum { seats: n, threshold: t };
    pqtlsn_mpc::session::Config::new(pqtlsn_crypto::tls13::NamedGroup::MlKem1024, pqtlsn_crypto::tls13::CipherSuite::ChaCha20Poly1305Sha256, mode)
        .check_parameters()?;
    Ok((t, n))
}

#[derive(Args)]
struct VerifyArgs {
    /// The receipt file.
    receipt: PathBuf,
    /// The SHA3-256 (hex) of each seat's key, one per seat in seat order (`pqtlsn notary key`
    /// prints a seat's as `pin`): the keys you trust. Required, unless --unpinned.
    #[arg(long = "pin", value_name = "DIGEST")]
    pins: Vec<String>,
    /// Show what the receipt claims, its signatures checked against only the keys it carries:
    /// verified against nothing you trust. Prints `unpinned:`, and `valid` is false in --json.
    #[arg(long, conflicts_with = "pins")]
    unpinned: bool,
    /// Write the body of the disclosed response here (`-`: stdout).
    #[arg(long, value_name = "FILE|-")]
    body: Option<String>,
    /// Check the certificate chain under these roots (DER or PEM files) instead of the Mozilla set;
    /// may be repeated. A chain they do not validate fails the verification.
    #[arg(long, value_name = "FILE")]
    roots: Vec<PathBuf>,
    /// Accept a certificate chain the roots do not validate (the verdict says `waived`).
    #[arg(long)]
    waive_chain: bool,
}

#[derive(Args)]
struct TemplateArgs {
    #[command(flatten)]
    request: RequestArgs,
    /// Also write the encoded template (`pqtlsn_tls::request::encode_template`), the bytes whose
    /// digest is printed.
    #[arg(short = 'o', long = "out", value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Subcommand)]
enum NotaryCmd {
    /// Serve as a notary: a daemon from `--config` (TOML: limits, deadlines, servers, roots, the
    /// key in a signer process), or with `--ephemeral` a fresh key for as long as it runs.
    Serve(ServeArgs),
    /// Hold a notary's key in its own process, serving `notary serve` over a Unix socket: it signs
    /// link transcripts and statements only, one statement per session id. Unix only (it admits
    /// callers by their uid); refused elsewhere.
    Signer(SignerArgs),
    /// Print a seed file's ML-DSA-87 key and its pin (SHA3-256, what `--pin` takes) as one JSON
    /// object; with `--new`, make the seed first (owner-only: mode 0600, or on Windows an owner-only
    /// DACL; never over an existing file).
    Key {
        #[arg(long, value_name = "FILE")]
        seed_file: PathBuf,
        #[arg(long)]
        new: bool,
    },
}

#[derive(Args)]
#[command(group(ArgGroup::new("how").required(true).args(["config", "ephemeral"])))]
struct ServeArgs {
    /// The daemon's configuration (TOML; `pqtlsn_cli::daemon::Config`).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Read and check `--config` (files, roots, limits) and start nothing.
    #[arg(long, requires = "config")]
    check: bool,
    /// A notary with a fresh key, one session at a time, for as long as it runs; verifies each
    /// server against the Mozilla roots. Prints its key's pin on stderr.
    #[arg(long, requires = "listen")]
    ephemeral: bool,
    /// `host:port` to listen on (`--ephemeral`).
    #[arg(long, conflicts_with = "config", value_name = "HOST:PORT")]
    listen: Option<String>,
    /// Engines served (`--ephemeral`; repeatable; default authenticated and asymmetric).
    #[arg(long, conflicts_with = "config")]
    engine: Vec<EngineChoice>,
    /// Stop after this many sessions (`--ephemeral`).
    #[arg(long, conflicts_with = "config", value_name = "N")]
    sessions: Option<usize>,
    /// Hold the server connection for provers that ask (`notarize --notary-holds-connection`):
    /// connect to the attested name at port 443 from this host (`--ephemeral`).
    #[arg(long, conflicts_with = "config")]
    hold_connection: bool,
}

#[derive(Args)]
struct SignerArgs {
    /// The socket; its directory must be yours and not group- or world-writable.
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// The key's seed file (64 hex digits).
    #[arg(long, value_name = "FILE")]
    seed_file: PathBuf,
    /// Append-only journal of signed statements (read back at start).
    #[arg(long, value_name = "FILE")]
    journal: Option<PathBuf>,
    /// Server names whose statements are signed (repeatable); default any.
    #[arg(long)]
    server: Vec<String>,
    /// Further uids allowed to connect (Linux checks the peer's uid; this user always may).
    #[arg(long)]
    allow_uid: Vec<u32>,
}

/// What a command prints: prose lines, or with `--json` one object.
struct Out {
    json: bool,
}

impl Out {
    fn line(&self, s: &str) {
        if !self.json {
            println!("{s}");
        }
    }

    fn object(&self, v: &serde_json::Value) -> Result<(), String> {
        if self.json {
            println!("{}", serde_json::to_string(v).map_err(|e| e.to_string())?);
        }
        Ok(())
    }
}

/// `n` with thousands separators.
fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn notarize_cmd(a: &NotarizeArgs, out: &Out) -> Result<(), String> {
    let requests = a.request.requests()?;
    let pin = a.pin.as_deref().map(parse_pin).transpose()?;
    let prover_seed = a.prover_key.as_deref().map(read_seed).transpose().map_err(|e| format!("--prover-key: {e}"))?;
    let roster = a.roster.as_deref().map(|p| read_roster(&p.to_string_lossy())).transpose()?;
    let direct = a.notary_webtransport.map(|bind| DirectArgs {
        bind,
        public: a.notary_webtransport_public,
        registration_out: a.registration_out.clone(),
        wait: Duration::from_secs(a.notary_wait.unwrap_or(NOTARY_WAIT)),
        secret_file: None,
        wss: None,
        portmap: a.map_ports.then(pqtlsn_transport::portmap::Gateway::discover),
    });
    let wss = a.wss.args(a.notary_wss, "--notary-wss")?;
    let direct = direct.map(|d| DirectArgs { wss, ..d });
    let relay = a.notary_relay.clone().map(|at| pqtlsn_transport::relay::RelayDial {
        at,
        registration: a.notary_relay_registration.clone().expect("required by clap"),
        pairing: a.notary_relay_pairing.clone(),
        fragment_out: a.fragment_out.clone(),
        wait: Duration::from_secs(a.notary_wait.unwrap_or(NOTARY_WAIT)),
        vouch: None,
    });
    if a.notary_wait.is_some() && direct.is_none() && relay.is_none() {
        return Err("--notary-wait is how long to wait for a browser seat: give --notary-webtransport or --notary-relay".into());
    }
    let mut mode = Mode::TwoParty;
    let (notary, place) = if let Some(addr) = &a.notary {
        (Notary::Tcp(addr), addr.clone())
    } else if let Some(d) = &direct {
        (Notary::Direct(d), format!("a browser seat over WebTransport at {}", d.bind))
    } else if let Some(r) = &relay {
        (Notary::Relay(r), format!("a browser seat through the relay {}", r.at))
    } else if let Some((t, n)) = a.quorum {
        match &roster {
            Some(r) if (r.threshold, r.seats.len()) != (t, n) => {
                return Err(format!("--quorum {t}/{n}, but the roster lists {} seats with threshold {}", r.seats.len(), r.threshold))
            }
            Some(r) => (Notary::Quorum(r), format!("a quorum of {n} seats, {t} of which sign")),
            None => {
                mode = Mode::Quorum { seats: n, threshold: t };
                (Notary::InProcess, format!("{n} seats in this process, {t} of which sign"))
            }
        }
    } else {
        (Notary::InProcess, "in this process".to_string())
    };
    if matches!(notary, Notary::InProcess) {
        // Flags that mean something only to a notary in another process are refused, not ignored.
        if pin.is_some() {
            return Err("--pin names a notary in another process: give --notary (or --notary-webtransport, --notary-relay)".into());
        }
        if prover_seed.is_some() {
            return Err("--prover-key is this prover's key in its hello to a notary in another process: give --notary".into());
        }
        if a.engine != EngineChoice::Resumption {
            eprintln!("notary: {place} (a demonstration: nobody else holds a share)");
        }
    } else if matches!(notary, Notary::Quorum(_)) && pin.is_some() {
        return Err("--pin is for one notary: a roster names each seat's key".into());
    }
    let o = Options {
        mode,
        group: a.group,
        suite: a.suite,
        engine: a.engine.engine(),
        disclose: pqtlsn_mpc::Disclose { response: a.disclose, request: a.disclose_request },
        notary_holds_connection: a.notary_holds_connection,
        prover_tail: a.prover_tail,
        roots: Vec::new(),
        prover_seed,
        pin,
        report: a.report,
        deferred: None,
    };
    let done = notarize(&requests, notary, &o)?;
    let bytes = write_receipt(&a.out, &done.receipt)?;
    let path = a.out.display().to_string();
    out.line(&format!(
        "session {:.1} s, {}, {}, {}",
        done.elapsed.as_secs_f64(),
        done.group.name(),
        done.suite.name(),
        verify::engine_name(done.engine)
    ));
    out.line(&format!("receipt {path} ({} bytes)", thousands(bytes)));
    out.object(&serde_json::json!({
        "receipt": path,
        "bytes": bytes,
        "seconds": done.elapsed.as_secs_f64(),
        "notary": place,
        "verified": render(&done.verified),
    }))
}

fn verify_cmd(a: &VerifyArgs, out: &Out) -> Result<(), String> {
    if out.json && a.body.as_deref() == Some("-") {
        return Err("--body - writes the body to stdout, where --json writes its object: give --body a file".into());
    }
    let bytes = std::fs::read(&a.receipt).map_err(|e| format!("{}: {e}", a.receipt.display()))?;
    let receipt = Receipt::from_bytes(&bytes).map_err(|e| format!("{}: not a receipt this version reads ({e})", a.receipt.display()))?;
    let pins = a.pins.iter().map(|p| parse_pin(p)).collect::<Result<Vec<_>, _>>()?;
    if pins.is_empty() && !a.unpinned {
        let e = "no seat key to verify against: pass --pin <digest> for each seat, in seat order (`pqtlsn notary key` prints a seat's), or --unpinned to see what the receipt claims, verified against nothing".to_string();
        out.object(&serde_json::json!({ "valid": false, "reason": e }))?;
        return Err(e);
    }
    let keys = if a.unpinned { verify::Keys::Unpinned } else { verify::Keys::Pinned { pins: &pins, from: "--pin" } };
    let policy = verify::Policy { keys, roots: &a.roots, waive_chain: a.waive_chain };
    let mut c = match verify::check(&receipt, &policy, None) {
        Ok(c) => c,
        Err(e) => {
            out.object(&serde_json::json!({ "valid": false, "reason": e }))?;
            return Err(e);
        }
    };
    out.line(&c.line);
    // What was asked, as every signing seat checked it (hidden values as their lengths).
    for r in &c.verified.requests {
        out.line(&format!("asked: {}", r.render().lines().next().unwrap_or_default()));
    }
    for n in &c.notes {
        eprintln!("note: {n}");
    }
    if let Some(dest) = &a.body {
        let body = verify::body(&c.verified, &receipt)?;
        if dest == "-" {
            use std::io::Write;
            // Exactly the body's bytes: `body_bytes` counts them.
            let mut so = std::io::stdout().lock();
            so.write_all(&body).and_then(|()| so.flush()).map_err(|e| e.to_string())?;
        } else {
            std::fs::write(dest, &body).map_err(|e| format!("--body {dest}: {e}"))?;
            c.json["body_file"] = dest.clone().into();
        }
        c.json["body_bytes"] = body.len().into();
    }
    out.object(&c.json)
}

fn probe_cmd(host: &str, out: &Out) -> Result<(), String> {
    let (name, port) = match host.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), parse_port(p).map_err(|e| format!("{host}: {e}"))?),
        _ => (host.to_string(), 443),
    };
    if name.is_empty() {
        return Err("an empty host".into());
    }
    let rows = probe(&name, port);
    for r in &rows {
        let get = |k: &str| r.get(k).and_then(serde_json::Value::as_str).unwrap_or_default().to_string();
        let ms = r.get("elapsed_ms").and_then(serde_json::Value::as_u64).unwrap_or(0);
        if r.get("supported").and_then(serde_json::Value::as_bool) == Some(true) {
            out.line(&format!("{:<15} {:<29} yes  {ms:>5} ms  {}", get("group"), get("cipher_suite"), get("status_line")));
        } else {
            out.line(&format!("{:<15} {:<29} no   {ms:>5} ms  {}", get("group"), get("cipher_suite"), get("error")));
        }
    }
    out.object(&serde_json::json!({ "host": name, "port": port, "probes": rows }))
}

fn template_cmd(a: &TemplateArgs, out: &Out) -> Result<(), String> {
    let requests = a.request.requests()?;
    let (encoded, digests, digest) = Request::templates(&requests)?;
    if let Some(path) = &a.out {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &encoded).and_then(|()| std::fs::rename(&tmp, path)).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    out.line(&format!("template {}", hex::encode(digest)));
    out.line(&format!("{} template bytes, {} request{}", encoded.len(), requests.len(), if requests.len() == 1 { "" } else { "s" }));
    out.object(&serde_json::json!({ "host": requests[0].url.host, "paths": requests.iter().map(|r| r.url.path.clone()).collect::<Vec<_>>(),
        "template_digest": hex::encode(digest), "request_digests": digests.iter().map(hex::encode).collect::<Vec<_>>(),
        "template_len": encoded.len(), "template_file": a.out.as_ref().map(|p| p.display().to_string()) }))
}

fn serve_cmd(a: &ServeArgs, out: &Out) -> Result<(), String> {
    if out.json && !a.check {
        return Err(JSON_ENDS.into());
    }
    if a.sessions == Some(0) {
        return Err("--sessions: at least one".into());
    }
    if let Some(path) = &a.config {
        let cfg = daemon::load(path)?;
        if a.check {
            let built = daemon::check(&cfg, &daemon::Hooks::default(), None)?;
            out.line(&format!("{}: a daemon on {} serving {} engines", path.display(), built.listen, built.engines.len()));
            return out.object(&serde_json::json!({ "config": path.display().to_string(), "listen": built.listen, "ok": true }));
        }
        return daemon::run(&cfg, daemon::Hooks::default());
    }
    ephemeral(a)
}

/// `notary serve --ephemeral`: a fresh key, one session at a time.
fn ephemeral(a: &ServeArgs) -> Result<(), String> {
    use pqtlsn_mpc::remote::{serve_notary, NotaryConfig};
    let listen = a.listen.as_deref().expect("required by clap");
    let engines: Vec<Engine> =
        if a.engine.is_empty() { vec![Engine::Authenticated, Engine::Asymmetric] } else { a.engine.iter().map(|e| e.engine()).collect() };
    let notary = NotaryConfig {
        policy: Box::new(|name| Some(pqtlsn_tls::flight::FlightPolicy::web(name.to_string(), pqtlsn_cli::notarize::now_unix()))),
        engines,
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&pqtlsn_crypto::rng::os_seed())),
        limits: pqtlsn_mpc::remote::NotaryLimits {
            hold_connection: a.hold_connection.then_some(pqtlsn_mpc::remote::Upstream::Port(443)),
            ..Default::default()
        },
    };
    let listener = std::net::TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    eprintln!(
        "notary pin {} on {} (an ephemeral key: give the pin to provers as --pin)",
        hex::encode(pqtlsn_crypto::keccak::sha3_256(&notary.public_key())),
        listener.local_addr().map_err(|e| e.to_string())?
    );
    for (served, conn) in (1usize..).zip(listener.incoming()) {
        let stream = conn.map_err(|e| e.to_string())?;
        let started = std::time::Instant::now();
        match serve_notary(stream, &notary, |_| {}) {
            Ok(rep) => eprintln!(
                "session {served}: {} {}, {}, {:.1} s",
                rep.cfg.group.name(),
                verify::engine_name(rep.cfg.engine),
                if rep.signed.is_some() { "signed" } else { "not signed" },
                started.elapsed().as_secs_f64()
            ),
            Err(e) => eprintln!("session {served} failed: {e}"),
        }
        if a.sessions.is_some_and(|n| served >= n) {
            break;
        }
    }
    Ok(())
}

/// `notary signer` where there are no Unix sockets: refused before anything is read.
#[cfg(not(unix))]
fn signer_cmd(a: &SignerArgs) -> Result<(), String> {
    Err(format!(
        "notary signer --socket {}: the signer serves its key over a Unix socket and admits each caller by its uid (the kernel's peer \
         credentials), which this platform does not offer; give the daemon the seed itself (identity.seed_file), or run the signer \
         on Linux or macOS",
        a.socket.display()
    ))
}

#[cfg(unix)]
fn signer_cmd(a: &SignerArgs) -> Result<(), String> {
    let args = pqtlsn_cli::signer::SignerArgs {
        socket: &a.socket,
        seed_file: &a.seed_file,
        journal: a.journal.as_deref(),
        servers: a.server.clone(),
        allow_uids: &a.allow_uid,
    };
    pqtlsn_cli::signer::serve(&args, None, |pin, uids| eprintln!("signer pin {} on {} for uids {uids:?}", hex::encode(pin), a.socket.display()))
}

fn key_cmd(seed_file: &Path, new: bool, out: &Out) -> Result<(), String> {
    let seed = if new { new_seed(seed_file)? } else { read_seed(seed_file)? };
    let (key, pin) = notary_key(&seed);
    let v = serde_json::json!({ "key": hex::encode(key), "pin": hex::encode(pin) });
    // One object whatever the mode: what a roster or a configuration takes.
    if out.json {
        out.object(&v)
    } else {
        println!("{v}");
        Ok(())
    }
}

/// Why a command that runs until stopped takes no `--json`.
const JSON_ENDS: &str = "--json is one JSON object at the end of a command that ends with a result: a running notary, signer or relay has none";

fn main() {
    let cli = Cli::parse();
    let out = Out { json: cli.json };
    let result = match &cli.command {
        Commands::Notary(NotaryCmd::Signer(_)) if cli.json => Err(JSON_ENDS.into()),
        Commands::Relay(_) if cli.json => Err(JSON_ENDS.into()),
        Commands::Notarize(a) => notarize_cmd(a, &out),
        Commands::Verify(a) => verify_cmd(a, &out),
        Commands::Probe { host } => probe_cmd(host, &out),
        Commands::Template(a) => template_cmd(a, &out),
        Commands::Notary(NotaryCmd::Serve(a)) => serve_cmd(a, &out),
        Commands::Notary(NotaryCmd::Signer(a)) => signer_cmd(a),
        Commands::Notary(NotaryCmd::Key { seed_file, new }) => key_cmd(seed_file, *new, &out),
        Commands::Relay(a) => relay_cmd::relay(a),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    #[test]
    fn thousands() {
        assert_eq!(
            (super::thousands(14_793), super::thousands(999), super::thousands(1_000_000)),
            ("14,793".into(), "999".into(), "1,000,000".into())
        );
    }

    /// The transports exclude each other, and flags of one transport need it.
    #[test]
    fn the_notarize_flags_refuse_what_they_cannot_mean() {
        let p = |args: &[&str]| super::Cli::try_parse_from([&["pqtlsn", "notarize", "https://a.example/"][..], args].concat());
        assert!(p(&[]).is_ok());
        assert!(p(&["--notary", "h:1", "--notary-relay", "h:2", "--notary-relay-registration", "r", "--prover-key", "k"]).is_err());
        assert!(p(&["--notary", "h:1", "--quorum", "2/3"]).is_err());
        assert!(p(&["--registration-out", "f"]).is_err(), "a WebTransport flag without --notary-webtransport");
        assert!(p(&["--notary-webtransport", "0.0.0.0:1", "--notary-wss", "0.0.0.0:2"]).is_err(), "wss needs its certificate or a proxy");
        assert!(p(&["--notary-webtransport", "0.0.0.0:1", "--notary-wss", "127.0.0.1:2", "--wss-behind-proxy"]).is_err(), "a proxy needs its URL");
        assert!(
            p(&["--notary-webtransport", "0.0.0.0:1", "--notary-wss", "127.0.0.1:2", "--wss-behind-proxy", "--wss-url", "wss://p.example"]).is_ok()
        );
        assert!(p(&[
            "--notary-webtransport",
            "0.0.0.0:1",
            "--notary-wss",
            "127.0.0.1:2",
            "--wss-behind-proxy",
            "--wss-cert",
            "c",
            "--wss-key",
            "k",
            "--wss-url",
            "wss://p.example"
        ])
        .is_err());
        assert!(p(&["--notary-webtransport", "0.0.0.0:1", "--map-ports", "--notary-webtransport-public", "1.2.3.4:5"]).is_err());
        assert!(p(&["--map-ports"]).is_err(), "nothing to map without --notary-webtransport");
        assert!(p(&["--prover-tail"]).is_err(), "needs --redact-body");
        assert!(p(&["--quorum", "1/1"]).is_err());
        assert!(p(&["--quorum", "2/3", "--roster", "r.json"]).is_ok());
        assert!(super::Cli::try_parse_from(["pqtlsn", "notary", "serve"]).is_err(), "--config or --ephemeral");
        assert!(super::Cli::try_parse_from(["pqtlsn", "notary", "serve", "--ephemeral"]).is_err(), "--ephemeral needs --listen");
        assert!(super::Cli::try_parse_from(["pqtlsn", "notary", "serve", "--config", "c", "--listen", "h:1"]).is_err());
        // Audit N24: a quorum the session would refuse is refused as the flag is read.
        for bad in ["0/3", "3/2", "2/4", "3/5", "1/2"] {
            assert!(p(&["--quorum", bad]).is_err(), "{bad}");
        }
        for good in ["2/2", "2/3", "3/4", "4/4"] {
            assert!(p(&["--quorum", good]).is_ok(), "{good}");
        }
    }

    /// Audit N24: flags that would mean nothing are refused: a browser-seat wait for another
    /// notary, `--json` on a command with no end, zero sessions. That `verify --body -` writes the
    /// summary and then exactly the body's bytes is checked by sol/client/tests/day_one.sh step (a),
    /// which compares that stream with the file-mode summary and body of the same receipt.
    #[test]
    fn flags_that_mean_nothing_are_refused() {
        let cli = |args: &[&str]| super::Cli::try_parse_from([&["pqtlsn"][..], args].concat()).unwrap();
        let out = |c: &super::Cli| super::Out { json: c.json };
        let c = cli(&["notarize", "https://a.example/", "--notary", "127.0.0.1:1", "--notary-wait", "5"]);
        let super::Commands::Notarize(a) = &c.command else { unreachable!() };
        assert!(super::notarize_cmd(a, &out(&c)).unwrap_err().contains("--notary-wait"));
        let c = cli(&["--json", "notary", "serve", "--ephemeral", "--listen", "127.0.0.1:0"]);
        let super::Commands::Notary(super::NotaryCmd::Serve(a)) = &c.command else { unreachable!() };
        assert_eq!(super::serve_cmd(a, &out(&c)).unwrap_err(), super::JSON_ENDS);
        let c = cli(&["notary", "serve", "--ephemeral", "--listen", "127.0.0.1:0", "--sessions", "0"]);
        let super::Commands::Notary(super::NotaryCmd::Serve(a)) = &c.command else { unreachable!() };
        assert!(super::serve_cmd(a, &out(&c)).unwrap_err().contains("--sessions"));
    }
}
