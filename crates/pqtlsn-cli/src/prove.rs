//! `pqtlsn prove`: one command for a requester that is its own prover (mode A, `MODE_SELF`).
//!
//! It creates the request (or takes one already created), runs the session with the request's
//! seat over whichever transport reaches it, commits and uploads the response's records and seals
//! them, waits for the seat's release, opens the response on-chain, prints the answer, settles,
//! and closes the buffer and the request. Every Solana transaction is sent by `pqtlsn-sol`, the
//! client of the `sol/` workspace, which ships beside this binary: this command runs it with an
//! argument vector (never through a shell) and reads the chain itself to check each step. The
//! request's commands all go through one `pqtlsn-sol serve` (one process and one kept connection
//! to the endpoint, the cluster checks asked once, where a process a command cost about 0.5 s
//! each); a `pqtlsn-sol` without `serve` runs a process a command.
//!
//! Standard output carries one JSON object at the end (the answer); progress goes to standard
//! error.
//!
//! With `--fact` the request discloses only a predicate of the value at `--pointer` (and, with
//! `--subject-pointer`, whom it is about), never the response (`pqtlsn_mpc::fact`): the session
//! commits the records with no pad, proves the fact to the seat, posts it (`pqtlsn-sol
//! post-fact`), and the seat's own `FactRelease` concludes the request; nothing is opened on-chain.

use super::*;
use pqtlsn_mpc::chain::{wait_committed, ChainView, Committer, RpcChain};
use pqtlsn_sol_wire::account::request as rq;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

/// `pqtlsn prove`.
#[derive(clap::Args, Clone)]
pub(crate) struct ProveArgs {
    /// The Solana JSON-RPC endpoints, comma-separated, on distinct hosts (`https://host[/path]`, or a
    /// validator on this host as `127.0.0.1:port`). This command reads the chain from all of them
    /// (every read must agree) and sends transactions to the first. Default: `--cluster`'s public
    /// endpoint.
    #[arg(long, default_value = "", hide_default_value = true)]
    rpc: String,
    /// The sol-pqtlsn program id (base58). Default: `--cluster`'s.
    #[arg(long, default_value = "", hide_default_value = true)]
    program: String,
    /// `mainnet` or `devnet` (`pqtlsn_sol_wire::cluster`): fills `--rpc` and `--program` where not
    /// given, and every endpoint must serve that cluster.
    #[arg(long)]
    cluster: Option<String>,
    /// Acknowledge that sol-pqtlsn on mainnet is experimental and upgradeable by its author, and that
    /// every response a request opens is public: needed for anything on mainnet, whatever the
    /// endpoint's name (the cluster is told by its genesis hash).
    #[arg(long)]
    mainnet_public_and_upgradeable: bool,
    /// A priority fee for every transaction, in micro-lamports a compute unit (`pqtlsn-sol
    /// --priority-fee`): on a busy mainnet a transaction without one may not land in time.
    #[arg(long)]
    priority_fee: Option<u64>,
    /// The Solana keypair file (JSON, as `solana-keygen` writes it) of the requester, which is also
    /// the prover: it pays the escrow, the transaction fees and the rent, and gets the rent back.
    #[arg(long)]
    keypair: PathBuf,
    /// Read the chain at confirmed rather than finalized commitment.
    #[arg(long)]
    confirmed: bool,
    /// The `pqtlsn-sol` binary; default: the one beside this binary, else `pqtlsn-sol` on `PATH`.
    #[arg(long)]
    sol_client: Option<PathBuf>,
    /// A file holding the hex seed of this prover's long-term ML-DSA-87 key, which its hello to the
    /// seat proves: for a seat that serves listed provers only (its `limits.provers` or
    /// `limits.prover_accounts`; give its operator `pqtlsn notary-key --seed-file FILE`'s
    /// `sha3-256`). Default: a fresh key for each session.
    #[arg(long)]
    prover_key: Option<PathBuf>,

    /// The URL the session fetches (`https://` only), with these headers.
    #[arg(long)]
    url: String,
    /// Extra HTTP header as `Name: value`; may be repeated.
    #[arg(long = "header")]
    headers: Vec<String>,
    /// A header whose value stays private: the seat never sees it, and the request template on-chain
    /// has a hole in its place. Name it with `--header` too.
    #[arg(long)]
    redact_header: Vec<String>,
    /// Send a POST whose body is this file (public: it is part of the request template, so the
    /// chain sees it), as `notarize-2pc --data` does; the `--header`s come before `Host`.
    #[arg(long)]
    data: Option<PathBuf>,

    /// An existing request account (base58) to answer, created with `--self` by this keypair.
    /// Without it, this command creates one from the fields below.
    #[arg(long, conflicts_with_all = ["seat", "pointer"])]
    request: Option<String>,
    /// The seat account (base58) the new request names: the one seat that runs the session with
    /// this prover and releases the key. Its operator must have told you where it listens.
    #[arg(long, requires = "pointer")]
    seat: Option<String>,
    /// The JSON pointer of the value to extract (`/result/unixtime`).
    #[arg(long, requires = "seat")]
    pointer: Option<String>,
    /// The value's type: number, string, bool or raw.
    #[arg(long = "type", default_value = "number")]
    value_type: String,
    /// The requester's DREGG (Token-2022) token account: the seat fee is escrowed from it, and what
    /// comes back is paid into it. Needed to create a request; at settlement the default is the
    /// keypair's associated token account.
    #[arg(long)]
    token: Option<String>,
    /// The seat fee (DREGG base units); default: the client's default.
    #[arg(long)]
    seat_fee: Option<u64>,
    /// Slots from now until the request's deadline; default: the client's default.
    #[arg(long)]
    deadline_slots: Option<u64>,
    /// SHA-256 (hex) of the server's key (its SPKI) to pin; default: what the server presents now.
    #[arg(long)]
    spki: Option<String>,
    /// Acknowledge that the whole HTTP response becomes public on-chain when the seat releases
    /// (`docs/DESIGN.md` §8): needed to create a request. Do not ask for a response that carries
    /// anything you would not publish.
    #[arg(long)]
    response_is_public: bool,
    /// Disclose only a fact about the value at `--pointer`, never the response: `at-least:N`,
    /// `at-most:N`, `equals:N` (a nonnegative decimal integer) or `keccak256:HEX` (a JSON string's
    /// Keccak-256). The seat checks a proof of it and sees every response byte but the value; the
    /// chain gets the one output. Under `--engine asymmetric`.
    #[arg(long, requires = "pointer")]
    fact: Option<String>,
    /// With `--fact`: a member of the same JSON object naming whom the fact is about, disclosed as
    /// result row 1 (`/data/owner` beside `/data/balance`). Without it the fact is about the holder
    /// of the credential in the template, not about the requester.
    #[arg(long, requires = "fact")]
    subject_pointer: Option<String>,
    /// The subject's type: string (default), number, bool or raw.
    #[arg(long, requires = "subject_pointer")]
    subject_type: Option<String>,
    /// The request demands the in-MPC response check (`rq::CHECK`): `tags` (every response record's
    /// tag and content type checked in the computation before this prover commits), or
    /// `tags-close` (and the response must end in the server's `close_notify`). A committed record
    /// the check refused is FAULTED on-chain. It costs the session 56.0 MB more for three small
    /// records under the authenticated engine, 8.72 MB under the asymmetric one. For a new
    /// request (default none); a `--request` is answered under the check it demands.
    #[arg(long, conflicts_with = "request")]
    check: Option<String>,
    /// Under a fact: write the fact to post (`fact.bin` in the session directory) but do not post
    /// it; someone else posts it meanwhile as the submitter (`pqtlsn-sol post-fact`), and the seat
    /// releases only if that post is the fact it checked.
    #[arg(long)]
    hold_fact: bool,

    /// The seat's daemon at `host:port` (TCP; `pqtlsn notary-daemon`).
    #[arg(long, conflicts_with = "seat_direct")]
    seat_tcp: Option<String>,
    /// Do not prepare the session with the seat's daemon while the request is created: connect
    /// only once the request exists, as a seat that holds no prepared sessions is always used.
    #[arg(long)]
    cold: bool,
    /// The URL's host must resolve to public addresses only, and is reached at the addresses that
    /// check returned, never resolved again (`pqtlsn bridge` and `pqtlsn prover-daemon` pass it:
    /// a stranger chose the URL).
    #[arg(long)]
    public_server: bool,
    /// As `--public-server`, for `--seat-tcp`'s host (`pqtlsn bridge`: the page chose it).
    #[arg(long, requires = "seat_tcp")]
    public_seat: bool,
    /// A seat in a browser tab dials this prover over WebRTC Direct: bind a UDP endpoint at
    /// `ip:port` and print the registration to give the tab (a secret for that tab: its ticket is
    /// what admits a browser).
    #[arg(long)]
    seat_direct: Option<std::net::SocketAddr>,
    /// The address the tab reaches, if not the bound one (a forwarded or 1:1-NATed address).
    #[arg(long, requires = "seat_direct")]
    seat_direct_public: Option<std::net::SocketAddr>,
    /// Keep `--seat-direct`'s DTLS certificate in this file (made on first use), so the registration
    /// (and its ticket, derived from the key) is the same on every run: what a pool prover's seats
    /// hold. Default: a fresh certificate, so a fresh ticket.
    #[arg(long, requires = "seat_direct")]
    seat_direct_cert: Option<PathBuf>,
    /// Where `--seat-direct` writes its registration (hex, one line).
    #[arg(long, requires = "seat_direct")]
    registration_out: Option<PathBuf>,
    /// Beside `--seat-direct`, a WebTransport endpoint on this UDP `ip:port`: same ticket, its
    /// certificate hashes in the registration (120 or 132 bytes). A tab whose browser has
    /// `serverCertificateHashes` dials it (QUIC carries the seat's upload at TCP-like rates),
    /// others WebRTC Direct.
    #[arg(long, requires = "seat_direct")]
    seat_webtransport: Option<std::net::SocketAddr>,
    /// Beside `--seat-direct`, a `wss://` listener on this TCP `ip:port` for a tab whose network
    /// blocks UDP: the tab opens the seat page with `?chain=1&wss=<port>` and is given the
    /// registration as always, and dials `wss://<the registration's address>:<port>/pqtlsn/<its
    /// ticket>`; no other path opens a link. Needs `--seat-wss-cert` and `--seat-wss-key`: a
    /// WebPKI certificate for the IP address (`pqtlsn_transport::wss`).
    #[arg(long, requires_all = ["seat_direct", "seat_wss_cert", "seat_wss_key"])]
    seat_wss: Option<std::net::SocketAddr>,
    /// `--seat-wss`'s certificate chain (PEM, leaf first).
    #[arg(long, requires = "seat_wss")]
    seat_wss_cert: Option<PathBuf>,
    /// `--seat-wss`'s private key (PEM, PKCS#8).
    #[arg(long, requires = "seat_wss")]
    seat_wss_key: Option<PathBuf>,
    /// A page origin allowed to dial `--seat-wss` (repeatable; default any page). With it, a
    /// request carrying no `Origin` is refused too.
    #[arg(long, requires = "seat_wss")]
    seat_wss_origin: Vec<String>,
    /// A seat in a browser tab reaches this prover through a relay (`pqtlsn relay`) at this
    /// `host:port` (its prover port): this prover dials out to it, so it needs no public address.
    /// Needs `--seat-relay-registration` and `--prover-key` (a key the relay's operator listed).
    /// Prints the page fragment to hand the tab (`--fragment-out`).
    #[arg(long, conflicts_with_all = ["seat_tcp", "seat_direct"], requires_all = ["seat_relay_registration", "prover_key"])]
    seat_relay: Option<String>,
    /// The relay's registration: a file holding its hex (`pqtlsn relay --registration-out`), read
    /// when the session starts.
    #[arg(long, requires = "seat_relay")]
    seat_relay_registration: Option<PathBuf>,
    /// Keep the relay session id and ticket in this file (made on first use), so the fragment the
    /// tab holds is the same on every run (what a prover daemon's relayed seats hold). Default:
    /// fresh ones for each run.
    #[arg(long, requires = "seat_relay")]
    seat_relay_pairing: Option<PathBuf>,
    /// Where `--seat-relay` writes the tab's page fragment (`direct=...&relay=...`, one line, mode
    /// 0600): a secret for that tab.
    #[arg(long, requires = "seat_relay")]
    fragment_out: Option<PathBuf>,
    #[arg(long, default_value = "authenticated")]
    engine: EngineChoice,
    #[arg(long, default_value = "auto")]
    group: GroupChoice,

    /// The working directory: the session's files, the receipt. Default `pqtlsn-prove-<request>`.
    #[arg(long)]
    work: Option<PathBuf>,
    /// Seconds to wait for each chain step (the commitment, the release).
    #[arg(long, default_value_t = 300)]
    timeout: u64,
    /// The seat owner's DREGG token account, which settlement pays the seat fee into; default its
    /// associated token account.
    #[arg(long)]
    seat_token: Option<String>,
    /// Stop once the answer is on-chain: do not settle or close.
    #[arg(long)]
    no_settle: bool,
    /// A root certificate (DER file) to verify the server against instead of the Mozilla roots;
    /// may be repeated. For a local stand-in server: the seat verifies under its own roots, so
    /// this changes nothing the chain or a receipt's verifier accepts.
    #[arg(long = "roots")]
    roots: Vec<PathBuf>,
}

impl ProveArgs {
    /// `--rpc` and `--program` filled from `--cluster` where not given.
    fn with_cluster(&self) -> Result<Self, String> {
        let mut a = self.clone();
        if let Some(n) = &self.cluster {
            let c = pqtlsn_sol_wire::cluster::named(n).ok_or_else(|| format!("--cluster {n}: mainnet or devnet"))?;
            if a.rpc.is_empty() {
                a.rpc = c
                    .rpc
                    .ok_or_else(|| {
                        format!("--cluster {}: name your RPC endpoint with --rpc (this command does not choose a provider for you)", c.name)
                    })?
                    .into();
            }
            if a.program.is_empty() {
                a.program = c.program.ok_or_else(|| format!("sol-pqtlsn is not deployed on {} yet: pass --program", c.name))?.into();
            }
        }
        if a.rpc.is_empty() || a.program.is_empty() {
            return Err("name the cluster: --cluster mainnet|devnet, or --rpc and --program".into());
        }
        Ok(a)
    }

    /// What every `pqtlsn-sol` run gets besides its command's own options.
    fn sol_flags(&self) -> Vec<OsString> {
        let mut v = Vec::new();
        if let Some(c) = &self.cluster {
            v.extend(["--cluster".into(), c.into()]);
        }
        if self.mainnet_public_and_upgradeable {
            v.push(format!("--{}", pqtlsn_sol_wire::cluster::MAINNET_ACK_FLAG).into());
        }
        if let Some(p) = self.priority_fee {
            v.extend(["--priority-fee".into(), p.to_string().into()]);
        }
        v
    }
}

/// The `pqtlsn-sol` client, run by argument vector: every command of a request through one
/// `pqtlsn-sol serve` (one process, one kept connection to the endpoint, the cluster checks asked
/// once), else, from a `pqtlsn-sol` without `serve` or after that process ended, one process a
/// command.
struct SolClient {
    exe: PathBuf,
    rpc_url: String,
    program: String,
    keypair: PathBuf,
    /// `--cluster` and the mainnet acknowledgement, passed on.
    flags: Vec<OsString>,
    /// The `serve` process while it serves; `None` once it is known not to (never started, a
    /// client without it, or it ended).
    serve: std::sync::Mutex<Option<Served>>,
}

/// A running `pqtlsn-sol serve`: its input, its output by lines, and the process.
struct Served {
    child: std::process::Child,
    /// Taken (closed) when it is dropped.
    input: Option<std::process::ChildStdin>,
    output: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
}

impl Served {
    /// `pqtlsn-sol serve` with the options every command gets, if it answers `[]` (an older
    /// client without `serve` fails and prints nothing).
    fn start(exe: &std::path::Path, common: &[OsString]) -> Option<Self> {
        use std::io::{BufRead, Write};
        let mut child = std::process::Command::new(exe)
            .arg("serve")
            .args(common)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .ok()?;
        let (Some(mut input), Some(out)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.wait();
            return None;
        };
        let mut output = std::io::BufReader::new(out).lines();
        let answered = writeln!(input, "[]").and_then(|()| input.flush()).is_ok() && matches!(output.next(), Some(Ok(l)) if l == SERVE_DONE);
        if !answered {
            drop(input);
            let _ = child.wait();
            return None;
        }
        Some(Self { child, input: Some(input), output })
    }

    /// One command; what it printed, and whether it succeeded (`Err` with its exit status). `None`
    /// if the process ended before the command's status line: the command's fate is then unknown,
    /// and it is not run again.
    fn run(&mut self, cmd: &str, args: &[String]) -> Option<(String, Result<(), String>)> {
        use std::io::Write;
        let line = serde_json::to_string(&std::iter::once(cmd).chain(args.iter().map(String::as_str)).collect::<Vec<_>>()).ok()?;
        let input = self.input.as_mut()?;
        writeln!(input, "{line}").and_then(|()| input.flush()).ok()?;
        let mut printed = String::new();
        loop {
            let l = self.output.next()?.ok()?;
            if l == SERVE_DONE {
                return Some((printed, Ok(())));
            }
            if let Some(status) = l.strip_prefix(SERVE_FAILED) {
                return Some((printed, Err(format!("exit status:{status}"))));
            }
            eprintln!("  {l}");
            printed.push_str(&l);
            printed.push('\n');
        }
    }
}

impl Drop for Served {
    /// The end of its input ends `serve`; this waits for it (the process this client started).
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}

/// What `pqtlsn-sol serve` prints after a command that succeeded, and before the status of one
/// that failed (`sol/client/src/bin/pqtlsn-sol.rs`).
const SERVE_DONE: &str = "pqtlsn-sol serve: ok";
const SERVE_FAILED: &str = "pqtlsn-sol serve: error";

/// The JSON-RPC URL `pqtlsn-sol` takes for an endpoint as `chain_view` takes it.
pub(crate) fn rpc_url(endpoint: &str) -> String {
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        endpoint.to_string()
    } else {
        format!("http://{endpoint}")
    }
}

impl SolClient {
    fn new(a: &ProveArgs) -> Result<Self, String> {
        let exe = match &a.sol_client {
            Some(p) => p.clone(),
            None => {
                let name = if cfg!(windows) { "pqtlsn-sol.exe" } else { "pqtlsn-sol" };
                let beside = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(name)));
                match beside {
                    Some(p) if p.is_file() => p,
                    _ => PathBuf::from(name),
                }
            }
        };
        let first = a.rpc.split(',').map(str::trim).find(|e| !e.is_empty()).ok_or("--rpc: no endpoint")?;
        let mut c = Self {
            exe,
            rpc_url: rpc_url(first),
            program: a.program.clone(),
            keypair: a.keypair.clone(),
            flags: a.sol_flags(),
            serve: std::sync::Mutex::new(None),
        };
        let common: Vec<OsString> = [
            "--rpc".into(),
            c.rpc_url.clone().into(),
            "--program".into(),
            c.program.clone().into(),
            "--keypair".into(),
            c.keypair.clone().into_os_string(),
        ]
        .into_iter()
        .chain(c.flags.iter().cloned())
        .collect();
        c.serve = std::sync::Mutex::new(Served::start(&c.exe, &common));
        Ok(c)
    }

    /// Run `pqtlsn-sol <cmd> --rpc .. --program .. --keypair .. <args>`: through `serve` while it
    /// serves, else as a process of its own (`show` without the keypair). Its standard output is
    /// echoed to standard error and returned.
    fn run(&self, cmd: &str, args: &[OsString]) -> Result<String, String> {
        let utf8: Option<Vec<String>> = args.iter().map(|a| a.clone().into_string().ok()).collect();
        if let (Ok(mut serve), Some(args)) = (self.serve.lock(), utf8) {
            if let Some(s) = serve.as_mut() {
                eprintln!("pqtlsn prove: pqtlsn-sol {cmd}");
                match s.run(cmd, &args) {
                    Some((printed, Ok(()))) => return Ok(printed),
                    Some((_, Err(status))) => return Err(format!("pqtlsn-sol {cmd} failed ({status})")),
                    None => {
                        *serve = None;
                        return Err(format!("pqtlsn-sol {cmd}: the serving process ended; its outcome is read from the chain"));
                    }
                }
            }
        }
        let mut c = std::process::Command::new(&self.exe);
        c.arg(cmd).arg("--rpc").arg(&self.rpc_url).arg("--program").arg(&self.program);
        if cmd != "show" {
            c.arg("--keypair").arg(&self.keypair);
        }
        c.args(&self.flags).args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::inherit());
        eprintln!("pqtlsn prove: pqtlsn-sol {cmd}");
        let out = c.output().map_err(|e| format!("{}: {e} (install pqtlsn-sol beside pqtlsn, or pass --sol-client)", self.exe.display()))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        for l in text.lines() {
            eprintln!("  {l}");
        }
        if !out.status.success() {
            return Err(format!("pqtlsn-sol {cmd} failed ({})", out.status));
        }
        Ok(text)
    }
}

/// The prover's [`Committer`] through `pqtlsn-sol commit`: it writes the session's files, has the
/// client post `Commit`, the records and `Seal`, and waits until this command's own view of the
/// chain shows the commitment.
struct ClientCommitter {
    client: Arc<SolClient>,
    request: String,
    dir: PathBuf,
    view: Arc<RpcChain>,
    timeout: Duration,
    /// `--hold-fact`: write the fact, post nothing.
    hold_fact: bool,
}

impl Committer for ClientCommitter {
    fn commit(
        &self,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        _resp_commit: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> pqtlsn_mpc::error::Result<()> {
        use pqtlsn_mpc::error::MpcError;
        let w = pqtlsn_sol_wire::statement::Statement::from_bytes(statement).map_err(|_| MpcError::Malformed("statement"))?;
        pqtlsn_mpc::sol::write_commit(&self.dir, statement, records, pad, salt)?;
        let args = [OsString::from("--request"), self.request.clone().into(), "--session".into(), self.dir.clone().into_os_string()];
        // A failed run may have landed part or all of it (an RPC that lost its answers): never give
        // up a session whose seal may be on-chain. `pqtlsn-sol commit` resumes from the chain, so
        // it runs again until it succeeds or the timeout passes.
        let give_up = std::time::Instant::now() + self.timeout;
        while let Err(e) = self.client.run("commit", &args) {
            if std::time::Instant::now() >= give_up {
                eprintln!("pqtlsn prove: {e}");
                return Err(MpcError::Refused("pqtlsn-sol commit failed"));
            }
            eprintln!("pqtlsn prove: {e}; running it again (it resumes from what the chain holds)");
            std::thread::sleep(Duration::from_secs(2));
        }
        let digest = pqtlsn_mpc::quorum::statement_digest(statement).ok_or(MpcError::Malformed("statement"))?;
        wait_committed(&*self.view, &w.request_account, &digest, Duration::from_millis(500), self.timeout).map(|_| ())
    }

    /// `fact.bin` in the session directory, posted by `pqtlsn-sol post-fact` (unless
    /// `--hold-fact`); returns once this command's view shows a post.
    fn post_fact(&self, request: &[u8; 32], post: &[u8]) -> pqtlsn_mpc::error::Result<()> {
        use pqtlsn_mpc::error::MpcError;
        let file = self.dir.join(pqtlsn_mpc::sol::FACT_FILE);
        std::fs::write(&file, post).map_err(|_| MpcError::Protocol("session directory"))?;
        if self.hold_fact {
            eprintln!("pqtlsn prove: --hold-fact: the fact to post is {}; waiting for a post", file.display());
        } else {
            let args = [OsString::from("--request"), self.request.clone().into(), "--file".into(), file.into_os_string()];
            self.client.run("post-fact", &args).map_err(|e| {
                eprintln!("pqtlsn prove: {e}");
                MpcError::Refused("pqtlsn-sol post-fact failed")
            })?;
        }
        pqtlsn_mpc::fact::wait_fact_posted(&*self.view, request, u64::MAX, Duration::from_millis(500), self.timeout).map(|_| ())
    }
}

/// The server key's SPKI digest as the server presents it now, through one plain TLS 1.3 GET, its
/// chain checked under `--roots` (none: the Mozilla roots) as the session's will be.
pub(crate) fn server_spki(url: &HttpsUrl, roots: &[std::path::PathBuf]) -> Result<[u8; 32], String> {
    let roots = roots.iter().map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))).collect::<Result<Vec<_>, _>>()?;
    let n = clear_get(url, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, &roots)?;
    n.flight
        .certificate_chain
        .first()
        .and_then(|c| pqtlsn_tls::webpki::leaf_spki_sha256(c))
        .ok_or_else(|| format!("{}: no server key in the certificate chain", url.host))
}

/// The policy of the request [`create_request`] makes when no flag chooses another (`--fact`,
/// `--subject-pointer`, `--check`): the requester proving for itself, one joint request, the
/// response disclosed, no response check. The bridge's jobs ask exactly this.
pub(crate) const DEFAULT_POLICY: pqtlsn_sol_wire::combos::Request = {
    use pqtlsn_sol_wire::combos::{Check, Disclosure, Mode, ProverPay, Request, Shape};
    Request { mode: Mode::SelfProving, disclosure: Disclosure::Full, shape: Shape::Joint, check: Check::Off, prover_pay: ProverPay::OnAnswer }
};

/// `CreateRequest` in mode A through the client; the new request's address.
fn create_request(a: &ProveArgs, client: &SolClient, url: &HttpsUrl) -> Result<String, String> {
    // The policy the flags ask, by the one table every component decides by
    // (`pqtlsn_sol_wire::combos::request`, the program's own rule at `CreateRequest`): refused
    // here with the table's message, before the client is run or anything is signed.
    {
        use pqtlsn_sol_wire::combos::{request, Check, Disclosure, Request};
        let policy = Request {
            disclosure: match (&a.fact, &a.subject_pointer) {
                (None, _) => Disclosure::Full,
                (Some(_), None) => Disclosure::Fact,
                (Some(_), Some(_)) => Disclosure::FactWithSubject,
            },
            check: match a.check.as_deref() {
                None | Some("none") => Check::Off,
                Some("tags") => Check::Tags,
                Some("tags-close") => Check::TagsAndClose,
                Some(_) => return Err("--check: none, tags or tags-close".into()),
            },
            ..DEFAULT_POLICY
        };
        request(&policy).map_err(|rule| rule.why().to_string())?;
    }
    if a.fact.is_some() {
        eprintln!(
            "pqtlsn prove: a fact request: the chain gets only the fact; the seat sees every byte of the response but the value{}",
            if a.subject_pointer.is_some() { " (the subject is disclosed)" } else { "" }
        );
    } else if !a.response_is_public {
        return Err("creating a request publishes the server's whole response on-chain once the seat releases (docs/DESIGN.md §8): \
             pass --response-is-public to acknowledge it"
            .into());
    }
    let seat = a.seat.as_deref().ok_or("--seat (or --request)")?;
    let pointer = a.pointer.as_deref().ok_or("--pointer (or --request)")?;
    let token = a.token.as_deref().ok_or("--token: the requester's DREGG token account, which escrows the seat fee and the builders' 5% of it")?;
    let spki = match &a.spki {
        Some(s) => s.clone(),
        None => {
            let s = hex::encode(server_spki(url, &a.roots)?);
            eprintln!("pqtlsn prove: pinning {}'s key as presented now: SPKI SHA-256 {s}", url.host);
            s
        }
    };
    let body = read_data(a)?;
    let (encoded, _) = template_encoded(url, &a.headers, &a.redact_header, body.as_deref(), false)?;
    let template = hex::encode(pqtlsn_tls::request::template_digest(&encoded));
    let mut args: Vec<OsString> = [
        "--token",
        token,
        "--seat",
        seat,
        "--name",
        &url.host,
        "--spki",
        &spki,
        "--url",
        &a.url,
        "--pointer",
        pointer,
        "--type",
        &a.value_type,
        "--self",
        "--template",
        &template,
    ]
    .iter()
    .map(OsString::from)
    .collect();
    if let Some(f) = a.seat_fee {
        args.extend(["--seat-fee".into(), f.to_string().into()]);
    }
    if let Some(d) = a.deadline_slots {
        args.extend(["--deadline-slots".into(), d.to_string().into()]);
    }
    for (flag, v) in [("--fact", &a.fact), ("--subject-pointer", &a.subject_pointer), ("--subject-type", &a.subject_type), ("--check", &a.check)] {
        if let Some(v) = v {
            args.extend([flag.into(), v.into()]);
        }
    }
    let out = client.run("create-request", &args)?;
    // What the request escrows (the fees and the builders' share), as `pqtlsn-sol` printed it.
    for l in out.lines().filter(|l| l.starts_with("escrow ")) {
        eprintln!("pqtlsn prove: {l}");
    }
    out.lines()
        .find_map(|l| l.strip_prefix("request ").and_then(|r| r.split_whitespace().next()))
        .map(str::to_string)
        .ok_or_else(|| "pqtlsn-sol create-request printed no `request <address>` line".into())
}

fn state_name(s: u8) -> &'static str {
    match s {
        rq::OPEN => "OPEN",
        rq::CLAIMED => "CLAIMED",
        rq::COMMITTED => "COMMITTED",
        rq::RELEASED => "RELEASED",
        rq::FULFILLED => "FULFILLED",
        rq::UNANSWERED => "UNANSWERED",
        rq::NO_ANSWER => "NO_ANSWER",
        rq::EXPIRED => "EXPIRED",
        rq::FAULTED => "FAULTED",
        _ => "unknown",
    }
}

/// The request account's outcome as JSON: its state, and for a FULFILLED request every query's
/// value (as text when it is UTF-8, else hex), the server's `Date` and the slot.
pub(crate) fn outcome(data: &[u8]) -> serde_json::Value {
    let state = data.get(rq::STATE).copied().unwrap_or(u8::MAX);
    let mut out = serde_json::json!({ "state": state_name(state) });
    let text = |v: &[u8]| match std::str::from_utf8(v) {
        Ok(s) => serde_json::json!(s),
        Err(_) => serde_json::json!({ "hex": hex::encode(v) }),
    };
    // A fact: what was asked and posted, and whether the seat's release made it an answer.
    if let Some((policy, posted)) = pqtlsn_sol_wire::fact::posted(&pqtlsn_crypto::keccak::Keccak256, data) {
        let released = state == rq::FULFILLED && data.get(rq::RESULT_KIND) == Some(&pqtlsn_sol_wire::fact::KIND_FACT);
        out["fact"] = serde_json::json!({
            "about": pqtlsn_sol_wire::fact::about(&policy),
            "posted": posted.map(|b| b.to_string()),
            "output": posted.map(|b| b.output == 1),
            "subject": posted.filter(|_| policy.subject).map(|b| text(b.subject.value())),
            "date_unix": posted.map(|b| b.date_unix),
            "released_by_seat": released,
        });
        if let Some(code) = data.get(rq::RESULT_CODE..rq::RESULT_CODE + 4).filter(|_| !released && state >= rq::UNANSWERED) {
            out["result_code"] = u32::from_le_bytes(code.try_into().expect("4 bytes")).into();
        }
        return out;
    }
    if let Some(ans) = pqtlsn_sol_wire::account::answer(data) {
        out["value"] = text(ans.value);
        out["date_unix"] = ans.date_unix.into();
        out["slot"] = ans.slot.into();
        out["values"] = (0..usize::from(ans.n_queries))
            .filter_map(|k| pqtlsn_sol_wire::account::result(data, k))
            .map(|r| text(r.value))
            .collect::<Vec<_>>()
            .into();
    } else if let Some(code) = data.get(rq::RESULT_CODE..rq::RESULT_CODE + 4) {
        out["result_code"] = u32::from_le_bytes(code.try_into().expect("4 bytes")).into();
    }
    out
}

/// The `--data` body, if any.
fn read_data(a: &ProveArgs) -> Result<Option<Vec<u8>>, String> {
    a.data.as_ref().map(|p| std::fs::read(p).map_err(|e| format!("--data {}: {e}", p.display()))).transpose()
}

pub(crate) fn prove(a: &ProveArgs) -> Result<(), String> {
    let a = &a.with_cluster()?;
    // One client for the whole request: the commitment's commands and the rest go through one
    // `pqtlsn-sol serve`.
    let client = Arc::new(SolClient::new(a)?);
    let commitment = if a.confirmed { pqtlsn_mpc::chain::Commitment::Confirmed } else { pqtlsn_mpc::chain::Commitment::Finalized };
    let genesis = a.cluster.as_deref().and_then(pqtlsn_sol_wire::cluster::named).map(|c| c.genesis);
    let view = Arc::new(chain_view(&a.rpc, &a.program, genesis, commitment)?);
    // Before anything is spent: the endpoints serve the named cluster, and mainnet is acknowledged.
    view.slot().map_err(|e| format!("{}: {e}", crate::redact_rpc(&a.rpc)))?;
    crate::refuse_unacknowledged_mainnet(&view, a.mainnet_public_and_upgradeable)?;
    let mut url = parse_https_url(&a.url)?;
    let timeout = Duration::from_secs(a.timeout);
    if a.seat_tcp.is_none() && a.seat_direct.is_none() && a.seat_relay.is_none() {
        return Err(
            "name how the seat is reached: --seat-tcp host:port (a daemon), --seat-direct ip:port (a browser tab) or --seat-relay host:port \
             (a browser tab, through a relay)"
                .into(),
        );
    }
    // Resolved and checked once, before anything is spent; every connection below dials these.
    if a.public_server {
        url.pin = crate::public::resolve_public(&url.host, url.port)?;
    }
    let seat_tcp = match &a.seat_tcp {
        Some(s) if a.public_seat => Some(crate::public::resolve_public_addr(s)?[0].to_string()),
        s => s.clone(),
    };

    // 1. The request; and, with a seat's daemon, the session prepared meanwhile: everything of
    // it that needs no request (links, base OTs, preprocessing, the key share, the stages garbled
    // ahead, and this request's first record's stage), for a seat that holds prepared sessions for
    // this prover's key (its `limits.prepared`). It lives in this process and the seat's only. A
    // seat that refuses is used cold, as before.
    let ahead = match (&a.request, &seat_tcp, &a.seat) {
        (None, Some(addr), Some(seat)) if !a.cold => {
            let plan = || -> Result<_, String> {
                let link = pqtlsn_mpc::chain::link_key_of_seat(&*view, &b58_32("--seat", seat)?).map_err(|e| format!("--seat {seat}: {e}"))?;
                let roots: Vec<Vec<u8>> =
                    a.roots.iter().map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))).collect::<Result<_, _>>()?;
                let (group, suite) = choose_group(&url, a.group, SuiteChoice::Chacha20, &roots)?;
                let (plain, private) = request_of(&url, &a.headers, &a.redact_header, read_data(a)?.as_deref(), false)?;
                let mut cfg = Config::new(group, suite, Mode::TwoParty);
                cfg.max_request_len = plain.len();
                cfg.engine = a.engine.engine();
                cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
                let identity = match a.prover_key.as_deref() {
                    Some(f) => pqtlsn_crypto::mldsa::SigningKey::from_seed(&super::read_seed(&f.to_string_lossy())?),
                    None => pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os()),
                };
                Ok((addr.clone(), cfg, identity, pqtlsn_mpc::remote::SeatKey::OnChain(link), plain, private))
            };
            Some(plan()?)
        }
        _ => None,
    };
    let host = url.host.clone();
    let (request, prepared) = std::thread::scope(|s| {
        let preparing = ahead.map(|(addr, cfg, identity, seat, plain, private)| {
            let host = &host;
            s.spawn(move || {
                let started = std::time::Instant::now();
                let p = super::prepare_with_seat(&addr, cfg, identity, seat, timeout + Duration::from_secs(120), Some((host, &plain, &private)))?;
                eprintln!("pqtlsn prove: session prepared with the seat in {:.2} s, before the request", started.elapsed().as_secs_f64());
                Ok::<_, String>(p)
            })
        });
        let request = match &a.request {
            Some(r) => Ok(r.clone()),
            None => create_request(a, &client, &url),
        };
        let prepared = preparing.and_then(|h| match h.join() {
            Ok(Ok(p)) => Some(p),
            Ok(Err(why)) => {
                eprintln!("pqtlsn prove: no session prepared ahead ({why}); connecting to the seat now");
                None
            }
            Err(_) => None,
        });
        request.map(|r| (r, prepared))
    })?;
    let request_key = b58_32("--request", &request)?;
    let is_fact = view.account(&request_key).map_err(|e| e.to_string())?.and_then(|d| d.get(rq::DISCLOSURE).copied()) == Some(rq::DISCLOSE_FACT);
    // Whether the engine chosen serves the request's policy is the table's to say
    // (`pqtlsn_sol_wire::combos::serve`, in `notarize`, before anything is dialed).
    if a.hold_fact && !is_fact {
        return Err("--hold-fact is for a fact request".into());
    }
    let work = a.work.clone().unwrap_or_else(|| PathBuf::from(format!("pqtlsn-prove-{request}")));
    let session_dir = work.join("session");
    std::fs::create_dir_all(&session_dir).map_err(|e| format!("{}: {e}", session_dir.display()))?;
    eprintln!("pqtlsn prove: request {request}; working directory {}", work.display());

    // 2. The session with the seat; the committer posts Commit, the records and Seal.
    let committer = ClientCommitter {
        client: client.clone(),
        request: request.clone(),
        dir: session_dir.clone(),
        view: view.clone(),
        timeout,
        hold_fact: a.hold_fact,
    };
    let sol = Sol {
        request: request_key,
        view: view.clone(),
        dir: session_dir.clone(),
        commit_cmd: None,
        committer: Some(Arc::new(committer)),
        timeout,
        seat_seed: None,
        seat_owner: None,
        seat_min_fee: 0,
        release_cmd: None,
        // This keypair claimed the request (or created it, self-proving): the hello proves it.
        submitter_seed: Some(super::solana_seed(&a.keypair)?),
        // The seat named here (the one a self-proving request was created naming): the request
        // read back must name it.
        seat: a.seat.as_deref().map(|s| b58_32("--seat", s)).transpose()?,
    };
    let direct = a.seat_direct.map(|bind| DirectArgs {
        bind,
        public: a.seat_direct_public,
        registration_out: a.registration_out.clone(),
        wait: timeout,
        cert_file: a.seat_direct_cert.clone(),
        webtransport: a.seat_webtransport,
        wss: a.seat_wss.map(|bind| super::WssArgs {
            bind,
            fullchain: a.seat_wss_cert.clone().expect("required by clap"),
            privkey: a.seat_wss_key.clone().expect("required by clap"),
            origins: a.seat_wss_origin.clone(),
        }),
    });
    let relay = a.seat_relay.clone().map(|at| crate::relay_cmd::RelayDial {
        at,
        registration: a.seat_relay_registration.clone().expect("required by clap"),
        pairing: a.seat_relay_pairing.clone(),
        fragment_out: a.fragment_out.clone(),
        wait: timeout,
    });
    let remote = match (&seat_tcp, &direct, &relay) {
        (Some(_), _, _) if prepared.is_some() => Remote::Prepared(prepared.as_ref().expect("guarded")),
        (Some(addr), _, _) => Remote::Pair(addr),
        (None, Some(d), _) => Remote::Direct(d),
        (None, None, Some(r)) => Remote::Relay(r),
        (None, None, None) => unreachable!("checked above"),
    };
    let receipt_path = work.join("receipt.pqtlsn");
    let receipt = notarize(
        &a.url,
        1,
        1,
        &a.redact_header,
        &a.headers,
        a.group,
        SuiteChoice::Chacha20,
        false,
        a.engine.engine(),
        KeyExchange::Shared,
        remote,
        &RequestOptions {
            data: read_data(a)?,
            notary_holds_connection: false,
            proved_tail: false,
            redact_body: false,
            prover_tail: false,
            roots: a.roots.iter().map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))).collect::<Result<_, _>>()?,
            server_addrs: url.pin.clone(),
            prover_seed: a.prover_key.as_deref().map(|f| super::read_seed(&f.to_string_lossy())).transpose()?,
            // The seat is the request's: its link key is read from its account (`notarize`).
            notary_pin: None,
        },
        &receipt_path.to_string_lossy(),
        Some(&sol),
    )?;

    // 3. The seat releases on its own; `open` waits for the release and opens the response. A
    // fact is concluded by the seat's `FactRelease` itself (posted before the seat signed the
    // statement): wait until this command's view shows it.
    let data = if is_fact {
        let start = std::time::Instant::now();
        loop {
            let d = view.account(&request_key).map_err(|e| e.to_string())?.ok_or("the request account is gone")?;
            if d[rq::STATE] != rq::COMMITTED || start.elapsed() >= timeout {
                break d;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    } else {
        let sd = session_dir.clone().into_os_string();
        client.run("open", &["--request".into(), request.clone().into(), "--session".into(), sd, "--wait-s".into(), a.timeout.to_string().into()])?;
        view.account(&request_key).map_err(|e| e.to_string())?.ok_or("the request account is gone")?
    };
    let mut result = outcome(&data);
    result["request"] = request.clone().into();
    result["receipt"] = receipt;
    result["receipt_file"] = receipt_path.to_string_lossy().into_owned().into();

    // 4. Finish what this key has an interest in (`crate::finish`): settle once the program takes
    // it (the seat is paid, and the prover in a pool request), its buffer's rent back, and if it is
    // the requester (mode A) the request's rent too. A pool prover leaves the request to its
    // requester, who alone may close it before `CLOSE_GRACE`.
    let me = crate::prover_daemon::pubkey_of(&a.keypair)?;
    let slot = view.slot().map_err(|e| e.to_string())?;
    let mut settled = false;
    let next = crate::finish::chore(crate::finish::Role::Prover, &me, Some(data.as_slice()), slot, true);
    if a.no_settle || next != crate::finish::Chore::Settle {
        let why = if a.no_settle { "--no-settle".to_string() } else { format!("the request is not eligible to settle yet ({next:?})") };
        let from = crate::finish::settles_from(&data);
        eprintln!(
            "pqtlsn prove: not settling ({why}). It is eligible to settle {}; `pqtlsn-sol settle --request {request}` then, or leave it to a \
             `pqtlsn prover-daemon` or the seat, which finish what they are owed.",
            from.map_or_else(|| "now".to_string(), |s| format!("after slot {s}"))
        );
        result["settles_after_slot"] = from.into();
    } else {
        // Each token account omitted is the Token-2022 DREGG associated account of its owner
        // (`pqtlsn-sol settle`); `--token` is the requester's, which in mode A is also the prover.
        let r = || OsString::from(request.clone());
        let mut args = vec!["--request".into(), r()];
        if let Some(tok) = &a.token {
            args.extend(["--prover-token".into(), tok.into(), "--requester-token".into(), tok.into()]);
        }
        if let Some(seat_tok) = &a.seat_token {
            args.extend(["--seat-token".into(), seat_tok.into()]);
        }
        // The requester (mode A) settles and closes its buffer and its request in one
        // transaction: one wait for the cluster where the three commands take three. If that
        // transaction is refused nothing of it landed, and the commands run one by one, which
        // names the step that fails.
        let mine = data[rq::REQUESTER..rq::REQUESTER + 32] == me[..];
        let together = mine && {
            let mut all = args.clone();
            all.push("--close".into());
            client.run("settle", &all).is_ok_and(|out| out.contains("settled and closed"))
        };
        if !together {
            // Settled by the attempt above (a client without `--close` settles and no more), or not.
            let now = view.account(&request_key).map_err(|e| e.to_string())?;
            if now.as_deref().is_some_and(|d| d[rq::SETTLED] == 0) {
                client.run("settle", &args)?;
            }
            if view.account(&request_key).map_err(|e| e.to_string())?.is_some() {
                client.run("close-buffer", &["--request".into(), r()])?;
                if mine {
                    let mut args = vec!["--request".into(), r()];
                    if let Some(tok) = &a.token {
                        args.extend(["--token".into(), tok.into()]);
                    }
                    client.run("close-request", &args)?;
                }
            }
        }
        settled = true;
    }
    result["settled"] = settled.into();
    println!("{}", serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &[&str]) -> ProveArgs {
        #[derive(clap::Parser)]
        struct P {
            #[command(flatten)]
            a: ProveArgs,
        }
        let mut v = vec!["prove", "--keypair", "k.json", "--url", "https://example.org/"];
        v.extend(extra);
        <P as clap::Parser>::try_parse_from(v).map_err(|e| e.to_string()).unwrap().a
    }

    /// `--cluster` fills what is not given; mainnet has no program id until it is deployed; neither
    /// a cluster nor `--rpc`/`--program` is refused; the acknowledgement reaches `pqtlsn-sol`.
    #[test]
    fn a_named_cluster_fills_the_endpoint_and_program() {
        let d = parse(&["--cluster", "devnet"]).with_cluster().unwrap();
        assert_eq!((d.rpc.as_str(), d.program.as_str()), ("https://api.devnet.solana.com", "6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u"));
        let m = parse(&["--cluster", "mainnet", "--rpc", "https://rpc.example.org/?api-key=K"]);
        assert!(m.with_cluster().err().unwrap().contains("not deployed on mainnet"));
        let m = parse(&["--cluster", "mainnet", "--program", "11111111111111111111111111111111", "--mainnet-public-and-upgradeable"]);
        assert!(m.with_cluster().err().unwrap().contains("--rpc"));
        let m = parse(&[
            "--cluster",
            "mainnet",
            "--rpc",
            "https://rpc.example.org/",
            "--program",
            "11111111111111111111111111111111",
            "--mainnet-public-and-upgradeable",
        ]);
        assert_eq!(m.with_cluster().unwrap().rpc, "https://rpc.example.org/");
        assert_eq!(m.sol_flags(), ["--cluster", "mainnet", "--mainnet-public-and-upgradeable"].map(OsString::from));
        let f = parse(&["--cluster", "devnet", "--priority-fee", "7772"]).sol_flags();
        assert_eq!(f, ["--cluster", "devnet", "--priority-fee", "7772"].map(OsString::from));
        assert!(parse(&[]).with_cluster().is_err());
        assert!(parse(&["--rpc", "127.0.0.1:8899"]).with_cluster().is_err());
        assert!(parse(&["--cluster", "testnet"]).with_cluster().is_err());
    }

    /// A view of mainnet (by genesis hash, whatever the endpoint is called) is refused without the
    /// acknowledgement; devnet is not.
    #[test]
    fn mainnet_needs_the_acknowledgement() {
        use pqtlsn_sol_wire::cluster::{DEVNET, MAINNET, MAINNET_NOTICE};
        let view = |g: &str| {
            let cluster = pqtlsn_mpc::chain::Cluster { program_id: [1; 32], genesis: b58_32("g", g).unwrap() };
            RpcChain::new(cluster, &["https://rpc.example.org/"], pqtlsn_mpc::chain::Commitment::Finalized).unwrap()
        };
        assert_eq!(crate::refuse_unacknowledged_mainnet(&view(MAINNET.genesis), false), Err(MAINNET_NOTICE.into()));
        assert_eq!(crate::refuse_unacknowledged_mainnet(&view(MAINNET.genesis), true), Ok(()));
        assert_eq!(crate::refuse_unacknowledged_mainnet(&view(DEVNET.genesis), false), Ok(()));
        assert_eq!(
            crate::redact_rpc("https://a.example/?api-key=K, https://b.example, 127.0.0.1:8899"),
            "https://a.example/…,https://b.example,127.0.0.1:8899"
        );
    }

    /// D4c: a request's commands go through one `pqtlsn-sol serve` (here a stand-in script that
    /// speaks its protocol): each answered by what it printed and its status. A client without
    /// `serve` runs a process a command; a `serve` that ends mid-command fails that command (its
    /// fate unknown, never run again by the client) and the next ones run alone.
    #[cfg(unix)]
    #[test]
    fn a_requests_commands_go_through_one_serving_client() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pqtlsn-prove-serve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = |name: &str, serve: &str| {
            let p = dir.join(name);
            let body = format!("#!/bin/sh\nif [ \"$1\" = serve ]; then\n{serve}\nfi\necho \"alone $1 $*\" | cut -c1-40\nexit 0\n");
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let serving = script(
            "serving",
            "case \"$*\" in *--keypair*) ;; *) exit 9;; esac\nwhile IFS= read -r l; do case \"$l\" in\n\
             '[]') echo 'pqtlsn-sol serve: ok';;\n*fail*) echo printed; echo 'pqtlsn-sol serve: error 1';;\n*die*) exit 0;;\n\
             *) echo \"got $l\"; echo 'pqtlsn-sol serve: ok';;\nesac; done; exit 0",
        );
        let older = script("older", "echo 'error: usage' >&2; exit 1");
        let client = |exe: &std::path::Path| {
            SolClient::new(
                &parse(&["--cluster", "devnet", "--program", "11111111111111111111111111111111", "--sol-client", exe.to_str().unwrap()])
                    .with_cluster()
                    .unwrap(),
            )
            .unwrap()
        };
        let c = client(&serving);
        assert!(c.serve.lock().unwrap().is_some(), "serving");
        assert_eq!(c.run("open", &["--request".into(), "R".into()]).unwrap(), "got [\"open\",\"--request\",\"R\"]\n");
        assert_eq!(c.run("settle", &["--fail".into()]).unwrap_err(), "pqtlsn-sol settle failed (exit status: 1)");
        assert_eq!(c.run("show", &[]).unwrap(), "got [\"show\"]\n", "it serves on after a failure");
        assert!(c.run("commit", &["--die".into()]).unwrap_err().contains("the serving process ended"));
        assert!(c.serve.lock().unwrap().is_none());
        assert!(c.run("open", &[]).unwrap().starts_with("alone open"), "then a process a command");
        let c = client(&older);
        assert!(c.serve.lock().unwrap().is_none(), "a client without serve");
        assert!(c.run("open", &[]).unwrap().starts_with("alone open"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn endpoints_become_client_urls() {
        assert_eq!(rpc_url("127.0.0.1:8899"), "http://127.0.0.1:8899");
        assert_eq!(rpc_url("https://rpc.example.org/x"), "https://rpc.example.org/x");
    }

    #[test]
    fn an_unconcluded_account_reports_its_state_and_no_value() {
        let mut d = vec![0u8; rq::RESULT_CODE + 4];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::EXPIRED;
        d[rq::RESULT_CODE..rq::RESULT_CODE + 4].copy_from_slice(&2u32.to_le_bytes());
        let o = outcome(&d);
        assert_eq!(o["state"], "EXPIRED");
        assert_eq!(o["result_code"], 2);
        assert!(o.get("value").is_none());
    }
}
