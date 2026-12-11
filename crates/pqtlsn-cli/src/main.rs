#![forbid(unsafe_code)]

mod attested_seat;
mod bridge;
mod finish;
mod prove;
mod prover_daemon;
mod public;
mod relay_cmd;
mod seat_attestation;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::notarize::{notarize as mpc_notarize, Notarized, Timing};
use pqtlsn_mpc::receipt::{Receipt, Verified};
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_tls::flight::FlightPolicy;

/// The package version and the commit a release build was made from (`release/build.sh` sets
/// `PQTLSN_BUILD_COMMIT`): what `pqtlsn --version` prints, to compare with `release.json`.
fn version() -> &'static str {
    match option_env!("PQTLSN_BUILD_COMMIT") {
        Some(c) if !c.is_empty() => Box::leak(format!("{} (commit {c})", env!("CARGO_PKG_VERSION")).into_boxed_str()),
        _ => concat!(env!("CARGO_PKG_VERSION"), " (not a release build)"),
    }
}

#[derive(Parser)]
#[command(name = "pqtlsn", version = version(), about = "Post-quantum TLS 1.3 notary client")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum GroupChoice {
    /// Try pure MLKEM1024 first, then X25519MLKEM768 if the server rejects the pure share.
    Auto,
    /// Pure MLKEM1024 (0x0202).
    Pure,
    /// RFC 10024 X25519MLKEM768 (0x11EC).
    Hybrid,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SuiteChoice {
    /// The first suite the server completes a probe handshake with, in the order below
    /// (ChaCha20 costs the fewest gates per request byte).
    Auto,
    /// TLS_CHACHA20_POLY1305_SHA256 (0x1303).
    Chacha20,
    /// TLS_AES_128_GCM_SHA256 (0x1301).
    Aes128,
    /// TLS_AES_256_GCM_SHA384 (0x1302).
    Aes256,
}

const SUITES: [CipherSuite; 3] = [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes128GcmSha256, CipherSuite::Aes256GcmSha384];

impl SuiteChoice {
    fn candidates(self) -> &'static [CipherSuite] {
        match self {
            Self::Auto => &SUITES,
            Self::Chacha20 => &SUITES[0..1],
            Self::Aes128 => &SUITES[1..2],
            Self::Aes256 => &SUITES[2..3],
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EngineChoice {
    /// Authenticated garbling: actively secure, peek resistant (the prover cannot read the
    /// response before the notary signs).
    Authenticated,
    /// Garble-then-prove: an order of magnitude less traffic; no forged receipt, but a cheating
    /// prover can read the response before committing to it (it then gets no receipt).
    Asymmetric,
    /// Ticket to Hide (Little, Roche, Varia, ePrint 2026/540) on garble-then-prove: the notary
    /// fetches a resumption ticket over its own full handshake and holds the PSK and the key
    /// exchange; the notarized connection resumes it (psk_dhe_ke). Needs a server that resumes
    /// from the prover's address; not peek resistant; two parties.
    Resumption,
}

impl EngineChoice {
    fn engine(self) -> Engine {
        match self {
            Self::Authenticated => Engine::Authenticated,
            Self::Asymmetric => Engine::Asymmetric,
            Self::Resumption => Engine::Resumption,
        }
    }
}

/// Chain-ordered release for a sol-pqtlsn request account (`pqtlsn_sol_seat::chain`), two parties: the
/// seat signs and releases only after the request's submitter has committed to the response on the
/// chain; a Solana program then opens the response itself.
#[derive(clap::Args, Clone, Default)]
struct SolArgs {
    /// The request account (base58) this session answers. Its claimant must be the key that
    /// submits the commitment.
    #[arg(long = "sol-request", requires_all = ["sol_rpc", "sol_program", "sol_session"])]
    sol_request: Option<String>,
    /// The JSON-RPC endpoints, comma-separated, on distinct hosts (`https://host[/path]`, or a
    /// validator on this host as `127.0.0.1:port`), every read required to agree.
    #[arg(long = "sol-rpc")]
    sol_rpc: Option<String>,
    /// Read the chain at confirmed rather than finalized commitment (the view is a liveness input
    /// to the session's one seat: a view that lies only makes it release early, once).
    #[arg(long = "sol-confirmed")]
    sol_confirmed: bool,
    /// The sol-pqtlsn program id (base58).
    #[arg(long = "sol-program")]
    sol_program: Option<String>,
    /// The cluster's genesis hash (base58); default: what the validator reports.
    #[arg(long = "sol-genesis")]
    sol_genesis: Option<String>,
    /// The session directory the sol-pqtlsn client reads: `statement.bin` and `resp_records.bin`,
    /// written at the commitment (and, for seats run in this process, their `release-<k>.bin`).
    #[arg(long = "sol-session")]
    sol_session: Option<String>,
    /// A shell command that submits the commitment once its files are written, with
    /// `PQTLSN_SOL_SESSION` set to the session directory (for example `pqtlsn-sol commit ...
    /// --session "$PQTLSN_SOL_SESSION" --finalized`). Without it, submit them yourself meanwhile.
    #[arg(long = "sol-commit-cmd")]
    sol_commit_cmd: Option<String>,
    /// Seconds every party waits for the finalized commitment.
    #[arg(long = "sol-timeout", default_value_t = 300)]
    sol_timeout: u64,
    /// The notary run in this process: its Jorts seed file (64 hex digits); the leaf journal is
    /// the key's, beside its seed (`jorts-<key>.journal`). Its public key (`notary-key --jorts`)
    /// is the request's seat's.
    #[arg(long = "sol-seat-jorts-seed")]
    sol_seat_jorts_seed: Option<String>,
    /// The notary run in this process: the Solana key (base58) owning its seat; it works only for
    /// a request whose seat lists its key with this owner.
    #[arg(long = "sol-seat-owner")]
    sol_seat_owner: Option<String>,
    /// The notary run in this process: the least seat fee (DREGG base units) it works for; it
    /// refuses a request whose seat fee is lower before any work.
    #[arg(long = "sol-seat-min-fee", default_value_t = 0)]
    sol_seat_min_fee: u64,
    /// The notary run in this process: the shell command it runs to post its own release, with
    /// `PQTLSN_SOL_RELEASE` set to its release file and `PQTLSN_SOL_REQUEST` to the request
    /// account (for example `pqtlsn-sol release ... --request "$PQTLSN_SOL_REQUEST" --file
    /// "$PQTLSN_SOL_RELEASE"`).
    #[arg(long = "sol-release-cmd")]
    sol_release_cmd: Option<String>,
    /// The Solana keypair file (JSON, as `solana-keygen` writes it) of the request's submitter: the
    /// key that claimed it, or its requester for a self-proving request. A chain-ordered hello
    /// signs the session id with it, and a seat serves only that key; needed with a remote seat.
    #[arg(long = "sol-keypair")]
    sol_keypair: Option<String>,
}

/// [`SolArgs`] resolved: the chain the prover (and an in-process notary) read.
struct Sol {
    request: [u8; 32],
    view: std::sync::Arc<pqtlsn_sol_seat::chain::RpcChain>,
    dir: std::path::PathBuf,
    commit_cmd: Option<String>,
    /// Commits in place of a [`pqtlsn_sol_seat::sol::FileCommitter`] running `commit_cmd` (`pqtlsn prove`).
    committer: Option<std::sync::Arc<dyn pqtlsn_sol_seat::chain::Committer>>,
    timeout: Duration,
    seat_seed: Option<(String, [u8; 32])>,
    seat_owner: Option<[u8; 32]>,
    seat_min_fee: u64,
    release_cmd: Option<String>,
    /// The secret seed of the request's submitter's Solana key, which signs the chain-ordered
    /// hello (`pqtlsn_mpc::remote::connect_prover_with`).
    submitter_seed: Option<[u8; 32]>,
    /// The seat the prover was told to run with (`pqtlsn prove --seat`): the request, as the view
    /// reads it, must name it, so the seat's key rests on this address and not on the view.
    seat: Option<[u8; 32]>,
}

fn b58_32(what: &str, s: &str) -> Result<[u8; 32], String> {
    pqtlsn_sol_seat::chain::base58_decode(s).and_then(|v| v.try_into().ok()).ok_or_else(|| format!("{what}: expected a base58 32-byte address"))
}

/// The cluster a chain-ordered party watches: the program and the genesis hash, given or asked of
/// the endpoints in `rpc` (comma-separated, on distinct hosts: `https://host[/path]` or a validator
/// on this host as `127.0.0.1:port`; every read must agree across them), read at `commitment`.
fn chain_view(
    rpc: &str,
    program: &str,
    genesis: Option<&str>,
    commitment: pqtlsn_sol_seat::chain::Commitment,
) -> Result<pqtlsn_sol_seat::chain::RpcChain, String> {
    let endpoints: Vec<&str> = rpc.split(',').map(str::trim).filter(|e| !e.is_empty()).collect();
    let genesis = match genesis {
        Some(g) => b58_32("genesis", g)?,
        None => pqtlsn_sol_seat::chain::RpcChain::genesis_hash(&endpoints).map_err(|e| format!("{}: {e}", redact_rpc(rpc)))?,
    };
    let cluster = pqtlsn_sol_seat::chain::Cluster { program_id: b58_32("program", program)?, genesis };
    pqtlsn_sol_seat::chain::RpcChain::new(cluster, &endpoints, commitment).map_err(|e| format!("{}: {e}", redact_rpc(rpc)))
}

/// `rpc` (comma-separated endpoints) with each endpoint cut to its scheme and host, for errors and
/// logs: a provider's key travels in the path or the query (`?api-key=`).
pub(crate) fn redact_rpc(rpc: &str) -> String {
    rpc.split(',')
        .map(|e| {
            let e = e.trim();
            let host = e.find("://").map_or(0, |i| i + 3);
            e[host..].find(['/', '?']).map_or_else(|| e.to_string(), |i| format!("{}/…", &e[..host + i]))
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The genesis hash of Solana mainnet, which `pqtlsn prove`, `pqtlsn bridge` and `pqtlsn
/// prover-daemon` refuse without the user's acknowledgement
/// (`pqtlsn_sol_wire::cluster::MAINNET_NOTICE`).
pub(crate) fn refuse_unacknowledged_mainnet(view: &pqtlsn_sol_seat::chain::RpcChain, acknowledged: bool) -> Result<(), String> {
    if view.cluster.genesis == b58_32("genesis", pqtlsn_sol_wire::cluster::MAINNET.genesis)? && !acknowledged {
        return Err(pqtlsn_sol_wire::cluster::MAINNET_NOTICE.into());
    }
    Ok(())
}

impl SolArgs {
    fn resolve(&self) -> Result<Option<Sol>, String> {
        let Some(request) = &self.sol_request else { return Ok(None) };
        let need = |v: &Option<String>, f: &str| v.clone().ok_or_else(|| format!("--sol-request needs --{f}"));
        let rpc = need(&self.sol_rpc, "sol-rpc")?;
        let commitment =
            if self.sol_confirmed { pqtlsn_sol_seat::chain::Commitment::Confirmed } else { pqtlsn_sol_seat::chain::Commitment::Finalized };
        let view = chain_view(&rpc, &need(&self.sol_program, "sol-program")?, self.sol_genesis.as_deref(), commitment)?;
        let seat_seed = self.sol_seat_jorts_seed.as_ref().map(|f| read_seed(f).map(|s| (f.clone(), s))).transpose()?;
        let seat_owner = self.sol_seat_owner.as_deref().map(|o| b58_32("--sol-seat-owner", o)).transpose()?;
        Ok(Some(Sol {
            request: b58_32("--sol-request", request)?,
            view: std::sync::Arc::new(view),
            dir: need(&self.sol_session, "sol-session")?.into(),
            commit_cmd: self.sol_commit_cmd.clone(),
            committer: None,
            timeout: Duration::from_secs(self.sol_timeout),
            seat_seed,
            seat_owner,
            seat_min_fee: self.sol_seat_min_fee,
            release_cmd: self.sol_release_cmd.clone(),
            submitter_seed: self.sol_keypair.as_deref().map(|p| solana_seed(std::path::Path::new(p))).transpose()?,
            seat: None,
        }))
    }
}

#[derive(Subcommand)]
// Parsed once and matched by value: the size of the largest variant costs nothing.
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Probe live TLS servers for pure MLKEM1024 and hybrid X25519MLKEM768 support, under each
    /// cipher suite.
    Probe { host_port: String },
    /// An attested seat's TDX quote: make it (inside a TD), verify it, register it, show it.
    #[command(subcommand)]
    SeatAttestation(seat_attestation::Cmd),
    /// Print the request template digest `notarize` will put in the statement for this GET (or
    /// POST, with `--data`): what a sol-pqtlsn request account must carry (`pqtlsn-sol
    /// create-request --template`). Give the same `--header`, `--redact-header`, `--data` and
    /// `--redact-body` as the session.
    Template {
        #[arg(long)]
        url: String,
        #[arg(long)]
        redact_header: Vec<String>,
        /// Extra HTTP header as `Name: value`; may be repeated.
        #[arg(long = "header")]
        headers: Vec<String>,
        /// A POST whose body is this file.
        #[arg(long)]
        data: Option<String>,
        /// The body is a hole in the template (any bytes of its length).
        #[arg(long, requires = "data")]
        redact_body: bool,
        /// Also write the encoded template (`pqtlsn_tls::request::encode_template`), the bytes
        /// whose digest is printed: what `pqtlsn-sol create-request --template-file` and
        /// `consumer-init --template-file` read.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Notarize one HTTPS GET (or a POST with `--data`) with the prover and one notary running
    /// the TLS client in MPC.
    #[command(name = "notarize-2pc")]
    Notarize2pc {
        #[arg(long)]
        url: String,
        #[arg(long)]
        redact_header: Vec<String>,
        /// Extra HTTP header as `Name: value`; may be repeated.
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long, default_value = "auto")]
        group: GroupChoice,
        /// The cipher suite; the request is encrypted inside the computation under any of them.
        #[arg(long, default_value = "auto")]
        suite: SuiteChoice,
        /// Put the released server traffic secret in the receipt, so anyone can read the response.
        #[arg(long)]
        disclose_response: bool,
        #[arg(long, default_value = "authenticated")]
        engine: EngineChoice,
        /// Where to write the receipt (its byte format is `pqtlsn_mpc::receipt`).
        #[arg(long, default_value = "receipt.pqtlsn")]
        out: String,
        /// Run the notary in another process (see `notary-serve`) at `host:port` instead of in
        /// this one.
        #[arg(long)]
        notary: Option<String>,
        /// Let the notary, a browser tab seat (`seat/web/wt.js`), dial this prover over
        /// WebTransport: bind a UDP endpoint at `ip:port`, write the 86- or 98-byte registration
        /// (address, the ticket that admits the seat, the certificate hashes: a secret for the seat
        /// alone) as hex to `--registration-out`, and wait `--notary-direct-wait` seconds for the
        /// seat's link.
        #[arg(long, conflicts_with = "notary")]
        notary_direct: Option<std::net::SocketAddr>,
        /// The address the seat reaches, if not the bound one (a forwarded or 1:1-NATed address).
        #[arg(long, requires = "notary_direct")]
        notary_direct_public: Option<std::net::SocketAddr>,
        /// Where `--notary-direct` writes its registration (hex, one line, mode 0600); also printed
        /// on stderr.
        #[arg(long, requires = "notary_direct")]
        registration_out: Option<std::path::PathBuf>,
        #[arg(long, default_value_t = 600, requires = "notary_direct")]
        notary_direct_wait: u64,
        /// Let the notary, a browser tab seat, reach this prover through a relay (`pqtlsn relay`)
        /// at this `host:port` (its prover port): this prover dials it, so it needs no public
        /// address. Needs `--notary-relay-registration` and `--prover-key` (a key the relay's
        /// operator listed). Prints the page fragment to hand the seat (`--fragment-out`), and
        /// waits 600 s for it. Give `--notary-pin`: the relay sees the fragment's ticket, so only
        /// the pinned key keeps it from answering as the seat.
        #[arg(long, conflicts_with_all = ["notary", "notary_direct"], requires_all = ["notary_relay_registration", "prover_key"])]
        notary_relay: Option<String>,
        /// The relay's registration: a file holding its hex (`pqtlsn relay --registration-out`).
        #[arg(long, requires = "notary_relay")]
        notary_relay_registration: Option<std::path::PathBuf>,
        /// Keep the relay session id and ticket in this file (made on first use; `session <hex>`
        /// and `ticket <hex>` lines), so the seat's fragment is the same on every run, or can be
        /// handed to the seat before this prover starts. Default: fresh ones.
        #[arg(long, requires = "notary_relay")]
        notary_relay_pairing: Option<std::path::PathBuf>,
        /// Where `--notary-relay` writes the seat's page fragment (`direct=...&relay=...`, one
        /// line, mode 0600): a secret for that seat.
        #[arg(long, requires = "notary_relay")]
        fragment_out: Option<std::path::PathBuf>,
        /// A file holding the hex seed of this prover's long-term ML-DSA-87 key (its hello to the
        /// notary proves it). Default: a fresh key for the session.
        #[arg(long)]
        prover_key: Option<String>,
        /// Run only with the notary whose ML-DSA-87 key has this SHA3-256 (hex; what `notary-key`
        /// prints as `sha3-256` and `verify` as `seat_key_sha3_256`): a far end presenting another
        /// key is refused before anything of the session is sent. Without it this prover runs
        /// with whoever answers at the address, who then holds the notary's share of the session
        /// and sees what a notary sees. Not for `--sol-*` sessions, whose notary is the request's
        /// seat: its key is read from the seat account.
        #[arg(long)]
        notary_pin: Option<String>,
        /// Send a POST whose body is this file (the request grammar fixes it with an exact
        /// `Content-Length`). The `--header`s come first, so put the redacted one first.
        #[arg(long)]
        data: Option<String>,
        /// The notary holds the TCP connection to the server (`pqtlsn_mpc::relay`): this prover
        /// connects through the notary's relay, and the receipt says the notary saw exactly the
        /// request records reach the server. With `--notary`, the notary must serve it
        /// (`notary-serve --hold-connection`).
        #[arg(long)]
        notary_holds_connection: bool,
        /// Keep the POST body private: a hole in the template, any bytes of its length (needed by
        /// `--prover-tail`).
        #[arg(long, requires = "data")]
        redact_body: bool,
        /// Split the request at a client `KeyUpdate` before the body; this prover seals the
        /// body alone (`RequestSplit::ProverTail`), so the receipt attests only its length. Needs
        /// `--redact-body`. With `--notary`, the notary must serve it (daemon `limits.prover_tail`).
        #[arg(long, requires = "redact_body")]
        prover_tail: bool,
        #[command(flatten)]
        sol: SolArgs,
    },
    /// Serve as the notary of `notarize-2pc --notary`: one session per connection, in this
    /// process; verifies each server for the name the prover asks for against the web roots.
    NotaryServe {
        #[arg(long)]
        listen: String,
        /// Engines to serve (repeatable); default both.
        #[arg(long)]
        engine: Vec<EngineChoice>,
        /// Stop after this many sessions.
        #[arg(long)]
        sessions: Option<usize>,
        /// Hold the server connection for provers that ask (`notarize-2pc
        /// --notary-holds-connection`): connect to the attested name at port 443 from this host and
        /// relay the prover's connection through it. The server then sees this notary's address.
        #[arg(long)]
        hold_connection: bool,
    },
    /// Run a notary that can be left running, from a JSON configuration file the prover cannot
    /// influence: session cap and memory budget, deadlines, hello puzzle, served servers and
    /// trust roots, the identity key in a signer process. Logs one JSON line per event.
    NotaryDaemon {
        #[arg(long)]
        config: String,
        /// Start nothing: check that `--config` is an attested (ephemeral) seat's configuration
        /// this binary accepts, reading the files it names under this directory (the staged root
        /// of an image being built), and print what the image pins. `seat/image/build.sh` runs
        /// it with the binary it puts into the image.
        #[arg(long, value_name = "ROOTFS")]
        check_image: Option<String>,
    },
    /// Hold a notary's ML-DSA-87 key in its own process, serving `notary-daemon` over a Unix
    /// socket: it signs link transcripts and statements only, one statement per session id.
    #[cfg(unix)]
    NotarySigner {
        /// Socket path; its directory must be yours and not group- or world-writable.
        #[arg(long)]
        socket: String,
        /// File holding the 32-byte key seed as 64 hex digits.
        #[arg(long)]
        seed_file: String,
        /// Append-only journal of signed statements (read back at start).
        #[arg(long)]
        journal: Option<String>,
        /// Server names whose statements are signed (repeatable); default any.
        #[arg(long)]
        server: Vec<String>,
        /// Further uids allowed to connect (Linux checks the peer's uid; this user always may).
        #[arg(long)]
        allow_uid: Vec<u32>,
        /// Also hold the seat's Jorts Everyday80 key (for a Solana program, `pqtlsn_sol_seat::chain`):
        /// its 32-byte seed as 64 hex digits. Its leaf journal is the key's, beside the seed
        /// (`jorts-<key>.journal`, read back at start, so no leaf is used twice).
        #[arg(long)]
        jorts_seed_file: Option<String>,
        /// The JSON-RPC endpoints (as `--sol-rpc` of `notarize-quorum`) the signer reads each
        /// release's commitment from itself, at finalized commitment, before it signs. Needed with
        /// `--jorts-seed-file`.
        #[arg(long, requires = "sol_program")]
        sol_rpc: Option<String>,
        /// The sol-pqtlsn program (base58) whose request accounts it reads.
        #[arg(long)]
        sol_program: Option<String>,
    },
    /// Notarize one HTTPS GET with the prover and `n` notary seats (at most four, every one
    /// computing with the prover), `t` of which release.
    NotarizeQuorum {
        #[arg(short)]
        t: u16,
        #[arg(short)]
        n: u16,
        #[arg(long)]
        url: String,
        #[arg(long)]
        redact_header: Vec<String>,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long, default_value = "auto")]
        group: GroupChoice,
        #[arg(long, default_value = "auto")]
        suite: SuiteChoice,
        #[arg(long)]
        disclose_response: bool,
        #[arg(long, default_value = "receipt.pqtlsn")]
        out: String,
        /// Run the seats as separate `notary-daemon` processes listed in this roster file (JSON:
        /// `{"threshold": t, "seats": [{"address": "host:port", "key": "<hex ML-DSA-87 key>"}]}`);
        /// `-n` and `-t` must match it. Without it the seats run in this process.
        #[arg(long)]
        roster: Option<String>,
    },
    /// Print the ML-DSA-87 verification key (hex) of a key seed file, for a roster.
    NotaryKey {
        #[arg(long)]
        seed_file: String,
        /// Print the Jorts Everyday80 public key (hex, 40 bytes) of the seed instead, the key a
        /// sol-pqtlsn seat holds.
        #[arg(long)]
        jorts: bool,
    },
    /// Sign a sol-pqtlsn seat's root rotation with its current Jorts key (journaled, the key's
    /// last leaf is kept for this), to the key of `--new-seed-file`: prints the new public key and
    /// the signature for `pqtlsn-sol rotate`.
    JortsRotate {
        /// The current key's seed; its journal is the key's, beside it.
        #[arg(long)]
        seed_file: String,
        #[arg(long)]
        new_seed_file: String,
        /// The sol-pqtlsn program and the seat (base58), the key's current epoch (as the seat holds
        /// it), and the new key's expiry slot.
        #[arg(long)]
        program: String,
        #[arg(long)]
        seat: String,
        #[arg(long)]
        epoch: u32,
        #[arg(long)]
        expiry: u64,
    },
    /// Verify a receipt file and print what it attests.
    Verify {
        receipt: String,
        /// SHA3-256 (hex) of each seat's verification key, one per seat in seat order (the seat
        /// set, index to key). Without any, the keys the receipt carries are used and printed for
        /// you to compare.
        #[arg(long = "pin")]
        pins: Vec<String>,
        /// For a chain-ordered (deferred) receipt: RPC endpoints (comma-separated, on distinct
        /// hosts, every read agreeing) of the cluster. The request account `--request` is read
        /// there: the statement's context must be that request's on `--program` and this cluster,
        /// the account must hold this statement's digest and be released, and its `RESP_COMMIT`
        /// must be the carried records; then the response is bound and opened. Without it the
        /// response is unbound and not opened.
        #[arg(long, requires_all = ["program", "request"])]
        rpc: Option<String>,
        /// With `--rpc`: the program (base58) you take answers from.
        #[arg(long, requires = "rpc")]
        program: Option<String>,
        /// With `--rpc`: the request account (base58) the receipt answers.
        #[arg(long, requires = "rpc")]
        request: Option<String>,
    },
    /// Answer a sol-pqtlsn request as its own prover, end to end: create the request (or take
    /// one), run the session with its seat, upload and seal the response, wait for the release,
    /// open, print the answer, settle and close. Sends transactions through `pqtlsn-sol`.
    Prove(prove::ProveArgs),
    /// Let the web page drive `pqtlsn prove` on this machine: a loopback HTTP endpoint behind a
    /// random token, an Origin allowlist and a Host check, with spending caps fixed here.
    Bridge(bridge::BridgeArgs),
    /// A pool prover left running: list open pool requests, claim the best one this prover can
    /// serve, answer it with `prove`, repeat. Configured by a JSON file (`prover_daemon.rs`).
    ProverDaemon {
        #[arg(long)]
        config: String,
    },
    /// Relay for provers without a public address: browser seats dial this host (WebTransport, or
    /// `wss://`), the provers listed here dial out to it over TCP, and it splices each seat to the
    /// prover holding its ticket, carrying the sealed session unread (`relay_cmd.rs`).
    Relay(relay_cmd::RelayArgs),
    /// Write the sol-pqtlsn session directory of a chain-ordered receipt that discloses the
    /// secret (`statement.bin`, `resp_records.bin`, `seat-<k>.sig`, `sats.bin`), for the client
    /// (`pqtlsn-sol commit`, `attest`, `open`).
    SolSession {
        receipt: String,
        #[arg(long)]
        out: String,
    },
}

fn print_json(v: serde_json::Value) -> Result<(), String> {
    println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("system clock before epoch").as_secs()
}

fn split_host_port(host_port: &str) -> Result<(String, u16), String> {
    let (host, port) = host_port.rsplit_once(':').ok_or("expected host:port")?;
    if host.is_empty() {
        return Err("empty host".into());
    }
    let port = port.parse::<u16>().map_err(|_| "invalid port")?;
    Ok((host.to_string(), port))
}

struct HttpsUrl {
    host: String,
    port: u16,
    path: String,
    /// The addresses to dial for `host`, checked once (`public::resolve_public`); empty: resolve
    /// `host` at each connection.
    pin: Vec<std::net::SocketAddr>,
}

impl HttpsUrl {
    /// The request's Host value: the name, and the port when it is not 443 (RFC 9110 7.2). The
    /// template a seat checks and the statement binds then names the port the requester meant;
    /// nothing binds the port the prover dials (docs/DESIGN.md, "What a server's answer proves").
    fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_https_url(url: &str) -> Result<HttpsUrl, String> {
    let rest = url.strip_prefix("https://").ok_or("only https:// URLs are supported")?;
    if rest.contains('#') || rest.contains('@') {
        return Err("fragments and userinfo are not accepted in HTTPS URLs".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("invalid URL authority".into());
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 literals are not yet supported by this CLI".into());
        }
        (h.to_string(), p.parse::<u16>().map_err(|_| "invalid HTTPS port")?)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err("empty URL host".into());
    }
    Ok(HttpsUrl { host, port, path: path.to_string(), pin: Vec::new() })
}

fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>, String> {
    raw.iter()
        .map(|h| {
            let (name, value) = h.split_once(':').ok_or_else(|| format!("header {h:?} is not `Name: value`"))?;
            Ok((name.trim().to_string(), value.trim().to_string()))
        })
        .collect()
}

/// One plain TLS client (the clear engine) through the notarization driver: `GET /` in `group`
/// under `suite`.
/// The certificate chain is checked under `roots` (none: the Mozilla roots), as the session's.
fn clear_get(url: &HttpsUrl, group: NamedGroup, suite: CipherSuite, roots: &[Vec<u8>]) -> Result<Notarized, String> {
    let host = &url.host;
    let request = pqtlsn_tls::http::build_get_request(&url.host_header(), "/", &[]).map_err(|e| e.to_string())?;
    let mut policy = FlightPolicy::web(host, now_unix());
    if !roots.is_empty() {
        policy.roots = pqtlsn_tls::webpki::Roots::Custom(roots.to_vec());
    }
    let mut engine = ClearEngine::new(group, suite, policy);
    let mut stream = connect(url)?;
    mpc_notarize(&mut engine, &mut stream, host, &request, &[], Timing::default()).map_err(|e| e.to_string())
}

/// A connection to the URL's server: at its pinned addresses if it has them, else by name.
fn connect(url: &HttpsUrl) -> Result<std::net::TcpStream, String> {
    let (host, port) = (&url.host, url.port);
    let stream = if url.pin.is_empty() { std::net::TcpStream::connect((host.as_str(), port)) } else { std::net::TcpStream::connect(&url.pin[..]) }
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

/// The encoded template of the GET `notarize` builds for `url` with `headers`, the values of
/// `redact` hidden (the request a seat checks against the grammar), with the request's length.
/// The request a session sends (a GET, or a POST of `data`) and its private ranges: the values
/// of the `redact` headers and, with `redact_body`, the body.
fn request_of(
    url: &HttpsUrl,
    raw_headers: &[String],
    redact: &[String],
    data: Option<&[u8]>,
    redact_body: bool,
) -> Result<(Vec<u8>, Vec<std::ops::Range<usize>>), String> {
    let headers = parse_headers(raw_headers)?;
    let request = match data {
        None => pqtlsn_tls::http::build_get_request(&url.host_header(), &url.path, &headers),
        Some(body) => pqtlsn_tls::http::build_post_request(&url.host_header(), &url.path, &headers, body),
    }
    .map_err(|e| e.to_string())?;
    let mut private = header_value_ranges(&request, redact);
    if private.len() != redact.len() {
        return Err("every --redact-header must name a header given with --header".into());
    }
    match data {
        Some(body) if redact_body && !body.is_empty() => private.push(request.len() - body.len()..request.len()),
        _ if redact_body => return Err("--redact-body needs a nonempty --data".into()),
        _ => {}
    }
    Ok((request, private))
}

fn template_encoded(
    url: &HttpsUrl,
    raw_headers: &[String],
    redact: &[String],
    data: Option<&[u8]>,
    redact_body: bool,
) -> Result<(Vec<u8>, usize), String> {
    let (request, private) = request_of(url, raw_headers, redact, data, redact_body)?;
    let t = pqtlsn_tls::request::redact(&request, &private);
    pqtlsn_tls::request::check_request(&t, &private, &url.host).map_err(|e| format!("the request is outside the grammar the seats check: {e:?}"))?;
    Ok((pqtlsn_tls::request::encode_template(&t, &private), request.len()))
}

/// Print the template digest, as the statement carries it; with `out`, write the encoded
/// template there too.
fn template(
    url_text: &str,
    raw_headers: &[String],
    redact: &[String],
    data: Option<&[u8]>,
    redact_body: bool,
    out: Option<&std::path::Path>,
) -> Result<(), String> {
    let url = parse_https_url(url_text)?;
    let (encoded, request_len) = template_encoded(&url, raw_headers, redact, data, redact_body)?;
    let digest = pqtlsn_tls::request::template_digest(&encoded);
    if let Some(path) = out {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &encoded).and_then(|()| std::fs::rename(&tmp, path)).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let json = serde_json::json!({ "host": url.host, "path": url.path, "request_len": request_len, "template_digest": hex::encode(digest),
        "template_len": encoded.len() });
    println!("{}", serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?);
    Ok(())
}

fn probe(host_port: &str) -> Result<(), String> {
    let (host, port) = split_host_port(host_port)?;
    let url = HttpsUrl { host: host.clone(), port, path: "/".into(), pin: Vec::new() };
    let mut rows = Vec::new();
    for (group, suite) in
        [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768, NamedGroup::MlKem768].into_iter().flat_map(|g| SUITES.into_iter().map(move |s| (g, s)))
    {
        let start = std::time::Instant::now();
        let mut row = serde_json::json!({ "group": group.name(), "group_code": format!("{:#06x}", group.id()),
            "cipher_suite": suite.name() });
        match clear_get(&url, group, suite, &[]) {
            Ok(n) => {
                row["supported"] = true.into();
                row["certificate_chain_len"] = n.flight.certificate_chain.len().into();
                // What a sol-pqtlsn server account pins with the name (`pqtlsn-sol register-server --spki`).
                row["server_key_spki_sha256"] =
                    n.flight.certificate_chain.first().and_then(|c| pqtlsn_tls::webpki::leaf_spki_sha256(c)).map(hex::encode).into();
                row["status_line"] = String::from_utf8_lossy(n.response_plaintext.split(|b| *b == b'\r').next().unwrap_or_default()).into();
            }
            Err(e) => {
                row["supported"] = false.into();
                row["error"] = e.into();
            }
        }
        row["elapsed_ms"] = (start.elapsed().as_millis() as u64).into();
        rows.push(row);
    }
    let out = serde_json::json!({ "host": host, "port": port, "probes": rows });
    println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
    Ok(())
}

/// The group and suite to run the MPC handshake in: where either is `auto`, the server is asked
/// with a plain client first (the prover's own connection, no secrets involved), its chain checked
/// under the session's `roots`.
fn choose_group(url: &HttpsUrl, choice: GroupChoice, suite: SuiteChoice, roots: &[Vec<u8>]) -> Result<(NamedGroup, CipherSuite), String> {
    let groups: &[NamedGroup] = match choice {
        GroupChoice::Auto => &[NamedGroup::MlKem1024, NamedGroup::X25519MlKem768],
        GroupChoice::Pure => &[NamedGroup::MlKem1024],
        GroupChoice::Hybrid => &[NamedGroup::X25519MlKem768],
    };
    let suites = suite.candidates();
    if let ([g], [s]) = (groups, suites) {
        return Ok((*g, *s));
    }
    let mut errors = Vec::new();
    for group in groups {
        for suite in suites {
            match clear_get(url, *group, *suite, roots) {
                Ok(_) => return Ok((*group, *suite)),
                Err(e) => errors.push(format!("{} {}: {e}", group.name(), suite.name())),
            }
        }
    }
    Err(format!("no post-quantum group and suite completed a probe handshake ({})", errors.join("; ")))
}

/// Byte ranges of the values of the named headers in `request`.
fn header_value_ranges(request: &[u8], names: &[String]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0;
    for line in request.split(|b| *b == b'\n') {
        let len = line.len() + 1;
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            let name = String::from_utf8_lossy(&line[..colon]);
            if names.iter().any(|n| n.eq_ignore_ascii_case(name.trim())) {
                let mut start = at + colon + 1;
                while request.get(start) == Some(&b' ') {
                    start += 1;
                }
                let end = at + line.len() - usize::from(line.ends_with(b"\r"));
                out.push(start..end.max(start));
            }
        }
        at += len;
    }
    out
}

/// What is asked of the server and how the request is carried.
#[derive(Default)]
struct RequestOptions {
    /// A POST body (else a GET).
    data: Option<Vec<u8>>,
    notary_holds_connection: bool,
    /// The body is private (a template hole).
    redact_body: bool,
    /// [`RequestSplit::ProverTail`] with `update_requested`: this prover seals the private body.
    prover_tail: bool,
    /// Roots (DER) this prover verifies the server against instead of the Mozilla set: a local
    /// stand-in server's. The seats verify under their own roots whatever the prover trusts.
    roots: Vec<Vec<u8>>,
    /// The server's addresses, checked by the caller: the session dials these and never resolves
    /// the URL's host (`HttpsUrl::pin`). Empty: resolve it.
    server_addrs: Vec<std::net::SocketAddr>,
    /// The seed of this prover's long-term ML-DSA-87 key, for a seat that serves listed provers
    /// only (`limits.provers`, `limits.prover_accounts`); `None`: a fresh key for each session.
    prover_seed: Option<[u8; 32]>,
    /// Off the chain path, the SHA3-256 of the one ML-DSA-87 key this prover accepts at the far
    /// end of its link to a notary in another process (`--notary-pin`); `None`: whoever answers.
    notary_pin: Option<[u8; 32]>,
}

/// Where the notary seats run.
enum Remote<'a> {
    InProcess,
    Pair(&'a str),
    /// The notary, a browser tab, dials this prover over WebTransport (or wss).
    Direct(&'a DirectArgs),
    /// The notary, a browser tab, reaches this prover through a relay this prover dials.
    Relay(&'a pqtlsn_transport::relay::RelayDial),
    Quorum(&'a pqtlsn_mpc::mesh::Roster),
    /// A session prepared with the seat before the request existed ([`prepare_with_seat`]): it
    /// is bound to the request here, and runs from its handshake.
    Prepared(&'a PreparedSeat),
}

/// A session prepared with a seat daemon for no request yet: links, base OTs, preprocessing, the
/// key share and the stages garbled ahead, in this process's memory and the seat's and nowhere
/// else (`pqtlsn_mpc::remote::prepare_prover`).
pub(crate) struct PreparedSeat {
    session: std::sync::Mutex<Option<Session>>,
    group: NamedGroup,
    suite: CipherSuite,
}

/// Prepare a session with the seat daemon at `addr`, which this prover knows by `seat` (the link
/// key of the seat account its requests name), under `cfg` (everything but the request). The
/// seat must hold prepared sessions for this prover's key (its `limits.prepared`).
pub(crate) fn prepare_with_seat(
    addr: &str,
    cfg: Config,
    identity: pqtlsn_crypto::mldsa::SigningKey,
    seat: pqtlsn_mpc::remote::SeatKey,
    idle: Duration,
    request: Option<(&str, &[u8], &[std::ops::Range<usize>])>,
) -> Result<PreparedSeat, String> {
    let link = connect_seat(addr)?;
    let mut s = pqtlsn_mpc::remote::prepare_prover(cfg, link, identity, seat).map_err(|e| e.to_string())?;
    s.parties[0].party.net.set_idle(Some(idle));
    s.prepare_ahead().map_err(|e| format!("{e}\n{}", s.report()))?;
    // A prover that already knows its request (not yet its account) prepares for it too.
    if let Some((server, plain, private)) = request {
        s.garble_request(server, plain, private).map_err(|e| format!("{e}\n{}", s.report()))?;
    }
    Ok(PreparedSeat { session: std::sync::Mutex::new(Some(s)), group: cfg.group, suite: cfg.suite })
}

/// How a browser tab seat reaches this prover (`notarize-2pc --notary-direct`, `prove
/// --seat-direct`): WebTransport always, and `wss://` beside it when asked for. The tab takes the
/// first it can (`seat/web/page.js`); this prover takes the first link to open.
struct DirectArgs {
    /// The WebTransport endpoint's UDP address.
    bind: std::net::SocketAddr,
    public: Option<std::net::SocketAddr>,
    registration_out: Option<std::path::PathBuf>,
    wait: Duration,
    /// The endpoint's secret to keep across runs, so the registration's ticket stays the same and
    /// its certificate hashes turn on schedule (a pool prover whose registration its seats hold):
    /// created there on first use. Default: a fresh one.
    secret_file: Option<std::path::PathBuf>,
    /// A `wss://` listener (`pqtlsn_transport::wss`) for a tab whose network blocks UDP; it
    /// admits the registration's ticket.
    wss: Option<WssArgs>,
}

/// `--seat-wss`: where to listen, the certificate (an ACME client's PEM files for the prover's IP
/// address) and the pages that may dial it.
struct WssArgs {
    bind: std::net::SocketAddr,
    fullchain: std::path::PathBuf,
    privkey: std::path::PathBuf,
    origins: Vec<String>,
}

/// The endpoint secret kept in `path` (a `secret <hex>` line, written with mode 0600 where the
/// platform has modes), made on first use: 32 bytes from the operating system.
fn direct_secret(path: &std::path::Path) -> Result<Vec<u8>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => text
            .lines()
            .find_map(|l| l.strip_prefix("secret "))
            .and_then(|h| hex::decode(h.trim()).ok())
            .filter(|k| k.len() >= 32)
            .ok_or_else(|| format!("{}: no `secret` line of at least 32 bytes in hex", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let secret = pqtlsn_crypto::rng::os_seed().to_vec();
            let at = |e: std::io::Error| format!("{}: {e}", path.display());
            let tmp = path.with_extension("tmp");
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(&tmp).map_err(at)?;
            std::io::Write::write_all(&mut f, format!("secret {}\n", hex::encode(&secret)).as_bytes()).and_then(|()| f.sync_all()).map_err(at)?;
            std::fs::rename(&tmp, path).map_err(at)?;
            Ok(secret)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write `bytes` to `path` owner-only, whole or not at all
/// ([`pqtlsn_transport::registration::write_private`]): a registration, whose ticket admits a seat.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    pqtlsn_transport::registration::write_private(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// The registration a WebTransport endpoint with the secret kept at `secret_file` has now at
/// `addr` (`--seat-direct-public`, else the bound address), without binding it: what a pool prover
/// gives its tab seats ahead of any session (its certificate hashes turn every
/// `pqtlsn_transport::wt::EPOCH_SECS`, so it is rewritten when they do).
fn direct_registration(secret_file: &std::path::Path, addr: std::net::SocketAddr) -> Result<pqtlsn_transport::registration::Registration, String> {
    pqtlsn_transport::wt::registration(&direct_secret(secret_file)?, addr).map_err(|e| e.to_string())
}

/// The endpoints a seat in a browser tab dials ([`bind_direct`], and a relay's, [`bind_endpoints`]):
/// they carry the link and must live as long as the session.
struct DirectEndpoints {
    wt: pqtlsn_transport::wt::WtEndpoint,
    #[cfg(unix)]
    wss: Option<pqtlsn_transport::wss::WssListener>,
    /// Until when links are taken (`--seat-direct-wait`).
    until: std::time::Instant,
}

impl DirectEndpoints {
    /// The next link either endpoint opened within about `step`, and its admission permit.
    /// Nothing here claims a chain request, so the link is marked claimed at once (a
    /// chain-ordered prover's request names its one seat; the seat admits only that request).
    fn accept(&self, step: Duration) -> Option<(Box<dyn pqtlsn_mpc::net::Link>, pqtlsn_transport::admission::Permit)> {
        let (a, how) = self.accept_any(step)?;
        eprintln!("a link opened from {} over {how}", a.peer);
        a.permit.claimed(std::time::Instant::now()).ok()?;
        Some((a.link, a.permit))
    }

    /// The next link either endpoint opened within about `step`, unclaimed, and what carries it.
    fn accept_any(&self, step: Duration) -> Option<(pqtlsn_transport::Accepted, &'static str)> {
        let step = step / 2;
        None.or_else(|| self.wt.accept(step).map(|a| (a, "WebTransport"))).or_else(|| self.wss_accept(step))
    }

    /// The wss listener's address, if there is one.
    #[cfg(unix)]
    fn wss_addr(&self) -> Option<std::net::SocketAddr> {
        self.wss.as_ref().map(pqtlsn_transport::wss::WssListener::local_addr)
    }

    #[cfg(not(unix))]
    fn wss_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// Serve a renewed certificate on the wss listener from now on.
    #[cfg(unix)]
    fn set_wss_certificate(&self, chain: Vec<Vec<u8>>, key: Vec<u8>) -> std::io::Result<()> {
        self.wss.as_ref().map_or(Ok(()), |w| w.set_certificate(chain, key))
    }

    #[cfg(not(unix))]
    fn set_wss_certificate(&self, _: Vec<Vec<u8>>, _: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }

    #[cfg(unix)]
    fn wss_accept(&self, step: Duration) -> Option<(pqtlsn_transport::Accepted, &'static str)> {
        self.wss.as_ref().and_then(|w| w.accept(step)).map(|a| (a, "wss"))
    }

    #[cfg(not(unix))]
    fn wss_accept(&self, _: Duration) -> Option<(pqtlsn_transport::Accepted, &'static str)> {
        None
    }
}

/// Bind a WebTransport endpoint (and wss beside it if asked) and hand out its registration (a
/// secret: its ticket is what admits a browser, `pqtlsn_transport::registration`; a dialer without
/// it never gets a link on either). The session then takes the first link whose far end is its
/// seat ([`pqtlsn_mpc::remote::connect_prover_first`]).
///
/// Both endpoints share one admission (the bounds are per prover, not per transport).
fn bind_direct(d: &DirectArgs) -> Result<DirectEndpoints, String> {
    let (eps, reg) = bind_endpoints(d)?;
    if let Some(at) = eps.wss_addr() {
        eprintln!(
            "wss listening at {at}: a tab whose network blocks UDP opens the seat page with ?chain=1&wss={} and is given the registration as always (it dials wss://<the registration's address>:{}/pqtlsn/<its ticket>)",
            at.port(),
            at.port()
        );
    }
    let text = hex::encode(reg.encode());
    eprintln!("registration {text} (WebTransport at {}); waiting for the seat", reg.addr);
    if let Some(path) = &d.registration_out {
        write_private(path, format!("{text}\n").as_bytes())?;
    }
    Ok(eps)
}

/// [`bind_direct`]'s endpoints, bound, and their registration now; nothing printed or written.
fn bind_endpoints(d: &DirectArgs) -> Result<(DirectEndpoints, pqtlsn_transport::registration::Registration), String> {
    use pqtlsn_transport::admission::{Admission, Bounds};
    let secret = match &d.secret_file {
        Some(p) => direct_secret(p)?,
        None => pqtlsn_crypto::rng::os_seed().to_vec(),
    };
    let admission = Admission::new(Bounds::default());
    let wt = pqtlsn_transport::wt::WtEndpoint::bind(pqtlsn_transport::wt::WtConfig {
        bind: d.bind,
        public: d.public,
        secret,
        admission: admission.clone(),
    })
    .map_err(|e| format!("WebTransport {}: {e}", d.bind))?;
    let reg = wt.registration().map_err(|e| e.to_string())?;
    // The wss listener is Unix-only (`pqtlsn_transport::wss` runs its I/O on poll(2)): elsewhere
    // `--seat-wss` is refused before anything listens.
    #[cfg(not(unix))]
    if d.wss.is_some() {
        return Err("--seat-wss: wss runs on Unix only; on this platform the seat dials WebTransport".into());
    }
    #[cfg(not(unix))]
    let wss = ();
    #[cfg(unix)]
    let wss = match &d.wss {
        Some(w) => {
            let (chain, key) = pqtlsn_transport::wss::load_pem(&w.fullchain, &w.privkey).map_err(|e| format!("--seat-wss certificate: {e}"))?;
            let origins =
                if w.origins.is_empty() { pqtlsn_transport::wss::Origins::Any } else { pqtlsn_transport::wss::Origins::Only(w.origins.clone()) };
            let l = pqtlsn_transport::wss::WssListener::bind(pqtlsn_transport::wss::WssConfig {
                bind: w.bind,
                chain,
                key,
                admission: admission.clone(),
                origins,
                ticket: reg.ticket,
            })
            .map_err(|e| format!("wss {}: {e}", w.bind))?;
            Some(l)
        }
        None => None,
    };
    #[cfg(not(unix))]
    let _ = wss;
    let eps = DirectEndpoints {
        wt,
        #[cfg(unix)]
        wss,
        until: std::time::Instant::now() + d.wait,
    };
    Ok((eps, reg))
}

/// A TCP connection to a seat at `addr` (`host:port`), each address tried for at most 30 s.
fn connect_seat(addr: &str) -> Result<std::net::TcpStream, String> {
    use std::net::ToSocketAddrs;
    let mut last = format!("notary {addr}: resolves to no address");
    for a in addr.to_socket_addrs().map_err(|e| format!("notary {addr}: {e}"))? {
        match std::net::TcpStream::connect_timeout(&a, Duration::from_secs(30)) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("notary {addr} ({a}): {e}"),
        }
    }
    Err(last)
}

/// How long the prover waits for any one message of a remote seat before it gives the session
/// up (review K8): the seat's own longest wait (its chain timeout, for the finalized commitment
/// before a release; else five minutes) plus its phase and idle allowances
/// (`pqtlsn_mpc::daemon::Deadlines`), so only a seat that has stopped answering is given up on.
fn seat_idle(sol: Option<&Sol>) -> Duration {
    let d = pqtlsn_mpc::daemon::Deadlines::default();
    sol.map_or(Duration::from_secs(300), |s| s.timeout) + d.phase + d.idle
}

/// A roster file: `{"threshold": t, "seats": [{"address": "host:port", "key": "<hex>"}, ...]}`.
fn read_roster(path: &str) -> Result<pqtlsn_mpc::mesh::Roster, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let bad = || format!("{path}: expected {{\"threshold\": t, \"seats\": [{{\"address\", \"key\"}}]}}");
    let threshold = v.get("threshold").and_then(serde_json::Value::as_u64).ok_or_else(bad)? as usize;
    let seats = v
        .get("seats")
        .and_then(|s| s.as_array())
        .ok_or_else(bad)?
        .iter()
        .map(|s| {
            let address = s.get("address").and_then(|a| a.as_str()).ok_or_else(bad)?.to_string();
            let key = hex::decode(s.get("key").and_then(|k| k.as_str()).ok_or_else(bad)?).map_err(|e| format!("{path}: {e}"))?;
            Ok(pqtlsn_mpc::mesh::RosterSeat { address, key })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(pqtlsn_mpc::mesh::Roster { seats, threshold })
}

#[allow(clippy::too_many_arguments)]
fn notarize(
    url_text: &str,
    seats: usize,
    threshold: usize,
    redact_headers: &[String],
    raw_headers: &[String],
    choice: GroupChoice,
    suite_choice: SuiteChoice,
    disclose_response: bool,
    engine: Engine,
    remote: Remote<'_>,
    options: &RequestOptions,
    out: &str,
    sol: Option<&Sol>,
) -> Result<serde_json::Value, String> {
    // The resumption engine's privacy against the notary rests on where the notary stands (off the
    // notarized connection's path, `NotaryPosition::OffPath`), which means nothing for a notary in
    // this process: it holds the connection's every byte.
    if engine == Engine::Resumption && matches!(remote, Remote::InProcess) {
        return Err("--engine resumption needs a notary in another process (--notary, --notary-direct or --notary-relay): its privacy rests on the notary standing off the notarized connection, which one in this process does not".into());
    }
    let url = HttpsUrl { pin: options.server_addrs.clone(), ..parse_https_url(url_text)? };
    let (group, suite) = match &remote {
        // A prepared session made its key share for one group already.
        Remote::Prepared(p) => (p.group, p.suite),
        _ => choose_group(&url, choice, suite_choice, &options.roots)?,
    };
    let (request, private) = request_of(&url, raw_headers, redact_headers, options.data.as_deref(), options.redact_body)?;
    let mode = if seats == 1 { Mode::TwoParty } else { Mode::Quorum { seats, threshold } };
    let mut cfg = Config::new(group, suite, mode);
    cfg.max_request_len = request.len();
    if options.prover_tail {
        cfg.request_split = pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { ask_server: true };
        // The computation encrypts the head; the body (the last private range) is this prover's.
        let tail = private.last().map_or(request.len(), |r| r.start);
        cfg.max_request_len = (tail + 1).max(16);
    }
    if options.notary_holds_connection {
        if seats != 1 {
            return Err("--notary-holds-connection is for the two-party mode".into());
        }
        cfg.wire_seat = Some(1);
    }
    cfg.engine = engine;
    if let Some(sol) = sol {
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        // The context the session signs: this program and cluster, the request and its
        // submitter (`pqtlsn_sol_wire::context`), which the seat recomputes before any work and
        // `Commit` requires of the statement.
        let submitter = sol.submitter_seed.ok_or("a chain-ordered session is run by the request's submitter: --sol-keypair")?;
        cfg.context = pqtlsn_sol_seat::chain::session_context(&sol.view.cluster, &sol.request, &pqtlsn_sol_seat::chain::solana_address(&submitter));
        // The request is claimed and open before anything runs.
        let reg = pqtlsn_sol_seat::chain::check_registered(&*sol.view, &sol.request).map_err(|e| e.to_string())?;
        // The response check the request demands (`rq::CHECK`): this prover and its seat run it,
        // and this prover commits only what its commit rule admits, so the program's rule never
        // faults what it commits.
        cfg.response_check =
            pqtlsn_mpc::session::ResponseCheck::from_byte(reg.check).ok_or("the request demands a response check this prover does not know")?;
        cfg.check().map_err(|e| format!("chain-ordered release: {e}"))?;
        // This session for this request, by the table every component decides by
        // (`pqtlsn_sol_wire::policy::serve`): what the seat's hello and the program's `Commit`
        // refuse is refused here first, before anything is dialed, with the same message.
        if let Some(why) = reg.refusal(&cfg) {
            return Err(format!("the request's policy does not allow this session: {why}"));
        }
    }
    // And the way this session reaches its seat (`pqtlsn_wire::table::carried`): a seat in a
    // browser tab dials this prover or reaches it through a relay, and such a link carries a
    // session's one seat, which does not hold the server connection; a daemon is reached over TCP
    // or runs in this process.
    {
        use pqtlsn_wire::table::Transport;
        let transport = match &remote {
            Remote::InProcess => Transport::InProcess,
            Remote::Pair(_) | Remote::Quorum(_) | Remote::Prepared(_) => Transport::Tcp,
            Remote::Direct(_) => Transport::WebTransport,
            Remote::Relay(_) => Transport::Relay,
        };
        pqtlsn_wire::table::carried(&cfg.axes(), transport).map_err(|rule| rule.why().to_string())?;
    }
    // Whom this prover runs with, when the notary is another process: on the chain path the seat
    // the request names, by the link key its seat account holds, read before anything is dialed
    // or accepted; otherwise the key the operator pinned, or whoever answers.
    let seat_key = match (sol, options.notary_pin) {
        (Some(_), Some(_)) => return Err("--notary-pin is for sessions off the chain path: a request's seat is known by its seat account".into()),
        (Some(sol), None) if matches!(remote, Remote::Pair(_) | Remote::Direct(_) | Remote::Relay(_) | Remote::Prepared(_)) => {
            let reg = pqtlsn_sol_seat::chain::check_registered(&*sol.view, &sol.request).map_err(|e| e.to_string())?;
            // The seat this prover named, if it named one; its key is then the one that seat's
            // address opens to (`seat_link_key`), whatever else the view says.
            if sol.seat.is_some_and(|s| s != reg.seat) {
                return Err(format!(
                    "the request names the seat {}, not the seat this prover was told to run with",
                    pqtlsn_sol_seat::chain::base58(&reg.seat)
                ));
            }
            let key = pqtlsn_sol_seat::chain::seat_link_key(&*sol.view, &reg)
                .map_err(|e| format!("the request's seat {}: {e}", pqtlsn_sol_seat::chain::base58(&reg.seat)))?;
            eprintln!(
                "the request's seat {} answers under the link key {} (keccak-256); no other far end is run with",
                pqtlsn_sol_seat::chain::base58(&reg.seat),
                hex::encode(key)
            );
            pqtlsn_mpc::remote::SeatKey::Keccak256(key)
        }
        (None, Some(pin)) => pqtlsn_mpc::remote::SeatKey::Sha3(pin),
        (_, None) => {
            if matches!(remote, Remote::Pair(_) | Remote::Direct(_) | Remote::Prepared(_)) {
                eprintln!(
                    "note: no --notary-pin given; this session runs with whoever answers at the notary's address, who holds the notary's share of it"
                );
            }
            if matches!(remote, Remote::Relay(_)) {
                eprintln!(
                    "note: no --notary-pin given; this session runs with whoever holds the fragment's ticket, the relay included, who then holds the notary's share of it"
                );
            }
            pqtlsn_mpc::remote::SeatKey::AsPresented
        }
    };
    let started = std::time::Instant::now();
    let mut policy = FlightPolicy::web(url.host.clone(), now_unix());
    if !options.roots.is_empty() {
        policy.roots = pqtlsn_tls::webpki::Roots::Custom(options.roots.clone());
    }
    let mut in_process_relay = None;
    let mut _direct_endpoint = None;
    // Chain order: the prover's side of the release, as the request's submitter.
    let deferred: Option<std::sync::Arc<dyn pqtlsn_mpc::release::DeferredProver>> = match sol {
        None => None,
        Some(sol) => {
            let committer: std::sync::Arc<dyn pqtlsn_sol_seat::chain::Committer> = match &sol.committer {
                Some(c) => c.clone(),
                None => std::sync::Arc::new(pqtlsn_sol_seat::sol::FileCommitter {
                    dir: sol.dir.clone(),
                    view: sol.view.clone(),
                    submit: sol.commit_cmd.clone(),
                    poll: Duration::from_millis(500),
                    timeout: sol.timeout,
                }),
            };
            let submitter = sol.submitter_seed.ok_or("a chain-ordered session is run by the request's submitter: --sol-keypair")?;
            Some(std::sync::Arc::new(pqtlsn_sol_seat::chain::ChainProver { view: sol.view.clone(), committer, submitter, request: sol.request }))
        }
    };
    let mut session = match remote {
        Remote::InProcess => {
            let mut s = Session::unprepared(cfg, policy).map_err(|e| e.to_string())?;
            if let (Some(sol), Some(d)) = (sol, &deferred) {
                s.parties[0].set_deferred_prover(d.clone());
                in_process_seat_watch(&mut s, sol)?;
            }
            s.prepare().map_err(|e| e.to_string())?;
            // The in-process notary's relay, on loopback, to its own connection to the server.
            if cfg.wire_seat == Some(1) {
                let front = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
                let at = front.local_addr().map_err(|e| e.to_string())?;
                let server = url.pin.first().map_or_else(|| format!("{}:{}", url.host, url.port), ToString::to_string);
                let (log, _relay) = pqtlsn_mpc::relay::spawn(front, server).map_err(|e| e.to_string())?;
                s.parties[1].wire_log = Some(log);
                in_process_relay = Some(at);
            }
            s
        }
        Remote::Pair(addr) => {
            let link = connect_seat(addr)?;
            let mut s = pqtlsn_mpc::remote::connect_prover_with(cfg, policy, link, prover_identity(options), deferred.clone(), seat_key)
                .map_err(|e| e.to_string())?;
            s.parties[0].party.net.set_idle(Some(seat_idle(sol)));
            s.prepare().map_err(|e| e.to_string())?;
            s
        }
        Remote::Direct(direct) => {
            let endpoints = bind_direct(direct)?;
            // A link whose far end is not the seat is that link's failure: the prover waits on for
            // its seat until `--seat-direct-wait` (review V4).
            let (mut s, permit) = pqtlsn_mpc::remote::connect_prover_first(
                cfg,
                policy,
                |step| endpoints.accept(step),
                endpoints.until,
                || prover_identity(options),
                deferred.clone(),
                seat_key,
                |e| eprintln!("a link was not the seat's, or failed before it proved it was ({e}); waiting on"),
            )
            .map_err(|e| format!("no seat in {} s: {e}", direct.wait.as_secs()))?;
            eprintln!("the seat proved its link key");
            // The endpoints' drivers carry the link: they live as long as the session.
            _direct_endpoint = Some(Box::new((endpoints, permit)) as Box<dyn std::any::Any>);
            s.parties[0].party.net.set_idle(Some(seat_idle(sol)));
            s.preprocess().map_err(|e| e.to_string())?;
            s
        }
        Remote::Relay(dial) => {
            // The relay serves the keys its operator listed: this prover's long-term key, which
            // its hello to the seat then proves too.
            let seed = options.prover_seed.ok_or("a relay serves the prover keys its operator listed: give this prover's (--prover-key)")?;
            let at = dial.at.clone();
            let links = pqtlsn_transport::relay::RelayLinks::new(
                dial,
                pqtlsn_crypto::mldsa::SigningKey::from_seed(&seed),
                Box::new(move || connect_seat(&at).map_err(std::io::Error::other)),
            )
            .map_err(|e| format!("--notary-relay {}: {e}", dial.at))?;
            eprintln!("relay fragment #{} (a secret for the seat); waiting for the seat through {}", links.fragment, dial.at);
            links.wait_first().map_err(|e| format!("relay {}: {e}", dial.at))?;
            // As over a direct link: one whose far end is not the seat is that link's failure, and
            // the prover dials the relay again for its seat until the wait ends.
            let (mut s, ()) = pqtlsn_mpc::remote::connect_prover_first(
                cfg,
                policy,
                |step| links.next(step, |e| eprintln!("relay {}: {e}; dialing again", dial.at)),
                links.until,
                || prover_identity(options),
                deferred.clone(),
                seat_key,
                |e| {
                    links.refused();
                    eprintln!("a link through the relay was not the seat's, or failed before it proved it was ({e}); waiting on");
                },
            )
            .map_err(|e| format!("no seat through the relay in {} s: {e}", dial.wait.as_secs()))?;
            eprintln!("the seat proved its link key");
            s.parties[0].party.net.set_idle(Some(seat_idle(sol)));
            s.preprocess().map_err(|e| e.to_string())?;
            s
        }
        Remote::Quorum(roster) => {
            let mut s = pqtlsn_mpc::mesh::connect_quorum(cfg, policy, roster).map_err(|e| e.to_string())?;
            s.prepare().map_err(|e| e.to_string())?;
            s
        }
        Remote::Prepared(p) => {
            let mut s = p.session.lock().ok().and_then(|mut s| s.take()).ok_or("the prepared session was already used")?;
            // It is this request's session in everything but what the bind gives it.
            let had = *s.config();
            let mut want = cfg;
            (want.bind, want.context, want.response_check) = (had.bind, had.context, had.response_check);
            want.max_request_len = had.max_request_len.max(cfg.max_request_len);
            if pqtlsn_mpc::remote::encode_config(&had) != pqtlsn_mpc::remote::encode_config(&want) {
                return Err("the prepared session was made under another configuration than this request needs".into());
            }
            let template = pqtlsn_tls::request::template_digest(&pqtlsn_tls::request::encode_template(
                &pqtlsn_tls::request::redact(&request, &private),
                &private,
            ));
            let binding = pqtlsn_mpc::session::Binding {
                context: cfg.context,
                template,
                release: cfg.release,
                response_check: cfg.response_check,
                server_name: url.host.clone(),
            };
            pqtlsn_mpc::remote::bind_prover(&mut s, &binding, policy, deferred.clone(), seat_key).map_err(|e| e.to_string())?;
            s.parties[0].party.net.set_idle(Some(seat_idle(sol)));
            s
        }
    };
    let n = if engine == Engine::Resumption {
        // The notary's ticket connection, relayed from this address, then the resumed one.
        let mut ticket = connect(&url)?;
        let mut open = || connect(&url).map_err(std::io::Error::other);
        pqtlsn_mpc::notarize_resumed(&mut session, &mut ticket, &mut open, &url.host, &request, &private, Timing::default())
    } else {
        // The server connection opens once the key share exists: a server drops a connection
        // that stays silent through the MPC's key generation. Through the notary's relay if it
        // holds the connection.
        let relay = session.server_address().or(in_process_relay);
        let mut open = || match relay {
            Some(at) => std::net::TcpStream::connect(at).and_then(|s| s.set_read_timeout(Some(Duration::from_secs(30))).map(|()| s)),
            None => connect(&url).map_err(std::io::Error::other),
        };
        pqtlsn_mpc::notarize::notarize_connecting(&mut session, &mut open, &url.host, &request, &private, Timing::default())
    }
    .map_err(|e| format!("{e}\n{}", session.report()))?;
    eprintln!("{}", session.report());
    eprintln!("total wall time including preprocessing: {:.2} s", started.elapsed().as_secs_f64());
    let receipt = Receipt::new(&n, session.seat_keys(), disclose_response);
    let verified = receipt.verify().map_err(|e| format!("the receipt just produced does not verify: {e}"))?;
    std::fs::write(out, receipt.to_bytes()).map_err(|e| format!("writing {out}: {e}"))?;
    eprintln!("receipt written to {out} ({} bytes)", receipt.to_bytes().len());
    Ok(render(&verified))
}

/// The notary in this process under chain order: it reads the chain, signs its release with the
/// Jorts key of `--sol-seat-jorts-seed` (journaled beside its seed file) and posts it with
/// `--sol-release-cmd`, for a request whose seat lists it with `--sol-seat-owner`.
fn in_process_seat_watch(s: &mut Session, sol: &Sol) -> Result<(), String> {
    use pqtlsn_sol_seat::release_key::JortsSeat;
    let ((file, seed), owner) =
        sol.seat_seed.as_ref().zip(sol.seat_owner).ok_or("a chain-ordered notary in this process: --sol-seat-jorts-seed and --sol-seat-owner")?;
    let cmd = sol.release_cmd.clone().ok_or("a chain-ordered notary in this process posts its release: --sol-release-cmd")?;
    let release_key = std::sync::Arc::new(JortsSeat::beside(seed, std::path::Path::new(file)).map_err(|e| format!("{file}: {e}"))?);
    let mldsa = pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os());
    s.set_identity(1, std::sync::Arc::new(mldsa));
    let releaser: std::sync::Arc<dyn pqtlsn_sol_seat::chain::Releaser> =
        std::sync::Arc::new(pqtlsn_sol_seat::sol::FileReleaser::new(sol.dir.clone(), cmd).map_err(|e| format!("{}: {e}", sol.dir.display()))?);
    s.parties[1].set_deferred_seat(std::sync::Arc::new(pqtlsn_sol_seat::chain::ChainSeat {
        kind: pqtlsn_sol_wire::policy::SeatKind::Daemon,
        view: sol.view.clone(),
        poll: Duration::from_millis(500),
        timeout: sol.timeout,
        releaser,
        owner,
        min_seat_fee: sol.seat_min_fee,
        release_key,
        prover_accounts: None,
    }));
    Ok(())
}

/// The JSON rendering of a verified receipt.
fn render(v: &Verified) -> serde_json::Value {
    let st = &v.statement;
    let mut out = serde_json::json!({
        "valid": true,
        "server_name": st.server_name,
        "time_unix": st.time_unix,
        "group": format!("{} ({:#06x})", st.group.name(), st.group.id()),
        "cipher_suite": format!("{} ({:#06x})", st.suite.name(), st.suite.id()),
        "statement_kind": match st.kind() {
            pqtlsn_wire::statement::Kind::SharedRelayed => "shared handshake, relayed release",
            pqtlsn_wire::statement::Kind::SharedDeferred => "shared handshake, deferred release",
            pqtlsn_wire::statement::Kind::Resumed => "partitioned resumption",
        },
        "engine": format!("{:?}", v.engine()),
        "peek_resistant": v.peek_resistant(),
        "request_received_by_server": match v.request_binding() {
            pqtlsn_mpc::receipt::RequestBinding::Prover => "a prefix of the request records (the prover held the connection)".to_string(),
            pqtlsn_mpc::receipt::RequestBinding::Seat(k) => format!("exactly the request records, on the word of seat {k}, which held the connection"),
        },
        "request_split": match v.attested {
            pqtlsn_mpc::receipt::Attested::Shared { request_split: pqtlsn_mpc::keyupdate::RequestSplit::KeyUpdate { .. }, .. } => {
                "at a client KeyUpdate; the seats sealed the rest"
            }
            pqtlsn_mpc::receipt::Attested::Shared { request_split: pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { .. }, .. } => {
                "at a client KeyUpdate; the prover sealed a private body alone, attested only by its length"
            }
            _ => "none: every request record made by the computation",
        },
        "seats": v.seats,
        "threshold": v.threshold,
        "signers": v.signers,
        "seat_key_sha3_256": v.seat_key_digests.iter().map(hex::encode).collect::<Vec<_>>(),
        "server_key": hex::encode(st.server_key),
        "request_commitment": hex::encode(st.req_commit),
        "response_commitment": hex::encode(v.response_commitment),
        "signed_response_commitment": st.resp_commit().map(hex::encode),
        "response_bound": v.response_bound,
        "sats_commitment": hex::encode(st.sats_commitment),
        "response_records": v.response_record_digests.iter().map(|(seq, d)| serde_json::json!({"seq": seq, "sha3_256": hex::encode(d)})).collect::<Vec<_>>(),
    });
    match &st.part {
        pqtlsn_mpc::quorum::Part::Shared { hello_hash, handshake_hash, server_handshake_traffic_secret, release } => {
            out["hello_hash"] = hex::encode(hello_hash).into();
            out["handshake_hash"] = hex::encode(handshake_hash).into();
            out["server_handshake_traffic_secret"] = hex::encode(server_handshake_traffic_secret).into();
            if let pqtlsn_wire::statement::Release::Deferred { pad_commit } = release {
                out["pad_commitment"] = hex::encode(pad_commit).into();
            }
        }
        pqtlsn_mpc::quorum::Part::Resumed { position: pqtlsn_wire::statement::NotaryPosition::OffPath, .. } => {
            out["notary_position"] = "off-path: the notary carried no byte of the notarized connection; the session is private from it only if it also saw no copy of that connection's bytes".into();
        }
    }
    if let Some(p) = &v.response_plaintext {
        out["close_notify"] = v.close_notify.into();
        out["http"] = v.http.map(|c| format!("{c:?}")).into();
        out["response_bytes"] = p.len().into();
        out["response_head"] = String::from_utf8_lossy(&p[..p.len().min(200)]).into();
    }
    out
}

/// This prover's ML-DSA-87 identity for a remote seat: its long-term key (`prover_seed`), or a
/// fresh one for this session.
fn prover_identity(options: &RequestOptions) -> pqtlsn_crypto::mldsa::SigningKey {
    options.prover_seed.map_or_else(
        || pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os()),
        |seed| pqtlsn_crypto::mldsa::SigningKey::from_seed(&seed),
    )
}

/// The secret seed of a Solana keypair file, as `solana-keygen` writes it
/// ([`pqtlsn_sol_seat::soltx::Keypair::read`]: its public half must be the seed's).
fn solana_seed(path: &std::path::Path) -> Result<[u8; 32], String> {
    pqtlsn_sol_seat::soltx::Keypair::read(path).map(|k| k.seed()).map_err(|e| e.to_string())
}

fn read_seed(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let bytes = hex::decode(text.trim()).map_err(|e| format!("{path}: {e}"))?;
    bytes.try_into().map_err(|_| format!("{path}: a seed is 32 bytes"))
}

/// `notary-daemon --check-image`: the configuration is an attested seat's and this binary accepts
/// it, with the files it names read under `image`; prints what the image pins.
/// `notary-daemon --check-image`: the whole of [`daemon`]'s reading of the configuration, as at
/// boot, with nothing started: no key, no chain, no listener.
fn check_image(config: &str, image: &str) -> Result<(), String> {
    daemon(config, Some(std::path::Path::new(image)))
}

/// The daemon's configuration file (JSON):
///
/// ```json
/// { "listen": "0.0.0.0:47900",
///   "identity": { "signer_socket": "/run/pqtlsn/signer.sock", "signer_uid": 1000 },
///   "engines": ["asymmetric", "authenticated", "resumption"],
///   "servers": ["www.google.com"],
///   "roots": "mozilla",
///   "max_sessions": 8, "memory_budget_mb": 6000,
///   "deadlines_s": { "hello": 20, "phase": 60, "phase_rate": 250000, "idle": 60 },
///   "limits": { "max_request_len": 16383, "puzzle_bits": 18, "provers": null, "prover_tail": false,
///               "hold_connection_port": null, "prover_accounts": null, "per_prover": { "sessions": 20, "failures": 3, "window_s": 3600 } },
///   "chain": { "rpc": ["127.0.0.1:8899", "https://rpc.example.org"], "program": "<base58>",
///              "genesis": "<base58>", "poll_ms": 500, "timeout_s": 300, "min_seat_fee": 0 },
///   "log": "-" }
/// ```
///
/// `chain` (optional) serves chain-ordered release for sol-pqtlsn (`pqtlsn_sol_seat::chain`): the RPC
/// endpoints this seat reads, on distinct hosts, which must agree (a validator on this host as
/// `127.0.0.1:port`, or `https://`), at the `commitment` its operator chooses (default finalized), the program whose request accounts it reads, the
/// cluster's genesis hash (default: the validator's answer), `owner`, the Solana key (base58) that
/// owns this seat (the seat works only for requests whose seat holds its key with this
/// owner), `min_seat_fee`, the least seat fee in DREGG base units it works for (default 0; a
/// request paying less is refused at the hello), and `release_cmd`, the shell command that posts its release (`PQTLSN_SOL_RELEASE`
/// the file, `PQTLSN_SOL_REQUEST` the account; e.g. `pqtlsn-sol release ...`), its files under
/// `release_dir` (required: a directory of this user that no other may write, made owner-only if
/// missing). Without them chain-ordered sessions are refused. A seat that signs for the program holds a Jorts key: in the signer
/// (`notary-signer --jorts-seed-file`), or here with `"jorts_seed_file"` beside `"seed_file"` (the
/// key's leaf journal is beside its seed, `jorts-<key>.journal`).
///
/// `identity` is `{ "seed_file": PATH }` instead to keep the key in this process. `servers` null
/// serves any name; `roots` is `"mozilla"` or a list of DER certificate files; `provers` is null or
/// a list of hex SHA3-256 digests of prover ML-DSA-87 keys; `prover_accounts` is null or an object
/// from such a digest to the Solana address (base58) that prover claims with, and then a
/// chain-ordered session is served only to a listed key for a request its address claimed
/// (`NotaryLimits::prover_accounts`); `per_prover` bounds each prover key's sessions and failed
/// sessions per window (`ProverBudget`); `log` is `"-"` (stderr) or a file. `chain.settle_cmd`
/// (optional) settles what this seat is owed: every `chain.settle_poll_s` (default 60) it runs for
/// each request this seat released that may settle, with `PQTLSN_SOL_REQUEST` set (e.g.
/// `pqtlsn-sol settle ...`), and moves a request's release file to `release_dir/settled/` once
/// nothing more is owed (`crate::finish::seat_settler`).
fn notary_daemon(path: &str) -> Result<(), String> {
    daemon(path, None)
}

/// `check_image`: read the configuration as an attested seat's image would at boot, the files it
/// names under this staged root, and stop before anything is made or started (`--check-image`).
fn daemon(path: &str, check_image: Option<&std::path::Path>) -> Result<(), String> {
    use pqtlsn_mpc::daemon::{run, Admission, DaemonConfig, Deadlines};
    use pqtlsn_mpc::remote::{NotaryConfig, NotaryLimits};
    use std::sync::Arc;
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let c: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let bad = |what: &str| format!("{path}: {what}");
    let str_of = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let num = |v: &serde_json::Value, k: &str, d: u64| v.get(k).map_or(Ok(d), |x| x.as_u64().ok_or_else(|| bad(k)));
    let listen = str_of(&c, "listen").ok_or_else(|| bad("listen"))?;
    let id = c.get("identity").ok_or_else(|| bad("identity"))?;
    // `"identity": {"ephemeral": true}`: a seat in a trust domain, keys made here, registered
    // before it serves (`attested_seat`).
    let plan = match check_image {
        None => None,
        Some(image) => Some(
            attested_seat::Plan::parse(&c, Some(image))
                .map_err(|e| bad(&e))?
                .ok_or_else(|| bad("not an attested seat's configuration (identity.ephemeral)"))?,
        ),
    };
    let attested = if plan.is_some() { None } else { attested_seat::Seat::from_config(&c).map_err(|e| bad(&e))? };
    // The seat's ML-DSA-87 identity and, for chain-ordered release, the release key the seat
    // account pins: both in this process, or both in the seat's signer process.
    type ReleaseKey = Option<Arc<dyn pqtlsn_sol_seat::release_key::ReleaseKey>>;
    let (identity, release_key): (Arc<dyn pqtlsn_mpc::identity::Identity>, ReleaseKey) = if let Some(a) = &attested {
        (a.identity.clone(), Some(a.release_key.clone()))
    } else if plan.is_some() {
        // A check makes no seat: this key stands where the seat's would and signs nothing.
        (Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[0; 32])), None)
    } else if let Some(seed) = str_of(id, "seed_file") {
        let mldsa = pqtlsn_crypto::mldsa::SigningKey::from_seed(&read_seed(&seed)?);
        match str_of(id, "jorts_seed_file") {
            None => (Arc::new(mldsa), None),
            Some(j) => {
                if id.get("jorts_journal").is_some() {
                    return Err(bad("identity.jorts_journal: the journal is the key's, beside its seed"));
                }
                let jorts =
                    pqtlsn_sol_seat::release_key::JortsSeat::beside(&read_seed(&j)?, std::path::Path::new(&j)).map_err(|e| format!("{j}: {e}"))?;
                (Arc::new(mldsa), Some(Arc::new(jorts)))
            }
        }
    } else {
        #[cfg(unix)]
        {
            let sock = str_of(id, "signer_socket").ok_or_else(|| bad("identity.signer_socket or identity.seed_file"))?;
            let uid = match id.get("signer_uid") {
                Some(u) => u32::try_from(u.as_u64().ok_or_else(|| bad("identity.signer_uid"))?).map_err(|_| bad("identity.signer_uid"))?,
                None => pqtlsn_mpc::signer::my_uid(),
            };
            let remote = Arc::new(pqtlsn_mpc::signer::RemoteSigner::connect(std::path::Path::new(&sock), uid).map_err(|e| format!("signer: {e:?}"))?);
            let release_key = pqtlsn_sol_seat::signer::RemoteReleaseKey::of(remote.clone()).map_err(|e| format!("signer: {e:?}"))?;
            (remote, release_key.map(|k| Arc::new(k) as Arc<dyn pqtlsn_sol_seat::release_key::ReleaseKey>))
        }
        #[cfg(not(unix))]
        return Err(bad("a signer socket needs a Unix system; use identity.seed_file"));
    };
    let engines: Vec<Engine> = match c.get("engines").and_then(|e| e.as_array()) {
        None => vec![Engine::Asymmetric, Engine::Authenticated],
        Some(a) => a
            .iter()
            .map(|e| match e.as_str() {
                Some("asymmetric") => Ok(Engine::Asymmetric),
                Some("authenticated") => Ok(Engine::Authenticated),
                Some("resumption") => Ok(Engine::Resumption),
                _ => Err(bad("engines (asymmetric, authenticated, resumption)")),
            })
            .collect::<Result<_, _>>()?,
    };
    let servers: Option<Vec<String>> = match c.get("servers") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(
            v.as_array()
                .ok_or_else(|| bad("servers"))?
                .iter()
                .map(|x| x.as_str().map(str::to_string).ok_or_else(|| bad("servers")))
                .collect::<Result<_, _>>()?,
        ),
    };
    let roots = match c.get("roots") {
        None => pqtlsn_tls::webpki::Roots::Mozilla,
        Some(v) if v.as_str() == Some("mozilla") => pqtlsn_tls::webpki::Roots::Mozilla,
        Some(v) => pqtlsn_tls::webpki::Roots::Custom(
            v.as_array()
                .ok_or_else(|| bad("roots"))?
                .iter()
                .map(|f| {
                    let f = f.as_str().ok_or_else(|| bad("roots"))?;
                    let at = check_image.map_or_else(|| std::path::PathBuf::from(f), |i| i.join(f.trim_start_matches('/')));
                    std::fs::read(&at).map_err(|e| format!("{}: {e}", at.display()))
                })
                .collect::<Result<_, _>>()?,
        ),
    };
    let l = c.get("limits").cloned().unwrap_or_default();
    let provers = match l.get("provers") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(
            v.as_array()
                .ok_or_else(|| bad("limits.provers"))?
                .iter()
                .map(|x| x.as_str().and_then(|h| hex::decode(h).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| bad("limits.provers")))
                .collect::<Result<_, _>>()?,
        ),
    };
    let prover_accounts = match l.get("prover_accounts") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| bad("limits.prover_accounts (prover key digest -> Solana address)"))?
                .iter()
                .map(|(k, a)| {
                    let digest = hex::decode(k)
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        .ok_or_else(|| bad("limits.prover_accounts: a key is a hex SHA3-256 digest"))?;
                    Ok((digest, b58_32("limits.prover_accounts", a.as_str().ok_or_else(|| bad("limits.prover_accounts: an address"))?)?))
                })
                .collect::<Result<_, String>>()?,
        ),
    };
    let per_prover = match l.get("per_prover") {
        None | Some(serde_json::Value::Null) => None,
        Some(p) => {
            let n = |k: &str, d: u64| num(p, k, d).and_then(|v| u32::try_from(v).map_err(|_| bad("limits.per_prover")));
            let budget = pqtlsn_mpc::remote::ProverBudget {
                sessions: n("sessions", u64::from(u32::MAX))?,
                failures: n("failures", u64::from(u32::MAX))?,
                window: Duration::from_secs(num(p, "window_s", 3600)?),
            };
            Some((budget, Arc::new(pqtlsn_mpc::remote::ProverLedger::default())))
        }
    };
    let mut settler: Option<(Arc<dyn pqtlsn_sol_seat::chain::ChainView>, std::path::PathBuf, [u8; 32], String, Duration)> = None;
    let lists_provers = provers.is_some() || prover_accounts.is_some();
    let limits = NotaryLimits {
        max_request_len: num(&l, "max_request_len", NotaryLimits::default().max_request_len as u64)? as usize,
        per_prover,
        puzzle_bits: u8::try_from(num(&l, "puzzle_bits", 0)?).map_err(|_| bad("limits.puzzle_bits"))?,
        prover_tail: l.get("prover_tail").and_then(serde_json::Value::as_bool).unwrap_or(false),
        // Prepared sessions: for listed prover keys, or strangers against `puzzle_bits`.
        prepared: match l.get("prepared") {
            None | Some(serde_json::Value::Null) => None,
            Some(p) => {
                let puzzle_bits = u8::try_from(num(p, "puzzle_bits", 0)?).map_err(|_| bad("limits.prepared.puzzle_bits"))?;
                if !lists_provers && puzzle_bits == 0 {
                    return Err(bad(
                        "limits.prepared (it needs limits.provers, limits.prover_accounts, or its own puzzle_bits for keys the seat does not list)",
                    ));
                }
                Some(pqtlsn_mpc::remote::Prepared {
                    puzzle_bits,
                    ..pqtlsn_mpc::remote::Prepared::new(
                        num(p, "per_key", 1)? as usize,
                        num(p, "max", 2)? as usize,
                        Duration::from_secs(num(p, "ttl_s", 600)?),
                    )
                })
            }
        },
        provers,
        hold_connection: match l.get("hold_connection_port") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(pqtlsn_mpc::remote::Upstream::Port(
                v.as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| bad("limits.hold_connection_port"))?,
            )),
        },
        deferred: match c.get("chain") {
            None | Some(serde_json::Value::Null) => None,
            Some(ch) if attested.is_some() => {
                let seat = attested.as_ref().expect("guarded").chain_seat(ch, prover_accounts).map_err(|e| bad(&e))?;
                Some(Arc::new(seat) as Arc<dyn pqtlsn_mpc::release::DeferredSeat>)
            }
            // A check: `Plan::parse` has read the chain's part, and no seat is made to serve it.
            Some(_) if plan.is_some() => None,
            Some(ch) => {
                // A comma-separated string or an array of endpoints.
                let rpc = match ch.get("rpc") {
                    Some(serde_json::Value::Array(a)) => {
                        a.iter().map(|v| v.as_str().map(str::to_string)).collect::<Option<Vec<_>>>().map(|v| v.join(","))
                    }
                    _ => str_of(ch, "rpc"),
                }
                .ok_or_else(|| bad("chain.rpc"))?;
                // "commitment": the operator's choice; the view is a liveness input to the
                // session's one seat.
                let commitment = match str_of(ch, "commitment").as_deref() {
                    None | Some("finalized") => pqtlsn_sol_seat::chain::Commitment::Finalized,
                    Some("confirmed") => pqtlsn_sol_seat::chain::Commitment::Confirmed,
                    Some(_) => return Err(bad("chain.commitment (finalized or confirmed)")),
                };
                let view =
                    chain_view(&rpc, &str_of(ch, "program").ok_or_else(|| bad("chain.program"))?, str_of(ch, "genesis").as_deref(), commitment)?
                        .with_roots(&attested_seat::rpc_roots(ch).map_err(|e| bad(&e))?);
                // No default: a shared temporary directory is one a stranger can make first.
                let dir = str_of(ch, "release_dir").ok_or_else(|| bad("chain.release_dir (a directory only this seat's user writes)"))?;
                let release_cmd = str_of(ch, "release_cmd").ok_or_else(|| bad("chain.release_cmd (the seat posts its own release)"))?;
                let releaser =
                    pqtlsn_sol_seat::sol::FileReleaser::new(dir.clone().into(), release_cmd).map_err(|e| format!("chain.release_dir {dir}: {e}"))?;
                let view: Arc<dyn pqtlsn_sol_seat::chain::ChainView> = Arc::new(view);
                let owner = b58_32("chain.owner", &str_of(ch, "owner").ok_or_else(|| bad("chain.owner (the Solana key owning this seat)"))?)?;
                if let Some(cmd) = str_of(ch, "settle_cmd") {
                    settler = Some((view.clone(), dir.clone().into(), owner, cmd, Duration::from_secs(num(ch, "settle_poll_s", 60)?.max(1))));
                }
                Some(Arc::new(pqtlsn_sol_seat::chain::ChainSeat {
                    kind: pqtlsn_sol_wire::policy::SeatKind::Daemon,
                    view,
                    poll: Duration::from_millis(num(ch, "poll_ms", 500)?),
                    timeout: Duration::from_secs(num(ch, "timeout_s", 300)?),
                    releaser: Arc::new(releaser),
                    owner,
                    min_seat_fee: num(ch, "min_seat_fee", 0)?,
                    release_key: release_key
                        .clone()
                        .ok_or_else(|| bad("chain: the seat's release key (identity.jorts_seed_file, or a signer holding one) signs its releases"))?,
                    prover_accounts,
                }) as Arc<dyn pqtlsn_mpc::release::DeferredSeat>)
            }
        },
        ..NotaryLimits::default()
    };
    let d = c.get("deadlines_s").cloned().unwrap_or_default();
    let deadlines = Deadlines {
        hello: Duration::from_secs(num(&d, "hello", 20)?),
        phase: Duration::from_secs(num(&d, "phase", 60)?),
        phase_rate: num(&d, "phase_rate", 250_000)?,
        idle: Duration::from_secs(num(&d, "idle", 60)?),
    };
    let admission = Admission::new(num(&c, "max_sessions", 4)? as usize, (num(&c, "memory_budget_mb", 4096)? as usize) << 20);
    if let Some(a) = &attested {
        a.end_with_the_key(&admission);
    }
    let policy_roots = roots.clone();
    // A seat in a TD judges the server's certificate by a clock its host sets: it serves only while
    // that clock agrees with chain time (`attested_seat::ClockGuard`).
    let clock = attested.as_ref().map(|a| a.clock.clone());
    let notary = Arc::new(NotaryConfig {
        policy: Box::new(move |name| {
            if clock.as_ref().is_some_and(|g| !g.ok()) || servers.as_ref().is_some_and(|s| !s.iter().any(|x| x == name)) {
                return None;
            }
            let mut p = FlightPolicy::web(name.to_string(), now_unix());
            p.roots = policy_roots.clone();
            Some(p)
        }),
        engines,
        identity,
        limits,
    });
    if let Some(plan) = plan {
        roots.check().map_err(|e| bad(&format!("roots: {e}")))?;
        if str_of(&c, "log").is_some_and(|l| l != "-") {
            return Err(bad("log: an image has no disk; an attested seat logs to its console (\"-\")"));
        }
        if c.get("roster_file").is_some() {
            return Err(bad("roster_file: an attested seat is a session's one seat"));
        }
        drop(notary);
        println!("{}", pqtlsn_mpc::daemon::log_line("image_config", &plan.chain_view_fields()));
        return Ok(());
    }
    let log: Arc<dyn Fn(&str) + Send + Sync> = match str_of(&c, "log").as_deref() {
        None | Some("-") => Arc::new(|l: &str| eprintln!("{l}")),
        Some(f) => {
            let file = std::sync::Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(f).map_err(|e| format!("{f}: {e}"))?);
            Arc::new(move |l: &str| {
                use std::io::Write;
                if let Ok(mut w) = file.lock() {
                    let _ = writeln!(w, "{l}");
                }
            })
        }
    };
    let listener = std::net::TcpListener::bind(&listen).map_err(|e| format!("{listen}: {e}"))?;
    log(&pqtlsn_mpc::daemon::log_line(
        "start",
        &[
            ("listen", listener.local_addr().map_err(|e| e.to_string())?.to_string().into()),
            ("key_sha3", hex::encode(pqtlsn_crypto::keccak::sha3_256(&notary.public_key())).into()),
        ],
    ));
    if let Some((view, dir, owner, cmd, poll)) = settler {
        let log = log.clone();
        std::thread::Builder::new()
            .name("settler".into())
            .spawn(move || finish::seat_settler(&*view, &dir, &owner, &cmd, poll, &*log))
            .map_err(|e| format!("the settler thread: {e}"))?;
    }
    let quorum = str_of(&c, "roster_file").map(|f| read_roster(&f)).transpose()?.map(pqtlsn_mpc::mesh::QuorumSeat::new);
    run(listener, notary, DaemonConfig { admission, deadlines, quorum }, log).map_err(|e| e.to_string())
}

#[cfg(unix)]
fn notary_signer(
    socket: &str,
    seed_file: &str,
    journal: Option<&str>,
    servers: Vec<String>,
    allow: &[u32],
    jorts: Option<&str>,
    chain: Option<(&str, &str)>,
) -> Result<(), String> {
    use pqtlsn_mpc::signer::{bind_socket, my_uid, serve_signer, Signer, SignerPolicy};
    let key = pqtlsn_crypto::mldsa::SigningKey::from_seed(&read_seed(seed_file)?);
    let policy = SignerPolicy { servers: (!servers.is_empty()).then_some(servers), ..SignerPolicy::default() };
    let mut signer = Signer::new(key, policy, journal.map(std::path::Path::new)).map_err(|e| e.to_string())?;
    if let Some(seed) = jorts {
        let j = pqtlsn_sol_seat::release_key::JortsSeat::beside(&read_seed(seed)?, std::path::Path::new(seed)).map_err(|e| format!("{seed}: {e}"))?;
        eprintln!("signer Jorts key: {} ({} leaves left)", hex::encode(j.public_key()), j.remaining());
        let (rpc, program) = chain.ok_or("a Jorts key in the signer needs --sol-rpc and --sol-program: it reads each commitment itself")?;
        let view = std::sync::Arc::new(chain_view(rpc, program, None, pqtlsn_sol_seat::chain::Commitment::Finalized)?);
        signer = signer.with_extension(std::sync::Arc::new(pqtlsn_sol_seat::signer::JortsExtension::new(j, view)));
    }
    let signer = std::sync::Arc::new(signer);
    let listener = bind_socket(std::path::Path::new(socket)).map_err(|e| format!("{socket}: {e}"))?;
    let mut uids = vec![my_uid()];
    uids.extend_from_slice(allow);
    eprintln!("signer key (ML-DSA-87) sha3-256: {}", hex::encode(pqtlsn_crypto::keccak::sha3_256(&signer.public_key())));
    eprintln!("serving {socket} for uids {uids:?}");
    serve_signer(&listener, &signer, &uids, 64).map_err(|e| e.to_string())
}

fn notary_serve(listen: &str, engines: &[EngineChoice], hold_connection: bool, sessions: Option<usize>) -> Result<(), String> {
    use pqtlsn_mpc::remote::{serve_notary, NotaryConfig};
    let engines: Vec<Engine> =
        if engines.is_empty() { vec![Engine::Authenticated, Engine::Asymmetric] } else { engines.iter().map(|e| e.engine()).collect() };
    let mut seed = [0u8; 32];
    pqtlsn_crypto::rng::os_random(&mut seed);
    let notary = NotaryConfig {
        policy: Box::new(|name| Some(FlightPolicy::web(name.to_string(), now_unix()))),
        engines,
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&seed)),
        limits: pqtlsn_mpc::remote::NotaryLimits {
            hold_connection: hold_connection.then_some(pqtlsn_mpc::remote::Upstream::Port(443)),
            ..Default::default()
        },
    };
    eprintln!("notary key (ML-DSA-87) sha3-256: {}", hex::encode(pqtlsn_crypto::keccak::sha3_256(&notary.public_key())));
    let listener = std::net::TcpListener::bind(listen).map_err(|e| e.to_string())?;
    eprintln!("listening on {}", listener.local_addr().map_err(|e| e.to_string())?);
    for (served, conn) in (1usize..).zip(listener.incoming()) {
        let stream = conn.map_err(|e| e.to_string())?;
        let started = std::time::Instant::now();
        let mut online = (0f64, 0u64, 0f64);
        let r = serve_notary(stream, &notary, |p| {
            eprintln!(
                "  {:<18} {:>9.1} ms {:>11} B sent {:>4} rounds, waiting {:>8.1} ms, sending {:>8.1} ms, working {:>8.1} ms",
                p.name,
                p.wall.as_secs_f64() * 1e3,
                p.traffic.bytes,
                p.traffic.rounds,
                p.traffic.wait_ns as f64 / 1e6,
                p.traffic.send_ns as f64 / 1e6,
                p.wall.as_secs_f64() * 1e3 - (p.traffic.wait_ns + p.traffic.send_ns) as f64 / 1e6
            );
            if !matches!(p.name, "links" | "base-ot" | "preprocessing") {
                online.0 += p.wall.as_secs_f64() * 1e3;
                online.1 += p.traffic.bytes;
                online.2 += p.traffic.wait_ns as f64 / 1e6;
            }
        });
        match r {
            Ok(rep) => eprintln!(
                "session served ({:?}, group {:#06x}): online {:.1} ms, {} B sent, waiting {:.1} ms; signed: {}; {:.2} s",
                rep.cfg.engine,
                rep.cfg.group.id(),
                online.0,
                online.1,
                online.2,
                rep.signed.is_some(),
                started.elapsed().as_secs_f64()
            ),
            Err(e) => eprintln!("session failed: {e}"),
        }
        if sessions.is_some_and(|n| served >= n) {
            break;
        }
    }
    Ok(())
}

fn verify(path: &str, pinned: &[String], rpc: Option<&str>, program: Option<&str>, request: Option<&str>) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let receipt = Receipt::from_bytes(&bytes).map_err(|e| format!("parsing receipt: {e}"))?;
    // The program and request named, on the cluster the endpoints agree on, read at `finalized`:
    // the statement's context must be that request's there.
    let chain = match (rpc, program, request) {
        (Some(rpc), Some(program), Some(request)) => {
            Some((chain_view(rpc, program, None, pqtlsn_sol_seat::chain::Commitment::Finalized)?, b58_32("--request", request)?))
        }
        _ => None,
    };
    let check = |r: &Receipt| match &chain {
        Some((c, request)) => pqtlsn_sol_seat::receipt::verify_on_chain(r, c, request),
        None => r.verify(),
    };
    let verified = if pinned.is_empty() {
        eprintln!("note: no --pin given; the seat keys are the ones the receipt carries, compare seat_key_sha3_256 with keys you trust");
        check(&receipt)
    } else {
        let pins = pinned
            .iter()
            .map(|h| hex::decode(h).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| format!("--pin {h}: expected 64 hex digits")))
            .collect::<Result<Vec<_>, _>>()?;
        receipt.verify_pinned(&pins).and_then(|_| check(&receipt))
    };
    match verified {
        Ok(v) => {
            let mut out = render(&v);
            // The seats verified the chain under their roots; re-check it under the web's.
            let chain = receipt.verify_chain(&pqtlsn_tls::webpki::Roots::Mozilla, pqtlsn_tls::webpki::P256CaPolicy::ChromeSunset2027);
            out["certificate_chain_valid_under_mozilla_roots"] = chain.is_ok().into();
            println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
            Ok(())
        }
        Err(e) => {
            println!("{}", serde_json::json!({ "valid": false, "reason": e.to_string() }));
            Err("receipt does not verify".into())
        }
    }
}

fn sol_session(path: &str, out: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let receipt = Receipt::from_bytes(&bytes).map_err(|e| e.to_string())?;
    receipt.verify().map_err(|e| e.to_string())?;
    for p in pqtlsn_sol_seat::sol::write_session(std::path::Path::new(out), &receipt).map_err(|e| e.to_string())? {
        println!("{}", p.display());
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Probe { host_port } => probe(&host_port),
        Commands::SeatAttestation(cmd) => seat_attestation::run(cmd),
        Commands::Template { url, redact_header, headers, data, redact_body, out } => match data.as_deref().map(std::fs::read).transpose() {
            Ok(d) => template(&url, &headers, &redact_header, d.as_deref(), redact_body, out.as_deref()),
            Err(e) => Err(format!("--data: {e}")),
        },
        Commands::NotaryServe { listen, engine, sessions, hold_connection } => notary_serve(&listen, &engine, hold_connection, sessions),
        Commands::NotaryDaemon { config, check_image: Some(image) } => check_image(&config, &image),
        Commands::NotaryDaemon { config, check_image: None } => notary_daemon(&config),
        #[cfg(unix)]
        Commands::NotarySigner { socket, seed_file, journal, server, allow_uid, jorts_seed_file, sol_rpc, sol_program } => notary_signer(
            &socket,
            &seed_file,
            journal.as_deref(),
            server,
            &allow_uid,
            jorts_seed_file.as_deref(),
            sol_rpc.as_deref().zip(sol_program.as_deref()),
        ),
        Commands::Notarize2pc {
            url,
            redact_header,
            headers,
            group,
            suite,
            disclose_response,
            engine,
            notary,
            notary_direct,
            notary_direct_public,
            registration_out,
            notary_direct_wait,
            notary_relay,
            notary_relay_registration,
            notary_relay_pairing,
            fragment_out,
            prover_key,
            notary_pin,
            out,
            data,
            notary_holds_connection,
            redact_body,
            prover_tail,
            sol,
        } => {
            let sol = match sol.resolve() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let direct = notary_direct.map(|bind| DirectArgs {
                bind,
                public: notary_direct_public,
                registration_out,
                wait: Duration::from_secs(notary_direct_wait),
                secret_file: None,
                wss: None,
            });
            let relay = notary_relay.map(|at| pqtlsn_transport::relay::RelayDial {
                at,
                registration: notary_relay_registration.expect("required by clap"),
                pairing: notary_relay_pairing,
                fragment_out,
                wait: Duration::from_secs(notary_direct_wait),
            });
            let data = match data.as_deref().map(std::fs::read).transpose() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error: --data: {e}");
                    std::process::exit(1);
                }
            };
            let notary_pin = match notary_pin.as_deref().map(|h| hex::decode(h).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()).ok_or(())).transpose()
            {
                Ok(p) => p,
                Err(()) => {
                    eprintln!("error: --notary-pin: the SHA3-256 of the notary's ML-DSA-87 key, 32 bytes of hex");
                    std::process::exit(1);
                }
            };
            let prover_seed = match prover_key.as_deref().map(read_seed).transpose() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: --prover-key: {e}");
                    std::process::exit(1);
                }
            };
            notarize(
                &url,
                1,
                1,
                &redact_header,
                &headers,
                group,
                suite,
                disclose_response,
                engine.engine(),
                match (&notary, &direct, &relay) {
                    (Some(addr), _, _) => Remote::Pair(addr),
                    (None, Some(d), _) => Remote::Direct(d),
                    (None, None, Some(r)) => Remote::Relay(r),
                    (None, None, None) => Remote::InProcess,
                },
                &RequestOptions {
                    data,
                    notary_holds_connection,
                    redact_body,
                    prover_tail,
                    roots: Vec::new(),
                    server_addrs: Vec::new(),
                    prover_seed,
                    notary_pin,
                },
                &out,
                sol.as_ref(),
            )
            .and_then(print_json)
        }
        Commands::NotarizeQuorum { t, n, url, redact_header, headers, group, suite, disclose_response, out, roster } => {
            match roster.as_deref().map(read_roster).transpose() {
                Err(e) => Err(e),
                Ok(Some(r)) if r.seats.len() != usize::from(n) || r.threshold != usize::from(t) => Err("-n and -t must match the roster".into()),
                Ok(r) => notarize(
                    &url,
                    usize::from(n),
                    usize::from(t),
                    &redact_header,
                    &headers,
                    group,
                    suite,
                    disclose_response,
                    Engine::Authenticated,
                    r.as_ref().map_or(Remote::InProcess, Remote::Quorum),
                    &RequestOptions::default(),
                    &out,
                    None,
                )
                .and_then(print_json),
            }
        }
        Commands::JortsRotate { seed_file, new_seed_file, program, seat, epoch, expiry } => (|| {
            let cur = pqtlsn_sol_seat::release_key::JortsSeat::beside(&read_seed(&seed_file)?, std::path::Path::new(&seed_file))
                .map_err(|e| format!("{seed_file}: {e}"))?;
            let new_pk = pqtlsn_sol_seat::release_key::jorts_key_from_seed(&read_seed(&new_seed_file)?).public_key();
            let rotation = pqtlsn_sol_wire::ix::Rotation {
                program_id: b58_32("--program", &program)?,
                seat: b58_32("--seat", &seat)?,
                epoch,
                new_pk_seed: new_pk[..20].try_into().expect("20 bytes"),
                new_pk_root: new_pk[20..].try_into().expect("20 bytes"),
                new_expiry: expiry,
            };
            let sig = cur.rotate(&rotation).map_err(|e| e.to_string())?;
            println!("{}", serde_json::json!({ "new_pk": hex::encode(new_pk), "expiry": expiry, "sig": hex::encode(sig) }));
            Ok(())
        })(),
        Commands::NotaryKey { seed_file, jorts: true } => {
            read_seed(&seed_file).map(|seed| println!("{}", hex::encode(pqtlsn_sol_seat::release_key::jorts_key_from_seed(&seed).public_key())))
        }
        Commands::NotaryKey { seed_file, jorts: false } => read_seed(&seed_file).map(|seed| {
            let pk = pqtlsn_crypto::mldsa::SigningKey::from_seed(&seed).public_key();
            println!("{}", hex::encode(&pk));
            eprintln!("sha3-256: {}", hex::encode(pqtlsn_crypto::keccak::sha3_256(&pk)));
            eprintln!(
                "link key: {} (keccak-256, what a seat account names: pqtlsn-sol create-seat --link-key)",
                hex::encode(pqtlsn_sol_seat::chain::link_key_hash(&pk))
            );
        }),
        Commands::Verify { receipt, pins, rpc, program, request } => verify(&receipt, &pins, rpc.as_deref(), program.as_deref(), request.as_deref()),
        Commands::SolSession { receipt, out } => sol_session(&receipt, &out),
        Commands::Prove(a) => prove::prove(&a),
        Commands::Bridge(a) => bridge::bridge(&a),
        Commands::ProverDaemon { config } => prover_daemon::prover_daemon(&config),
        Commands::Relay(a) => relay_cmd::relay(&a),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// The end-to-end tests' TLS server, for the probe test below.
#[cfg(test)]
use pqtlsn_test_support as test_common;

#[cfg(test)]
mod tests {
    use super::test_common as common;

    /// A URL's port reaches the request (Host `name:port`, RFC 9110 7.2) and so its template; the
    /// default one does not. The seat's grammar accepts both under the bare name. The same bytes as
    /// the escrow page's getTemplate (sol/apps/test/encode.test.mjs).
    #[test]
    fn a_non_default_port_is_in_the_host_header_and_the_seat_accepts_it() {
        for (url, host) in [
            ("https://api.example:8443/v1/x", "api.example:8443"),
            ("https://api.example/v1/x", "api.example"),
            ("https://api.example:443/v1/x", "api.example"),
        ] {
            let (req, private) = super::request_of(&super::parse_https_url(url).unwrap(), &[], &[], None, false).unwrap();
            assert_eq!(
                String::from_utf8(req.clone()).unwrap(),
                format!("GET /v1/x HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
                "{url}"
            );
            assert!(pqtlsn_tls::request::check_request(&req, &private, "api.example").is_ok(), "{url}");
        }
    }

    /// The group probe and the SPKI probe check the server's chain under the session's `--roots`:
    /// a server under a private root passes with that root and is refused under the Mozilla roots
    /// (the feeds keeper's run against a local key source failed at the probe before this).
    #[test]
    fn the_probe_handshake_verifies_under_the_session_roots() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        let (pki, _) = common::server::pki_named("localhost");
        let root = pki.root_der.clone();
        let port = common::server::serve_forever(pki, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
        let url =
            super::HttpsUrl { pin: vec![([127, 0, 0, 1], port).into()], ..super::parse_https_url(&format!("https://localhost:{port}/")).unwrap() };
        let (g, s) = (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
        assert!(super::clear_get(&url, g, s, &[]).is_err(), "a private root is not a Mozilla root");
        assert!(super::clear_get(&url, g, s, std::slice::from_ref(&root)).is_ok());
        assert_eq!(super::choose_group(&url, super::GroupChoice::Auto, super::SuiteChoice::Auto, &[root]).unwrap(), (g, s));
    }

    /// Review K2 (Kimi, product path): a URL with checked addresses is dialled at them, never by
    /// its name, so a name whose answers change after the check cannot redirect the connection.
    #[test]
    fn a_pinned_url_is_dialled_at_its_pin_and_never_resolved() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let named = super::parse_https_url(&format!("https://unresolvable.invalid:{}/", at.port())).unwrap();
        assert!(super::connect(&named).is_err(), "the name resolves nowhere");
        let pinned = super::HttpsUrl { pin: vec![at], ..named };
        let s = super::connect(&pinned).unwrap();
        assert_eq!(s.peer_addr().unwrap(), at);
        l.accept().unwrap();
    }

    /// `template --out` writes the encoded template whose digest it prints: the bytes a pool
    /// request carries and the program hashes (`pqtlsn-sol create-request --template-file`).
    #[test]
    fn template_out_writes_the_bytes_whose_digest_it_prints() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-template-out-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.bin");
        let (url, headers, redact) =
            ("https://api.example.com/v1/price?symbol=DREGG", ["Authorization: Bearer x".to_string()], ["Authorization".to_string()]);
        super::template(url, &headers, &redact, None, false, Some(&path)).unwrap();
        let written = std::fs::read(&path).unwrap();
        let (encoded, _) = super::template_encoded(&super::parse_https_url(url).unwrap(), &headers, &redact, None, false).unwrap();
        assert_eq!(written, encoded);
        let (_, digest) = pqtlsn_tls::request::check_template(&written, "api.example.com").unwrap();
        assert_eq!(digest, pqtlsn_tls::request::template_digest(&encoded));
        let (text, private) = pqtlsn_tls::request::decode_template(&written).unwrap();
        assert_eq!(private.len(), 1);
        assert!(text[private[0].clone()].iter().all(|&b| b == 0), "the redacted value is not in the file");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
