//! `pqtlsn relay`: a relay for provers without a public address (`pqtlsn_transport::relay`), and
//! the prover's side of it (`pqtlsn notarize --notary-relay`).
//!
//! The relay (`pqtlsn_cli::relay_host`) binds the endpoint a browser tab seat dials (WebTransport,
//! and `wss://` beside it for a network that blocks UDP) and a TCP port its provers dial out to,
//! under its bounds (`pqtlsn_transport::relay::Limits`). This command serves the provers its
//! operator lists (the SHA3-256 of each one's ML-DSA-87 public key, as `pqtlsn notary key
//! --seed-file FILE` prints it as `pin`) and nobody else; it reads no chain. A listed prover proves its key
//! over the relay's challenge, then waits for the seat that holds its ticket; the relay splices the
//! two links and carries the session's sealed link unread. The prover pins the seat's link key
//! (`--pin`, or what its application knows the seat by), so the relay, which sees the ticket, cannot answer
//! in the seat's place.
//!
//! The prover's side (`pqtlsn_transport::relay::RelayLinks`) hands its seat one fragment for the
//! page, the relay's link then `relay=<session id><ticket>` (`direct=<the relay's
//! registration>[&wss=<its URL>]&relay=...`), the same way it would hand over its own link: a
//! secret for that seat, since its ticket is what pairs a browser with this prover.

use pqtlsn_cli::links::WssFlags;
use pqtlsn_cli::relay_host::{self, HostConfig, LimitArgs};
use pqtlsn_transport::relay::Listed;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// `pqtlsn relay`.
#[derive(clap::Args, Clone)]
pub(crate) struct RelayArgs {
    /// The WebTransport endpoint browser seats dial (UDP `ip:port`). Its certificate hashes go in
    /// the registration and turn every six days (`pqtlsn_transport::wt::EPOCH_SECS`): the relay
    /// rewrites `--registration-out` when they do.
    #[arg(long)]
    webtransport: SocketAddr,
    /// The address seats reach, if not the bound one (a forwarded or 1:1-NATed address).
    #[arg(long)]
    public: Option<SocketAddr>,
    /// The file that keeps the endpoint's secret (made on first use), so the registration's ticket
    /// stays the same across restarts and its certificate hashes turn on schedule.
    #[arg(long)]
    secret: PathBuf,
    /// Where to write the relay's link (one line), for its provers to pass on: its registration's
    /// hex, or with `--wss` the fragment parameters naming its wss URL too.
    #[arg(long)]
    registration_out: Option<PathBuf>,
    /// Beside `--webtransport`, a `wss://` listener on this TCP `ip:port` for a tab whose network
    /// blocks UDP; the relay's link names its URL. TLS ends at the listener (`--wss-cert`,
    /// `--wss-key`: a WebPKI certificate for the relay's IP address or `--wss-url`'s name, re-read
    /// when the files change) or at a proxy on this host (`--wss-behind-proxy`).
    #[arg(long, requires = "wss_tls")]
    wss: Option<SocketAddr>,
    #[command(flatten)]
    wss_flags: WssFlags,
    /// The TCP `ip:port` provers dial.
    #[arg(long)]
    provers_listen: SocketAddr,
    /// The provers served: one SHA3-256 (hex) of an ML-DSA-87 public key per line (`#` starts a
    /// comment). Read once at start.
    #[arg(long)]
    provers: PathBuf,
    #[command(flatten)]
    limits: LimitArgs,
    /// Exit after this many sessions have been spliced and ended.
    #[arg(long)]
    sessions: Option<u64>,
}

pub(crate) fn relay(a: &RelayArgs) -> Result<(), String> {
    let provers = relay_host::read_provers(&a.provers)?;
    let cfg = HostConfig {
        webtransport: a.webtransport,
        public: a.public,
        secret: a.secret.clone(),
        registration_out: a.registration_out.clone(),
        wss: a.wss_flags.args(a.wss, "--wss")?,
        provers_listen: a.provers_listen,
        limits: a.limits.limits(),
    };
    eprintln!("{}", serde_json::json!({ "event": "provers", "listed": provers.len() }));
    relay_host::start(cfg, Arc::new(Listed { provers }), relay_host::stderr_log())?.wait(a.sessions)
}
