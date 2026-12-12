//! The notary daemon: its configuration (TOML, every table refusing a key it does not know) and its
//! loop ([`run`]). `pqtlsn notary serve --config FILE` reads a [`Config`] ([`load`]); an
//! application reads the same type from its own configuration and plugs its rule in through
//! [`Hooks`] (its deferred release, an attested seat's key and clock).
//!
//! ```toml
//! listen = "0.0.0.0:47900"
//! engines = ["asymmetric", "authenticated", "resumption"]
//! servers = ["www.google.com"]          # absent: any name
//! roots = "mozilla"                     # or a list of DER certificate files
//! max_sessions = 8
//! memory_budget_mb = 6000
//! log = "-"                             # stderr, or a file
//! [identity]
//! seed_file = "/etc/pqtlsn/notary.seed" # or: signer_socket = "/run/pqtlsn/signer.sock", signer_uid = 1000
//! [deadlines_s]
//! hello = 20
//! [limits]
//! puzzle_bits = 18
//! [limits.per_prover]
//! sessions = 20
//! [limits.prepared]                     # hold sessions prepared before a request (listed provers)
//! max = 1                               # below max_sessions; each booked for its whole session
//! ```

use pqtlsn_mpc::daemon::{Admission, DaemonConfig};
use pqtlsn_mpc::identity::Identity as KeyHolder;
use pqtlsn_mpc::release::DeferredSeat;
use pqtlsn_mpc::remote::{NotaryConfig, NotaryLimits};
use pqtlsn_mpc::session::Engine;
use pqtlsn_tls::flight::FlightPolicy;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The memory budget of a daemon whose configuration names none (MiB): the stock seat's. A client
/// that does not know a seat's own budget sizes what it asks of it by this (a keeper's batch).
pub const DEFAULT_MEMORY_BUDGET_MB: u64 = 4096;

/// The daemon's configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `host:port` to listen on.
    pub listen: String,
    /// Where the notary's ML-DSA-87 key is. Required by `pqtlsn notary serve`; an application that
    /// keeps its keys itself (through [`Hooks`]) names a signer here only to use one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    /// Engines served (default: asymmetric and authenticated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engines: Option<Vec<EngineName>>,
    /// Server names served (absent: any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<Vec<String>>,
    /// Certificate anchors: `"mozilla"` (default) or DER files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roots: Option<RootsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u32>,
    /// The memory the daemon's sessions are admitted for, together (MiB; absent:
    /// [`DEFAULT_MEMORY_BUDGET_MB`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_budget_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadlines_s: Option<Deadlines>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    /// A quorum seat's roster (JSON, as `pqtlsn notarize --roster` reads it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster_file: Option<PathBuf>,
    /// `"-"` (stderr, default) or a file the JSON log lines are appended to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}

/// Where the notary's key is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// A seed file (64 hex digits, owner-only): the key in this process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_file: Option<PathBuf>,
    /// A signer's socket (`pqtlsn notary signer`): the key in another process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_socket: Option<PathBuf>,
    /// The signer's uid (default: this process's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_uid: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineName {
    Authenticated,
    Asymmetric,
    Resumption,
}

/// `"mozilla"` or a list of DER certificate files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RootsConfig {
    Named(RootsName),
    Files(Vec<PathBuf>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RootsName {
    Mozilla,
}

/// Seconds (and bytes a second) each stage may take.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deadlines {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_rate: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle: Option<u64>,
}

/// What the daemon serves, and to whom (`pqtlsn_mpc::remote::NotaryLimits`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_len: Option<usize>,
    /// Bytes of relayed response a session may carry (absent: 16 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_len: Option<usize>,
    /// Requests one session may send (absent: 32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u8>,
    /// The largest response limit in records a session may declare (absent: no bound).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_records: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub puzzle_bits: Option<u8>,
    /// Hex SHA3-256 digests of the prover ML-DSA-87 keys served (absent: any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prover_tail: bool,
    /// Hold the server connection to this port (absent: the prover holds it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_connection_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_prover: Option<PerProver>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared: Option<PreparedLimits>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerProver {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failures: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_s: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub puzzle_bits: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_key: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_s: Option<u64>,
}

/// Where the daemon's log lines go (one JSON object a line, `pqtlsn_mpc::daemon::log_line`).
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// What an application adds to the daemon. Every field is optional; `Hooks::default()` is the
/// plain notary.
#[derive(Default)]
pub struct Hooks {
    /// The notary's key, in place of `Config::identity` (an attested seat's key made at boot).
    pub identity: Option<Arc<dyn KeyHolder>>,
    /// The application's rule for deferred release; without it deferred sessions are refused.
    pub deferred: Option<Arc<dyn DeferredSeat>>,
    /// Asked before each session: while it answers `false` the daemon serves no server (every
    /// hello is refused `server not served`), as a seat whose clock its host sets must when that
    /// clock disagrees with an outside one.
    pub serving: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Told the daemon's admission once it exists (an attested seat ends with its key when the
    /// last session ends).
    pub on_admission: Option<Box<dyn FnOnce(&Arc<Admission>)>>,
    /// Work beside the daemon, each on its own thread, handed the log.
    pub background: Vec<(String, Box<dyn FnOnce(Log) + Send>)>,
    /// The log sink, in place of `Config::log`.
    pub log: Option<Log>,
}

/// Read a [`Config`] from a TOML file.
pub fn load(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The daemon `cfg` and `hooks` describe, with nothing started: every value read and checked,
/// the files named read under `files_root` if given (a staged image), the key not opened.
pub struct Built {
    pub listen: String,
    pub engines: Vec<Engine>,
    pub servers: Option<Vec<String>>,
    pub roots: pqtlsn_tls::webpki::Roots,
    pub limits: NotaryLimits,
    pub daemon: DaemonConfig,
}

fn bad(what: &str) -> String {
    format!("the daemon's configuration: {what}")
}

/// Read and check `cfg` as [`run`] would, starting nothing. An application that ships a
/// configuration runs this on it at build time.
pub fn check(cfg: &Config, hooks: &Hooks, files_root: Option<&Path>) -> Result<Built, String> {
    let at = |f: &Path| files_root.map_or_else(|| f.to_path_buf(), |r| r.join(f.strip_prefix("/").unwrap_or(f)));
    let engines = cfg.engines.as_deref().map_or_else(
        || vec![Engine::Asymmetric, Engine::Authenticated],
        |e| {
            e.iter()
                .map(|n| match n {
                    EngineName::Authenticated => Engine::Authenticated,
                    EngineName::Asymmetric => Engine::Asymmetric,
                    EngineName::Resumption => Engine::Resumption,
                })
                .collect()
        },
    );
    if engines.is_empty() {
        return Err(bad("engines: serve at least one"));
    }
    let roots = match &cfg.roots {
        None | Some(RootsConfig::Named(RootsName::Mozilla)) => pqtlsn_tls::webpki::Roots::Mozilla,
        Some(RootsConfig::Files(files)) => pqtlsn_tls::webpki::Roots::Custom(
            files.iter().map(|f| std::fs::read(at(f)).map_err(|e| format!("roots: {}: {e}", at(f).display()))).collect::<Result<_, _>>()?,
        ),
    };
    roots.check().map_err(|e| bad(&format!("roots: {e}")))?;
    let l = cfg.limits.clone().unwrap_or_default();
    let provers = l
        .provers
        .as_ref()
        .map(|v| {
            v.iter()
                .map(|h| {
                    hex::decode(h)
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        .ok_or_else(|| bad(&format!("limits.provers: {h} is not a hex SHA3-256 digest")))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let per_prover = l.per_prover.as_ref().map(|p| {
        let budget = pqtlsn_mpc::remote::ProverBudget {
            sessions: p.sessions.unwrap_or(u32::MAX),
            failures: p.failures.unwrap_or(u32::MAX),
            window: Duration::from_secs(p.window_s.unwrap_or(3600)),
        };
        (budget, Arc::new(pqtlsn_mpc::remote::ProverLedger::default()))
    });
    let prepared = match &l.prepared {
        None => None,
        Some(p) => {
            let puzzle_bits = p.puzzle_bits.unwrap_or(0);
            // Prepared sessions cost their whole preparation for no request: for listed prover
            // keys (the operator's or the application's), or strangers against a puzzle.
            if provers.is_none() && hooks.deferred.is_none() && puzzle_bits == 0 {
                return Err(bad("limits.prepared needs limits.provers, an application that lists provers, or its own puzzle_bits"));
            }
            Some(pqtlsn_mpc::remote::Prepared {
                puzzle_bits,
                ..pqtlsn_mpc::remote::Prepared::new(
                    p.per_key.unwrap_or(PREPARED_PER_KEY),
                    p.max.unwrap_or(PREPARED_MAX),
                    Duration::from_secs(p.ttl_s.unwrap_or(PREPARED_TTL_S)),
                )
            })
        }
    };
    let limits = NotaryLimits {
        max_request_len: l.max_request_len.unwrap_or(NotaryLimits::default().max_request_len),
        max_response_len: l.max_response_len.unwrap_or(NotaryLimits::default().max_response_len),
        max_requests: l.max_requests.unwrap_or(NotaryLimits::default().max_requests),
        max_response_records: l.max_response_records.unwrap_or(NotaryLimits::default().max_response_records),
        per_prover,
        puzzle_bits: l.puzzle_bits.unwrap_or(0),
        prover_tail: l.prover_tail,
        prepared,
        provers,
        hold_connection: l.hold_connection_port.map(pqtlsn_mpc::remote::Upstream::Port),
        deferred: hooks.deferred.clone(),
        ..NotaryLimits::default()
    };
    let d = cfg.deadlines_s.clone().unwrap_or_default();
    let deadlines = pqtlsn_mpc::daemon::Deadlines {
        hello: Duration::from_secs(d.hello.unwrap_or(20)),
        phase: Duration::from_secs(d.phase.unwrap_or(60)),
        phase_rate: d.phase_rate.unwrap_or(250_000),
        idle: Duration::from_secs(d.idle.unwrap_or(60)),
    };
    let budget = usize::try_from(cfg.memory_budget_mb.unwrap_or(DEFAULT_MEMORY_BUDGET_MB)).map_err(|_| bad("memory_budget_mb"))? << 20;
    let max_sessions = cfg.max_sessions.unwrap_or(4) as usize;
    if let Some(p) = &limits.prepared {
        // A prepared session is admitted only while a running one of its size still fits beside
        // it (`Admission::admit_prepared`): caps that could never allow that refuse here.
        if p.max >= max_sessions {
            return Err(bad(&format!(
                "limits.prepared.max {} must be below max_sessions {max_sessions}: prepared sessions never take every place",
                p.max
            )));
        }
        let least = least_prepared(&engines);
        if budget < 2 * least {
            return Err(bad(&format!(
                "limits.prepared: memory_budget_mb {} holds no prepared session beside a running one (the least is {} MiB, {} engine)",
                budget >> 20,
                least >> 20,
                if engines.contains(&Engine::Authenticated) { "authenticated" } else { "asymmetric" },
            )));
        }
    }
    let admission = Admission::new(max_sessions, budget);
    let quorum =
        cfg.roster_file.as_ref().map(|f| crate::links::read_roster(&at(f).to_string_lossy())).transpose()?.map(pqtlsn_mpc::mesh::QuorumSeat::new);
    if cfg.identity.is_none() && hooks.identity.is_none() {
        return Err(bad("identity: a seed_file or a signer_socket"));
    }
    if let Some(i) = &cfg.identity {
        if i.seed_file.is_some() == i.signer_socket.is_some() {
            return Err(bad("identity: exactly one of seed_file and signer_socket"));
        }
        if i.signer_uid.is_some() && i.signer_socket.is_none() {
            return Err(bad("identity: signer_uid is the signer socket's owner, given with signer_socket"));
        }
    }
    Ok(Built {
        listen: cfg.listen.clone(),
        engines,
        servers: cfg.servers.clone(),
        roots,
        limits,
        daemon: DaemonConfig { admission, deadlines, quorum },
    })
}

/// Unbound prepared sessions one prover key may hold by default (`limits.prepared.per_key`).
pub const PREPARED_PER_KEY: usize = 1;
/// Unbound prepared sessions a daemon holds in all by default (`limits.prepared.max`): one, which
/// the default 4 GiB budget holds beside a running session of its size for request records up to
/// about 4 KiB (`pqtlsn_mpc::daemon::prepared_memory`: an authenticated session prepared for 1 KiB
/// books 1,444 MiB).
pub const PREPARED_MAX: usize = 1;
/// How long a prepared session may stay unbound by default (`limits.prepared.ttl_s`), seconds.
pub const PREPARED_TTL_S: u64 = 600;

/// What the daemon books for the least prepared session a prover may hold until its bind: one
/// request of one byte under deferred release (its preprocessing includes the response check's
/// material, as every prepared session's does), on the costlier engine served. A budget below two
/// of these never admits one (`pqtlsn_mpc::daemon::Admission::admit_prepared`).
fn least_prepared(engines: &[Engine]) -> usize {
    let mut cfg = pqtlsn_mpc::session::Config::new(
        pqtlsn_crypto::tls13::NamedGroup::MlKem1024,
        pqtlsn_crypto::tls13::CipherSuite::ChaCha20Poly1305Sha256,
        pqtlsn_mpc::session::Mode::TwoParty,
    );
    cfg.engine = if engines.contains(&Engine::Authenticated) { Engine::Authenticated } else { Engine::Asymmetric };
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.bind = pqtlsn_mpc::session::BindAt::Message;
    cfg.max_request_len = 1;
    pqtlsn_mpc::daemon::prepared_memory(&cfg)
}

/// The notary's key as `identity` names it.
fn open_identity(i: &Identity) -> Result<Arc<dyn KeyHolder>, String> {
    if let Some(seed) = &i.seed_file {
        return Ok(Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&crate::keys::read_seed(seed)?)));
    }
    let sock = i.signer_socket.as_ref().ok_or_else(|| bad("identity: a seed_file or a signer_socket"))?;
    #[cfg(unix)]
    {
        let uid = i.signer_uid.unwrap_or_else(pqtlsn_mpc::signer::my_uid);
        Ok(Arc::new(pqtlsn_mpc::signer::RemoteSigner::connect(sock, uid).map_err(|e| format!("the signer at {}: {e:?}", sock.display()))?))
    }
    #[cfg(not(unix))]
    Err(format!("identity.signer_socket {}: a signer needs a Unix system; use identity.seed_file", sock.display()))
}

/// Run the daemon `cfg` describes, with `hooks`, until its listener fails.
pub fn run(cfg: &Config, hooks: Hooks) -> Result<(), String> {
    let built = check(cfg, &hooks, None)?;
    let Hooks { identity, serving, on_admission, background, log, .. } = hooks;
    let identity = match identity {
        Some(i) => i,
        None => open_identity(cfg.identity.as_ref().expect("checked"))?,
    };
    let log: Log = match log {
        Some(l) => l,
        None => match cfg.log.as_deref() {
            None | Some("-") => Arc::new(|l: &str| eprintln!("{l}")),
            Some(f) => {
                let file =
                    std::sync::Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(f).map_err(|e| bad(&format!("log {f}: {e}")))?);
                let path = f.to_string();
                Arc::new(move |l: &str| {
                    use std::io::Write;
                    // A line the log file did not take goes to standard error, with why.
                    let written = file.lock().map_err(|_| std::io::Error::other("the log's lock is poisoned")).and_then(|mut w| writeln!(w, "{l}"));
                    if let Err(e) = written {
                        eprintln!("log {path}: {e}: {l}");
                    }
                })
            }
        },
    };
    if let Some(f) = on_admission {
        f(&built.daemon.admission);
    }
    let (servers, roots) = (built.servers, built.roots);
    let notary = Arc::new(NotaryConfig {
        policy: Box::new(move |name| {
            if serving.as_ref().is_some_and(|ok| !ok()) || servers.as_ref().is_some_and(|s| !s.iter().any(|x| x == name)) {
                return None;
            }
            let mut p = FlightPolicy::web(name.to_string(), crate::notarize::now_unix());
            p.roots = roots.clone();
            Some(p)
        }),
        engines: built.engines,
        identity,
        limits: built.limits,
    });
    let listener = std::net::TcpListener::bind(&built.listen).map_err(|e| format!("{}: {e}", built.listen))?;
    log(&pqtlsn_mpc::daemon::log_line(
        "start",
        &[
            ("listen", listener.local_addr().map_err(|e| e.to_string())?.to_string().into()),
            ("key_sha3", hex::encode(pqtlsn_crypto::keccak::sha3_256(&notary.public_key())).into()),
        ],
    ));
    for (name, work) in background {
        let log = log.clone();
        std::thread::Builder::new().name(name.clone()).spawn(move || work(log)).map_err(|e| format!("the {name} thread: {e}"))?;
    }
    pqtlsn_mpc::daemon::run(listener, notary, built.daemon, log).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Item 1 (warm pool): a daemon that holds prepared sessions must be able to admit one beside a
    /// running session, in places and in memory; caps that never could are refused when read, and
    /// the stock caps (one prepared session in a 4 GiB budget of four places) are accepted.
    #[test]
    fn prepared_caps_leave_a_place_for_a_running_session() {
        let cfg = |extra: &str| -> Config {
            toml::from_str(&format!(
                "listen = \"127.0.0.1:0\"\n{extra}\n[identity]\nseed_file = \"/n.seed\"\n[limits]\nprovers = [\"{}\"]\n[limits.prepared]\n",
                "00".repeat(32)
            ))
            .unwrap()
        };
        let checked = |c: Config| check(&c, &Hooks::default(), None).map(|b| b.limits.prepared.map(|p| (p.per_key, p.max)));
        assert_eq!(checked(cfg("")), Ok(Some((PREPARED_PER_KEY, PREPARED_MAX))));
        let mut c = cfg("max_sessions = 2");
        c.limits.as_mut().unwrap().prepared.as_mut().unwrap().max = Some(2);
        assert!(checked(c).unwrap_err().contains("must be below max_sessions"));
        let mut c = cfg("max_sessions = 3");
        c.limits.as_mut().unwrap().prepared.as_mut().unwrap().max = Some(2);
        assert_eq!(checked(c), Ok(Some((1, 2))), "the control: two prepared below three places");
        assert!(checked(cfg("memory_budget_mb = 2000")).unwrap_err().contains("holds no prepared session beside a running one"));
        assert!(checked(cfg("memory_budget_mb = 2000\nengines = [\"asymmetric\"]")).is_ok(), "two asymmetric sessions fit in 2000 MiB");
    }

    /// Audit N24: `signer_uid` names the owner of the signer's socket, so beside a `seed_file`
    /// (the key in this process) it is refused rather than ignored.
    #[test]
    fn a_signer_uid_without_a_signer_socket_is_refused() {
        let cfg = |identity: &str| -> Config { toml::from_str(&format!("listen = \"127.0.0.1:0\"\n[identity]\n{identity}\n")).unwrap() };
        let err = |c: &Config| check(c, &Hooks::default(), None).err().unwrap_or_default();
        assert!(err(&cfg("seed_file = \"/n.seed\"\nsigner_uid = 1000")).contains("signer_uid"));
        assert!(!err(&cfg("signer_socket = \"/s.sock\"\nsigner_uid = 1000")).contains("signer_uid"));
        assert!(!err(&cfg("seed_file = \"/n.seed\"")).contains("signer_uid"));
    }
}
