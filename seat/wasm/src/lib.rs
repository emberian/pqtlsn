//! A pqtlsn notary seat in a browser tab: the two-party notary of `pqtlsn-mpc`
//! ([`pqtlsn_mpc::remote::serve_notary_link_under`]) compiled to `wasm32-unknown-unknown`, driven by a
//! Web Worker (`seat/web/worker.js`) that supplies the imports of `pqtlsn-host`: the clocks,
//! randomness, and one link to the prover carried by whatever transport the page has.
//!
//! The seat holds keys nobody else ever sees: a fresh ML-DSA-87 identity and a fresh Jorts
//! Everyday80 key, generated here from the host's `crypto.getRandomValues`, used for one session,
//! and dropped with the instance; nothing is written to storage (the Jorts leaf state is in memory:
//! the key dies with the tab, so no leaf can sign twice). The ML-DSA-87 key seals the link and
//! signs the statement; the Jorts key signs this seat's chain-ordered release
//! (`Identity::release_jorts`), which only a chain-ordered session makes.
//!
//! **Chain-ordered** (the arguments name RPC endpoints): the page first creates this seat's
//! account on-chain from the Jorts key [`seat_keygen`] reports, owned by the page's Solana key
//! (`owner=`). The seat then serves only a session whose request account (in the prover's hello)
//! is claimed, open, of the watched program, pays at least `min_seat_fee=`, and names a seat that
//! holds this seat's Jorts key and owner (`pqtlsn_mpc::chain::admit`): a request that does not
//! name this tab's seat is refused before any work. It reads the chain itself from the endpoints
//! the user chose (never from the prover), waits for the submitter's commitment, and hands the
//! signed `Release` instruction to the page ([`HostReleaser`]), which signs the transaction with
//! the user's wallet and sends it; the seat watches the account until the release shows.
//!
//! Exports (C ABI; the worker calls them):
//!
//! * `seat_alloc(len) -> ptr`, `seat_free(ptr, len)`: buffers the worker writes arguments into.
//! * `seat_keygen() -> len`: generate this instance's keys (once) and leave a JSON report of their
//!   public halves at `seat_report()`.
//! * `seat_serve(link, args_ptr, args_len) -> len`: serve one session on link `link` with the keys
//!   (made now if `seat_keygen` was not called), and leave a JSON report of `len` bytes at
//!   `seat_report()`. `args` is UTF-8 lines `key=value`: `server=<name>` (repeatable; the server
//!   names this seat attests; none: any name that passes WebPKI), `engine=asymmetric|authenticated`
//!   (repeatable; default both); chain-ordered: `rpc=<https://...|loopback host:port>`
//!   (repeatable, distinct hosts), `program=<base58>`, `owner=<base58>`, optional
//!   `genesis=<base58>` (default: what the endpoints agree on), `commitment=confirmed|finalized`
//!   (default confirmed), `min_seat_fee=<DREGG base units>` (default 0), `timeout_s=<n>` (how long
//!   to wait for the commitment and the release; default 300), `poll_ms=<n>` (default 500).
//! * `seat_create_seat(owner_ptr, genesis_ptr, expiry_slot) -> len`: the data of the program's
//!   `CreateSeat` for this instance's Jorts key (owner and genesis: 32 bytes each at the pointers;
//!   `pqtlsn_sol_wire::ix::CREATE_SEAT`) and the digest that seeds the seat's address
//!   (`pqtlsn_sol_wire::account::seat::digest`), as JSON `{"data":hex,"digest":hex}` at
//!   `seat_report()`. The page derives the address (`["seat", digest]`) and sends the transaction.
//! * `seat_report() -> ptr`.
//!
//! While it runs, the seat logs one JSON line per event through the host's `log`: `keys` (the key
//! digests and key-generation times), then `phase` for each phase as it completes, then the report.

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::platform::{Duration, Instant};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_mpc::chain::{base58, base58_decode, ChainSeat, Cluster, Commitment, Releaser, RpcChain};
use pqtlsn_mpc::daemon::Deadlines;
use pqtlsn_mpc::error::{MpcError, Result as MpcResult};
use pqtlsn_mpc::identity::{jorts_key_from_seed, Identity, JortsSeat, SeatIdentity};
use pqtlsn_mpc::net::Link;
use pqtlsn_mpc::remote::{serve_notary_link_under, NotaryConfig, NotaryLimits};
use pqtlsn_mpc::session::Engine;
use pqtlsn_tls::flight::FlightPolicy;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

/// A link the host carries: bytes in and out through the `pqtlsn_host` imports.
struct HostLink(u32);

impl Link for HostLink {
    fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if pqtlsn_host::send(self.0, bytes) {
            Ok(())
        } else {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize> {
        match pqtlsn_host::recv(self.0, buf, timeout.as_secs_f64() * 1000.0) {
            pqtlsn_host::Recv::Bytes(n) => Ok(n),
            pqtlsn_host::Recv::Closed => Ok(0),
            pqtlsn_host::Recv::TimedOut => Err(std::io::ErrorKind::TimedOut.into()),
        }
    }

    fn close(&mut self) {
        pqtlsn_host::close(self.0);
    }
}

fn hex(b: &[u8]) -> String {
    pqtlsn_crypto::hex(b)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// A JSON string literal of `s`.
fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Where a chain-ordered seat reads the chain, and as whom it is paid.
struct ChainArgs {
    rpc: Vec<String>,
    program: [u8; 32],
    genesis: Option<[u8; 32]>,
    owner: [u8; 32],
    commitment: Commitment,
    min_seat_fee: u64,
    timeout: Duration,
    poll: Duration,
}

struct Args {
    servers: Vec<String>,
    engines: Vec<Engine>,
    chain: Option<ChainArgs>,
}

fn b58_32(what: &str, v: &str) -> Result<[u8; 32], String> {
    base58_decode(v).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{what}= is not a base58 32-byte key"))
}

fn parse_args(text: &str) -> Result<Args, String> {
    let mut a = Args { servers: Vec::new(), engines: Vec::new(), chain: None };
    let (mut rpc, mut program, mut genesis, mut owner) = (Vec::new(), None, None, None);
    let (mut commitment, mut min_seat_fee, mut timeout_s, mut poll_ms) = (Commitment::Confirmed, 0, 300, 500);
    let num = |k: &str, v: &str| v.parse::<u64>().map_err(|_| format!("{k}= is not a number"));
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.split_once('=') {
            Some(("server", v)) => a.servers.push(v.to_string()),
            Some(("engine", "asymmetric")) => a.engines.push(Engine::Asymmetric),
            Some(("engine", "authenticated")) => a.engines.push(Engine::Authenticated),
            Some(("rpc", v)) => rpc.push(v.to_string()),
            Some(("program", v)) => program = Some(b58_32("program", v)?),
            Some(("genesis", v)) => genesis = Some(b58_32("genesis", v)?),
            Some(("owner", v)) => owner = Some(b58_32("owner", v)?),
            Some(("commitment", "confirmed")) => commitment = Commitment::Confirmed,
            Some(("commitment", "finalized")) => commitment = Commitment::Finalized,
            Some(("min_seat_fee", v)) => min_seat_fee = num("min_seat_fee", v)?,
            Some(("timeout_s", v)) => timeout_s = num("timeout_s", v)?,
            Some(("poll_ms", v)) => poll_ms = num("poll_ms", v)?,
            _ => return Err(format!("unknown argument {line:?}")),
        }
    }
    if a.engines.is_empty() {
        a.engines = vec![Engine::Asymmetric, Engine::Authenticated];
    }
    if !rpc.is_empty() {
        a.chain = Some(ChainArgs {
            rpc,
            program: program.ok_or("a chain-ordered seat needs program=")?,
            genesis,
            owner: owner.ok_or("a chain-ordered seat needs owner= (the Solana key that owns its seat account)")?,
            commitment,
            min_seat_fee,
            timeout: Duration::from_secs(timeout_s),
            poll: Duration::from_millis(poll_ms),
        });
    } else if program.is_some() || owner.is_some() || genesis.is_some() {
        return Err("program=, owner= and genesis= are for a chain-ordered seat: name its rpc= endpoints".into());
    }
    Ok(a)
}

/// Posts the seat's release through the page: the `Release` instruction's data
/// (`pqtlsn_sol_wire::ix::release`) for the request account, which the page puts in a transaction
/// (`[payer s w, request w, seat w]`, the seat being the account the page created), signs with
/// the user's wallet and sends. It returns once the page has it; what decides whether the release
/// landed is the request account, which `pqtlsn_mpc::chain::post_until_seen` reads from the
/// user's endpoints, handing the page the same signed release again until it shows (the page
/// sends a repeat only once the earlier transaction has failed or expired).
struct HostReleaser;

impl Releaser for HostReleaser {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> MpcResult<()> {
        let sig: &[u8; pqtlsn_sol_wire::jorts::SIG_LEN] = sig.try_into().map_err(|_| MpcError::Malformed("Jorts release signature"))?;
        let mut data = [0u8; pqtlsn_sol_wire::ix::RELEASE_LEN];
        let n = pqtlsn_sol_wire::ix::release(&mut data, masked, sig).ok_or(MpcError::Malformed("release instruction"))?;
        pqtlsn_host::release(request, &data[..n]);
        Ok(())
    }

    /// A fact's `FactRelease` (the tag, then the signature), through the same page path: its
    /// accounts are the `Release` accounts.
    fn fact_release(&self, request: &[u8; 32], sig: &[u8]) -> MpcResult<()> {
        if sig.len() != pqtlsn_sol_wire::jorts::SIG_LEN {
            return Err(MpcError::Malformed("Jorts release signature"));
        }
        pqtlsn_host::release(request, &[&[pqtlsn_sol_wire::fact::FACT_RELEASE][..], sig].concat());
        Ok(())
    }
}

/// This instance's keys, made once.
struct Keys {
    identity: Arc<SeatIdentity>,
    report: String,
}

static KEYS: Mutex<Option<Arc<Keys>>> = Mutex::new(None);

fn keys() -> Arc<Keys> {
    let mut held = KEYS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(k) = held.as_ref() {
        return k.clone();
    }
    let t = Instant::now();
    let mldsa_key = mldsa::SigningKey::generate(&mut Prg::from_os());
    let mldsa_ms = ms(t.elapsed());
    let t = Instant::now();
    let mut seed = pqtlsn_crypto::rng::os_seed();
    let jorts_key = jorts_key_from_seed(&seed);
    seed.zeroize();
    let jorts_ms = ms(t.elapsed());
    let jorts = JortsSeat::new(jorts_key, None).expect("no journal: nothing to open");
    let identity = Arc::new(SeatIdentity { mldsa: mldsa_key, jorts: Some(jorts) });
    let key_sha3 = hex(&sha3_256(&identity.public_key()));
    let jorts_pk = hex(&identity.jorts_public_key().expect("held"));
    let report = format!(
        "{{\"event\":\"keys\",\"mldsa87_sha3\":\"{key_sha3}\",\"mldsa87_keygen_ms\":{mldsa_ms:.1},\"jorts_pk\":\"{jorts_pk}\",\"jorts_keygen_ms\":{jorts_ms:.1}}}"
    );
    pqtlsn_host::log_line(&report);
    let k = Arc::new(Keys { identity, report });
    *held = Some(k.clone());
    k
}

/// The chain this seat reads, from the user's endpoints.
fn chain_seat(c: &ChainArgs) -> MpcResult<ChainSeat> {
    let endpoints: Vec<&str> = c.rpc.iter().map(String::as_str).collect();
    let genesis = match c.genesis {
        Some(g) => g,
        None => RpcChain::genesis_hash(&endpoints)?,
    };
    let view = RpcChain::new(Cluster { program_id: c.program, genesis }, &endpoints, c.commitment)?;
    pqtlsn_host::log_line(&format!(
        "{{\"event\":\"chain\",\"program\":\"{}\",\"genesis\":\"{}\",\"owner\":\"{}\",\"endpoints\":{}}}",
        base58(&c.program),
        base58(&genesis),
        base58(&c.owner),
        endpoints.len()
    ));
    Ok(ChainSeat {
        view: Arc::new(view),
        poll: c.poll,
        timeout: c.timeout,
        releaser: Some(Arc::new(HostReleaser)),
        owner: c.owner,
        min_seat_fee: c.min_seat_fee,
    })
}

/// Serve one session on `link` with this instance's keys, and return the report (JSON).
fn serve(link: u32, args: &str) -> String {
    let args = match parse_args(args) {
        Ok(a) => a,
        Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json_str(&e)),
    };
    let k = keys();
    let identity = k.identity.clone();
    let key_sha3 = hex(&sha3_256(&identity.public_key()));
    let jorts_pk = hex(&identity.jorts_public_key().expect("held"));
    let chain = match args.chain.as_ref().map(chain_seat).transpose() {
        Ok(c) => c,
        Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json_str(&format!("chain: {e}"))),
    };
    let servers = args.servers.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| {
            if !servers.is_empty() && !servers.iter().any(|s| s == name) {
                return None;
            }
            Some(FlightPolicy::web(name.to_string(), pqtlsn_crypto::platform::unix_time().as_secs()))
        }),
        engines: args.engines.clone(),
        identity: identity.clone(),
        // A tab: what the table says no browser seat serves is refused by the table's rule
        // (`combos::seat_serves`); it has no switches of its own to turn on.
        limits: NotaryLimits { chain, kind: pqtlsn_sol_wire::combos::SeatKind::Browser, ..NotaryLimits::default() },
    };
    let started = Instant::now();
    // A prover that stops talking frees the tab at a deadline, as it frees a daemon's thread.
    let served = serve_notary_link_under(Box::new(HostLink(link)), &notary, Deadlines::default(), |p| {
        pqtlsn_host::log_line(&format!(
            "{{\"event\":\"phase\",\"name\":\"{}\",\"wall_ms\":{:.1},\"sent_bytes\":{},\"messages\":{},\"rounds\":{},\"wait_ms\":{:.1}}}",
            p.name,
            ms(p.wall),
            p.traffic.bytes,
            p.traffic.messages,
            p.traffic.rounds,
            p.traffic.wait_ns as f64 / 1e6,
        ));
    });
    let session_ms = ms(started.elapsed());
    let mut out = format!("{{\"mldsa87_sha3\":\"{key_sha3}\",\"jorts_pk\":\"{jorts_pk}\",\"session_ms\":{session_ms:.1}");
    match served {
        Err(e) => {
            let _ = write!(out, ",\"ok\":false,\"error\":{}}}", json_str(&e.to_string()));
        }
        Ok(report) => {
            let _ = write!(out, ",\"ok\":true,\"engine\":{}", json_str(&format!("{:?}", report.cfg.engine)));
            if report.cfg.release == pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered {
                let _ = write!(out, ",\"request\":\"{}\"", base58(&report.cfg.context));
            }
            match report.signed {
                None => out.push_str(",\"signed\":false}"),
                Some(m) => {
                    // The Jorts key signs only a chain-ordered release of this seat's share
                    // (`Identity::release_jorts`); a relayed session releases over the link.
                    let _ = write!(
                        out,
                        ",\"signed\":true,\"statement_digest\":\"{}\",\"jorts_used\":{}}}",
                        pqtlsn_mpc::quorum::statement_digest(&m).map(|d| hex(&d)).unwrap_or_default(),
                        report.cfg.release == pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered,
                    );
                }
            }
        }
    }
    out
}

static REPORT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn set_report(report: String) -> usize {
    let mut r = REPORT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *r = report.into_bytes();
    r.len()
}

/// Make this instance's keys (once) and report their public halves (JSON, at [`seat_report`]).
#[no_mangle]
pub extern "C" fn seat_keygen() -> usize {
    set_report(keys().report.clone())
}

/// A buffer of `len` bytes for the worker to write into; give it back with [`seat_free`].
#[no_mangle]
pub extern "C" fn seat_alloc(len: usize) -> *mut u8 {
    let mut v = std::mem::ManuallyDrop::new(vec![0u8; len]);
    v.as_mut_ptr()
}

/// The `CreateSeat` data and address digest for this instance's Jorts key and ML-DSA-87 link key
/// (see the crate docs).
///
/// # Safety
/// `owner` and `genesis` each point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn seat_create_seat(owner: *const u8, genesis: *const u8, expiry_slot: u64) -> usize {
    use pqtlsn_sol_wire::account::seat;
    let owner: [u8; 32] = std::slice::from_raw_parts(owner, 32).try_into().expect("32 bytes");
    let genesis = std::slice::from_raw_parts(genesis, 32);
    let genesis: [u8; 32] = genesis.try_into().expect("32 bytes");
    let pk = keys().identity.jorts_public_key().expect("held");
    // The seat account names this instance's link key, the key its hello presents: the prover
    // of a request naming the seat runs with no other.
    let link_key = seat::link_key_hash(&pqtlsn_crypto::keccak::Keccak256, &keys().identity.public_key());
    let mut data = Vec::with_capacity(1 + seat::CREATE_LEN);
    data.push(pqtlsn_sol_wire::ix::CREATE_SEAT);
    data.extend_from_slice(&seat::created(&genesis, &pk, expiry_slot, &link_key));
    let digest = seat::digest(&pqtlsn_crypto::keccak::Keccak256, &owner, &data[1..]).expect("CREATE_LEN bytes");
    set_report(format!("{{\"data\":\"{}\",\"digest\":\"{}\"}}", hex(&data), hex(&digest)))
}

/// Free a buffer from [`seat_alloc`].
///
/// # Safety
/// `ptr` and `len` are those of one earlier [`seat_alloc`], not freed before.
#[no_mangle]
pub unsafe extern "C" fn seat_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, len, len));
}

/// Serve one session on link `link` with the arguments at `args_ptr` (see the crate docs); the
/// length of the report at [`seat_report`].
///
/// # Safety
/// `args_ptr` and `args_len` are a live [`seat_alloc`] buffer (or `args_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn seat_serve(link: u32, args_ptr: *const u8, args_len: usize) -> usize {
    let args = if args_len == 0 { &[][..] } else { std::slice::from_raw_parts(args_ptr, args_len) };
    set_report(match std::str::from_utf8(args) {
        Ok(a) => serve(link, a),
        Err(_) => "{\"ok\":false,\"error\":\"arguments are not UTF-8\"}".to_string(),
    })
}

/// The report of the last [`seat_serve`].
#[no_mangle]
pub extern "C" fn seat_report() -> *const u8 {
    REPORT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ptr()
}
