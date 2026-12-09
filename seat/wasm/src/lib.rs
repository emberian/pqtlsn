//! A pqtlsn notary seat in a browser tab: the two-party notary of `pqtlsn-mpc`
//! ([`pqtlsn_mpc::remote::serve_notary_link_under`]) compiled to `wasm32-unknown-unknown`, driven by a
//! Web Worker (`seat/web/worker.js`) that supplies the imports of `pqtlsn-host`: the clocks,
//! randomness, and one link to the prover carried by whatever transport the page has.
//!
//! The seat holds keys nobody else ever sees: a fresh ML-DSA-87 identity and a fresh Jorts
//! Everyday80 key, generated here from the host's `crypto.getRandomValues`, used for one session,
//! and dropped with the instance; nothing is written to storage. The ML-DSA-87 key seals the link
//! and signs the statement; the Jorts key would sign this seat's chain-ordered release
//! (`Identity::release_jorts`), which a relayed session does not make.
//!
//! Exports (C ABI; the worker calls them):
//!
//! * `seat_alloc(len) -> ptr`, `seat_free(ptr, len)`: buffers the worker writes arguments into.
//! * `seat_serve(link, args_ptr, args_len) -> len`: generate the keys, serve one session on link
//!   `link`, and leave a JSON report of `len` bytes at `seat_report()`. `args` is UTF-8 lines
//!   `key=value`: `server=<name>` (repeatable; the server names this seat attests; none: any name
//!   that passes WebPKI), `engine=asymmetric|authenticated` (repeatable; default both).
//! * `seat_report() -> ptr`.
//!
//! While it runs, the seat logs one JSON line per event through the host's `log`: `keys` (the key
//! digests and key-generation times), then `phase` for each phase as it completes, then the report.

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::platform::{Duration, Instant};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_mpc::daemon::Deadlines;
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

struct Args {
    servers: Vec<String>,
    engines: Vec<Engine>,
}

fn parse_args(text: &str) -> Result<Args, String> {
    let mut a = Args { servers: Vec::new(), engines: Vec::new() };
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.split_once('=') {
            Some(("server", v)) => a.servers.push(v.to_string()),
            Some(("engine", "asymmetric")) => a.engines.push(Engine::Asymmetric),
            Some(("engine", "authenticated")) => a.engines.push(Engine::Authenticated),
            _ => return Err(format!("unknown argument {line:?}")),
        }
    }
    if a.engines.is_empty() {
        a.engines = vec![Engine::Asymmetric, Engine::Authenticated];
    }
    Ok(a)
}

/// Generate the keys, serve one session on `link`, and return the report (JSON).
fn serve(link: u32, args: &str) -> String {
    let args = match parse_args(args) {
        Ok(a) => a,
        Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json_str(&e)),
    };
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
    pqtlsn_host::log_line(&format!(
        "{{\"event\":\"keys\",\"mldsa87_sha3\":\"{key_sha3}\",\"mldsa87_keygen_ms\":{mldsa_ms:.1},\"jorts_pk\":\"{jorts_pk}\",\"jorts_keygen_ms\":{jorts_ms:.1}}}"
    ));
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
        limits: NotaryLimits::default(),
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
    let mut out = format!(
        "{{\"mldsa87_sha3\":\"{key_sha3}\",\"jorts_pk\":\"{jorts_pk}\",\"mldsa87_keygen_ms\":{mldsa_ms:.1},\"jorts_keygen_ms\":{jorts_ms:.1},\"session_ms\":{session_ms:.1}"
    );
    match served {
        Err(e) => {
            let _ = write!(out, ",\"ok\":false,\"error\":{}}}", json_str(&e.to_string()));
        }
        Ok(report) => {
            let _ = write!(out, ",\"ok\":true,\"engine\":{}", json_str(&format!("{:?}", report.cfg.engine)));
            match report.signed {
                None => out.push_str(",\"signed\":false}"),
                Some(m) => {
                    // The Jorts key signs only a chain-ordered release of this seat's share
                    // (`Identity::release_jorts`); a relayed session releases over the link and
                    // leaves it unused.
                    let _ = write!(
                        out,
                        ",\"signed\":true,\"statement_digest\":\"{}\",\"jorts_used\":false}}",
                        pqtlsn_mpc::quorum::statement_digest(&m).map(|d| hex(&d)).unwrap_or_default(),
                    );
                }
            }
        }
    }
    out
}

static REPORT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// A buffer of `len` bytes for the worker to write into; give it back with [`seat_free`].
#[no_mangle]
pub extern "C" fn seat_alloc(len: usize) -> *mut u8 {
    let mut v = std::mem::ManuallyDrop::new(vec![0u8; len]);
    v.as_mut_ptr()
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
    let report = match std::str::from_utf8(args) {
        Ok(a) => serve(link, a),
        Err(_) => "{\"ok\":false,\"error\":\"arguments are not UTF-8\"}".to_string(),
    };
    let mut r = REPORT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *r = report.into_bytes();
    r.len()
}

/// The report of the last [`seat_serve`].
#[no_mangle]
pub extern "C" fn seat_report() -> *const u8 {
    REPORT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ptr()
}
