//! A notary that can be left running: many sessions at once under a cap and a memory budget,
//! a deadline on every phase, a peer that proves its identity and pays before the notary
//! allocates, and one structured log line per event.
//!
//! Order of work on a connection ([`crate::remote::serve_notary_admitted`]):
//! 1. the hello is read under [`DaemonConfig::hello_deadline`]; the configuration is checked
//!    against [`crate::remote::NotaryLimits`] (engine, request length, sealed links);
//! 2. the prover signs the session id with the ML-DSA-87 key it presented and solves a puzzle
//!    bound to that session id ([`crate::remote::NotaryLimits::puzzle_bits`]);
//! 3. only then is the session admitted ([`Admission`]): its memory, estimated from its
//!    configuration ([`session_memory`]), must fit the budget left, and the number of sessions the
//!    cap;
//! 4. every phase, and the wait for the next phase, runs under a deadline
//!    ([`crate::net::Net::set_deadline`]); a stalled prover (or a prover waiting on a stalled
//!    server) ends the session, which frees its memory and its admission.
//!
//! **Why a puzzle, and not only an identity.** The identity check (a signature over the session id)
//! makes every session attributable to a key, and an allowlist of keys
//! ([`crate::remote::NotaryLimits::provers`]) restricts a private notary to its customers. An open
//! notary cannot restrict keys, and a key is free to make; there the expensive part for the notary
//! is what follows the hello: the base OTs (an ML-KEM-1024 exchange per base OT), Ferret's setup
//! and the preprocessing, 0.4 to 2.7 s of CPU and 0.45 to 0.8 GB per session as measured
//! (`PQTLSN_OPUS_ASYMMETRIC_ENGINE_FLOOR.md`). A hash puzzle with `b` bits costs the prover `2^b`
//! SHA3-256 evaluations on average and the notary one; it is stateless (the notary keeps nothing
//! between issuing and checking it beyond the open connection), cannot be precomputed (it is
//! bound to the notary's fresh nonce inside the session id) and cannot be reused (it is bound to
//! the session id, which names the prover's key). A ticket from a payment system would bind cost
//! to money instead of CPU; it needs that system, which this crate does not have.

use crate::session::{Config, Engine};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Peak memory a session is admitted for.
///
/// Calibrated on the measured peak RSS of one two-party session on Linux (x86-64, glibc, notary
/// on Hetzner fsn1, `GET /` requests): 442 MB asymmetric, 815 MB authenticated, for both
/// ML-KEM-1024 and X25519MLKEM768, with a 10% margin. The request stage's share grows with
/// `max_request_len`: about 310 AND gates per byte (42,113 for a 134-byte record), each needing
/// one authenticated bit (asymmetric, 33 bytes with both halves) or a triple and its bits
/// (authenticated, about 100 bytes), so 12 KiB and 32 KiB per byte bound it from above.
#[must_use]
pub fn session_memory(cfg: &Config) -> usize {
    const MB: usize = 1 << 20;
    let (base, per_byte) = match cfg.engine {
        Engine::Asymmetric => (490 * MB, 12 << 10),
        _ => (900 * MB, 32 << 10),
    };
    // A seat's state grows with the number of peers its authenticated bits are MAC'd to: the
    // other computing parties (a committee's, not the quorum's).
    let peers = cfg.computing() - 1;
    (base + per_byte * cfg.max_request_len) * peers.max(1)
}

/// The sessions running and the memory they are admitted for.
pub struct Admission {
    max_sessions: usize,
    budget: usize,
    used: Mutex<(usize, usize)>,
}

/// One admitted session; dropping it returns its share of the budget.
pub struct Admitted {
    admission: Arc<Admission>,
    bytes: usize,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        if let Ok(mut u) = self.admission.used.lock() {
            u.0 -= 1;
            u.1 -= self.bytes;
        }
    }
}

impl Admission {
    #[must_use]
    pub fn new(max_sessions: usize, budget: usize) -> Arc<Self> {
        Arc::new(Self { max_sessions, budget, used: Mutex::new((0, 0)) })
    }

    /// Admit a session needing `bytes`, or say why not.
    pub fn admit(self: &Arc<Self>, bytes: usize) -> Result<Admitted, &'static str> {
        let mut u = self.used.lock().map_err(|_| "admission state")?;
        if u.0 >= self.max_sessions {
            return Err("the notary is at its session cap");
        }
        if u.1 + bytes > self.budget {
            return Err("the notary's memory budget is spent");
        }
        u.0 += 1;
        u.1 += bytes;
        Ok(Admitted { admission: self.clone(), bytes })
    }

    /// `(sessions, bytes)` admitted now.
    #[must_use]
    pub fn in_use(&self) -> (usize, usize) {
        self.used.lock().map_or((0, 0), |u| *u)
    }
}

/// Deadlines a notary applies to a session.
#[derive(Clone, Copy, Debug)]
pub struct Deadlines {
    /// From the connection to an admitted session (hello, signature and puzzle).
    pub hello: Duration,
    /// Each phase, from its opcode to its end.
    pub phase: Duration,
    /// Between phases: the prover is talking to the server (connecting, waiting for the
    /// ServerHello or the response).
    pub idle: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self { hello: Duration::from_secs(20), phase: Duration::from_secs(60), idle: Duration::from_secs(60) }
    }
}

/// A notary daemon's settings beyond [`crate::remote::NotaryConfig`].
#[derive(Clone)]
pub struct DaemonConfig {
    pub admission: Arc<Admission>,
    pub deadlines: Deadlines,
    /// This notary's seat in a quorum ([`crate::mesh`]), if it serves one.
    pub quorum: Option<Arc<crate::mesh::QuorumSeat>>,
}

/// Serve notarization sessions on `listener` until it fails: one thread per connection, each
/// under [`crate::remote::serve_notary_admitted`] with `daemon`'s admission and deadlines. Every
/// event is one [`log_line`] passed to `log`: `accept`, `phase` (per phase: wall ms, bytes and
/// rounds this notary sent, admitted sessions and bytes), `end` (with `signed` or the error).
pub fn run(
    listener: std::net::TcpListener,
    notary: Arc<crate::remote::NotaryConfig>,
    daemon: DaemonConfig,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> std::io::Result<()> {
    for (conn, stream) in (1u64..).zip(listener.incoming()) {
        let Ok(stream) = stream else { continue };
        let peer = stream.peer_addr().map_or_else(|_| "?".to_string(), |a| a.to_string());
        log(&log_line("accept", &[("conn", conn.into()), ("peer", peer.clone().into())]));
        let (notary, daemon, log) = (notary.clone(), daemon.clone(), log.clone());
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let admission = daemon.admission.clone();
            let hook = |p: &crate::session::Phase| {
                let (sessions, bytes) = admission.in_use();
                log(&log_line(
                    "phase",
                    &[
                        ("conn", conn.into()),
                        ("phase", p.name.into()),
                        ("ms", (p.wall.as_millis() as u64).into()),
                        ("sent", p.traffic.bytes.into()),
                        ("rounds", p.traffic.rounds.into()),
                        ("sessions", sessions.into()),
                        ("admitted_mb", (bytes >> 20).into()),
                    ],
                ));
            };
            let r = match crate::mesh::peek_hello(&stream) {
                Ok(crate::mesh::Hello::Join) => {
                    let r = daemon
                        .quorum
                        .as_ref()
                        .ok_or(crate::error::MpcError::Refused("not a quorum seat"))
                        .and_then(|q| crate::mesh::serve_join(stream, q));
                    if let Err(e) = r {
                        log(&log_line("join", &[("conn", conn.into()), ("error", format!("{e:?}").into())]));
                    }
                    return;
                }
                Ok(crate::mesh::Hello::Quorum) => crate::mesh::serve_seat(stream, &notary, &daemon, hook),
                Ok(crate::mesh::Hello::Pair) => crate::remote::serve_notary_admitted(stream, &notary, Some(&daemon), hook),
                Err(e) => Err(e),
            };
            let ms = (started.elapsed().as_millis() as u64).into();
            let line = match r {
                Ok(report) => log_line(
                    "end",
                    &[("conn", conn.into()), ("peer", peer.into()), ("ms", ms), ("signed", u64::from(report.signed.is_some()).into())],
                ),
                Err(e) => log_line("end", &[("conn", conn.into()), ("peer", peer.into()), ("ms", ms), ("error", format!("{e:?}").into())]),
            };
            log(&line);
        });
    }
    Ok(())
}

/// One structured log line: `{"t":<unix ms>,"ev":"<event>",<fields>}` with string or number
/// fields, JSON-escaped.
#[must_use]
pub fn log_line(event: &str, fields: &[(&str, LogValue)]) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let mut s = format!("{{\"t\":{t},\"ev\":{}", json_str(event));
    for (k, v) in fields {
        s.push(',');
        s.push_str(&json_str(k));
        s.push(':');
        match v {
            LogValue::Str(x) => s.push_str(&json_str(x)),
            LogValue::Num(x) => s.push_str(&x.to_string()),
        }
    }
    s.push('}');
    s
}

/// A log field's value.
pub enum LogValue {
    Str(String),
    Num(u64),
}

impl From<&str> for LogValue {
    fn from(s: &str) -> Self {
        Self::Str(s.to_string())
    }
}

impl From<String> for LogValue {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<u64> for LogValue {
    fn from(n: u64) -> Self {
        Self::Num(n)
    }
}

impl From<usize> for LogValue {
    fn from(n: usize) -> Self {
        Self::Num(n as u64)
    }
}

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Solve the hello puzzle: the least `x` such that `SHA3-256("pqtlsn/puzzle/v1" || sid || x)`
/// starts with `bits` zero bits.
#[must_use]
pub fn solve_puzzle(sid: &[u8; 32], bits: u8) -> u64 {
    (0u64..).find(|x| puzzle_ok(sid, bits, *x)).expect("a solution exists")
}

/// Whether `x` solves the hello puzzle for `sid` at `bits`.
#[must_use]
pub fn puzzle_ok(sid: &[u8; 32], bits: u8, x: u64) -> bool {
    let h = pqtlsn_crypto::keccak::sha3_256_parts(&[b"pqtlsn/puzzle/v1", sid, &x.to_le_bytes()]);
    let bits = usize::from(bits);
    let full = bits / 8;
    h[..full.min(32)].iter().all(|b| *b == 0) && (bits % 8 == 0 || full >= 32 || h[full] >> (8 - bits % 8) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Mode;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};

    #[test]
    fn admission_caps_sessions_and_memory_and_returns_both() {
        let a = Admission::new(2, 1000);
        let x = a.admit(600).unwrap();
        assert_eq!(a.admit(500).err(), Some("the notary's memory budget is spent"));
        let y = a.admit(400).unwrap();
        assert_eq!(a.admit(0).err(), Some("the notary is at its session cap"));
        assert_eq!(a.in_use(), (2, 1000));
        drop(x);
        assert_eq!(a.in_use(), (1, 400));
        drop(y);
        assert_eq!(a.in_use(), (0, 0));
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = Engine::Asymmetric;
        let asym = session_memory(&cfg);
        cfg.engine = Engine::Authenticated;
        assert!(session_memory(&cfg) > asym && asym > 442 << 20);
    }

    #[test]
    fn puzzles_are_bound_to_the_session_and_cost_what_they_say() {
        let sid = [7u8; 32];
        let x = solve_puzzle(&sid, 12);
        assert!(puzzle_ok(&sid, 12, x));
        assert!((0..x).all(|y| !puzzle_ok(&sid, 12, y)), "the least solution");
        // Bound to the session: another session id has another solution.
        assert_ne!(solve_puzzle(&[8u8; 32], 12), x);
        assert!(puzzle_ok(&sid, 0, 0));
        // About 2^12 tries on average: well under 2^16 for one sample.
        assert!(x < 1 << 16);
    }

    #[test]
    fn log_lines_are_json() {
        let l = log_line("refused", &[("peer", "1.2.3.4:5".into()), ("why", "a \"quoted\"\nline".into()), ("mb", 12u64.into())]);
        assert!(l.starts_with("{\"t\":") && l.ends_with("\"mb\":12}"));
        assert!(l.contains("\\\"quoted\\\"\\u000aline"));
    }
}
