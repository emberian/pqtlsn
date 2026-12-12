//! The quorum over TCP: the prover and `N` notary seats, each seat in its own process on its own
//! host, every pair of parties joined by a sealed link.
//!
//! **Roster.** Every party holds the same [`Roster`] from its own configuration: for each seat, its
//! address and its ML-DSA-87 verification key, and the release threshold. Its digest
//! ([`Roster::digest`]) is in every hello, and a seat refuses a hello for another roster, or one
//! that names it at an index whose key is not its own.
//!
//! **Session id.** The prover sends each seat a hello (configuration, roster digest, the seat's
//! index, the prover's key and nonce, the server name); each seat answers with its own fresh
//! nonce. The session id hashes the configuration, the roster digest, the prover's key and nonce,
//! **every seat's nonce in seat order**, and the server name ([`quorum_sid`]): every party
//! contributes fresh randomness, so no party alone can choose it or make it repeat. The prover
//! sends every seat all the nonces, a signature on the session id with the key it presented, and a
//! puzzle solution for that seat (bound to the session id and the seat index); a seat checks that
//! its own nonce is at its index, recomputes the id, and admits the session only then.
//!
//! **Seat links.** Seat `j` dials every seat `k > j` at its roster address and names the session
//! id and its own index in a join frame; seat `k` hands the connection to its waiting session.
//! Nothing in the join is trusted: [`crate::net::Net::secure_links`] then authenticates every link
//! with the roster's keys and the session id, so a joiner that is not seat `j` of this session is
//! refused there.
//!
//! **What needs all `N` seats.** The authenticated-garbling computation runs among all `N + 1`
//! parties, so every seat in the roster must be reachable for the session to run; the threshold
//! applies to the release ([`crate::quorum`]): any `t` seats' receipts release the server traffic
//! secret. A seat that is down makes the session fail before the ClientHello.

use crate::daemon::{puzzle_ok, solve_puzzle, DaemonConfig};
use crate::error::{MpcError, Result};
use crate::net::tcp_net;
use crate::party::Party;
use crate::remote::{
    check_hello, decode_config, encode_config, open_relay, read_block, refusal_reason, refuse, relay_address, seat_loop, write_block, NotaryConfig,
    NotaryReport, HELLO_CONTEXT, MAX_PUZZLE_BITS,
};
use crate::session::{Config, Mode, Phase, Session, SessionParty};
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_tls::flight::FlightPolicy;
use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// First frame of a prover's hello to a quorum seat.
pub const MAGIC_QUORUM: &[u8; 16] = b"pqtlsn-quorum-v1";
/// First frame of a seat joining another seat's session.
pub const MAGIC_JOIN: &[u8; 16] = b"pqtlsn-qjoin--v1";

/// One seat of a [`Roster`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterSeat {
    /// `host:port` where the seat's daemon listens.
    pub address: String,
    /// Its ML-DSA-87 verification key.
    pub key: Vec<u8>,
}

/// The seats of a quorum and its release threshold, as every party configures it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub seats: Vec<RosterSeat>,
    pub threshold: usize,
}

impl Roster {
    /// SHA3-256 over the threshold and every seat's address and key, length-prefixed, in order.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut parts: Vec<Vec<u8>> = vec![b"pqtlsn/roster/v1".to_vec(), (self.threshold as u32).to_be_bytes().to_vec()];
        for s in &self.seats {
            parts.push((s.address.len() as u32).to_be_bytes().to_vec());
            parts.push(s.address.as_bytes().to_vec());
            parts.push((s.key.len() as u32).to_be_bytes().to_vec());
            parts.push(s.key.clone());
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        sha3_256_parts(&refs)
    }

    /// The session mode this roster runs.
    #[must_use]
    pub fn mode(&self) -> Mode {
        Mode::Quorum { seats: self.seats.len(), threshold: self.threshold }
    }
}

/// The session id of a quorum session (see the module documentation).
#[must_use]
pub fn quorum_sid(cfg: &[u8], roster: &[u8; 32], prover_key: &[u8], prover_nonce: &[u8], seat_nonces: &[u8], server_name: &str) -> [u8; 32] {
    sha3_256_parts(&[
        b"pqtlsn/quorum-sid/v1",
        &(cfg.len() as u32).to_be_bytes(),
        cfg,
        roster,
        &(prover_key.len() as u32).to_be_bytes(),
        prover_key,
        prover_nonce,
        &(seat_nonces.len() as u32).to_be_bytes(),
        seat_nonces,
        &(server_name.len() as u32).to_be_bytes(),
        server_name.as_bytes(),
    ])
}

/// The puzzle input for seat `j`: each seat gets its own.
fn seat_puzzle(sid: &[u8; 32], j: usize) -> [u8; 32] {
    sha3_256_parts(&[b"pqtlsn/quorum-puzzle/v1", sid, &(j as u32).to_be_bytes()])
}

/// The prover's side: hellos to every seat of `roster`, then a [`Session`] whose seats are the
/// remote processes. `cfg.mode` must be the roster's. The prover's identity is a fresh ML-DSA-87
/// key ([`connect_quorum_as`] takes a long-term one).
pub fn connect_quorum(cfg: Config, policy: FlightPolicy, roster: &Roster) -> Result<Session> {
    connect_quorum_as(cfg, policy, roster, mldsa::SigningKey::generate(&mut Prg::from_os()))
}

/// [`connect_quorum`] under the prover's long-term `identity`: for seats that serve listed
/// provers only ([`crate::remote::NotaryLimits::provers`]), and whose per-prover budget
/// ([`crate::remote::NotaryLimits::per_prover`]) follows one key across connections.
pub fn connect_quorum_as(cfg: Config, policy: FlightPolicy, roster: &Roster, identity: mldsa::SigningKey) -> Result<Session> {
    if cfg.mode != roster.mode() || roster.seats.is_empty() {
        return Err(MpcError::Protocol("the configuration's mode is not the roster's"));
    }
    cfg.check().map_err(MpcError::Protocol)?;
    let n = roster.seats.len();
    let server_name = policy.server_name.clone();
    let mut prg = Prg::from_os();
    let nonce = prg.seed();
    let cfg_bytes = encode_config(&cfg);
    let digest = roster.digest();
    let mut streams = Vec::with_capacity(n);
    let mut nonces = Vec::with_capacity(32 * n);
    let mut bits = Vec::with_capacity(n);
    for (j, seat) in roster.seats.iter().enumerate() {
        let mut s = TcpStream::connect(&seat.address).map_err(MpcError::io("connecting to a seat"))?;
        write_block(&mut s, MAGIC_QUORUM)?;
        write_block(&mut s, &cfg_bytes)?;
        write_block(&mut s, &digest)?;
        write_block(&mut s, &[(j + 1) as u8])?;
        write_block(&mut s, &identity.public_key())?;
        write_block(&mut s, &nonce)?;
        write_block(&mut s, server_name.as_bytes())?;
        let verdict = read_block(&mut s, 256)?;
        if verdict != b"ok" {
            return Err(MpcError::Refused(refusal_reason(&verdict)));
        }
        nonces.extend(read_block(&mut s, 32)?);
        let b = *read_block(&mut s, 1)?.first().ok_or(MpcError::Malformed("quorum hello"))?;
        if b > MAX_PUZZLE_BITS {
            return Err(MpcError::Refused("a seat asks for a puzzle beyond the prover's limit"));
        }
        bits.push(b);
        streams.push(s);
    }
    if nonces.len() != 32 * n {
        return Err(MpcError::Malformed("quorum hello"));
    }
    let sid = quorum_sid(&cfg_bytes, &digest, &identity.public_key(), &nonce, &nonces, &server_name);
    let sig = identity.sign(&sid, HELLO_CONTEXT, &mut prg);
    for (j, s) in streams.iter_mut().enumerate() {
        write_block(s, &nonces)?;
        write_block(s, &sig)?;
        write_block(s, &solve_puzzle(&seat_puzzle(&sid, j + 1), bits[j]).to_le_bytes())?;
    }
    for s in &mut streams {
        let verdict = read_block(s, 256)?;
        if verdict != b"go" {
            return Err(MpcError::Refused(refusal_reason(&verdict)));
        }
    }
    let wire_ip = match cfg.wire_seat {
        Some(k) => Some(streams[k - 1].peer_addr().map_err(|_| MpcError::PeerAborted)?.ip()),
        None => None,
    };
    let mut links: Vec<Option<TcpStream>> = vec![None];
    links.extend(streams.into_iter().map(Some));
    let (net, stats) = tcp_net(0, links).map_err(|_| MpcError::PeerAborted)?;
    let mut keys = vec![identity.public_key()];
    keys.extend(roster.seats.iter().map(|s| s.key.clone()));
    let mut session = Session::remote_prover(cfg, policy, Party::new(net, sid), stats, Arc::new(identity), keys);
    if let Some(ip) = wire_ip {
        session.relay = relay_address(&mut session, ip)?;
    }
    Ok(session)
}

/// A seat's quorum configuration in a daemon: its roster and the sessions waiting for joins.
pub struct QuorumSeat {
    pub roster: Roster,
    joins: Mutex<Joins>,
}

/// Sessions waiting for joins, and joins that arrived before their session was admitted here (a
/// lower seat may be admitted, and dial, before this seat has read the prover's second message).
#[derive(Default)]
struct Joins {
    waiting: HashMap<[u8; 32], Sender<(usize, TcpStream)>>,
    early: Vec<([u8; 32], usize, TcpStream, Instant)>,
}

/// Joins held for a session not yet admitted: at most this many, each for at most [`EARLY_JOIN`].
const MAX_EARLY_JOINS: usize = 64;
const EARLY_JOIN: Duration = Duration::from_secs(30);

impl QuorumSeat {
    #[must_use]
    pub fn new(roster: Roster) -> Arc<Self> {
        Arc::new(Self { roster, joins: Mutex::new(Joins::default()) })
    }

    /// Register a session for joins, and hand it those that came early.
    fn register(&self, sid: [u8; 32], tx: Sender<(usize, TcpStream)>) -> Result<()> {
        let mut j = self.joins.lock().map_err(|_| MpcError::Protocol("join registry"))?;
        let early = std::mem::take(&mut j.early);
        for (s, from, stream, at) in early {
            if s == sid {
                let _ = tx.send((from, stream));
            } else if at.elapsed() < EARLY_JOIN {
                j.early.push((s, from, stream, at));
            }
        }
        j.waiting.insert(sid, tx);
        Ok(())
    }

    fn unregister(&self, sid: &[u8; 32]) {
        if let Ok(mut j) = self.joins.lock() {
            j.waiting.remove(sid);
        }
    }
}

/// How long a connection may take to send its first 20 bytes.
pub const PEEK_DEADLINE: Duration = Duration::from_secs(10);

/// Which protocol a connection's first frame names (without consuming it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hello {
    Pair,
    Quorum,
    Join,
}

/// Peek at a connection's first frame, waiting at most [`PEEK_DEADLINE`] for it, silent or not.
pub fn peek_hello(s: &TcpStream) -> Result<Hello> {
    peek_hello_within(s, PEEK_DEADLINE)
}

/// [`peek_hello`] waiting at most `within` (and never more than [`PEEK_DEADLINE`]). The socket's
/// read timeout is left set; the hello that follows sets its own.
pub fn peek_hello_within(s: &TcpStream, within: Duration) -> Result<Hello> {
    let mut b = [0u8; 20];
    let deadline = Instant::now() + within.min(PEEK_DEADLINE);
    loop {
        let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(MpcError::Malformed("hello"))?;
        s.set_read_timeout(Some(left)).map_err(|_| MpcError::PeerAborted)?;
        let got = s.peek(&mut b).map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => MpcError::Malformed("hello"),
            _ => MpcError::PeerAborted,
        })?;
        if got == 0 {
            return Err(MpcError::PeerAborted);
        }
        if got == b.len() {
            break;
        }
        if Instant::now() > deadline {
            return Err(MpcError::Malformed("hello"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(match &b[4..] {
        m if m == MAGIC_QUORUM => Hello::Quorum,
        m if m == MAGIC_JOIN => Hello::Join,
        _ => Hello::Pair,
    })
}

/// A seat joining a session of this seat: hand the connection to it.
pub fn serve_join(stream: TcpStream, quorum: &QuorumSeat) -> Result<()> {
    let mut hello = crate::remote::Hello::new(stream, Some(Duration::from_secs(10)));
    if read_block(&mut hello, 64)? != MAGIC_JOIN {
        return Err(MpcError::Malformed("join"));
    }
    let sid: [u8; 32] = read_block(&mut hello, 32)?.try_into().map_err(|_| MpcError::Malformed("join"))?;
    let from = usize::from(*read_block(&mut hello, 1)?.first().ok_or(MpcError::Malformed("join"))?);
    let stream = hello.done().map_err(|_| MpcError::PeerAborted)?;
    let mut j = quorum.joins.lock().map_err(|_| MpcError::Protocol("join registry"))?;
    if let Some(tx) = j.waiting.get(&sid) {
        return tx.send((from, stream)).map_err(|_| MpcError::PeerAborted);
    }
    j.early.retain(|e| e.3.elapsed() < EARLY_JOIN);
    if j.early.len() >= MAX_EARLY_JOINS {
        return Err(MpcError::Refused("too many joins for sessions not admitted here"));
    }
    j.early.push((sid, from, stream, Instant::now()));
    Ok(())
}

/// Seat `j`'s side of a quorum session on `stream` (the prover's hello), under `daemon`.
pub fn serve_seat(stream: TcpStream, notary: &NotaryConfig, daemon: &DaemonConfig, mut hook: impl FnMut(&Phase)) -> Result<NotaryReport> {
    let quorum = daemon.quorum.clone().ok_or(MpcError::Refused("this notary is not a quorum seat"))?;
    let roster = &quorum.roster;
    // The prover's whole hello within the hello deadline, not each read within it.
    let mut stream = crate::remote::Hello::new(stream, Some(daemon.deadlines.hello));
    if read_block(&mut stream, 64).ok().as_deref() != Some(&MAGIC_QUORUM[..]) {
        refuse(&mut stream, b"unknown hello");
        return Err(MpcError::Refused(refusal_reason(b"unknown hello")));
    }
    let cfg_bytes = read_block(&mut stream, 128)?;
    let digest = read_block(&mut stream, 32)?;
    let j = usize::from(*read_block(&mut stream, 1)?.first().ok_or(MpcError::Malformed("quorum hello"))?);
    let prover_key = read_block(&mut stream, 4096)?;
    let prover_nonce = read_block(&mut stream, 32)?;
    let server_name = String::from_utf8(read_block(&mut stream, 255)?).map_err(|_| MpcError::Malformed("server name"))?;
    let n = roster.seats.len();
    let identity = notary.identity.clone();
    let checked = decode_config(&cfg_bytes).and_then(|cfg| {
        if digest != roster.digest() {
            Err(&b"other roster"[..])
        } else if j == 0 || j > n || roster.seats[j - 1].key != identity.public_key() {
            Err(&b"not this seat"[..])
        } else if cfg.mode != roster.mode() {
            Err(&b"other quorum"[..])
        } else {
            check_hello(notary, &cfg, j, &prover_key, &server_name).map(|p| (cfg, p))
        }
    });
    let (cfg, policy) = match checked {
        Ok(c) => c,
        Err(verdict) => {
            refuse(&mut stream, verdict);
            return Err(MpcError::Refused(refusal_reason(verdict)));
        }
    };
    let nonce = Prg::from_os().seed();
    write_block(&mut stream, b"ok")?;
    write_block(&mut stream, &nonce)?;
    write_block(&mut stream, &[notary.limits.puzzle_bits])?;
    let nonces = read_block(&mut stream, 32 * n)?;
    let sig = read_block(&mut stream, 8192)?;
    let solution = read_block(&mut stream, 8)?;
    if nonces.len() != 32 * n || nonces[32 * (j - 1)..32 * j] != nonce {
        refuse(&mut stream, b"nonce missing");
        return Err(MpcError::Cheat { check: crate::error::Check::Transcript, peer: Some(0) });
    }
    let sid = quorum_sid(&cfg_bytes, &roster.digest(), &prover_key, &prover_nonce, &nonces, &server_name);
    if !mldsa::verify(&prover_key, &sid, HELLO_CONTEXT, &sig) {
        refuse(&mut stream, b"bad signature");
        return Err(MpcError::Cheat { check: crate::error::Check::Signature, peer: Some(0) });
    }
    let solution = u64::from_le_bytes(solution.as_slice().try_into().map_err(|_| MpcError::Malformed("puzzle solution"))?);
    if !puzzle_ok(&seat_puzzle(&sid, j), notary.limits.puzzle_bits, solution) {
        refuse(&mut stream, b"puzzle unsolved");
        return Err(MpcError::Refused(refusal_reason(b"puzzle unsolved")));
    }
    // A quorum releases to the prover: a deferred release has one seat.
    if cfg.release.deferred() {
        let verdict = crate::release::NOT_SERVED.name.as_bytes();
        refuse(&mut stream, verdict);
        return Err(MpcError::Refused(refusal_reason(verdict)));
    }
    // The prover key's budget at this seat, counted per session as the pair's is.
    let mut counted = match &notary.limits.per_prover {
        None => None,
        Some((budget, ledger)) => match crate::remote::LedgerEntry::admit(ledger, budget, pqtlsn_crypto::keccak::sha3_256(&prover_key)) {
            Ok(e) => Some(e),
            Err(verdict) => {
                refuse(&mut stream, verdict);
                return Err(MpcError::Refused(refusal_reason(verdict)));
            }
        },
    };
    if let Some(verdict) = daemon.admission.never_admits(&cfg) {
        refuse(&mut stream, verdict);
        return Err(MpcError::Refused(refusal_reason(verdict)));
    }
    let _admitted = match daemon.admission.admit(crate::daemon::session_memory(&cfg)) {
        Ok(a) => a,
        Err(why) => {
            refuse(&mut stream, b"busy");
            return Err(MpcError::Refused(why));
        }
    };
    let (local, prover) =
        (stream.conn.local_addr().map_err(|_| MpcError::PeerAborted)?.ip(), stream.conn.peer_addr().map_err(|_| MpcError::PeerAborted)?.ip());
    // Register for the joins of the lower seats before anyone can dial.
    let (tx, rx): (Sender<(usize, TcpStream)>, Receiver<(usize, TcpStream)>) = channel();
    quorum.register(sid, tx)?;
    let links = (|| {
        write_block(&mut stream, b"go")?;
        let mut links: Vec<Option<TcpStream>> = (0..=n).map(|_| None).collect();
        for k in j + 1..=n {
            let mut s = connect_until(&roster.seats[k - 1].address, Instant::now() + daemon.deadlines.hello)?;
            write_block(&mut s, MAGIC_JOIN)?;
            write_block(&mut s, &sid)?;
            write_block(&mut s, &[j as u8])?;
            links[k] = Some(s);
        }
        let until = Instant::now() + daemon.deadlines.hello;
        for _ in 1..j {
            let wait = until.saturating_duration_since(Instant::now());
            let (from, s) = rx.recv_timeout(wait).map_err(|_| MpcError::Protocol("a seat did not join in time"))?;
            if from == 0 || from >= j || links[from].is_some() {
                return Err(MpcError::Malformed("join"));
            }
            links[from] = Some(s);
        }
        links[0] = Some(stream.done().map_err(|_| MpcError::PeerAborted)?);
        Ok(links)
    })();
    quorum.unregister(&sid);
    let (net, stats) = tcp_net(j, links?).map_err(|_| MpcError::PeerAborted)?;
    let mut keys = vec![prover_key];
    keys.extend(roster.seats.iter().map(|s| s.key.clone()));
    let mut sp = SessionParty::new(Party::new(net, sid), cfg, identity, keys, policy);
    let upstream = notary.limits.hold_connection.as_ref().map(|u| u.address(&server_name));
    let mut relay = |sp: &mut SessionParty| open_relay(sp, upstream.as_deref(), Some((local, prover)));
    // A quorum seat's session is bound at its hello (`Config::check`).
    let mut bind = |_: &mut SessionParty, _: &[u8]| Err(MpcError::Refused("a quorum seat's session is bound at its hello"));
    let phases = seat_loop(&mut sp, &stats, Some(daemon.deadlines), &mut hook, &mut relay, None, &mut bind, &mut counted);
    if let Some(c) = counted.as_mut() {
        c.released = sp.released;
    }
    Ok(NotaryReport { cfg, phases: phases?, signed: sp.signed_statement().map(<[u8]>::to_vec) })
}

/// Connect to `address`, retrying until `until` (a seat may start listening a moment later).
fn connect_until(address: &str, until: Instant) -> Result<TcpStream> {
    loop {
        match TcpStream::connect(address) {
            Ok(s) => return Ok(s),
            Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return Err(MpcError::PeerAborted),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{Admission, Deadlines};
    use crate::session::Engine;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};

    /// Three seat daemons on loopback ports and a prover: the hellos, the contributed session id,
    /// the seat-to-seat joins and the sealed links of all four parties complete, and the first
    /// two phases (links, base OT) run over the mesh; a prover with another roster is refused.
    #[test]
    fn three_seats_form_a_sealed_mesh_from_a_roster() {
        let listeners: Vec<std::net::TcpListener> = (0..3).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap()).collect();
        let keys: Vec<mldsa::SigningKey> = (0..3u8).map(|i| mldsa::SigningKey::from_seed(&[40 + i; 32])).collect();
        let roster = Roster {
            seats: listeners
                .iter()
                .zip(&keys)
                .map(|(l, k)| RosterSeat { address: l.local_addr().unwrap().to_string(), key: k.public_key() })
                .collect(),
            threshold: 2,
        };
        for (l, k) in listeners.into_iter().zip(keys) {
            let notary = Arc::new(NotaryConfig {
                policy: Box::new(|name| Some(FlightPolicy::web(name.to_string(), 0))),
                engines: vec![Engine::Authenticated],
                identity: Arc::new(k),
                limits: crate::remote::NotaryLimits { puzzle_bits: 6, ..Default::default() },
            });
            let daemon = DaemonConfig {
                admission: Admission::new(4, usize::MAX),
                deadlines: Deadlines::default(),
                quorum: Some(QuorumSeat::new(roster.clone())),
            };
            std::thread::spawn(move || {
                for s in l.incoming() {
                    let s = s.unwrap();
                    let (notary, daemon) = (notary.clone(), daemon.clone());
                    std::thread::spawn(move || match peek_hello(&s) {
                        Ok(Hello::Join) => serve_join(s, daemon.quorum.as_ref().unwrap()).map(drop),
                        Ok(_) => serve_seat(s, &notary, &daemon, |_| {}).map(drop),
                        Err(e) => Err(e),
                    });
                }
            });
        }
        let cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, roster.mode());
        let mut session = connect_quorum(cfg, FlightPolicy::web("a.test", 0), &roster).unwrap();
        session.setup().unwrap();
        assert_eq!(session.phases.iter().map(|p| p.name).collect::<Vec<_>>(), ["links", "base-ot"]);

        let mut other = roster.clone();
        other.threshold = 3;
        let cfg = Config::new(NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256, other.mode());
        assert_eq!(connect_quorum(cfg, FlightPolicy::web("a.test", 0), &other).err(), Some(MpcError::Refused("the seat has another roster")));
    }

    /// A join that arrives before its session is admitted at this seat is held, and handed to
    /// the session when it registers (seat 1 can be admitted and dial before seat 2 has read the
    /// prover's second message); a join for another session is not.
    #[test]
    fn an_early_join_waits_for_its_session() {
        let q = QuorumSeat::new(Roster { seats: vec![], threshold: 1 });
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        for (sid, from) in [([5u8; 32], 1u8), ([6u8; 32], 2)] {
            let mut c = TcpStream::connect(addr).unwrap();
            write_block(&mut c, MAGIC_JOIN).unwrap();
            write_block(&mut c, &sid).unwrap();
            write_block(&mut c, &[from]).unwrap();
            let (s, _) = l.accept().unwrap();
            serve_join(s, &q).unwrap();
            std::mem::forget(c);
        }
        let (tx, rx) = channel();
        q.register([5u8; 32], tx).unwrap();
        assert_eq!(rx.try_recv().map(|(from, _)| from).ok(), Some(1));
        assert!(rx.try_recv().is_err(), "the other session's join stays parked");
        assert_eq!(q.joins.lock().unwrap().early.len(), 1);
    }
}
