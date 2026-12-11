//! The prover and a notary in separate processes, connected by TCP.
//!
//! The prover's process runs a [`Session`] whose only local party is the prover
//! ([`connect_prover`]); the notary's process runs [`serve_notary`]. Before each phase the prover
//! names it in a short opcode frame on the same link, and the notary runs the same
//! [`SessionParty`] method. Everything the notary relies on it computes itself from bytes it
//! received in its own process: the relayed hellos, flight and response pass through its own
//! digest echo, `check_hellos` and `verify_flight` run on its copy, and the statement is checked
//! against its own commitments. The opcode only chooses *which* step runs, and each step
//! checks its own prerequisites: a second `handshake` finds the key share consumed and fails.
//! The one piece of public data an opcode carries is the redacted request plaintext (and its
//! private ranges), which the in-process session hands to seats directly. It is sent in the
//! `garble-request` phase, as soon as the ClientHello is written: before the server's flight is
//! checked and, in a prepared session, before the bind. The seat therefore learns the server name
//! and the redacted template (every public byte, the position and length of each private range)
//! of a request even when no session completes: the server never answers, the bind is refused or
//! never sent. Private bytes are never in it (`docs/DESIGN.md` §7).
//!
//! A pair can run many sessions on one connection ([`Session::renew`]): the sealed link, the
//! base OTs, Ferret's state and the unused authenticated bits carry over, so only preprocessing
//! (topping the pool up) and the session itself are paid per session.
//!
//! Before any MPC message the two sides exchange a hello: the configuration the prover asks for,
//! each side's ML-DSA-87 identity key and a nonce; the session id is a hash of both nonces and
//! the configuration. The notary accepts only engines it is configured to serve.
//!
//! Who each side knows the other to be. The prover names the seat it will run with before it
//! connects ([`SeatKey`]): under chain order the link key the request's seat account names
//! ([`crate::chain::seat_link_key`]), otherwise a key its operator pinned, or (said out loud,
//! [`SeatKey::AsPresented`]) whoever answers. A far end that presents another key is refused
//! before the prover signs the session id; one that presents the seat's key without holding it
//! fails the sealed link, the first phase, which both keys sign over the session id
//! ([`crate::net::Net::secure_links`]). Whatever carries the link (TCP, a relay, a browser's data
//! channel) is therefore only a carrier. The seat knows the prover by the ML-DSA-87 key that signs
//! the session id, and under chain order by the request's submitter, whose Solana key signs it too.

use crate::error::{MpcError, Result};
use crate::garble::Wires;
use crate::keyupdate::RequestSplit;
use crate::net::{link_net, local_mesh, tcp_net, Link, Net, Stats};
use crate::party::Party;
use crate::session::{BindAt, Binding, Config, Engine, KeyExchange, Keygen, Mode, Phase, Session, SessionParty};
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::platform::{Duration, Instant};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_tls::flight::FlightPolicy;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::sync::Arc;

/// The first block of a two-party hello.
pub const MAGIC: &[u8; 16] = b"pqtlsn-remote-v2";

/// ML-DSA-87 context of the prover's signature on the session id in the hello.
pub(crate) const HELLO_CONTEXT: &[u8] = b"pqtlsn/remote-hello/v1";

/// ML-DSA-87 context of the prover's signature on the bound session id in a `bind`
/// ([`Binding::session_id`]).
pub(crate) const BIND_CONTEXT: &[u8] = b"pqtlsn/remote-bind/v1";

/// What the prover's Solana key signs (Ed25519) in a chain-ordered hello, before the session id:
/// that key is the request's submitter ([`submitter_proof`]). The leading `0xff` keeps the signed
/// bytes from ever reading as a Solana transaction message (as the off-chain message format's
/// does).
pub(crate) const SUBMITTER_DOMAIN: &[u8] = b"\xffpqtlsn/hello-submitter/v1";

/// The Ed25519 signature, by the Solana key with secret seed `seed`, that a chain-ordered hello
/// carries after the puzzle: over [`SUBMITTER_DOMAIN`] and the session id, which names the
/// request account (the configuration's context), both parties' keys and both nonces.
fn submitter_proof(seed: &[u8; 32], sid: &[u8; 32]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed).sign(&[SUBMITTER_DOMAIN, sid].concat()).to_bytes()
}

/// Whether `sig` is [`submitter_proof`] of session `sid` by the Solana key `submitter`.
fn submitter_proven(submitter: &[u8; 32], sid: &[u8; 32], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (ed25519_dalek::VerifyingKey::from_bytes(submitter), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    key.verify_strict(&[SUBMITTER_DOMAIN, sid].concat(), &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

/// The frame that names the next phase, with its arguments.
#[must_use]
pub fn opcode(name: &str, args: &[u8]) -> Vec<u8> {
    let mut v = vec![u8::try_from(name.len()).expect("short phase name")];
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(args);
    v
}

fn parse_opcode(msg: &[u8]) -> Result<(&str, &[u8])> {
    let n = usize::from(*msg.first().ok_or(MpcError::Malformed("phase opcode"))?);
    if msg.len() < 1 + n {
        return Err(MpcError::Malformed("phase opcode"));
    }
    let name = std::str::from_utf8(&msg[1..1 + n]).map_err(|_| MpcError::Malformed("phase opcode"))?;
    Ok((name, &msg[1 + n..]))
}

/// The notary's copy of a request is [`pqtlsn_tls::request::encode_template`]: the plaintext with
/// the private ranges zeroed, and the ranges.
fn decode_request(b: &[u8]) -> Result<(Vec<u8>, Vec<Range<usize>>)> {
    pqtlsn_tls::request::decode_template(b).map_err(|_| MpcError::Malformed("request arguments"))
}

/// Version of the configuration bytes in a hello ([`encode_config`]).
pub const CONFIG_VERSION: u8 = 10;

/// Length of [`encode_config`]'s output.
pub const CONFIG_LEN: usize = 52;

/// The configuration as the prover sends it in a hello: every field of [`Config`], each of which
/// the two sides must agree on. The session id hashes these bytes, so a byte changed on the way
/// fails the prover's signature on it, and the notary runs exactly what it decodes.
///
/// ```text
/// 0       CONFIG_VERSION
/// 1..3    group                 3..5    cipher suite
/// 5       engine and key exchange (KeyExchange::engine_byte)
/// 6..10   max_request_len       10      seal_links
/// 11..43  context               43      rho
/// 44      keygen (0 Exact, 1 SplitCbd1)
/// 45      request split (RequestSplit::id)
/// 46      wire seat (0: the prover holds the connection)
/// 47, 48  seats, threshold (1, 1: Mode::TwoParty)
/// 49      release (ReleaseOrder: 0 relayed, 1 chain-ordered)
/// 50      response check (ResponseCheck: 0 off, 1 tags, 3 tags and close_notify)
/// 51      bind (BindAt: 0 at the hello, 1 by a bind message: a prepared session)
/// ```
#[must_use]
pub fn encode_config(cfg: &Config) -> Vec<u8> {
    let small = |x: usize| u8::try_from(x).unwrap_or(u8::MAX);
    let mut v = vec![CONFIG_VERSION];
    v.extend_from_slice(&cfg.group.id().to_be_bytes());
    v.extend_from_slice(&cfg.suite.id().to_be_bytes());
    v.push(cfg.key_exchange.engine_byte(cfg.engine));
    v.extend_from_slice(&u32::try_from(cfg.max_request_len).unwrap_or(u32::MAX).to_be_bytes());
    v.push(u8::from(cfg.seal_links));
    v.extend_from_slice(&cfg.context);
    v.push(u8::try_from(cfg.rho).unwrap_or(u8::MAX));
    v.push(match cfg.keygen {
        Keygen::Exact => 0,
        Keygen::SplitCbd1 => 1,
    });
    v.push(cfg.request_split.id());
    v.push(small(cfg.wire_seat.unwrap_or(0)));
    v.push(small(cfg.mode.seats()));
    v.push(small(cfg.mode.threshold()));
    v.push(cfg.release as u8);
    v.push(cfg.response_check as u8);
    v.push(cfg.bind as u8);
    v
}

/// [`encode_config`] read back; on failure, the verdict a notary sends.
pub(crate) fn decode_config(b: &[u8]) -> std::result::Result<Config, &'static [u8]> {
    if b.first() != Some(&CONFIG_VERSION) {
        return Err(b"configuration version");
    }
    let bad: &'static [u8] = b"malformed configuration";
    if b.len() != CONFIG_LEN {
        return Err(bad);
    }
    let group = NamedGroup::from_id(u16::from_be_bytes([b[1], b[2]])).ok_or(bad)?;
    let suite = CipherSuite::from_id(u16::from_be_bytes([b[3], b[4]])).ok_or(bad)?;
    let (engine, key_exchange) = KeyExchange::from_engine_byte(b[5]).ok_or(bad)?;
    let mode = match (usize::from(b[47]), usize::from(b[48])) {
        (1, 1) => Mode::TwoParty,
        (1, _) => return Err(bad),
        (seats, threshold) => Mode::Quorum { seats, threshold },
    };
    let mut cfg = Config::new(group, suite, mode);
    cfg.engine = engine;
    cfg.key_exchange = key_exchange;
    cfg.max_request_len = u32::from_be_bytes(b[6..10].try_into().unwrap()) as usize;
    cfg.seal_links = match b[10] {
        0 => false,
        1 => true,
        _ => return Err(bad),
    };
    cfg.context = b[11..43].try_into().unwrap();
    cfg.rho = u32::from(b[43]);
    cfg.keygen = match b[44] {
        0 => Keygen::Exact,
        1 => Keygen::SplitCbd1,
        _ => return Err(bad),
    };
    cfg.request_split = RequestSplit::from_id(b[45]).ok_or(bad)?;
    cfg.wire_seat = (b[46] != 0).then_some(usize::from(b[46]));
    cfg.release = crate::quorum::ReleaseOrder::from_byte(b[49]).ok_or(bad)?;
    cfg.response_check = crate::session::ResponseCheck::from_byte(b[50]).ok_or(bad)?;
    cfg.bind = BindAt::from_byte(b[51]).ok_or(bad)?;
    Ok(cfg)
}

/// Every verdict a notary or seat sends in place of `ok` or `go`, with the reason both sides
/// report for it, but for a combination the one table refuses: that verdict is the rule's name
/// and its reason the rule's message ([`pqtlsn_sol_wire::combos::Rule`], [`refusal_reason`]).
const REFUSALS: &[(&[u8], &str)] = &[
    (b"unknown hello", "the notary does not speak this hello"),
    (b"configuration version", "the notary reads another version of the configuration"),
    (b"malformed configuration", "the notary could not read the configuration"),
    (b"invalid configuration", "the configuration's parameters are ones Config::check_parameters refuses"),
    (crate::chain::UNKNOWN_POLICY.0.as_bytes(), crate::chain::UNKNOWN_POLICY.1),
    (b"two parties only", "this notary serves the two-party mode; a quorum connects to its seats"),
    (b"other quorum", "the configuration names another quorum than the seat's roster"),
    (b"engine not served", "the notary does not serve this engine"),
    (b"key exchange not served", "the notary does not serve the split-hybrid key exchange"),
    (b"tail not served", "the notary does not serve this request policy (a proved tail or a prover-held tail)"),
    (b"request too long", "the notary preprocesses fewer request bytes than the prover asked for"),
    (b"rho out of range", "the notary does not run this statistical parameter"),
    (b"links must be sealed", "the notary does not run unsealed links"),
    (b"prover not served", "the notary does not serve this prover's key"),
    (b"server not served", "the notary does not attest this server"),
    (b"connection not held", "the notary does not hold the server connection"),
    (b"other roster", "the seat has another roster"),
    (b"not this seat", "the prover named the seat at an index that is not its own"),
    (b"nonce missing", "the seat's nonce is not in the session id"),
    (b"bad signature", "the notary refused the prover's signature on the session id"),
    (b"puzzle unsolved", "the prover did not solve the hello puzzle"),
    (b"busy", "the notary is at its session cap or memory budget"),
    (b"prepare not served", "the notary prepares sessions only for prover keys it lists, or against the puzzle its operator set for them"),
    (b"prepared for a request", "a prepared session names no request, server or response check at its hello"),
    (b"too many prepared sessions", "the notary holds as many unbound sessions as it allows, for this prover's key or in all"),
    (b"malformed binding", "the notary could not read the binding"),
    (b"bind refused", "the seat's own admission of the bound request refused it: the request changed, or the session prepared another"),
    (b"not bound", "the session is bound once, to the release order it was prepared under, before its handshake"),
    (b"chain order not served", "the notary does not watch a chain, so it cannot release in chain order"),
    (b"request not open", "the request account is not claimed by a submitter before its deadline for this engine, on the chain the notary watches"),
    (
        b"not the request's seat",
        "the request's seat does not hold this notary's Jorts key and owner or does not name its link key, or the notary holds no Jorts key",
    ),
    (b"seat fee too low", "the request's seat fee is below the least this notary works for"),
    (
        b"submitter not proven",
        "the hello's Solana signature is missing or not by the request's submitter (the key that claimed it, or its requester in self mode)",
    ),
    (
        b"prover not the request's submitter",
        "the notary serves this prover's key only for requests claimed by the Solana key its operator listed with it",
    ),
    (b"prover over its session rate", "the notary has run as many sessions for this prover's key as it allows in its window"),
    (
        b"prover over its failure budget",
        "too many of this prover's sessions at the notary ended without a release; refused until they leave the window",
    ),
];

/// The reason for a refusal `verdict` ([`REFUSALS`]).
pub(crate) fn refusal_reason(verdict: &[u8]) -> &'static str {
    if let Some(rule) = pqtlsn_sol_wire::combos::Rule::ALL.iter().find(|r| r.name().as_bytes() == verdict) {
        return rule.why();
    }
    REFUSALS.iter().find(|(v, _)| *v == verdict).map_or("the notary refused with a verdict this prover does not know", |(_, why)| why)
}

/// The connection a notary's hello runs on before it becomes a [`Net`]: a TCP socket, or a
/// [`Link`] a host carries ([`LinkStream`]). The hello's bytes are the same on both.
pub(crate) trait Conn: Read + Write + Sized {
    /// Bound every later read and write (`None`: wait as long as the peer is connected).
    fn set_timeouts(&mut self, t: Option<Duration>) -> std::io::Result<()>;
    /// Stop sending; reads continue.
    fn shutdown_write(&mut self);
    /// This end's and the peer's addresses, where the transport has them (a seat holding the
    /// server connection opens its relay there, [`open_relay`]).
    fn addresses(&self) -> Option<(IpAddr, IpAddr)>;
    /// The two-party mesh on this connection, this side party `me`.
    fn into_net(self, me: usize) -> std::io::Result<(Net, Arc<Stats>)>;
}

impl Conn for TcpStream {
    fn set_timeouts(&mut self, t: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(t).and_then(|()| self.set_write_timeout(t))
    }
    fn shutdown_write(&mut self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn addresses(&self) -> Option<(IpAddr, IpAddr)> {
        Some((self.local_addr().ok()?.ip(), self.peer_addr().ok()?.ip()))
    }
    fn into_net(self, me: usize) -> std::io::Result<(Net, Arc<Stats>)> {
        tcp_net(me, if me == 0 { vec![None, Some(self)] } else { vec![Some(self), None] })
    }
}

/// A connection during its hello, under one deadline for the whole hello rather than for each
/// read: every read and write first sets the connection's timeout to what is left, and fails
/// once nothing is. A peer that trickles a byte at a time is cut off at the deadline as surely
/// as a silent one. `until` `None` waits as long as the peer is connected.
pub(crate) struct Hello<C: Conn> {
    pub(crate) conn: C,
    until: Option<Instant>,
}

impl<C: Conn> Hello<C> {
    pub(crate) fn new(conn: C, within: Option<Duration>) -> Self {
        Self { conn, until: within.map(|d| Instant::now() + d) }
    }

    /// The hello is over: no deadline, no timeout, the connection itself.
    pub(crate) fn done(mut self) -> std::io::Result<C> {
        self.conn.set_timeouts(None)?;
        Ok(self.conn)
    }

    fn pace(&mut self) -> std::io::Result<()> {
        if let Some(u) = self.until {
            let left = u.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(std::io::ErrorKind::TimedOut)?;
            self.conn.set_timeouts(Some(left))?;
        }
        Ok(())
    }
}

impl<C: Conn> Read for Hello<C> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.pace()?;
        self.conn.read(buf)
    }
}

impl<C: Conn> Write for Hello<C> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.pace()?;
        self.conn.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.pace()?;
        self.conn.flush()
    }
}

impl<C: Conn> Conn for Hello<C> {
    fn set_timeouts(&mut self, t: Option<Duration>) -> std::io::Result<()> {
        self.conn.set_timeouts(t)
    }
    fn shutdown_write(&mut self) {
        self.conn.shutdown_write();
    }
    fn addresses(&self) -> Option<(IpAddr, IpAddr)> {
        self.conn.addresses()
    }
    fn into_net(self, me: usize) -> std::io::Result<(Net, Arc<Stats>)> {
        self.done()?.into_net(me)
    }
}

/// A [`Link`] as a blocking byte stream for the hello, with a read timeout as a socket has.
pub struct LinkStream {
    /// Until the stream becomes a mesh ([`Conn::into_net`]); a stream dropped before closes it.
    link: Option<Box<dyn Link>>,
    timeout: Option<Duration>,
    /// Set once the write side is shut: sends then fail, as on a socket.
    shut: bool,
}

impl LinkStream {
    #[must_use]
    pub fn new(link: Box<dyn Link>) -> Self {
        Self { link: Some(link), timeout: None, shut: false }
    }
}

impl Read for LinkStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let until = self.timeout.map(|t| Instant::now() + t);
        loop {
            let wait = match until {
                None => Duration::from_millis(200),
                Some(u) => match u.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
                    Some(d) => d.min(Duration::from_millis(200)),
                    None => return Err(std::io::ErrorKind::TimedOut.into()),
                },
            };
            let link = self.link.as_mut().ok_or(std::io::ErrorKind::NotConnected)?;
            match link.recv(buf, wait) {
                Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {}
                r => return r,
            }
        }
    }
}

impl Write for LinkStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.shut {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.link.as_mut().ok_or(std::io::ErrorKind::NotConnected)?.send(buf).map(|()| buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Conn for LinkStream {
    fn set_timeouts(&mut self, t: Option<Duration>) -> std::io::Result<()> {
        self.timeout = t;
        Ok(())
    }
    /// A host transport has no half-close (a WebSocket closes both ways): stop sending, and close
    /// the link when the stream is dropped, after the peer's remaining bytes are read.
    fn shutdown_write(&mut self) {
        self.shut = true;
    }
    fn addresses(&self) -> Option<(IpAddr, IpAddr)> {
        None
    }
    fn into_net(mut self, me: usize) -> std::io::Result<(Net, Arc<Stats>)> {
        let link = self.link.take().ok_or(std::io::ErrorKind::NotConnected)?;
        Ok(link_net(me, if me == 0 { vec![None, Some(link)] } else { vec![Some(link), None] }))
    }
}

impl Drop for LinkStream {
    fn drop(&mut self) {
        if let Some(l) = self.link.as_mut() {
            l.close();
        }
    }
}

/// Send a refusal `verdict` and close without racing it: shut the write side, then read what the
/// peer still sends (for at most two seconds and 1 MiB). Closing a socket with unread bytes in it
/// sends a reset, which can discard the verdict before the peer reads it.
pub(crate) fn refuse(stream: &mut impl Conn, verdict: &'static [u8]) {
    let _ = write_block(stream, verdict);
    stream.shutdown_write();
    let until = Instant::now() + Duration::from_secs(2);
    let mut sink = [0u8; 4096];
    let mut left = 1usize << 20;
    while left > 0 {
        let Some(wait) = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { break };
        if stream.set_timeouts(Some(wait)).is_err() {
            break;
        }
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => left = left.saturating_sub(n),
        }
    }
}

pub(crate) fn write_block(s: &mut impl Write, b: &[u8]) -> Result<()> {
    s.write_all(&(b.len() as u32).to_be_bytes()).and_then(|()| s.write_all(b)).map_err(|_| MpcError::PeerAborted)
}

pub(crate) fn read_block(s: &mut impl Read, max: usize) -> Result<Vec<u8>> {
    let mut l = [0u8; 4];
    s.read_exact(&mut l).map_err(|_| MpcError::PeerAborted)?;
    let n = u32::from_be_bytes(l) as usize;
    if n > max {
        return Err(MpcError::Malformed("remote hello"));
    }
    let mut v = vec![0u8; n];
    s.read_exact(&mut v).map_err(|_| MpcError::PeerAborted)?;
    Ok(v)
}

/// The session id: both nonces (each side's is fresh to it), the configuration, the server name,
/// and both ML-DSA-87 identity keys, so a signed message names the pair that ran it even when
/// read without the link transcripts.
fn session_id(cfg: &[u8], prover_key: &[u8], prover_nonce: &[u8], notary_key: &[u8], notary_nonce: &[u8], server_name: &str) -> [u8; 32] {
    let lens = [(prover_key.len() as u32).to_be_bytes(), (notary_key.len() as u32).to_be_bytes(), (server_name.len() as u32).to_be_bytes()];
    sha3_256_parts(&[
        b"pqtlsn/remote-sid/v2",
        cfg,
        &lens[0],
        prover_key,
        prover_nonce,
        &lens[1],
        notary_key,
        notary_nonce,
        &lens[2],
        server_name.as_bytes(),
    ])
}

/// The seat a prover runs its session with, named by the seat's ML-DSA-87 link key before the
/// prover connects. The far end of the link presents a key in its hello and proves it holds that
/// key in the sealed link; this says which key is the seat's. Without it, whoever is on the path
/// (the network, a relay, the host of an attested seat) answers with a key of its own and is the
/// seat for the whole computation: it holds the seat's share of every key, and under a proved tail,
/// a fact or full disclosure everything the request's policy shows its seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatKey {
    /// The key the chain names: its Keccak-256 as the seat account of the session's request holds
    /// it ([`crate::chain::seat_link_key`]). A chain-ordered session takes no other variant.
    OnChain([u8; 32]),
    /// A key the prover's operator pinned: its SHA3-256, as receipts, a seat's prover list and
    /// `pqtlsn verify --pin` name keys.
    Sha3([u8; 32]),
    /// Whatever key the far end presents: the prover does not know whom it runs with, and a
    /// receipt of the session means what its reader makes of the key in it. For a session whose
    /// request and response the prover would show anyone, and for tests.
    AsPresented,
}

impl SeatKey {
    /// Whether the far end's `key` is this seat's.
    fn admits(&self, key: &[u8]) -> bool {
        match self {
            Self::OnChain(h) => pqtlsn_sol_wire::ct_eq(h, &crate::chain::link_key_hash(key)),
            Self::Sha3(h) => pqtlsn_sol_wire::ct_eq(h, &pqtlsn_crypto::keccak::sha3_256(key)),
            Self::AsPresented => true,
        }
    }
}

/// The prover's side: hello over `stream`, then a [`Session`] driving the notary at the other end,
/// whoever it is ([`SeatKey::AsPresented`]; [`connect_prover_with`] names the seat). The prover's
/// identity is a fresh ML-DSA-87 key ([`connect_prover_as`] takes a long-term one).
pub fn connect_prover(cfg: Config, policy: FlightPolicy, stream: TcpStream) -> Result<Session> {
    connect_prover_as(cfg, policy, stream, mldsa::SigningKey::generate(&mut Prg::from_os()))
}

/// [`connect_prover`] under the prover's long-term `identity` (for a notary that serves listed
/// provers only, [`NotaryLimits::provers`]).
pub fn connect_prover_as(cfg: Config, policy: FlightPolicy, stream: TcpStream, identity: mldsa::SigningKey) -> Result<Session> {
    connect_prover_on(cfg, policy, stream, identity, None, SeatKey::AsPresented)
}

/// [`connect_prover`] on a [`Link`] (a WebRTC data channel or WebSocket to a seat in a browser
/// tab, which dialed this prover): the same hello and session, byte for byte. A notary on a link
/// cannot hold the server connection.
pub fn connect_prover_link(cfg: Config, policy: FlightPolicy, link: Box<dyn Link>) -> Result<Session> {
    connect_prover_link_as(cfg, policy, link, mldsa::SigningKey::generate(&mut Prg::from_os()))
}

/// [`connect_prover_link`] under the prover's long-term `identity`.
pub fn connect_prover_link_as(cfg: Config, policy: FlightPolicy, link: Box<dyn Link>, identity: mldsa::SigningKey) -> Result<Session> {
    connect_prover_on(cfg, policy, LinkStream::new(link), identity, None, SeatKey::AsPresented)
}

/// [`connect_prover_as`] with the seat named, which can serve a chain-ordered session. `seat` is
/// the one link key the prover accepts at the far end ([`SeatKey`]): under chain order
/// [`SeatKey::OnChain`], the key of the request's seat account, and nothing else. `submitter` is
/// the secret seed of the request's submitter's Solana key (the key that claimed it, or the
/// requester in self mode; a Solana keypair file's first 32 bytes), whose signature on the session
/// id the seat requires under chain order (`submitter not proven` otherwise). Without chain order
/// it is not used.
pub fn connect_prover_with(
    cfg: Config,
    policy: FlightPolicy,
    stream: TcpStream,
    identity: mldsa::SigningKey,
    submitter: Option<[u8; 32]>,
    seat: SeatKey,
) -> Result<Session> {
    connect_prover_on(cfg, policy, stream, identity, submitter, seat)
}

/// [`connect_prover_with`] on a [`Link`].
pub fn connect_prover_link_with(
    cfg: Config,
    policy: FlightPolicy,
    link: Box<dyn Link>,
    identity: mldsa::SigningKey,
    submitter: Option<[u8; 32]>,
    seat: SeatKey,
) -> Result<Session> {
    connect_prover_on(cfg, policy, LinkStream::new(link), identity, submitter, seat)
}

/// The prover's side when its seat dials it (a browser tab over WebRTC Direct, WebTransport or
/// wss): the session on the first link `accept` hands over whose far end is the seat `seat` names
/// and proves it, hello and sealed links ([`Session::setup`]) done; the caller then runs
/// [`Session::preprocess`]. `accept` waits at most the given time for the next link and returns it
/// with what the caller keeps alive beside it (its admission permit), handed back with the
/// session.
///
/// Every link before it that fails (presents another key, [`NOT_THE_SEAT`]; refuses; stays silent;
/// cannot prove the key it presents) is that link's failure, reported to `refused`, and the prover
/// goes on waiting for its seat until `until` (review V4, 2026-12-11: the first link to open used
/// to be the attempt, so whoever could open one first ended it). Each link's hello runs on its own
/// thread, so a link that stays silent holds nothing but itself up to [`PROVER_HELLO`]. A link is
/// taken only after its far end proved the seat's key, and each hello has its own session id, so
/// nothing a refused link was sent (under chain order: the prover's and the submitter's
/// signatures on a session id naming the seat's key and that link's nonces) serves on another.
/// Links are taken while `until` has not passed; a hello in flight then may still finish. The
/// error is the last link's, or a timeout if none opened.
#[allow(clippy::too_many_arguments)]
pub fn connect_prover_first<T: Send + 'static>(
    cfg: Config,
    policy: FlightPolicy,
    mut accept: impl FnMut(Duration) -> Option<(Box<dyn Link>, T)>,
    until: Instant,
    mut identity: impl FnMut() -> mldsa::SigningKey,
    submitter: Option<[u8; 32]>,
    seat: SeatKey,
    mut refused: impl FnMut(&MpcError),
) -> Result<(Session, T)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (mut pending, mut last) = (0usize, None);
    let step = Duration::from_millis(50);
    loop {
        while let Ok(r) = rx.try_recv() {
            pending -= 1;
            match r {
                Ok(won) => return Ok(won),
                Err(e) => {
                    refused(&e);
                    last = Some(e);
                }
            }
        }
        if Instant::now() < until {
            if let Some((link, keep)) = accept(step) {
                let (tx, policy, id) = (tx.clone(), policy.clone(), identity());
                pending += 1;
                std::thread::spawn(move || {
                    let r = connect_prover_link_with(cfg, policy, link, id, submitter, seat).and_then(|mut s| {
                        s.setup()?;
                        Ok((s, keep))
                    });
                    let _ = tx.send(r);
                });
            }
        } else if pending == 0 {
            return Err(last.unwrap_or(MpcError::Refused("no seat connected in time")));
        } else if let Ok(r) = rx.recv_timeout(step) {
            pending -= 1;
            match r {
                Ok(won) => return Ok(won),
                Err(e) => {
                    refused(&e);
                    last = Some(e);
                }
            }
        }
    }
}

/// Why a prover ends a hello whose far end presents another key than its seat's ([`SeatKey`]).
pub const NOT_THE_SEAT: &str = "the far end of the link presents another link key than the seat's: it is not the seat this session names";

/// How long the prover waits for each reply of the seat in the hello (its verdict, key and puzzle,
/// then its go): a seat that accepts and stays silent ends the attempt instead of holding the
/// prover (review K8). A notary reads the chain before answering (`check_hello`), well within it.
pub const PROVER_HELLO: Duration = Duration::from_secs(60);

fn connect_prover_on(
    cfg: Config,
    policy: FlightPolicy,
    stream: impl Conn,
    identity: mldsa::SigningKey,
    submitter: Option<[u8; 32]>,
    seat: SeatKey,
) -> Result<Session> {
    connect_prover_within(cfg, policy, stream, identity, submitter, seat, PROVER_HELLO)
}

fn connect_prover_within(
    cfg: Config,
    policy: FlightPolicy,
    mut stream: impl Conn,
    identity: mldsa::SigningKey,
    submitter: Option<[u8; 32]>,
    seat: SeatKey,
    hello: Duration,
) -> Result<Session> {
    let server_name = policy.server_name.clone();
    if cfg.mode != Mode::TwoParty {
        return Err(MpcError::Protocol("a remote notary serves the two-party mode"));
    }
    let chain_ordered = cfg.release == crate::quorum::ReleaseOrder::ChainOrdered;
    // A prepared session names its request, server and submitter at its bind ([`bind_prover`]).
    let late = cfg.bind == BindAt::Message;
    if late && (cfg.context != [0; 32] || !server_name.is_empty() || cfg.response_check != crate::session::ResponseCheck::Off) {
        return Err(MpcError::Protocol("a prepared session names no request, server or response check before its bind (prepare_prover)"));
    }
    if chain_ordered && !late && submitter.is_none() {
        return Err(MpcError::Protocol("a chain-ordered session needs the request submitter's Solana key (connect_prover_with)"));
    }
    // A request names its seat, and the seat account names the seat's link key: a chain-ordered
    // session runs with that key or not at all.
    if chain_ordered && !matches!(seat, SeatKey::OnChain(_)) {
        return Err(MpcError::Protocol("a chain-ordered session runs only with the link key of the request's seat account (SeatKey::OnChain)"));
    }
    // The far end proves it holds the key it presents in the sealed link, and nowhere else.
    if seat != SeatKey::AsPresented && !cfg.seal_links {
        return Err(MpcError::Protocol("a named seat is known by its sealed link: unsealed links run only with SeatKey::AsPresented"));
    }
    cfg.check().map_err(MpcError::Protocol)?;
    let notary_ip = stream.addresses().map(|(_, peer)| peer);
    if cfg.wire_seat.is_some() && notary_ip.is_none() {
        return Err(MpcError::Refused("a seat on a host link cannot hold the server connection"));
    }
    let mut prg = Prg::from_os();
    let nonce = prg.seed();
    let cfg_bytes = encode_config(&cfg);
    stream.set_timeouts(Some(hello)).map_err(|_| MpcError::PeerAborted)?;
    write_block(&mut stream, MAGIC)?;
    write_block(&mut stream, &cfg_bytes)?;
    write_block(&mut stream, &identity.public_key())?;
    write_block(&mut stream, &nonce)?;
    write_block(&mut stream, server_name.as_bytes())?;
    let verdict = read_block(&mut stream, 256)?;
    if verdict != b"ok" {
        return Err(MpcError::Refused(refusal_reason(&verdict)));
    }
    let notary_key = read_block(&mut stream, 4096)?;
    // The far end is the seat this prover named, or the hello ends here: before the session id is
    // signed (by this prover's key, and under chain order by the submitter's), before the puzzle
    // is paid, before any phase. The key goes into the roster below, so the sealed link then
    // requires its holder.
    if !seat.admits(&notary_key) {
        return Err(MpcError::Refused(NOT_THE_SEAT));
    }
    let notary_nonce = read_block(&mut stream, 32)?;
    let bits = read_block(&mut stream, 1)?;
    let sid = session_id(&cfg_bytes, &identity.public_key(), &nonce, &notary_key, &notary_nonce, &server_name);
    // Prove the key presented above and pay the notary's puzzle, both bound to the session id.
    let bits = *bits.first().ok_or(MpcError::Malformed("remote hello"))?;
    if bits > MAX_PUZZLE_BITS {
        return Err(MpcError::Refused("the notary asks for a puzzle beyond the prover's limit"));
    }
    write_block(&mut stream, &identity.sign(&sid, HELLO_CONTEXT, &mut prg))?;
    write_block(&mut stream, &crate::daemon::solve_puzzle(&sid, bits).to_le_bytes())?;
    // Under chain order, that this prover's Solana key is the request's submitter.
    if let Some(seed) = submitter.filter(|_| chain_ordered && !late) {
        write_block(&mut stream, &submitter_proof(&seed, &sid))?;
    }
    let verdict = read_block(&mut stream, 256)?;
    if verdict != b"go" {
        return Err(MpcError::Refused(refusal_reason(&verdict)));
    }
    // A prepared session: how long the seat holds it unbound.
    let unbound_until = if late {
        let ttl = read_block(&mut stream, 4)?;
        let ttl = u32::from_be_bytes(ttl.as_slice().try_into().map_err(|_| MpcError::Malformed("remote hello"))?);
        Some(Instant::now() + Duration::from_secs(u64::from(ttl)))
    } else {
        None
    };
    stream.set_timeouts(None).map_err(|_| MpcError::PeerAborted)?;
    let (net, stats) = stream.into_net(0).map_err(|_| MpcError::PeerAborted)?;
    let roster = vec![identity.public_key(), notary_key];
    let mut session = Session::remote_prover(cfg, policy, Party::new(net, sid), stats, std::sync::Arc::new(identity), roster);
    session.unbound_until = unbound_until;
    if let Some(ip) = notary_ip {
        session.relay = relay_address(&mut session, ip)?;
    }
    Ok(session)
}

/// The hello of a prepared session ([`BindAt::Message`]) with the seat `seat`: a session for no
/// request yet. `cfg` gives everything but the request (its context and response check are
/// cleared; its release order stays, [`BindAt`]). The seat admits it only for a prover key it
/// lists or against its puzzle, within its caps ([`Prepared`]), and drops it if it is not bound
/// within its limit ([`Session::unbound_for`]). The caller then runs [`Session::prepare_ahead`],
/// and when it has a request [`bind_prover`]. Under chain order `seat` is the link key of the seat
/// account the prover means to name in its requests; the bind checks the request's own.
///
/// Nothing of a prepared session is ever written anywhere: its key share, correlations and both
/// parties' Deltas are single-use and live in the two processes only.
pub fn prepare_prover(cfg: Config, stream: TcpStream, identity: mldsa::SigningKey, seat: SeatKey) -> Result<Session> {
    connect_prover_on(prepared_config(cfg), FlightPolicy::web(String::new(), 0), stream, identity, None, seat)
}

/// [`prepare_prover`] on a [`Link`].
pub fn prepare_prover_link(cfg: Config, link: Box<dyn Link>, identity: mldsa::SigningKey, seat: SeatKey) -> Result<Session> {
    connect_prover_on(prepared_config(cfg), FlightPolicy::web(String::new(), 0), LinkStream::new(link), identity, None, seat)
}

fn prepared_config(mut cfg: Config) -> Config {
    cfg.bind = BindAt::Message;
    cfg.context = [0; 32];
    cfg.response_check = crate::session::ResponseCheck::Off;
    cfg
}

/// Bind a prepared session with a remote seat to `binding`, once, before its handshake; `policy`
/// is the prover's own policy for the server. The message carries the binding, this prover's
/// ML-DSA-87 signature on the bound session id ([`Binding::session_id`]) and, under chain order,
/// the Ed25519 signature of `submitter` (the request's submitter's Solana seed) on it. The seat
/// runs on the bound configuration every check its hello runs for a session bound there, and
/// answers `bound` or the verdict that refuses it; a refused session is over at both ends.
///
/// `seat` is the seat the REQUEST names ([`SeatKey::OnChain`] of its seat account under chain
/// order): it must admit the key the far end presented at the hello and proved in the sealed
/// link, or nothing is sent.
pub fn bind_prover(session: &mut Session, binding: &Binding, policy: FlightPolicy, submitter: Option<[u8; 32]>, seat: SeatKey) -> Result<()> {
    if !session.remote {
        return Err(MpcError::Protocol("this session's parties are in one process (Session::bind)"));
    }
    let chain_ordered = session.config().release == crate::quorum::ReleaseOrder::ChainOrdered;
    if chain_ordered && submitter.is_none() {
        return Err(MpcError::Protocol("a chain-ordered session needs the request submitter's Solana key"));
    }
    if chain_ordered && !matches!(seat, SeatKey::OnChain(_)) {
        return Err(MpcError::Protocol("a chain-ordered session runs only with the link key of the request's seat account (SeatKey::OnChain)"));
    }
    let p = &session.parties[0];
    if !seat.admits(&p.roster[1]) {
        return Err(MpcError::Refused(NOT_THE_SEAT));
    }
    // What this prover's own party refuses is not sent.
    p.bound_config(binding, &policy)?;
    let sid = binding.session_id(&p.party.sid);
    let sig = p.identity.sign(&sid, BIND_CONTEXT)?;
    let proof = submitter.filter(|_| chain_ordered).map(|seed| submitter_proof(&seed, &sid).to_vec()).unwrap_or_default();
    let mut args = Vec::new();
    for b in [binding.encode().as_slice(), &sig, &proof] {
        args.extend_from_slice(&(b.len() as u32).to_be_bytes());
        args.extend_from_slice(b);
    }
    session.bind_phase(&args, binding, policy)?;
    let verdict = session.parties[0].party.net.recv(1)?;
    if verdict != b"bound" {
        return Err(MpcError::Refused(refusal_reason(&verdict)));
    }
    Ok(())
}

/// `N` length-prefixed blocks and nothing else.
fn split_blocks<const N: usize>(mut b: &[u8]) -> Option<[&[u8]; N]> {
    let mut out = [&b[..0]; N];
    for o in &mut out {
        let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
        *o = b.get(4..4 + n)?;
        b = &b[4 + n..];
    }
    b.is_empty().then_some(out)
}

/// The arguments of `garble-request`: the server name and the request template.
fn decode_garble_request(b: &[u8]) -> Result<(String, Vec<u8>, Vec<Range<usize>>)> {
    let n = usize::from(*b.first().ok_or(MpcError::Malformed("request arguments"))?);
    let name = b.get(1..1 + n).and_then(|s| std::str::from_utf8(s).ok()).ok_or(MpcError::Malformed("request arguments"))?;
    let (text, ranges) = decode_request(&b[1 + n..])?;
    Ok((name.to_string(), text, ranges))
}

/// The prover's side of [`open_relay`]: the address of this session's relay at the seat holding
/// the server connection (at `seat_ip`, the address the prover reaches that seat at), if any.
pub(crate) fn relay_address(session: &mut Session, seat_ip: IpAddr) -> Result<Option<SocketAddr>> {
    let Some(k) = session.config().wire_seat else { return Ok(None) };
    let port = session.parties[0].party.net.recv(k)?;
    let port = u16::from_be_bytes(port.as_slice().try_into().map_err(|_| MpcError::Malformed("relay port"))?);
    Ok(Some(SocketAddr::new(seat_ip, port)))
}

/// At the seat holding the server connection ([`Config::wire_seat`]), at the start of each
/// session: open a relay on `local` (the address the prover reached this seat at) to the notary's
/// own connection to the server, accepting the prover only from `prover`; keep its log in `sp`,
/// where every check of [`crate::relay`] reads it; and tell the prover the relay's port.
pub(crate) fn open_relay(sp: &mut SessionParty, upstream: Option<&str>, addresses: Option<(IpAddr, IpAddr)>) -> Result<()> {
    if sp.cfg.wire_seat != Some(sp.party.me()) {
        return Ok(());
    }
    let upstream = upstream.ok_or(MpcError::Refused(refusal_reason(b"connection not held")))?.to_string();
    let (local, prover) = addresses.ok_or(MpcError::Refused("a seat on a host link cannot hold the server connection"))?;
    let listener = TcpListener::bind((local, 0)).map_err(|_| MpcError::PeerAborted)?;
    let port = listener.local_addr().map_err(|_| MpcError::PeerAborted)?.port();
    let (log, _relay) = crate::relay::spawn_from(listener, upstream, Some(prover)).map_err(|_| MpcError::PeerAborted)?;
    sp.wire_log = Some(log);
    sp.party.net.send(0, port.to_be_bytes().to_vec())
}

/// Start the next session of the same party: keep its links, OT state, pool and tweak counter;
/// move to a fresh session id; reset everything that belonged to the session.
fn renew_party(sp: &mut SessionParty) {
    let n = sp.party.n();
    let (mut nets, _) = local_mesh(n);
    let placeholder = Party::new(nets.swap_remove(sp.party.me()), [0; 32]);
    let mut party = std::mem::replace(&mut sp.party, placeholder);
    party.sid = sha3_256_parts(&[b"pqtlsn/renew", &party.sid]);
    party.wires = Wires::new(n, party.me());
    let (cfg, identity, roster, mut policy) = (sp.cfg, sp.identity.clone(), sp.roster.clone(), sp.policy.clone());
    // The new session validates the server at this party's clock now, not at the time the pair
    // was set up (and signs only at a time the chain is valid: `SessionParty::own_statement`).
    policy.now_unix = crate::quorum::unix_now();
    // The old session state (key shares, pads, records) is dropped, and wiped, here.
    *sp = SessionParty::new(party, cfg, identity, roster, policy);
}

impl Session {
    /// End this session and start the next one between the same parties, paying only the
    /// session's own preprocessing again: links, base OTs and Ferret setup carry over. With a
    /// remote notary, tells it to do the same.
    pub fn renew(&mut self) -> Result<()> {
        if self.config().bind == BindAt::Message {
            return Err(MpcError::Protocol("a prepared session is for one request and is not renewed"));
        }
        if self.remote {
            let cfg = *self.config();
            for seat in 1..cfg.mode.parties() {
                self.parties[0].party.net.send(seat, opcode("renew", &[]))?;
            }
        }
        for sp in &mut self.parties {
            renew_party(sp);
        }
        self.phases.clear();
        // The seat holding the server connection opened a relay for the new session.
        if let Some(at) = self.relay {
            self.relay = relay_address(self, at.ip())?;
        }
        Ok(())
    }
}

/// What the notary serves.
pub struct NotaryConfig {
    /// The notary's own policy for the server name the prover asks it to attest (`None`: refuse).
    pub policy: Box<dyn Fn(&str) -> Option<FlightPolicy> + Send + Sync>,
    pub engines: Vec<Engine>,
    /// The notary's long-term ML-DSA-87 identity: in this process, or a signer process
    /// ([`crate::signer::RemoteSigner`]) so that the serving process holds no key.
    pub identity: std::sync::Arc<dyn crate::identity::Identity>,
    /// What a peer may ask for before it has proved anything.
    pub limits: NotaryLimits,
}

/// Bounds the notary applies to the hello, before any protocol work.
///
/// A connection costs the notary, before the peer has proved anything: two ML-DSA-87 signatures
/// and an ML-KEM-1024 exchange for the sealed link, then the base OTs and the whole session's
/// preprocessing, sized by the peer's `max_request_len` (about 3 s of CPU and 1.6 GB for the
/// authenticated engine, 0.4 s and 0.6 GB for the asymmetric one, per the floor lane's
/// measurements). These bounds keep that cost fixed and attributable; how many connections run
/// at once is the caller's accept loop.
#[derive(Clone, Debug)]
pub struct NotaryLimits {
    /// Largest request the notary preprocesses for. Default: one TLS record of plaintext
    /// (`2^14 - 1` bytes, leaving the content-type byte).
    pub max_request_len: usize,
    /// Serve unsealed links (every MPC message and the released share in the clear on the
    /// network; for measurement on a trusted network only). Default: no.
    pub allow_unsealed: bool,
    /// If set, serve only provers whose ML-DSA-87 key has one of these SHA3-256 digests. The
    /// sealed link then proves possession of the key before any OT or preprocessing.
    pub provers: Option<Vec<[u8; 32]>>,
    /// If set, serve a chain-ordered session only to a prover listed here, and only for a request
    /// whose submitter is the Solana key listed with it: pairs of the SHA3-256 digest of a prover's
    /// ML-DSA-87 key (which the hello proves) and the Solana key it claims requests with (which
    /// the request account names). A request that names its prover can only have been claimed by
    /// that prover (the program refuses any other claim), so the seat then works for it only with
    /// the ML-DSA key its operator knows to be that prover's. Every chain-ordered hello proves the
    /// Solana key already (its submitter signature, [`check_chain_for`]), so a stranger never gets
    /// a session for another's request without this; the list is hardening: the operator's own
    /// choice of provers. Default: none.
    pub prover_accounts: Option<Vec<([u8; 32], [u8; 32])>>,
    /// Bound what one prover key may cost this seat ([`ProverBudget`]), with the ledger the
    /// daemon's sessions share. Default: none.
    pub per_prover: Option<(ProverBudget, Arc<ProverLedger>)>,
    /// Least bucketing parameter `rho` the notary runs the authenticated engine at. Default 40.
    pub min_rho: u32,
    /// Serve the split-hybrid key exchange ([`crate::split_hybrid`]): the prover then holds the
    /// ML-KEM half of the shared secret, and what this notary signs rests on X25519 not being
    /// broken by the prover during the session. Default: no.
    pub split_hybrid: bool,
    /// Leading zero bits of the hello puzzle the prover solves before the notary allocates
    /// anything ([`crate::daemon`] says why). Default 0: none.
    pub puzzle_bits: u8,
    /// Hold the TCP connection to the server for sessions that ask this notary to
    /// ([`Config::wire_seat`]): forward the prover's connection through a relay of its own and
    /// check against its log that exactly the agreed request records went up ([`crate::relay`]).
    /// The server then sees this notary's address. Default: no.
    pub hold_connection: Option<Upstream>,
    /// Serve chain-ordered release ([`crate::chain`]): the chain this notary reads, at the
    /// commitment and from the endpoints its operator chose. Default: none, and chain-ordered
    /// sessions are refused.
    pub chain: Option<crate::chain::ChainSeat>,
    /// Serve [`RequestSplit::ProvedTail`]: this notary holds `CATS_1`, seals the request after the
    /// split and proves its keystream to the prover ([`crate::tailproof`], about 42 bytes and
    /// 10,400 proved AND gates per 64 request bytes). Default: no.
    pub proved_tail: bool,
    /// Serve [`RequestSplit::ProverTail`]: the request ends in a private body the prover seals
    /// alone, which this notary attests only by length. Default: no.
    pub prover_tail: bool,
    /// Hold prepared sessions ([`BindAt::Message`]): sessions whose links, base OTs,
    /// preprocessing, key share and garbled stages are made before a request exists.
    /// Default: none, and such a hello is refused.
    pub prepared: Option<Prepared>,
    /// What runs this seat. What a seat of that kind does not serve of a session is the table's
    /// rule ([`pqtlsn_sol_wire::combos::seat_serves`]), refused at the hello with the table's
    /// message before any switch above is read. A tab has no switches: everything it refuses of
    /// a session's shape it refuses this way. Default: a daemon, which the table lets serve
    /// every session, less what its operator leaves switched off.
    pub kind: pqtlsn_sol_wire::combos::SeatKind,
}

/// What a seat allows of prepared sessions. A session bound at its hello costs the seat nothing
/// until a claimed request and its submitter's signature are shown; a prepared one costs its whole
/// preparation (the figures at [`NotaryLimits`]) for no request at all. So a seat prepares only
/// for a prover key its operator lists ([`NotaryLimits::provers`], [`NotaryLimits::prover_accounts`])
/// or, with `puzzle_bits` set, for whoever solves that puzzle; holds at most `per_key` unbound
/// sessions of one key and `max` in all, each inside the daemon's memory admission like any
/// session; and drops one that is not bound within `ttl`. With [`NotaryLimits::per_prover`], a
/// prepared session that was never bound counts as a failure of the key that prepared it.
///
/// A prepared session exists in memory only. Nothing of it is written: its key share,
/// correlations and Delta are single-use, and a restart drops every one.
#[derive(Clone, Debug)]
pub struct Prepared {
    /// Unbound sessions one prover key (its ML-DSA-87 key's SHA3-256) may hold.
    pub per_key: usize,
    /// Unbound sessions held in all.
    pub max: usize,
    /// How long a session may stay unbound after its hello.
    pub ttl: Duration,
    /// Hello puzzle bits for a prover key the seat does not list; 0: listed keys only.
    pub puzzle_bits: u8,
    /// The count the daemon's sessions share.
    pub held: Arc<PreparedLedger>,
}

impl Prepared {
    /// `per_key` unbound sessions a listed key, `max` in all, each for at most `ttl`.
    #[must_use]
    pub fn new(per_key: usize, max: usize, ttl: Duration) -> Self {
        Self { per_key, max, ttl, puzzle_bits: 0, held: Arc::default() }
    }
}

/// The unbound sessions a seat holds, per prover key.
#[derive(Debug, Default)]
pub struct PreparedLedger {
    held: std::sync::Mutex<std::collections::HashMap<[u8; 32], usize>>,
}

impl PreparedLedger {
    /// Unbound sessions held now.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.lock().map_or(0, |h| h.values().sum())
    }

    /// A place for one more unbound session of `key` under `p`'s caps, until the returned slot drops.
    fn take(self: &Arc<Self>, key: [u8; 32], p: &Prepared) -> std::result::Result<PreparedSlot, &'static [u8]> {
        let mut held = self.held.lock().map_err(|_| &b"busy"[..])?;
        if held.values().sum::<usize>() >= p.max || held.get(&key).copied().unwrap_or(0) >= p.per_key {
            return Err(b"too many prepared sessions");
        }
        *held.entry(key).or_default() += 1;
        Ok(PreparedSlot { ledger: self.clone(), key })
    }
}

/// One unbound session in a [`PreparedLedger`]: its place is free again when it is bound or ends.
struct PreparedSlot {
    ledger: Arc<PreparedLedger>,
    key: [u8; 32],
}

impl Drop for PreparedSlot {
    fn drop(&mut self) {
        if let Ok(mut held) = self.ledger.held.lock() {
            if let Some(n) = held.get_mut(&self.key) {
                *n -= 1;
                if *n == 0 {
                    held.remove(&self.key);
                }
            }
        }
    }
}

/// Where a notary that holds the server connection connects ([`NotaryLimits::hold_connection`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// The server name the prover asked for, resolved by the notary itself, at this port.
    Port(u16),
    /// This address for every server (a test server, or a route the notary's operator chose).
    Address(String),
}

impl Upstream {
    /// The address to connect to for `server_name`.
    #[must_use]
    pub fn address(&self, server_name: &str) -> String {
        match self {
            Self::Port(p) => format!("{server_name}:{p}"),
            Self::Address(a) => a.clone(),
        }
    }
}

/// What one prover key may cost a seat (review 2.2). A prover that runs a session and never seals
/// leaves the seat's work unpaid, and the chain cannot say whose fault an unsealed session was (the
/// prover's walk, the seat's silence, the network), so no fee is attached to an attempt; the
/// operator bounds attempts per key instead. Under chain order the key is the request's submitter,
/// the Solana key the hello proves (a stranger cannot spend another's budget, and a new key must
/// first claim a request on-chain); otherwise the prover's ML-DSA key, which is free to make:
/// without [`NotaryLimits::provers`] these bound one key, and the hello puzzle
/// ([`NotaryLimits::puzzle_bits`]) is what bounds many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProverBudget {
    /// Sessions one key may start per `window`.
    pub sessions: u32,
    /// Sessions of one key that ended without this seat's release, per `window`: past it the key's
    /// hellos are refused until the oldest leaves the window.
    pub failures: u32,
    pub window: Duration,
}

/// The sessions each prover key started within its [`ProverBudget`]'s window, and how each ended
/// (`None` while it runs, then whether this seat released).
#[derive(Debug, Default)]
pub struct ProverLedger {
    seen: std::sync::Mutex<std::collections::HashMap<[u8; 32], Vec<(Instant, Option<bool>)>>>,
}

impl ProverLedger {
    /// Start one more session of the prover key with digest `key` at `now` under `b`, or the
    /// verdict refusing it. A session admitted here is recorded as failed unless
    /// [`ProverLedger::finish`] says it released.
    pub fn admit(&self, key: [u8; 32], b: &ProverBudget, now: Instant) -> std::result::Result<(), &'static [u8]> {
        let mut seen = self.seen.lock().map_err(|_| &b"busy"[..])?;
        seen.retain(|_, v| {
            v.retain(|(t, _)| now.saturating_duration_since(*t) < b.window);
            !v.is_empty()
        });
        let v = seen.entry(key).or_default();
        if v.iter().filter(|(_, o)| *o == Some(false)).count() >= b.failures as usize {
            return Err(b"prover over its failure budget");
        }
        if v.len() >= b.sessions as usize {
            return Err(b"prover over its session rate");
        }
        v.push((now, None));
        Ok(())
    }

    /// The session of `key` admitted at `started` ended: with this seat's release or not.
    pub fn finish(&self, key: [u8; 32], started: Instant, released: bool) {
        if let Ok(mut seen) = self.seen.lock() {
            if let Some(e) = seen.get_mut(&key).and_then(|v| v.iter_mut().find(|(t, o)| *t == started && o.is_none())) {
                e.1 = Some(released);
            }
        }
    }
}

/// A session counted in a [`ProverLedger`]: failed unless marked released before it drops.
struct LedgerEntry<'a> {
    ledger: &'a ProverLedger,
    key: [u8; 32],
    started: Instant,
    released: bool,
}

impl Drop for LedgerEntry<'_> {
    fn drop(&mut self) {
        self.ledger.finish(self.key, self.started, self.released);
    }
}

/// The most puzzle bits a prover agrees to solve (about 2^24 SHA3-256 evaluations, a few seconds).
pub const MAX_PUZZLE_BITS: u8 = 24;

impl Default for NotaryLimits {
    fn default() -> Self {
        Self {
            max_request_len: (1 << 14) - 1,
            allow_unsealed: false,
            provers: None,
            prover_accounts: None,
            per_prover: None,
            min_rho: crate::triple::RHO,
            split_hybrid: false,
            puzzle_bits: 0,
            hold_connection: None,
            chain: None,
            proved_tail: false,
            prover_tail: false,
            prepared: None,
            kind: pqtlsn_sol_wire::combos::SeatKind::Daemon,
        }
    }
}

impl NotaryConfig {
    /// The notary's ML-DSA-87 verification key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.identity.public_key()
    }
}

/// The checks seat `seat` applies to a hello before anything else: the configuration
/// ([`Config::check`]), engine, key exchange, request length, `rho`, sealed links, holding the
/// server connection, the prover's key, and the seat's own policy for the server. On refusal, the
/// verdict to send ([`refusal_reason`] says why).
pub(crate) fn check_hello(
    notary: &NotaryConfig,
    cfg: &Config,
    seat: usize,
    prover_key: &[u8],
    server_name: &str,
) -> std::result::Result<FlightPolicy, &'static [u8]> {
    check_config(notary, cfg, seat, prover_key)?;
    (notary.policy)(server_name).ok_or(b"server not served")
}

/// [`check_hello`] without the server: what a prepared session's hello can be held to.
fn check_config(notary: &NotaryConfig, cfg: &Config, seat: usize, prover_key: &[u8]) -> std::result::Result<(), &'static [u8]> {
    cfg.check_parameters().map_err(|_| &b"invalid configuration"[..])?;
    if let Some(rule) = cfg.refused_by() {
        return Err(rule.name().as_bytes());
    }
    // What a seat of this kind serves of the session is the table's too; after it come this
    // seat's own switches and lists, which are its operator's and not combinations.
    if let Err(rule) = pqtlsn_sol_wire::combos::seat_serves(&cfg.axes(), notary.limits.kind) {
        return Err(rule.name().as_bytes());
    }
    if !notary.engines.contains(&cfg.engine) {
        return Err(b"engine not served");
    }
    if cfg.key_exchange == KeyExchange::SplitHybrid && !notary.limits.split_hybrid {
        return Err(b"key exchange not served");
    }
    let tail_served = match cfg.request_split {
        RequestSplit::ProvedTail { .. } => notary.limits.proved_tail,
        RequestSplit::ProverTail { .. } => notary.limits.prover_tail,
        RequestSplit::Joint | RequestSplit::KeyUpdate { .. } => true,
    };
    if !tail_served {
        return Err(b"tail not served");
    }
    if cfg.max_request_len > notary.limits.max_request_len {
        return Err(b"request too long");
    }
    if cfg.engine == Engine::Authenticated && cfg.rho < notary.limits.min_rho {
        return Err(b"rho out of range");
    }
    if !cfg.seal_links && !notary.limits.allow_unsealed {
        return Err(b"links must be sealed");
    }
    if cfg.wire_seat == Some(seat) && notary.limits.hold_connection.is_none() {
        return Err(b"connection not held");
    }
    if notary.limits.provers.as_ref().is_some_and(|p| !p.contains(&pqtlsn_crypto::keccak::sha3_256(prover_key))) {
        return Err(b"prover not served");
    }
    if cfg.release == crate::quorum::ReleaseOrder::ChainOrdered && notary.limits.chain.is_none() {
        return Err(b"chain order not served");
    }
    Ok(())
}

/// The hello of a prepared session ([`BindAt::Message`]): it names no request, the seat holds
/// such sessions, the configuration is one it serves, and the prover's key (digest `digest`) is
/// one it prepares for. Returns the puzzle bits that key solves: the seat's own for a listed key,
/// [`Prepared::puzzle_bits`] at least for another.
fn check_prepare(
    notary: &NotaryConfig,
    cfg: &Config,
    prover_key: &[u8],
    digest: &[u8; 32],
    server_name: &str,
) -> std::result::Result<u8, &'static [u8]> {
    // A kind of seat that holds no prepared session says so by the table's rule, not a switch.
    if cfg.refused_by().is_none() {
        if let Err(rule) = pqtlsn_sol_wire::combos::seat_serves(&cfg.axes(), notary.limits.kind) {
            return Err(rule.name().as_bytes());
        }
    }
    let Some(prepared) = &notary.limits.prepared else { return Err(b"prepare not served") };
    if cfg.context != [0; 32] || !server_name.is_empty() || cfg.response_check != crate::session::ResponseCheck::Off {
        return Err(b"prepared for a request");
    }
    check_config(notary, cfg, 1, prover_key)?;
    let limits = &notary.limits;
    let paired = limits.prover_accounts.as_ref().map(|a| a.iter().any(|(k, _)| k == digest));
    // A chain-ordered bind is served only to a paired key, where the operator paired keys.
    if cfg.release == crate::quorum::ReleaseOrder::ChainOrdered && paired == Some(false) {
        return Err(b"prepare not served");
    }
    if limits.provers.is_some() || paired == Some(true) {
        Ok(limits.puzzle_bits)
    } else if prepared.puzzle_bits > 0 {
        Ok(prepared.puzzle_bits.max(limits.puzzle_bits))
    } else {
        Err(b"prepare not served")
    }
}

/// The hello's checks that read the chain, run only once the prover has signed the session id
/// and solved the puzzle (review K9: before that an unauthenticated hello would spend this seat's
/// RPC calls): under chain-ordered release the session's request account is claimed and before
/// its deadline, on the chain this seat watches, before anything is allocated (A5).
pub(crate) fn check_chain(notary: &NotaryConfig, cfg: &Config) -> std::result::Result<(), &'static [u8]> {
    check_chain_for(notary, cfg, None, None).map(|_| ())
}

/// [`check_chain`] for the prover whose ML-DSA-87 key has digest `prover`, which sent `proof`, its
/// Solana signature on session `sid` ([`submitter_proof`]): under chain order the request's
/// submitter must have made it (the seat works only for the key the program lets commit), and
/// under [`NotaryLimits::prover_accounts`] be the Solana key listed with `prover`. Returns that
/// submitter under chain order.
///
/// # Seam contract: prover to seat (the hello)
///
/// *The seat guarantees:* a chain-ordered session is admitted only if the table of combinations
/// has it for the request's policy ([`pqtlsn_sol_wire::combos::serve`], through
/// [`crate::chain::Registration::verdict`]), decided before any OT, preprocessing or Jorts leaf
/// is spent on it. The program applies the same function to the statement at `Commit`, so a seat
/// never works for a statement the program refuses for its combination. A refusal's verdict is
/// the rule's name, and the prover reports the rule's message ([`refusal_reason`]).
///
/// *It assumes of the prover:* nothing it does not check. The configuration is the hello's own
/// bytes, and the prover counts as the request's submitter only by its signature on the session.
///
/// *The prover* applies the same table to its own configuration before it dials (`pqtlsn-cli`'s
/// `notarize`), so an honest prover is never refused here for a combination.
///
/// *A breach is caught by* `sol/client/tests/matrix.rs`: `refuse` requires every refused
/// neighbour of a supported combination to be refused by `Config::check` or by
/// [`crate::chain::admit`] (this verdict, applied in process) with the rule's message and no
/// transaction sent, and `backstop` requires the program to refuse that session's statement. The
/// verdict bytes this hello sends are pinned by
/// `tests::a_listed_prover_is_served_only_for_the_requests_it_claimed`.
pub(crate) fn check_chain_for(
    notary: &NotaryConfig,
    cfg: &Config,
    prover: Option<&[u8; 32]>,
    proof: Option<(&[u8; 32], &[u8])>,
) -> std::result::Result<Option<[u8; 32]>, &'static [u8]> {
    if cfg.release == crate::quorum::ReleaseOrder::ChainOrdered {
        let chain = notary.limits.chain.as_ref().ok_or(&b"chain order not served"[..])?;
        let reg = crate::chain::check_registered(&*chain.view, &cfg.context).map_err(|_| &b"request not open"[..])?;
        if !proof.is_some_and(|(sid, sig)| submitter_proven(&reg.submitter, sid, sig)) {
            return Err(b"submitter not proven");
        }
        if let Some(accounts) = &notary.limits.prover_accounts {
            let prover = prover.ok_or(&b"prover not served"[..])?;
            if !accounts.iter().any(|(k, sol)| k == prover && *sol == reg.submitter) {
                return Err(b"prover not the request's submitter");
            }
        }
        // The requester's policy and this session, by the one table every component shares
        // (`pqtlsn_sol_wire::combos::serve`, which the program applies to the statement at
        // `Commit`): the verdict is the name of the rule that refuses.
        if let Err((rule, _)) = reg.verdict(cfg) {
            return Err(rule.as_bytes());
        }
        // The seat fee the request pays is at least the least this seat works for (R6).
        crate::chain::check_seat_fee(&reg, chain.min_seat_fee).map_err(|_| &b"seat fee too low"[..])?;
        // The request's seat holds this seat's key and owner, checked before any work rather than
        // at release (sol-review-3 L7; F7).
        let pk = notary.identity.jorts_public_key().ok_or(&b"not the request's seat"[..])?;
        crate::chain::check_seat(&*chain.view, &reg, &pk, &chain.owner, &notary.identity.public_key()).map_err(|_| &b"not the request's seat"[..])?;
        return Ok(Some(reg.submitter));
    }
    Ok(None)
}

/// What one notarized session did at the notary.
#[derive(Debug)]
pub struct NotaryReport {
    pub cfg: Config,
    pub phases: Vec<Phase>,
    /// The statement it signed, if any.
    pub signed: Option<Vec<u8>>,
}

/// The notary's side of one session on `stream`, until the prover closes the connection.
/// `hook` sees every phase as it completes.
pub fn serve_notary(stream: TcpStream, notary: &NotaryConfig, hook: impl FnMut(&Phase)) -> Result<NotaryReport> {
    serve_notary_admitted(stream, notary, None, hook)
}

/// [`serve_notary`] under a daemon's admission and deadlines ([`crate::daemon`]): the hello, the
/// prover's signature on the session id and its puzzle complete within the hello deadline, the
/// session is admitted only after them, and every phase and every wait between phases has a
/// deadline.
pub fn serve_notary_admitted(
    stream: TcpStream,
    notary: &NotaryConfig,
    daemon: Option<&crate::daemon::DaemonConfig>,
    hook: impl FnMut(&Phase),
) -> Result<NotaryReport> {
    serve_notary_on(stream, notary, daemon.map(|d| d.deadlines), daemon.map(|d| &d.admission), hook)
}

/// [`serve_notary`] on a [`Link`] some host carries (a browser tab's WebSocket to the prover,
/// through a byte-for-byte bridge to the prover's TCP connection): the same hello and session,
/// byte for byte, with frames decoded inside each receive instead of on a reader thread. Such a
/// notary cannot hold the server connection.
pub fn serve_notary_link(link: Box<dyn Link>, notary: &NotaryConfig, hook: impl FnMut(&Phase)) -> Result<NotaryReport> {
    serve_notary_on(LinkStream::new(link), notary, None, None, hook)
}

/// [`serve_notary_link`] under `deadlines`: the whole hello within [`crate::daemon::Deadlines::hello`],
/// each phase and each wait between phases within theirs. A seat that serves one session on a
/// link (a browser tab) has no admission to share, but a prover that stops talking must not hold
/// it for longer than these.
pub fn serve_notary_link_under(
    link: Box<dyn Link>,
    notary: &NotaryConfig,
    deadlines: crate::daemon::Deadlines,
    hook: impl FnMut(&Phase),
) -> Result<NotaryReport> {
    serve_notary_on(LinkStream::new(link), notary, Some(deadlines), None, hook)
}

fn serve_notary_on(
    stream: impl Conn,
    notary: &NotaryConfig,
    deadlines: Option<crate::daemon::Deadlines>,
    admission: Option<&Arc<crate::daemon::Admission>>,
    mut hook: impl FnMut(&Phase),
) -> Result<NotaryReport> {
    let mut stream = Hello::new(stream, deadlines.map(|d| d.hello));
    if read_block(&mut stream, 64).ok().as_deref() != Some(&MAGIC[..]) {
        refuse(&mut stream, b"unknown hello");
        return Err(MpcError::Refused(refusal_reason(b"unknown hello")));
    }
    let cfg_bytes = read_block(&mut stream, 128)?;
    let prover_key = read_block(&mut stream, 4096)?;
    let prover_nonce = read_block(&mut stream, 32)?;
    let server_name = String::from_utf8(read_block(&mut stream, 255)?).map_err(|_| MpcError::Malformed("server name"))?;
    let prover_digest = pqtlsn_crypto::keccak::sha3_256(&prover_key);
    let checked = decode_config(&cfg_bytes).and_then(|cfg| {
        if cfg.mode != Mode::TwoParty {
            return Err(&b"two parties only"[..]);
        }
        // A prepared session: no server yet, and its own admission in place of a request's.
        if cfg.bind == BindAt::Message {
            return check_prepare(notary, &cfg, &prover_key, &prover_digest, &server_name)
                .map(|bits| (cfg, FlightPolicy::web(String::new(), 0), bits));
        }
        check_hello(notary, &cfg, 1, &prover_key, &server_name).map(|p| (cfg, p, notary.limits.puzzle_bits))
    });
    let (cfg, policy, puzzle_bits) = match checked {
        Ok(c) => c,
        Err(verdict) => {
            refuse(&mut stream, verdict);
            return Err(MpcError::Refused(refusal_reason(verdict)));
        }
    };
    write_block(&mut stream, b"ok")?;
    let mut prg = Prg::from_os();
    let nonce = prg.seed();
    let identity = notary.identity.clone();
    write_block(&mut stream, &identity.public_key())?;
    write_block(&mut stream, &nonce)?;
    write_block(&mut stream, &[puzzle_bits])?;
    let sid = session_id(&cfg_bytes, &prover_key, &prover_nonce, &identity.public_key(), &nonce, &server_name);
    // The prover proves its key and pays, before anything is allocated for it.
    let sig = read_block(&mut stream, 8192)?;
    let solution = read_block(&mut stream, 8)?;
    // Under chain order, the prover's Solana signature that it is the request's submitter.
    let chain_ordered = cfg.release == crate::quorum::ReleaseOrder::ChainOrdered;
    // A prepared session shows its request, and the submitter's signature, at its bind.
    let late = cfg.bind == BindAt::Message;
    let submitter_sig = if chain_ordered && !late { read_block(&mut stream, 64)? } else { Vec::new() };
    if !mldsa::verify(&prover_key, &sid, HELLO_CONTEXT, &sig) {
        refuse(&mut stream, b"bad signature");
        return Err(MpcError::Cheat { check: crate::error::Check::Signature, peer: Some(0) });
    }
    let solution = u64::from_le_bytes(solution.as_slice().try_into().map_err(|_| MpcError::Malformed("puzzle solution"))?);
    if !crate::daemon::puzzle_ok(&sid, puzzle_bits, solution) {
        refuse(&mut stream, b"puzzle unsolved");
        return Err(MpcError::Refused(refusal_reason(b"puzzle unsolved")));
    }
    let submitter = match if late {
        Ok(None)
    } else {
        check_chain_for(notary, &cfg, Some(&prover_digest), chain_ordered.then_some((&sid, &submitter_sig[..])))
    } {
        Ok(s) => s,
        Err(verdict) => {
            refuse(&mut stream, verdict);
            return Err(MpcError::Refused(refusal_reason(verdict)));
        }
    };
    // A prepared session's place among the unbound, until it is bound or ends.
    let mut slot = match notary.limits.prepared.as_ref().filter(|_| late) {
        None => None,
        Some(p) => match p.held.take(prover_digest, p) {
            Ok(s) => Some(s),
            Err(verdict) => {
                refuse(&mut stream, verdict);
                return Err(MpcError::Refused(refusal_reason(verdict)));
            }
        },
    };
    // A chain-ordered session counts against the proven submitter, any other against the ML-DSA
    // key; a prepared one against the ML-DSA key until its bind proves a submitter.
    let budget_key = submitter.unwrap_or(prover_digest);
    let mut counted = match &notary.limits.per_prover {
        None => None,
        Some((budget, ledger)) => {
            let started = Instant::now();
            if let Err(verdict) = ledger.admit(budget_key, budget, started) {
                refuse(&mut stream, verdict);
                return Err(MpcError::Refused(refusal_reason(verdict)));
            }
            Some(LedgerEntry { ledger, key: budget_key, started, released: false })
        }
    };
    let _admitted = match admission {
        None => None,
        Some(a) => match a.admit(crate::daemon::session_memory(&cfg)) {
            Ok(a) => Some(a),
            Err(why) => {
                refuse(&mut stream, b"busy");
                return Err(MpcError::Refused(why));
            }
        },
    };
    let addresses = stream.addresses();
    write_block(&mut stream, b"go")?;
    let ttl = notary.limits.prepared.as_ref().filter(|_| late).map(|p| p.ttl);
    if let Some(ttl) = ttl {
        write_block(&mut stream, &u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX).to_be_bytes())?;
    }
    let unbound_until = ttl.map(|t| Instant::now() + t);
    let (net, stats) = stream.into_net(1).map_err(|_| MpcError::PeerAborted)?;
    let bind_key = prover_key.clone();
    let roster = vec![prover_key, identity.public_key()];
    let mut sp = SessionParty::new(Party::new(net, sid), cfg, identity, roster, policy);
    if let Some(chain) = notary.limits.chain.as_ref().filter(|_| chain_ordered && !late) {
        chain.attach(&mut sp);
    }
    let upstream = notary.limits.hold_connection.as_ref().map(|u| u.address(&server_name));
    let mut relay = |sp: &mut SessionParty| open_relay(sp, upstream.as_deref(), addresses);
    // The bind of a prepared session: on the bound configuration, every check this hello runs
    // above for a session bound here, by the same functions; then the verdict.
    let mut bound_entry: Option<LedgerEntry> = None;
    let mut bind = |sp: &mut SessionParty, args: &[u8]| -> Result<()> {
        let mut check = || -> std::result::Result<(), &'static [u8]> {
            if sp.bound() {
                return Err(b"not bound");
            }
            let [binding, sig, proof] = split_blocks::<3>(args).ok_or(&b"malformed binding"[..])?;
            let binding = Binding::decode(binding).ok_or(&b"malformed binding"[..])?;
            let mut bound = sp.cfg;
            if binding.release != bound.release {
                return Err(b"not bound");
            }
            bound.context = binding.context;
            bound.response_check = binding.response_check;
            let policy = check_hello(notary, &bound, 1, &bind_key, &binding.server_name)?;
            let sid = binding.session_id(&sp.party.sid);
            if !mldsa::verify(&bind_key, &sid, BIND_CONTEXT, sig) {
                return Err(b"bad signature");
            }
            let submitter = check_chain_for(notary, &bound, Some(&prover_digest), chain_ordered.then_some((&sid, proof)))?;
            if let (Some(key), Some((budget, ledger))) = (submitter, &notary.limits.per_prover) {
                let started = Instant::now();
                ledger.admit(key, budget, started)?;
                bound_entry = Some(LedgerEntry { ledger, key, started, released: false });
            }
            if let Some(chain) = notary.limits.chain.as_ref().filter(|_| chain_ordered) {
                chain.attach(sp);
            }
            sp.bind(&binding, policy).map_err(|_| &b"bind refused"[..])
        };
        match check() {
            Ok(()) => {
                // Bound: no longer among the unbound. Under chain order the session is counted from
                // here against its proven submitter, and the key that prepared it is not charged for
                // it; any other session stays counted against that key until it ends, a failure
                // unless it releases.
                slot.take();
                if bound_entry.is_some() {
                    if let Some(mut c) = counted.take() {
                        c.released = true;
                    }
                }
                sp.party.net.send(0, b"bound".to_vec())
            }
            Err(verdict) => {
                let _ = sp.party.net.send(0, verdict.to_vec());
                Err(MpcError::Refused(refusal_reason(verdict)))
            }
        }
    };
    let phases = seat_loop(&mut sp, &stats, deadlines, &mut hook, &mut relay, unbound_until, &mut bind)?;
    if let Some(c) = bound_entry.as_mut().or(counted.as_mut()) {
        c.released = phases.iter().any(|p| p.name == "release");
    }
    Ok(NotaryReport { cfg: sp.cfg, phases, signed: sp.signed_statement().map(<[u8]>::to_vec) })
}

/// A seat's side of a session after its hello: run each phase the prover names, under
/// `deadlines`, until the prover hangs up between sessions.
pub(crate) fn seat_loop(
    sp: &mut SessionParty,
    stats: &crate::net::Stats,
    deadlines: Option<crate::daemon::Deadlines>,
    hook: &mut impl FnMut(&Phase),
    start_session: &mut dyn FnMut(&mut SessionParty) -> Result<()>,
    unbound_until: Option<Instant>,
    bind: &mut dyn FnMut(&mut SessionParty, &[u8]) -> Result<()>,
) -> Result<Vec<Phase>> {
    let cfg = sp.cfg;
    start_session(sp)?;
    let mut phases = Vec::new();
    let (mut linked, mut setup, mut released) = (false, false, false);
    // Between sessions (before the first phase, after a release, right after a renew) a hang-up
    // is the normal end of the connection.
    let mut idle = true;
    loop {
        // Between phases: the idle limit; for a prepared session not yet bound, its own limit,
        // counted from its hello, whatever it has prepared by then.
        match (unbound_until.filter(|_| !sp.bound()), deadlines) {
            (Some(until), _) => sp.party.net.set_deadline(Some(until)),
            (None, Some(d)) => sp.party.net.set_deadline(Some(Instant::now() + d.idle)),
            (None, None) if unbound_until.is_some() => sp.party.net.set_deadline(None),
            (None, None) => {}
        }
        let msg = match sp.party.net.recv(0) {
            Ok(m) => m,
            // The prover hangs up after the release: the session is over.
            Err(MpcError::PeerAborted) if released || idle => break,
            Err(e) => return Err(e),
        };
        let (name, args) = parse_opcode(&msg)?;
        let name: &'static str = match name {
            "links" => "links",
            "base-ot" => "base-ot",
            "preprocessing" => "preprocessing",
            "keygen" => "keygen",
            "garble-ahead" => "garble-ahead",
            "bind" => "bind",
            "garble-request" => "garble-request",
            "handshake" => "handshake",
            "server-flight" => "server-flight",
            "ticket" => "ticket",
            "application-keys" => "application-keys",
            "request" => "request",
            "response" => "response",
            "release" => "release",
            // A chain-ordered session is for one request account, named in its configuration.
            "renew" if cfg.release == crate::quorum::ReleaseOrder::ChainOrdered || cfg.bind == BindAt::Message => {
                return Err(MpcError::Refused("a chain-ordered or prepared session is not renewed: a new request is a new session"));
            }
            "renew" => {
                renew_party(sp);
                start_session(sp)?;
                released = false;
                idle = true;
                continue;
            }
            _ => return Err(MpcError::Protocol("unknown phase")),
        };
        // Sealed links first if configured, then OT setup, before any session step.
        if (cfg.seal_links && !linked && name != "links") || (!setup && !matches!(name, "links" | "base-ot")) {
            return Err(MpcError::Protocol("phase out of order"));
        }
        // A prepared session runs nothing of a request before it is bound to one.
        if !sp.bound() && !matches!(name, "links" | "base-ot" | "preprocessing" | "keygen" | "garble-ahead" | "garble-request" | "bind") {
            return Err(MpcError::Refused("bind the session to its request before the handshake"));
        }
        if unbound_until.is_some_and(|u| !sp.bound() && Instant::now() >= u) {
            return Err(MpcError::Refused("the prepared session was not bound within the seat's limit"));
        }
        idle = false;
        if let Some(d) = deadlines {
            // Under chain order the release also waits for the finalized commitment.
            let wait = if name == "release" && cfg.release == crate::quorum::ReleaseOrder::ChainOrdered { sp.chain_poll.1 } else { Duration::ZERO };
            // The floor, plus time for the phase's bytes at the slowest honest rate.
            sp.party.net.set_phase_deadline(Instant::now() + d.phase + wait, d.phase_rate);
        }
        let before = stats.snapshot();
        let start = Instant::now();
        stats.mark(name);
        let r = match name {
            "links" => sp.link().map(|()| linked = true),
            "base-ot" => sp.setup_ot().map(|()| setup = true),
            "preprocessing" => sp.preprocess(),
            "keygen" => sp.keygen().map(drop),
            "garble-ahead" => sp.garble_ahead(),
            "bind" => bind(sp, args),
            "garble-request" => decode_garble_request(args).and_then(|(server, text, ranges)| sp.garble_request(&server, &text, &ranges)),
            "handshake" => sp.handshake(None).map(drop),
            "server-flight" => sp.server_flight(None).map(drop),
            // The resumption engine: the notary's ticket connection, relayed by the prover.
            "ticket" => crate::resumption::ticket(sp, None).map(drop),
            "application-keys" => sp.application_keys().map(drop),
            "request" => decode_request(args).and_then(|(text, ranges)| sp.encrypt_request(&text, &ranges).map(drop)),
            "response" => sp.response(None).map(drop),
            _ => {
                // The seat reads the statement from the prover and compares it with its own.
                sp.commit_release(None).map(|_| released = true)
            }
        };
        if r.is_err() {
            sp.party.net.abort();
        }
        r?;
        let phase = Phase { name, wall: start.elapsed(), traffic: stats.snapshot().since(&before) };
        hook(&phase);
        phases.push(phase);
    }
    Ok(phases)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review 2.2: one prover key's sessions are bounded per window, and so are those that ended
    /// without this seat's release; a failure leaves the window with time, and other keys are
    /// counted apart.
    #[test]
    fn a_prover_key_is_held_to_its_session_rate_and_failure_budget() {
        let b = ProverBudget { sessions: 3, failures: 2, window: Duration::from_secs(60) };
        let l = ProverLedger::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let (k, other) = ([1; 32], [2; 32]);
        // Two sessions that never released, one that did.
        l.admit(k, &b, at(0)).unwrap();
        l.finish(k, at(0), false);
        l.admit(k, &b, at(1)).unwrap();
        l.finish(k, at(1), true);
        assert_eq!(l.admit(k, &b, at(2)), Ok(()));
        // Running counts toward the rate; three in the window.
        assert_eq!(l.admit(k, &b, at(3)), Err(&b"prover over its session rate"[..]));
        l.finish(k, at(2), false);
        assert_eq!(l.admit(k, &b, at(4)), Err(&b"prover over its failure budget"[..]));
        assert_eq!(l.admit(other, &b, at(4)), Ok(()), "another key is counted apart");
        // The first failure leaves the window: one failure, two sessions in it.
        assert_eq!(l.admit(k, &b, at(60)), Ok(()));
        // An entry dropped without a release counts as a failure.
        {
            let _e = LedgerEntry { ledger: &l, key: other, started: at(4), released: false };
        }
        let one = ProverBudget { failures: 1, ..b };
        assert_eq!(l.admit(other, &one, at(5)), Err(&b"prover over its failure budget"[..]));
    }

    /// Item 6: under `prover_accounts` a chain-ordered session is served only to a listed prover
    /// key, and only for a request whose submitter (the named prover, when the request names one)
    /// is the Solana key its operator listed with it.
    #[test]
    fn a_listed_prover_is_served_only_for_the_requests_it_claimed() {
        let fake = Arc::new(crate::chain::FakeChain::default());
        let (my_seed, their_seed) = ([5u8; 32], [6u8; 32]);
        let solana = |seed: &[u8; 32]| ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let (mine, theirs) = (solana(&my_seed), solana(&their_seed));
        fake.register([9; 32], mine, 1_000, [0; 32]);
        fake.register([8; 32], theirs, 1_000, [0; 32]);
        let seat = crate::chain::ChainSeat {
            view: fake.clone(),
            poll: Duration::from_millis(10),
            timeout: Duration::from_millis(10),
            releaser: None,
            owner: [0; 32],
            min_seat_fee: 0,
        };
        let key = [7u8; 32];
        let notary = served(NotaryLimits { chain: Some(seat), prover_accounts: Some(vec![(key, mine)]), ..NotaryLimits::default() });
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.release = crate::quorum::ReleaseOrder::ChainOrdered;
        let sid = [0x51; 32];
        let check = |context: [u8; 32], prover: Option<&[u8; 32]>| {
            let mut c = cfg;
            c.context = context;
            // Each request proven by its own submitter: only the listing decides here.
            let proof = submitter_proof(if context == [9; 32] { &my_seed } else { &their_seed }, &sid);
            check_chain_for(&notary, &c, prover, Some((&sid, &proof)))
        };
        let not_submitter: &[u8] = b"prover not the request's submitter";
        assert_eq!(check([8; 32], Some(&key)), Err(not_submitter), "another key's claim");
        assert_eq!(check([9; 32], Some(&[3; 32])), Err(not_submitter), "an unlisted prover key");
        assert_eq!(check([9; 32], None), Err(&b"prover not served"[..]), "no prover key (the mesh path)");
        // Its own claim passes this check (and meets the next: the seat holds no Jorts key here).
        assert_ne!(check([9; 32], Some(&key)), Err(not_submitter));
        assert!(REFUSALS.iter().any(|(v, _)| *v == not_submitter));
        // System read F4: its own claim, in a suite the program never commits, is refused at the
        // hello, before any work.
        let mut aes = cfg;
        aes.context = [9; 32];
        aes.suite = CipherSuite::Aes128GcmSha256;
        let proof = submitter_proof(&my_seed, &sid);
        let never = pqtlsn_sol_wire::combos::Rule::ChainSuite;
        assert_eq!(check_chain_for(&notary, &aes, Some(&key), Some((&sid, &proof))), Err(never.name().as_bytes()));
        assert_eq!(refusal_reason(never.name().as_bytes()), never.why(), "the prover reports the table's message");
        // And before the chain is read at all: the configuration by itself is the table's refusal.
        assert_eq!(check_hello(&notary, &aes, 1, b"k", "a.test").err(), Some(never.name().as_bytes()));
    }

    /// Review K9 (Kimi, product path): the seat reads the chain for a hello only once the prover
    /// has signed the session id and solved the puzzle; a hello with a bad signature, past every
    /// check that needs no chain, costs the seat no read at all.
    #[test]
    fn the_chain_is_read_only_after_the_provers_signature_and_puzzle() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct Counting(crate::chain::FakeChain, AtomicUsize);
        impl crate::chain::ChainView for Counting {
            fn cluster(&self) -> crate::chain::Cluster {
                self.0.cluster()
            }
            fn account(&self, a: &[u8; 32]) -> Result<Option<Vec<u8>>> {
                self.1.fetch_add(1, SeqCst);
                self.0.account(a)
            }
            fn slot(&self) -> Result<u64> {
                self.1.fetch_add(1, SeqCst);
                self.0.slot()
            }
        }
        let view = Arc::new(Counting(crate::chain::FakeChain::default(), AtomicUsize::new(0)));
        let seat = crate::chain::ChainSeat {
            view: view.clone(),
            poll: Duration::from_millis(10),
            timeout: Duration::from_millis(10),
            releaser: None,
            owner: [0; 32],
            min_seat_fee: 0,
        };
        let notary = Arc::new(served(NotaryLimits { chain: Some(seat), ..NotaryLimits::default() }));
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.release = crate::quorum::ReleaseOrder::ChainOrdered;
        cfg.context = [9; 32];
        // The request's submitter is a Solana (Ed25519) key; another key's signature, or none,
        // gets no session for it.
        let (claimant, stranger) = ([0x41u8; 32], [0x42u8; 32]);
        let submitter = ed25519_dalek::SigningKey::from_bytes(&claimant).verifying_key().to_bytes();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let n2 = notary.clone();
        std::thread::spawn(move || {
            for s in l.incoming().take(5) {
                let _ = serve_notary(s.unwrap(), &n2, |_| {});
            }
        });
        let id = mldsa::SigningKey::from_seed(&[2; 32]);
        // `solana`: the Solana key that signs the session id after the puzzle (none: an empty block).
        let hello_as = |good: bool, solana: Option<&[u8; 32]>| -> Vec<u8> {
            let mut s = TcpStream::connect(at).unwrap();
            let cfg_bytes = encode_config(&cfg);
            let nonce = [3u8; 32];
            for b in [&MAGIC[..], &cfg_bytes, &id.public_key(), &nonce, b"a.test"] {
                write_block(&mut s, b).unwrap();
            }
            assert_eq!(read_block(&mut s, 256).unwrap(), b"ok", "past every check that needs no chain");
            let (key, their_nonce) = (read_block(&mut s, 4096).unwrap(), read_block(&mut s, 32).unwrap());
            let bits = read_block(&mut s, 1).unwrap()[0];
            let sid = session_id(&cfg_bytes, &id.public_key(), &nonce, &key, &their_nonce, "a.test");
            let signed = if good { sid } else { [0; 32] };
            write_block(&mut s, &id.sign(&signed, HELLO_CONTEXT, &mut Prg::from_os())).unwrap();
            write_block(&mut s, &crate::daemon::solve_puzzle(&sid, bits).to_le_bytes()).unwrap();
            write_block(&mut s, &solana.map_or_else(Vec::new, |k| submitter_proof(k, &sid).to_vec())).unwrap();
            read_block(&mut s, 256).unwrap_or_default()
        };
        let hello = |good: bool| hello_as(good, Some(&claimant));
        let verdict = hello(false);
        assert_eq!(verdict, b"bad signature");
        assert_eq!(view.1.load(SeqCst), 0, "no chain read for an unauthenticated hello");
        let verdict = hello(true);
        assert_eq!(verdict, b"request not open", "the request is read once the prover proved itself");
        assert!(view.1.load(SeqCst) > 0);
        // Claimed by `claimant`: a hello without its Solana signature, or with another key's, is
        // refused before admission; the claimant's passes to the checks after it (this seat holds
        // no Jorts key, so it is not the request's seat).
        view.0.register([9; 32], submitter, 1_000, [0; 32]);
        assert_eq!(hello_as(true, None), b"submitter not proven", "no Solana signature");
        assert_eq!(hello_as(true, Some(&stranger)), b"submitter not proven", "a stranger's");
        assert_eq!(hello_as(true, Some(&claimant)), b"not the request's seat", "the claimant's: past the submitter check");
    }

    /// Review K8 (Kimi, product path): a seat that accepts the connection and never answers ends
    /// the prover's attempt at the hello limit, instead of holding it (and a pool daemon) forever.
    #[test]
    fn a_silent_seat_ends_the_provers_hello() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let held = std::thread::spawn(move || l.accept().map(|(s, _)| s));
        let cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let stream = TcpStream::connect(at).unwrap();
        let start = Instant::now();
        let id = mldsa::SigningKey::generate(&mut Prg::from_os());
        let r = connect_prover_within(
            cfg,
            FlightPolicy::web("example.com".to_string(), 0),
            stream,
            id,
            None,
            SeatKey::AsPresented,
            Duration::from_millis(300),
        );
        assert!(r.is_err());
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
        drop(held.join());
    }

    /// Finding F1 of the whole-system read: the prover took the seat's link key from the hello, so
    /// whoever answered was the seat. A far end that answers the hello with a key of its own is
    /// now refused by a prover that named its seat, and gets nothing from it after the hello's
    /// opening blocks: no signature on the session id, by the prover's key or the submitter's. The
    /// same far end is accepted by a prover that names the key it presents (so the refusal is the
    /// key's doing), and a chain-ordered session does not start without the chain's key.
    #[test]
    fn a_prover_refuses_a_far_end_that_is_not_its_seat_before_it_signs() {
        let seat = mldsa::SigningKey::from_seed(&[1; 32]);
        let impostor = mldsa::SigningKey::from_seed(&[0x66; 32]).public_key();
        let (seat_chain, seat_sha3) = (crate::chain::link_key_hash(&seat.public_key()), pqtlsn_crypto::keccak::sha3_256(&seat.public_key()));
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.release = crate::quorum::ReleaseOrder::ChainOrdered;
        cfg.context = [9; 32];
        // The far end: reads the prover's opening blocks, answers `ok` with `key`, a nonce and no
        // puzzle, then counts every byte the prover still sends before it hangs up (`None`: the
        // prover hung up without a hello).
        let far_end = |key: Vec<u8>| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = l.local_addr().unwrap();
            let t = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                for max in [64, 128, 4096, 32, 255] {
                    read_block(&mut s, max).ok()?;
                }
                // A prover that refuses the key hangs up at once: what it no longer reads is lost.
                for b in [&b"ok"[..], &key, &[7u8; 32], &[0u8]] {
                    let _ = write_block(&mut s, b);
                }
                let mut rest = Vec::new();
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let _ = s.read_to_end(&mut rest);
                Some(rest.len())
            });
            (at, t)
        };
        let run = |cfg: Config, key: Vec<u8>, pin: SeatKey| {
            let (at, t) = far_end(key);
            let id = mldsa::SigningKey::from_seed(&[2; 32]);
            let policy = FlightPolicy::web("a.test".to_string(), 0);
            let r = connect_prover_within(cfg, policy, TcpStream::connect(at).unwrap(), id, Some([5; 32]), pin, Duration::from_secs(1));
            (r.err(), t.join().unwrap())
        };
        // Another key than the seat's, under the chain's name for it and under an operator's pin.
        for pin in [SeatKey::OnChain(seat_chain), SeatKey::Sha3(seat_sha3)] {
            let mut c = cfg;
            if matches!(pin, SeatKey::Sha3(_)) {
                c.release = crate::quorum::ReleaseOrder::Relayed;
            }
            let (err, sent) = run(c, impostor.clone(), pin);
            assert_eq!(err, Some(MpcError::Refused(NOT_THE_SEAT)), "{pin:?}");
            assert_eq!(sent, Some(0), "nothing follows the opening blocks: {pin:?}");
        }
        // The seat's own key passes the hello: the prover signs and pays (the far end here then
        // goes silent, and holding no key would fail the sealed link).
        let (err, sent) = run(cfg, seat.public_key(), SeatKey::OnChain(seat_chain));
        assert_ne!(err, Some(MpcError::Refused(NOT_THE_SEAT)));
        assert!(sent.is_some_and(|n| n > mldsa::SIG_LEN), "the session id was signed for the seat: {sent:?} bytes");
        // The two digests are not each other's.
        let (err, _) = run(cfg, seat.public_key(), SeatKey::OnChain(seat_sha3));
        assert_eq!(err, Some(MpcError::Refused(NOT_THE_SEAT)));
        // Chain order with no key from the chain, or with an operator's pin in its place, does
        // not connect at all; nor does a named seat over unsealed links.
        for pin in [SeatKey::AsPresented, SeatKey::Sha3(seat_sha3)] {
            let (err, sent) = run(cfg, seat.public_key(), pin);
            assert!(matches!(err, Some(MpcError::Protocol(_))), "{pin:?}: {err:?}");
            assert_eq!(sent, None);
        }
        let mut unsealed = cfg;
        unsealed.seal_links = false;
        let (err, sent) = run(unsealed, seat.public_key(), SeatKey::OnChain(seat_chain));
        assert!(matches!(err, Some(MpcError::Protocol(_))), "{err:?}");
        assert_eq!(sent, None);
    }

    #[test]
    fn opcodes_and_request_arguments_round_trip_and_reject_garbage() {
        let m = opcode("request", b"xyz");
        assert_eq!(parse_opcode(&m).unwrap(), ("request", &b"xyz"[..]));
        assert!(parse_opcode(&[9, b'a']).is_err());
        let text = b"GET / HTTP/1.1\r\nAuthorization: \0\0\0\0\r\n\r\n".to_vec();
        let r = 31..35;
        let enc = pqtlsn_tls::request::encode_template(&text, std::slice::from_ref(&r));
        assert_eq!(decode_request(&enc).unwrap(), (text.clone(), vec![r]));
        // A private range over bytes the notary can read, or out of bounds, is refused.
        assert!(decode_request(&pqtlsn_tls::request::encode_template(&text, &[0..3])).is_err());
        assert!(decode_request(&pqtlsn_tls::request::encode_template(&text, &[30..99])).is_err());
        let mut long = enc.clone();
        long.push(0);
        assert!(decode_request(&long).is_err());
    }

    /// Every field of the configuration, as one value of the comparable tuple.
    fn fields(c: &Config) -> String {
        let Config {
            group,
            suite,
            mode,
            engine,
            seal_links,
            max_request_len,
            keygen,
            context,
            rho,
            key_exchange,
            request_split,
            wire_seat,
            release,
            response_check,
            bind,
        } = c;
        format!(
            "{group:?} {suite:?} {mode:?} {engine:?} {seal_links} {max_request_len} {keygen:?} {context:?} {rho} {key_exchange:?} {request_split:?} {wire_seat:?} {release:?} {response_check:?} {bind:?}"
        )
    }

    /// Configurations that differ from a base in every field, one at a time, among them each
    /// value of every enumerated field.
    fn variants() -> Vec<Config> {
        let base = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let with = |f: &dyn Fn(&mut Config)| {
            let mut c = base;
            f(&mut c);
            c
        };
        vec![
            base,
            with(&|c| c.group = NamedGroup::MlKem1024),
            with(&|c| c.suite = CipherSuite::Aes256GcmSha384),
            with(&|c| c.mode = Mode::Quorum { seats: 3, threshold: 2 }),
            with(&|c| c.engine = Engine::Asymmetric),
            with(&|c| c.engine = Engine::Resumption),
            with(&|c| c.seal_links = false),
            with(&|c| c.max_request_len = 77_777),
            with(&|c| c.keygen = Keygen::SplitCbd1),
            with(&|c| c.context = [0xc7; 32]),
            with(&|c| c.rho = 64),
            with(&|c| c.key_exchange = KeyExchange::SplitHybrid),
            with(&|c| c.request_split = RequestSplit::KeyUpdate { ask_server: false }),
            with(&|c| c.request_split = RequestSplit::KeyUpdate { ask_server: true }),
            with(&|c| c.request_split = RequestSplit::ProvedTail { ask_server: false }),
            with(&|c| c.request_split = RequestSplit::ProvedTail { ask_server: true }),
            with(&|c| c.request_split = RequestSplit::ProverTail { ask_server: false }),
            with(&|c| c.request_split = RequestSplit::ProverTail { ask_server: true }),
            with(&|c| c.wire_seat = Some(1)),
            with(&|c| c.release = crate::quorum::ReleaseOrder::ChainOrdered),
            with(&|c| c.bind = BindAt::Message),
            with(&|c| {
                c.release = crate::quorum::ReleaseOrder::ChainOrdered;
                c.response_check = crate::session::ResponseCheck::Tags;
            }),
            with(&|c| {
                c.release = crate::quorum::ReleaseOrder::ChainOrdered;
                c.response_check = crate::session::ResponseCheck::TagsAndClose;
            }),
            with(&|c| {
                c.mode = Mode::Quorum { seats: 4, threshold: 3 };
                c.wire_seat = Some(3);
            }),
        ]
    }

    /// Every field the two sides must agree on crosses the hello and reads back as sent; the
    /// encoding of each variant is distinct (so it is in the session id); another version, a
    /// wrong length or an unknown enumerated value is refused, not read as a default.
    #[test]
    fn every_configuration_field_round_trips_in_the_hello() {
        let vs = variants();
        let mut seen = std::collections::HashSet::new();
        for c in &vs {
            let b = encode_config(c);
            assert_eq!(b.len(), CONFIG_LEN);
            assert_eq!(fields(&decode_config(&b).unwrap()), fields(c));
            assert!(seen.insert(b), "two configurations encode alike: {}", fields(c));
        }
        let b = encode_config(&vs[0]);
        let with = |i: usize, x: u8| {
            let mut v = b.clone();
            v[i] = x;
            decode_config(&v).err()
        };
        assert_eq!(with(0, 2), Some(&b"configuration version"[..]));
        assert_eq!(decode_config(&b[..CONFIG_LEN - 1]).err(), Some(&b"malformed configuration"[..]));
        for (at, x) in [(5, 0), (10, 2), (44, 2), (45, 7), (48, 2)] {
            assert_eq!(with(at, x), Some(&b"malformed configuration"[..]), "byte {at} = {x}");
        }
    }

    /// A seat serving `sessions` connections one after another, each to its end; their results.
    fn seat(limits: NotaryLimits, sessions: usize) -> (SocketAddr, std::thread::JoinHandle<Vec<Result<NotaryReport>>>) {
        let notary = served(limits);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            std::thread::scope(|s| {
                let hs: Vec<_> = (0..sessions).map(|_| l.accept().unwrap().0).map(|c| s.spawn(|| serve_notary(c, &notary, |_| {}))).collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            })
        });
        (at, t)
    }

    fn prover_key() -> mldsa::SigningKey {
        mldsa::SigningKey::from_seed(&[2; 32])
    }

    fn prepared_limits(p: Prepared) -> NotaryLimits {
        NotaryLimits {
            prepared: Some(p),
            provers: Some(vec![pqtlsn_crypto::keccak::sha3_256(&prover_key().public_key())]),
            ..NotaryLimits::default()
        }
    }

    fn asymmetric() -> Config {
        let mut c = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        c.engine = Engine::Asymmetric;
        c
    }

    fn binding(server: &str) -> Binding {
        Binding {
            context: [0x21; 32],
            template: [0x22; 32],
            release: crate::quorum::ReleaseOrder::Relayed,
            response_check: crate::session::ResponseCheck::Off,
            server_name: server.to_string(),
        }
    }

    /// A binding reads back as sent, nothing else decodes, and the bound session id names every
    /// field of it and the prepared session.
    #[test]
    fn a_binding_round_trips_and_the_bound_session_id_names_every_field() {
        let b = binding("a.test");
        let e = b.encode();
        assert_eq!(Binding::decode(&e), Some(b.clone()));
        for cut in [0, 1, 67, e.len() - 1] {
            assert_eq!(Binding::decode(&e[..cut]), None, "{cut}");
        }
        let mut long = e.clone();
        long.push(0);
        assert_eq!(Binding::decode(&long), None);
        let mut v = e.clone();
        v[0] = 2;
        assert_eq!(Binding::decode(&v), None, "another version");
        for at in [65, 66] {
            let mut v = e.clone();
            v[at] = 9;
            assert_eq!(Binding::decode(&v), None, "an unknown enumerated value at {at}");
        }
        let sid = [7u8; 32];
        let base = b.session_id(&sid);
        assert_ne!(base, sid);
        let others = [
            Binding { context: [0x31; 32], ..b.clone() },
            Binding { template: [0x32; 32], ..b.clone() },
            Binding { release: crate::quorum::ReleaseOrder::ChainOrdered, ..b.clone() },
            Binding { response_check: crate::session::ResponseCheck::Tags, ..b.clone() },
            Binding { server_name: "b.test".into(), ..b.clone() },
        ];
        for o in &others {
            assert_ne!(o.session_id(&sid), base, "{o:?}");
        }
        assert_ne!(b.session_id(&[8; 32]), base, "another prepared session");
    }

    /// Who may prepare. A seat that holds no prepared sessions refuses the hello; one that does
    /// refuses a key it does not list unless its operator set a puzzle for strangers; and a hello
    /// that already names a request or a server is not a prepared one.
    #[test]
    fn a_seat_prepares_only_for_a_listed_key_or_against_its_puzzle() {
        let p = || Prepared::new(1, 1, Duration::from_secs(30));
        let stranger = || mldsa::SigningKey::from_seed(&[3; 32]);
        let listed_other = Some(vec![[9u8; 32]]);
        let pairs = Some(vec![([9u8; 32], [1u8; 32])]);
        let digest = pqtlsn_crypto::keccak::sha3_256(&stranger().public_key());
        let cases: Vec<(NotaryLimits, Option<&str>)> = vec![
            (NotaryLimits::default(), Some(refusal_reason(b"prepare not served"))),
            (NotaryLimits { prepared: Some(p()), ..NotaryLimits::default() }, Some(refusal_reason(b"prepare not served"))),
            (NotaryLimits { prepared: Some(p()), provers: listed_other, ..NotaryLimits::default() }, Some(refusal_reason(b"prover not served"))),
            (NotaryLimits { prepared: Some(Prepared { puzzle_bits: 6, ..p() }), ..NotaryLimits::default() }, None),
            (NotaryLimits { prepared: Some(p()), provers: Some(vec![digest]), ..NotaryLimits::default() }, None),
            (NotaryLimits { prepared: Some(p()), prover_accounts: Some(vec![(digest, [1; 32])]), ..NotaryLimits::default() }, None),
            // Paired keys only, where the operator paired keys: a stranger's puzzle buys nothing
            // (the pairing is read under chain order, which this seat does not serve: the first refusal).
            (NotaryLimits { prepared: Some(Prepared { puzzle_bits: 6, ..p() }), prover_accounts: pairs, ..NotaryLimits::default() }, None),
        ];
        for (i, (limits, want)) in cases.into_iter().enumerate() {
            let (at, t) = seat(limits, 1);
            let r = prepare_prover(asymmetric(), TcpStream::connect(at).unwrap(), stranger(), SeatKey::AsPresented);
            match want {
                Some(why) => assert_eq!(r.err(), Some(MpcError::Refused(why)), "case {i}"),
                None => assert!(r.is_ok_and(|s| !s.bound() && s.unbound_for().is_some()), "case {i}"),
            }
            drop(t.join());
        }
        // A hello that names a request, a server or a response check is not a prepared session's.
        let mut named = prepared_config(asymmetric());
        named.context = [1; 32];
        let (at, t) = seat(prepared_limits(p()), 4);
        let r =
            connect_prover_on(named, FlightPolicy::web(String::new(), 0), TcpStream::connect(at).unwrap(), prover_key(), None, SeatKey::AsPresented);
        assert!(matches!(r, Err(MpcError::Protocol(_))), "the prover's own side refuses first");
        let r = connect_prover_on(
            prepared_config(asymmetric()),
            FlightPolicy::web("a.test".to_string(), 0),
            TcpStream::connect(at).unwrap(),
            prover_key(),
            None,
            SeatKey::AsPresented,
        );
        assert!(matches!(r, Err(MpcError::Protocol(_))));
        // The seat's side, for a prover that sends it anyway.
        let seat_says = |cfg: &Config, server: &str| {
            let mut s = TcpStream::connect(at).unwrap();
            for b in [&MAGIC[..], &encode_config(cfg), &prover_key().public_key(), &[3u8; 32], server.as_bytes()] {
                write_block(&mut s, b).unwrap();
            }
            read_block(&mut s, 256).unwrap()
        };
        assert_eq!(seat_says(&named, ""), b"prepared for a request");
        assert_eq!(seat_says(&prepared_config(asymmetric()), "a.test"), b"prepared for a request");
        drop(t.join());
    }

    /// The seat's state machine for a prepared session, each case on its own session through its
    /// links and base OTs: nothing of a request runs before the bind; a bind for a server the seat
    /// does not attest, under another release order, or with another key's signature is refused
    /// with its verdict and ends the session; a bind is taken once; and a bound session's place
    /// among the unbound is free again.
    #[test]
    fn a_prepared_session_runs_nothing_before_its_bind_and_is_bound_once() {
        let prepared = Prepared::new(1, 1, Duration::from_secs(60));
        let held = prepared.held.clone();
        let mut limits = prepared_limits(prepared);
        limits.per_prover = None;
        let notary_policy: Box<dyn Fn(&str) -> Option<FlightPolicy> + Send + Sync> =
            Box::new(|name| (name == "a.test").then(|| FlightPolicy::web(name.to_string(), 0)));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let notary = NotaryConfig { policy: notary_policy, ..served(limits) };
        let (tx, results) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for c in l.incoming().take(5) {
                tx.send(serve_notary(c.unwrap(), &notary, |_| {}).map(|r| r.phases.iter().map(|p| p.name).collect::<Vec<_>>())).unwrap();
            }
        });
        let start = || {
            let mut s = prepare_prover(asymmetric(), TcpStream::connect(at).unwrap(), prover_key(), SeatKey::AsPresented).unwrap();
            s.setup().unwrap();
            s
        };
        let policy = |name: &str| FlightPolicy::web(name.to_string(), 0);
        let bind_args = |s: &Session, b: &Binding, signer: &mldsa::SigningKey| {
            let sig = signer.sign(&b.session_id(&s.parties[0].party.sid), BIND_CONTEXT, &mut Prg::from_os());
            let mut args = Vec::new();
            for part in [b.encode().as_slice(), &sig, &[]] {
                args.extend_from_slice(&(part.len() as u32).to_be_bytes());
                args.extend_from_slice(part);
            }
            args
        };
        let raw = |s: &mut Session, name: &str, args: &[u8]| {
            s.parties[0].party.net.send(1, opcode(name, args)).unwrap();
            s.parties[0].party.net.recv(1)
        };
        let refused = |why: &'static str| Err::<Vec<&'static str>, _>(MpcError::Refused(why));

        // 1. A handshake before the bind: refused by the prover's own party, and by the seat.
        let mut s = start();
        assert_eq!(held.held(), 1);
        let none: Option<(&[u8], &[u8])> = None;
        assert_eq!(s.parties[0].handshake(none).err(), Some(MpcError::Refused("bind the session to its request before the handshake")));
        assert!(raw(&mut s, "handshake", &[]).is_err(), "the seat ends the session");
        assert_eq!(results.recv().unwrap(), refused("bind the session to its request before the handshake"));
        assert_eq!(held.held(), 0, "an ended session holds no place");

        // 2. A server the seat does not attest.
        let mut s = start();
        let r = bind_prover(&mut s, &binding("b.test"), policy("b.test"), None, SeatKey::AsPresented);
        assert_eq!(r.err(), Some(MpcError::Refused(refusal_reason(b"server not served"))));
        assert_eq!(results.recv().unwrap(), refused(refusal_reason(b"server not served")));

        // 3. Another release order than the session was prepared under (sent raw: the prover's
        //    own party refuses to send it), then another key's signature on the bound id.
        let mut s = start();
        let other = Binding { release: crate::quorum::ReleaseOrder::ChainOrdered, ..binding("a.test") };
        assert_eq!(
            bind_prover(&mut s, &other, policy("a.test"), None, SeatKey::AsPresented).err(),
            Some(MpcError::Refused("the release order is fixed when a session is prepared"))
        );
        let args = bind_args(&s, &other, &prover_key());
        assert_eq!(raw(&mut s, "bind", &args).unwrap(), b"not bound");
        assert_eq!(results.recv().unwrap(), refused(refusal_reason(b"not bound")));
        let mut s = start();
        let args = bind_args(&s, &binding("a.test"), &mldsa::SigningKey::from_seed(&[0x66; 32]));
        assert_eq!(raw(&mut s, "bind", &args).unwrap(), b"bad signature");
        assert_eq!(results.recv().unwrap(), refused(refusal_reason(b"bad signature")));

        // 4. Bound: the session id is the binding's, the place among the unbound is free, the
        //    seat was told the same, and a second bind (the same bytes, replayed) is refused.
        let mut s = start();
        let prepared_sid = s.parties[0].party.sid;
        let b = binding("a.test");
        let replay = bind_args(&s, &b, &prover_key());
        assert_eq!(held.held(), 1);
        bind_prover(&mut s, &b, policy("a.test"), None, SeatKey::AsPresented).unwrap();
        assert!(s.bound() && s.unbound_for().is_none());
        assert_eq!(s.parties[0].party.sid, b.session_id(&prepared_sid));
        assert_eq!(s.config().context, b.context);
        assert_eq!(held.held(), 0, "a bound session is not among the unbound");
        assert_eq!(bind_prover(&mut s, &b, policy("a.test"), None, SeatKey::AsPresented).err(), Some(MpcError::Refused("a session is bound once")));
        assert_eq!(raw(&mut s, "bind", &replay).unwrap(), b"not bound");
        assert_eq!(results.recv().unwrap(), refused(refusal_reason(b"not bound")));
        // A prepared session is for one request: no renew.
        assert!(matches!(s.renew(), Err(MpcError::Protocol(_))));
    }

    /// The caps on unbound sessions and their limit in time: one key holds `per_key`, the seat
    /// `max`; a session not bound within the seat's limit is dropped by the seat, and its place
    /// is free again. With a per-prover budget, the never-bound session is that key's failure.
    #[test]
    fn unbound_sessions_are_capped_per_key_and_in_all_and_dropped_at_their_limit() {
        let key2 = || mldsa::SigningKey::from_seed(&[4; 32]);
        let key3 = || mldsa::SigningKey::from_seed(&[5; 32]);
        let digest = |k: &mldsa::SigningKey| pqtlsn_crypto::keccak::sha3_256(&k.public_key());
        let ttl = Duration::from_secs(3);
        let prepared = Prepared::new(1, 2, ttl);
        let held = prepared.held.clone();
        let ledger = Arc::new(ProverLedger::default());
        let budget = ProverBudget { sessions: 8, failures: 2, window: Duration::from_secs(60) };
        let limits = NotaryLimits {
            prepared: Some(prepared),
            provers: Some(vec![digest(&prover_key()), digest(&key2()), digest(&key3())]),
            per_prover: Some((budget, ledger.clone())),
            ..NotaryLimits::default()
        };
        let (at, t) = seat(limits, 6);
        let prepare = |k: mldsa::SigningKey| prepare_prover(asymmetric(), TcpStream::connect(at).unwrap(), k, SeatKey::AsPresented);
        let too_many = Some(MpcError::Refused(refusal_reason(b"too many prepared sessions")));
        let a = prepare(prover_key()).unwrap();
        assert_eq!(prepare(prover_key()).err(), too_many, "one key, one unbound session");
        let b = prepare(key2()).unwrap();
        assert_eq!(prepare(key3()).err(), too_many, "two in all");
        assert_eq!(held.held(), 2);
        assert!(a.unbound_for().is_some_and(|d| d <= ttl));
        // Past the limit the seat has dropped both: their places are free.
        std::thread::sleep(ttl + Duration::from_millis(500));
        assert_eq!(held.held(), 0);
        let mut a = a;
        assert!(a.setup().is_err(), "the seat is gone");
        drop(b);
        // The key's two never-bound sessions were its failures: the third hello is refused.
        let c = prepare(prover_key()).unwrap();
        drop(c);
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(prepare(prover_key()).err(), Some(MpcError::Refused(refusal_reason(b"prover over its failure budget"))));
        drop(t);
    }

    /// Review F1: a session prepared and bound outside chain order that then ends without
    /// a release is a failure of the prover key that prepared it, as the same abort of a session
    /// bound at its hello is; the next hello of that key, at a budget of one failure, is refused.
    #[test]
    fn a_bound_off_chain_session_ended_unreleased_is_its_keys_failure() {
        let ledger = Arc::new(ProverLedger::default());
        let budget = ProverBudget { sessions: 8, failures: 1, window: Duration::from_secs(60) };
        let mut limits = prepared_limits(Prepared::new(1, 1, Duration::from_secs(60)));
        limits.per_prover = Some((budget, ledger));
        let notary = served(limits);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let (tx, results) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for c in l.incoming().take(2) {
                tx.send(serve_notary(c.unwrap(), &notary, |_| {})).unwrap();
            }
        });
        let prepare = || prepare_prover(asymmetric(), TcpStream::connect(at).unwrap(), prover_key(), SeatKey::AsPresented);
        let mut s = prepare().unwrap();
        s.setup().unwrap();
        let b = binding("a.test");
        assert_eq!(b.release, crate::quorum::ReleaseOrder::Relayed);
        bind_prover(&mut s, &b, FlightPolicy::web("a.test", 0), None, SeatKey::AsPresented).unwrap();
        drop(s);
        assert_eq!(results.recv().unwrap().err(), Some(MpcError::PeerAborted), "bound, then ended before its release");
        assert_eq!(prepare().err(), Some(MpcError::Refused(refusal_reason(b"prover over its failure budget"))));
        assert!(results.recv().unwrap().is_err());
    }

    fn served(limits: NotaryLimits) -> NotaryConfig {
        NotaryConfig {
            policy: Box::new(|name| Some(FlightPolicy::web(name.to_string(), 0))),
            engines: vec![Engine::Asymmetric, Engine::Authenticated],
            identity: std::sync::Arc::new(mldsa::SigningKey::from_seed(&[1; 32])),
            limits,
        }
    }

    /// A seat that is a browser tab ([`NotaryLimits::kind`]) refuses what the table says no tab
    /// serves by the table's rule, at a hello and at a prepared hello, whatever its switches say,
    /// and the prover reports the rule's message. What the table lets a tab serve it serves; a
    /// daemon with the same switches serves all of it.
    #[test]
    fn a_tab_refuses_what_the_table_says_no_tab_serves() {
        use pqtlsn_sol_wire::combos::{Rule, SeatKind};
        // Every switch on: only the kind of seat is left to refuse.
        let limits = |kind| NotaryLimits {
            kind,
            split_hybrid: true,
            proved_tail: true,
            prover_tail: true,
            hold_connection: Some(Upstream::Port(443)),
            prepared: Some(Prepared { puzzle_bits: 6, ..Prepared::new(1, 1, Duration::from_secs(30)) }),
            ..NotaryLimits::default()
        };
        let (tab, daemon) = (served(limits(SeatKind::Browser)), served(limits(SeatKind::Daemon)));
        let base = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        assert!(check_hello(&tab, &base, 1, b"k", "a.test").is_ok());
        let proved_tail = |c: &mut Config| {
            c.engine = Engine::Asymmetric;
            c.request_split = RequestSplit::ProvedTail { ask_server: true };
        };
        let cases: [(&dyn Fn(&mut Config), Rule); 3] = [
            (&proved_tail, Rule::BrowserTail),
            (&|c| c.key_exchange = KeyExchange::SplitHybrid, Rule::BrowserSplitHybrid),
            (&|c| c.wire_seat = Some(1), Rule::BrowserConnection),
        ];
        for (change, rule) in cases {
            let mut c = base;
            change(&mut c);
            assert_eq!(check_hello(&tab, &c, 1, b"k", "a.test").err(), Some(rule.name().as_bytes()), "{rule:?}");
            assert_eq!(refusal_reason(rule.name().as_bytes()), rule.why(), "the prover reports the table's message");
            assert!(check_hello(&daemon, &c, 1, b"k", "a.test").is_ok(), "{rule:?}: a daemon's switch, on here");
        }
        // A prepared hello: a tab holds none, by the rule; the daemon, by its switch, does.
        let late = prepared_config(asymmetric());
        assert_eq!(check_prepare(&tab, &late, b"k", &[7; 32], "").err(), Some(Rule::BrowserPrepared.name().as_bytes()));
        assert_eq!(check_prepare(&daemon, &late, b"k", &[7; 32], "").ok(), Some(6));
    }

    /// A configuration the notary's policy does not allow is refused at the hello with the verdict
    /// whose reason the prover reports, whichever field it is.
    #[test]
    fn the_notary_refuses_what_its_policy_does_not_allow() {
        let notary = served(NotaryLimits::default());
        let base = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let with = |f: &dyn Fn(&mut Config)| {
            let mut c = base;
            f(&mut c);
            check_hello(&notary, &c, 1, b"k", "a.test").err()
        };
        assert_eq!(with(&|_| {}), None);
        assert_eq!(with(&|c| c.request_split = RequestSplit::KeyUpdate { ask_server: true }), Some(&b"SeatTailOneSeat"[..]));
        let proved = |c: &mut Config| {
            c.engine = Engine::Asymmetric;
            c.request_split = RequestSplit::ProvedTail { ask_server: true };
        };
        assert_eq!(with(&proved), Some(&b"tail not served"[..]));
        assert_eq!(with(&|c| c.request_split = RequestSplit::ProverTail { ask_server: true }), Some(&b"tail not served"[..]));
        assert_eq!(with(&|c| c.engine = Engine::Resumption), Some(&b"engine not served"[..]));
        assert_eq!(with(&|c| c.key_exchange = KeyExchange::SplitHybrid), Some(&b"key exchange not served"[..]));
        assert_eq!(with(&|c| c.max_request_len = 1 << 20), Some(&b"request too long"[..]));
        assert_eq!(with(&|c| c.rho = 20), Some(&b"rho out of range"[..]));
        assert_eq!(with(&|c| c.seal_links = false), Some(&b"links must be sealed"[..]));
        assert_eq!(with(&|c| c.wire_seat = Some(1)), Some(&b"connection not held"[..]));
        assert_eq!(with(&|c| c.keygen = Keygen::SplitCbd1), None);
        assert_eq!(with(&|c| c.mode = Mode::Quorum { seats: 2, threshold: 1 }), Some(&b"invalid configuration"[..]));
        let holding = served(NotaryLimits { hold_connection: Some(Upstream::Port(443)), ..NotaryLimits::default() });
        let mut c = base;
        c.wire_seat = Some(1);
        assert!(check_hello(&holding, &c, 1, b"k", "a.test").is_ok());
        assert_eq!(Upstream::Port(443).address("a.test"), "a.test:443");
        for (v, _) in REFUSALS {
            assert_ne!(refusal_reason(v), refusal_reason(b"no such verdict"));
        }
    }

    /// A hello the notary does not read (here the previous version's magic, followed by the rest
    /// of a hello it never reads) is answered with a verdict, and the close after it does not
    /// reset the connection before the prover has read it.
    #[test]
    fn a_refused_hello_reaches_the_prover_before_the_close() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let notary = std::thread::spawn(move || serve_notary(l.accept().unwrap().0, &served(NotaryLimits::default()), |_| {}).err());
        let mut c = TcpStream::connect(addr).unwrap();
        write_block(&mut c, b"pqtlsn-remote-v1").unwrap();
        for _ in 0..4 {
            write_block(&mut c, &[7; 4000]).unwrap();
        }
        // Let the notary refuse and close before the prover reads.
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(read_block(&mut c, 256).unwrap(), b"unknown hello");
        assert_eq!(notary.join().unwrap(), Some(MpcError::Refused(refusal_reason(b"unknown hello"))));
    }

    /// The configuration that differs between the two sides: a byte of it changed on the way
    /// (the notary decodes what it received, the prover hashes what it sent) is refused at the
    /// prover's signature on the session id, whichever field it is in.
    #[test]
    fn a_configuration_changed_on_the_way_is_refused() {
        let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let notary = std::sync::Arc::new(served(NotaryLimits { hold_connection: Some(Upstream::Port(443)), ..NotaryLimits::default() }));
        // Each of these lands on another configuration the notary serves.
        let mut changed = vec![];
        let mut c = cfg;
        c.context[5] = 1;
        changed.push(c);
        c = cfg;
        c.wire_seat = Some(1);
        changed.push(c);
        c = cfg;
        c.keygen = Keygen::SplitCbd1;
        changed.push(c);
        c = cfg;
        c.max_request_len = 300;
        changed.push(c);
        for other in changed {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let n = notary.clone();
            let server = std::thread::spawn(move || serve_notary(l.accept().unwrap().0, &n, |_| {}).err());
            let mut s = TcpStream::connect(addr).unwrap();
            let mut prg = Prg::from_os();
            let id = mldsa::SigningKey::generate(&mut prg);
            let nonce = prg.seed();
            for b in [&MAGIC[..], &encode_config(&other), &id.public_key(), &nonce, b"a.test"] {
                write_block(&mut s, b).unwrap();
            }
            assert_eq!(read_block(&mut s, 256).unwrap(), b"ok");
            let nkey = read_block(&mut s, 4096).unwrap();
            let nnonce = read_block(&mut s, 32).unwrap();
            let bits = read_block(&mut s, 1).unwrap()[0];
            // The prover signs the session id of the configuration it asked for.
            let sid = session_id(&encode_config(&cfg), &id.public_key(), &nonce, &nkey, &nnonce, "a.test");
            write_block(&mut s, &id.sign(&sid, HELLO_CONTEXT, &mut prg)).unwrap();
            write_block(&mut s, &crate::daemon::solve_puzzle(&sid, bits).to_le_bytes()).unwrap();
            assert_eq!(read_block(&mut s, 256).unwrap(), b"bad signature", "{}", fields(&other));
            assert_eq!(server.join().unwrap(), Some(MpcError::Cheat { check: crate::error::Check::Signature, peer: Some(0) }));
        }
    }

    /// A prover's side of the hello written by hand: `tamper` 1 signs another message, 2 sends a
    /// wrong puzzle solution. Returns the notary's last verdict.
    fn raw_hello(stream: &mut TcpStream, cfg: &Config, tamper: u8) -> Vec<u8> {
        let mut prg = Prg::from_os();
        let id = mldsa::SigningKey::generate(&mut prg);
        let nonce = prg.seed();
        let cfg_bytes = encode_config(cfg);
        for b in [&MAGIC[..], &cfg_bytes, &id.public_key(), &nonce, b"a.test"] {
            write_block(stream, b).unwrap();
        }
        assert_eq!(read_block(stream, 256).unwrap(), b"ok");
        let nkey = read_block(stream, 4096).unwrap();
        let nnonce = read_block(stream, 32).unwrap();
        let bits = read_block(stream, 1).unwrap()[0];
        let sid = session_id(&cfg_bytes, &id.public_key(), &nonce, &nkey, &nnonce, "a.test");
        let signed = if tamper == 1 { [0u8; 32] } else { sid };
        write_block(stream, &id.sign(&signed, HELLO_CONTEXT, &mut prg)).unwrap();
        let mut x = crate::daemon::solve_puzzle(&sid, bits);
        if tamper == 2 {
            x = (x..).find(|y| !crate::daemon::puzzle_ok(&sid, bits, *y)).unwrap();
        }
        write_block(stream, &x.to_le_bytes()).unwrap();
        read_block(stream, 256).unwrap_or_default()
    }

    /// The notary admits a session only after the prover signed the session id with the key it
    /// presented and solved the puzzle, and only within the cap and the memory budget; a refused
    /// or finished session leaves nothing admitted.
    #[test]
    fn the_hello_admits_only_a_signed_paid_session_within_the_cap() {
        use crate::daemon::{Admission, DaemonConfig, Deadlines};
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = Engine::Asymmetric;
        let notary = std::sync::Arc::new(NotaryConfig {
            policy: Box::new(|name| Some(FlightPolicy::web(name.to_string(), 0))),
            engines: vec![Engine::Asymmetric],
            identity: std::sync::Arc::new(mldsa::SigningKey::from_seed(&[1; 32])),
            limits: NotaryLimits { puzzle_bits: 10, ..NotaryLimits::default() },
        });
        let run = |tamper: u8, admission: std::sync::Arc<Admission>| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let (n, a) = (notary.clone(), admission.clone());
            let server = std::thread::spawn(move || {
                let d = DaemonConfig {
                    admission: a,
                    deadlines: Deadlines { hello: std::time::Duration::from_secs(5), ..Deadlines::default() },
                    quorum: None,
                };
                let (s, _) = l.accept().unwrap();
                serve_notary_admitted(s, &n, Some(&d), |_| {}).map(|_| ())
            });
            let mut c = TcpStream::connect(addr).unwrap();
            let verdict = raw_hello(&mut c, &cfg, tamper);
            drop(c);
            (verdict, server.join().unwrap())
        };
        let room = || Admission::new(4, usize::MAX);
        let (v, r) = run(1, room());
        assert_eq!((v.as_slice(), r), (&b"bad signature"[..], Err(MpcError::Cheat { check: crate::error::Check::Signature, peer: Some(0) })));
        let (v, r) = run(2, room());
        assert_eq!((v.as_slice(), r), (&b"puzzle unsolved"[..], Err(MpcError::Refused(refusal_reason(b"puzzle unsolved")))));
        let (v, r) = run(0, Admission::new(0, usize::MAX));
        assert_eq!((v.as_slice(), r), (&b"busy"[..], Err(MpcError::Refused("the notary is at its session cap"))));
        let (v, r) = run(0, Admission::new(4, 1 << 20));
        assert_eq!((v.as_slice(), r), (&b"busy"[..], Err(MpcError::Refused("the notary's memory budget is spent"))));
        // Admitted, then the prover hangs up before any phase: the session ends and its
        // admission is returned.
        let a = room();
        let (v, r) = run(0, a.clone());
        assert_eq!((v.as_slice(), r), (&b"go"[..], Ok(())));
        assert_eq!(a.in_use(), (0, 0));
    }
}
