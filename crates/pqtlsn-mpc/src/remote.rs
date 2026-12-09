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
//! private ranges), which the in-process session hands to seats directly.
//!
//! A pair can run many sessions on one connection ([`Session::renew`]): the sealed link, the
//! base OTs, Ferret's state and the unused authenticated bits carry over, so only preprocessing
//! (topping the pool up) and the session itself are paid per session.
//!
//! Before any MPC message the two sides exchange a hello: the configuration the prover asks for,
//! each side's ML-DSA-87 identity key and a nonce; the session id is a hash of both nonces and
//! the configuration. The notary accepts only engines it is configured to serve. Identities are
//! taken from the hello as presented (trust on first use): a deployment pins the notary's key.

use crate::error::{MpcError, Result};
use crate::garble::Wires;
use crate::net::{local_mesh, tcp_net};
use crate::party::Party;
use crate::session::{Config, Engine, KeyExchange, Mode, Phase, Session, SessionParty};
use pqtlsn_crypto::keccak::sha3_256_parts;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_tls::flight::FlightPolicy;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::ops::Range;
use std::time::Instant;

const MAGIC: &[u8; 16] = b"pqtlsn-remote-v2";

/// ML-DSA-87 context of the prover's signature on the session id in the hello.
pub(crate) const HELLO_CONTEXT: &[u8] = b"pqtlsn/remote-hello/v1";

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

pub(crate) fn encode_config(cfg: &Config) -> Vec<u8> {
    let mut v = cfg.group.id().to_be_bytes().to_vec();
    v.extend_from_slice(&cfg.suite.id().to_be_bytes());
    v.push(cfg.key_exchange.engine_byte(cfg.engine));
    v.extend_from_slice(&(cfg.max_request_len as u32).to_be_bytes());
    v.push(u8::from(cfg.seal_links));
    v.extend_from_slice(&cfg.context);
    v.push(u8::try_from(cfg.rho).unwrap_or(u8::MAX));
    // The committee ([`crate::session::Committee`]): all zero when every seat computes.
    v.extend_from_slice(&cfg.committee.map_or([0; 16], crate::session::Committee::to_bytes));
    v
}

pub(crate) fn decode_config(b: &[u8]) -> Result<Config> {
    let bad = MpcError::Malformed("remote configuration");
    if b.len() != 59 {
        return Err(bad);
    }
    let group = NamedGroup::from_id(u16::from_be_bytes([b[0], b[1]])).ok_or(bad.clone())?;
    let suite = CipherSuite::from_id(u16::from_be_bytes([b[2], b[3]])).ok_or(bad.clone())?;
    let (engine, key_exchange) = KeyExchange::from_engine_byte(b[4]).ok_or(bad.clone())?;
    let mut cfg = Config::new(group, suite, Mode::TwoParty);
    cfg.engine = engine;
    cfg.key_exchange = key_exchange;
    cfg.max_request_len = u32::from_be_bytes(b[5..9].try_into().unwrap()) as usize;
    cfg.seal_links = b[9] == 1;
    cfg.context = b[10..42].try_into().unwrap();
    cfg.rho = u32::from(b[42]);
    cfg.committee = crate::session::Committee::from_bytes(b[43..59].try_into().unwrap());
    Ok(cfg)
}

pub(crate) fn write_block(s: &mut TcpStream, b: &[u8]) -> Result<()> {
    s.write_all(&(b.len() as u32).to_be_bytes()).and_then(|()| s.write_all(b)).map_err(|_| MpcError::PeerAborted)
}

pub(crate) fn read_block(s: &mut TcpStream, max: usize) -> Result<Vec<u8>> {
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

/// The prover's side: hello over `stream`, then a [`Session`] driving the notary at the other end.
/// The prover's identity is a fresh ML-DSA-87 key ([`connect_prover_as`] takes a long-term one).
pub fn connect_prover(cfg: Config, policy: FlightPolicy, stream: TcpStream) -> Result<Session> {
    connect_prover_as(cfg, policy, stream, mldsa::SigningKey::generate(&mut Prg::from_os()))
}

/// [`connect_prover`] under the prover's long-term `identity` (for a notary that serves listed
/// provers only, [`NotaryLimits::provers`]).
pub fn connect_prover_as(cfg: Config, policy: FlightPolicy, mut stream: TcpStream, identity: mldsa::SigningKey) -> Result<Session> {
    let server_name = policy.server_name.clone();
    if cfg.mode != Mode::TwoParty {
        return Err(MpcError::Protocol("a remote notary serves the two-party mode"));
    }
    cfg.check().map_err(MpcError::Protocol)?;
    let mut prg = Prg::from_os();
    let nonce = prg.seed();
    let cfg_bytes = encode_config(&cfg);
    write_block(&mut stream, MAGIC)?;
    write_block(&mut stream, &cfg_bytes)?;
    write_block(&mut stream, &identity.public_key())?;
    write_block(&mut stream, &nonce)?;
    write_block(&mut stream, server_name.as_bytes())?;
    let verdict = read_block(&mut stream, 256)?;
    if verdict != b"ok" {
        return Err(MpcError::Refused("the notary does not serve this configuration"));
    }
    let notary_key = read_block(&mut stream, 4096)?;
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
    if read_block(&mut stream, 256)? != b"go" {
        return Err(MpcError::Refused("the notary did not admit the session"));
    }
    let (net, stats) = tcp_net(0, vec![None, Some(stream)]).map_err(|_| MpcError::PeerAborted)?;
    let roster = vec![identity.public_key(), notary_key];
    Ok(Session::remote_prover(cfg, policy, Party::new(net, sid), stats, std::sync::Arc::new(identity), roster))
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
        if self.remote {
            let cfg = *self.config();
            for seat in 1..cfg.mode.parties() {
                if cfg.outer(seat) {
                    self.parties[0].party.net.offer_physical(seat, opcode("renew", &[]));
                } else {
                    self.parties[0].party.net.send_physical(seat, opcode("renew", &[]))?;
                }
            }
        }
        for sp in &mut self.parties {
            renew_party(sp);
        }
        self.phases.clear();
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
    /// Least bucketing parameter `rho` the notary runs the authenticated engine at. Default 40.
    pub min_rho: u32,
    /// Serve the split-hybrid key exchange ([`crate::split_hybrid`]): the prover then holds the
    /// ML-KEM half of the shared secret, and what this notary signs rests on X25519 not being
    /// broken by the prover during the session. Default: no.
    pub split_hybrid: bool,
    /// Leading zero bits of the hello puzzle the prover solves before the notary allocates
    /// anything ([`crate::daemon`] says why). Default 0: none.
    pub puzzle_bits: u8,
}

/// The most puzzle bits a prover agrees to solve (about 2^24 SHA3-256 evaluations, a few seconds).
pub const MAX_PUZZLE_BITS: u8 = 24;

impl Default for NotaryLimits {
    fn default() -> Self {
        Self {
            max_request_len: (1 << 14) - 1,
            allow_unsealed: false,
            provers: None,
            min_rho: crate::triple::RHO,
            split_hybrid: false,
            puzzle_bits: 0,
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

/// The checks a seat applies to a hello before anything else: engine, key exchange, request
/// length, `rho`, sealed links, the prover's key, and the seat's own policy for the server. On
/// refusal, the verdict to send and the reason.
pub(crate) fn check_hello(
    notary: &NotaryConfig,
    cfg: &Config,
    prover_key: &[u8],
    server_name: &str,
) -> std::result::Result<FlightPolicy, (&'static [u8], &'static str)> {
    cfg.check().map_err(|why| (&b"invalid configuration"[..], why))?;
    if !notary.engines.contains(&cfg.engine) {
        return Err((b"engine not served", "the prover asked for an engine this notary does not serve"));
    }
    if cfg.key_exchange == KeyExchange::SplitHybrid && !notary.limits.split_hybrid {
        return Err((b"key exchange not served", "the prover asked for the split-hybrid key exchange, which this notary does not serve"));
    }
    if cfg.max_request_len > notary.limits.max_request_len {
        return Err((b"request too long", "the prover asked for more request bytes than this notary preprocesses"));
    }
    if cfg.rho < notary.limits.min_rho || cfg.rho > 128 {
        return Err((b"rho out of range", "the prover asked for a statistical parameter this notary does not run"));
    }
    if !cfg.seal_links && !notary.limits.allow_unsealed {
        return Err((b"links must be sealed", "the prover asked for unsealed links"));
    }
    if notary.limits.provers.as_ref().is_some_and(|p| !p.contains(&pqtlsn_crypto::keccak::sha3_256(prover_key))) {
        return Err((b"prover not served", "the prover's key is not one this notary serves"));
    }
    (notary.policy)(server_name).ok_or((b"server not served", "the prover asked for a server this notary does not attest"))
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
    mut stream: TcpStream,
    notary: &NotaryConfig,
    daemon: Option<&crate::daemon::DaemonConfig>,
    mut hook: impl FnMut(&Phase),
) -> Result<NotaryReport> {
    if let Some(d) = daemon {
        let t = Some(d.deadlines.hello);
        stream.set_read_timeout(t).and_then(|()| stream.set_write_timeout(t)).map_err(|_| MpcError::PeerAborted)?;
    }
    if read_block(&mut stream, 64)? != MAGIC {
        return Err(MpcError::Malformed("remote hello"));
    }
    let cfg_bytes = read_block(&mut stream, 64)?;
    let prover_key = read_block(&mut stream, 4096)?;
    let prover_nonce = read_block(&mut stream, 32)?;
    let server_name = String::from_utf8(read_block(&mut stream, 255)?).map_err(|_| MpcError::Malformed("server name"))?;
    let cfg = decode_config(&cfg_bytes)?;
    let policy = match check_hello(notary, &cfg, &prover_key, &server_name) {
        Ok(p) => p,
        Err((verdict, why)) => {
            write_block(&mut stream, verdict)?;
            return Err(MpcError::Refused(why));
        }
    };
    write_block(&mut stream, b"ok")?;
    let mut prg = Prg::from_os();
    let nonce = prg.seed();
    let identity = notary.identity.clone();
    write_block(&mut stream, &identity.public_key())?;
    write_block(&mut stream, &nonce)?;
    write_block(&mut stream, &[notary.limits.puzzle_bits])?;
    let sid = session_id(&cfg_bytes, &prover_key, &prover_nonce, &identity.public_key(), &nonce, &server_name);
    // The prover proves its key and pays, before anything is allocated for it.
    let sig = read_block(&mut stream, 8192)?;
    let solution = read_block(&mut stream, 8)?;
    if !mldsa::verify(&prover_key, &sid, HELLO_CONTEXT, &sig) {
        write_block(&mut stream, b"bad signature")?;
        return Err(MpcError::Cheat { check: crate::error::Check::Signature, peer: Some(0) });
    }
    let solution = u64::from_le_bytes(solution.as_slice().try_into().map_err(|_| MpcError::Malformed("puzzle solution"))?);
    if !crate::daemon::puzzle_ok(&sid, notary.limits.puzzle_bits, solution) {
        write_block(&mut stream, b"puzzle unsolved")?;
        return Err(MpcError::Refused("the prover did not solve the hello puzzle"));
    }
    let _admitted = match daemon {
        None => None,
        Some(d) => match d.admission.admit(crate::daemon::session_memory(&cfg)) {
            Ok(a) => Some(a),
            Err(why) => {
                write_block(&mut stream, b"busy")?;
                return Err(MpcError::Refused(why));
            }
        },
    };
    write_block(&mut stream, b"go")?;
    stream.set_read_timeout(None).and_then(|()| stream.set_write_timeout(None)).map_err(|_| MpcError::PeerAborted)?;
    let deadlines = daemon.map(|d| d.deadlines);
    let (net, stats) = tcp_net(1, vec![Some(stream), None]).map_err(|_| MpcError::PeerAborted)?;
    let roster = vec![prover_key, identity.public_key()];
    let mut sp = SessionParty::new(Party::new(net, sid), cfg, identity, roster, policy);
    let phases = seat_loop(&mut sp, &stats, deadlines, &mut hook)?;
    Ok(NotaryReport { cfg, phases, signed: sp.signed_statement().map(<[u8]>::to_vec) })
}

/// A seat's side of a session after its hello: run each phase the prover names, under
/// `deadlines`, until the prover hangs up between sessions.
pub(crate) fn seat_loop(
    sp: &mut SessionParty,
    stats: &crate::net::Stats,
    deadlines: Option<crate::daemon::Deadlines>,
    hook: &mut impl FnMut(&Phase),
) -> Result<Vec<Phase>> {
    let cfg = sp.cfg;
    let mut phases = Vec::new();
    let (mut linked, mut setup, mut released) = (false, false, false);
    // Between sessions (before the first phase, after a release, right after a renew) a hang-up
    // is the normal end of the connection.
    let mut idle = true;
    loop {
        if let Some(d) = deadlines {
            sp.party.net.set_deadline(Some(Instant::now() + d.idle));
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
            "handshake" => "handshake",
            "server-flight" => "server-flight",
            "ticket" => "ticket",
            "application-keys" => "application-keys",
            "request" => "request",
            "response" => "response",
            "release" => "release",
            "renew" => {
                renew_party(sp);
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
        idle = false;
        if let Some(d) = deadlines {
            sp.party.net.set_deadline(Some(Instant::now() + d.phase));
        }
        let before = stats.snapshot();
        let start = Instant::now();
        let r = match name {
            "links" => sp.link().map(|()| linked = true),
            "base-ot" => sp.setup_ot().map(|()| setup = true),
            "preprocessing" => sp.preprocess(),
            "keygen" => sp.keygen().map(drop),
            "garble-ahead" => sp.garble_ahead(),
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
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = Engine::Asymmetric;
        cfg.max_request_len = 77;
        cfg.context = [0xc7; 32];
        let back = decode_config(&encode_config(&cfg)).unwrap();
        assert_eq!((back.group, back.suite, back.engine, back.max_request_len, back.seal_links), (cfg.group, cfg.suite, cfg.engine, 77, true));
        assert_eq!(back.key_exchange, KeyExchange::Shared);
        cfg.key_exchange = KeyExchange::SplitHybrid;
        assert_eq!(decode_config(&encode_config(&cfg)).unwrap().key_exchange, KeyExchange::SplitHybrid);
        assert_eq!(back.context, [0xc7; 32]);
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
        assert_eq!((v.as_slice(), r), (&b"puzzle unsolved"[..], Err(MpcError::Refused("the prover did not solve the hello puzzle"))));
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
