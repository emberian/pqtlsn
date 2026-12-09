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

const MAGIC: &[u8; 16] = b"pqtlsn-remote-v1";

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

fn encode_config(cfg: &Config) -> Vec<u8> {
    let mut v = cfg.group.id().to_be_bytes().to_vec();
    v.extend_from_slice(&cfg.suite.id().to_be_bytes());
    v.push(cfg.key_exchange.engine_byte(cfg.engine));
    v.extend_from_slice(&(cfg.max_request_len as u32).to_be_bytes());
    v.push(u8::from(cfg.seal_links));
    v.extend_from_slice(&cfg.context);
    v.push(u8::try_from(cfg.rho).unwrap_or(u8::MAX));
    v
}

fn decode_config(b: &[u8]) -> Result<Config> {
    let bad = MpcError::Malformed("remote configuration");
    if b.len() != 43 {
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
    Ok(cfg)
}

fn write_block(s: &mut TcpStream, b: &[u8]) -> Result<()> {
    s.write_all(&(b.len() as u32).to_be_bytes()).and_then(|()| s.write_all(b)).map_err(|_| MpcError::PeerAborted)
}

fn read_block(s: &mut TcpStream, max: usize) -> Result<Vec<u8>> {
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
pub fn connect_prover(cfg: Config, policy: FlightPolicy, mut stream: TcpStream) -> Result<Session> {
    let server_name = policy.server_name.clone();
    if cfg.mode != Mode::TwoParty {
        return Err(MpcError::Protocol("a remote notary serves the two-party mode"));
    }
    let mut prg = Prg::from_os();
    let identity = mldsa::SigningKey::generate(&mut prg);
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
    let sid = session_id(&cfg_bytes, &identity.public_key(), &nonce, &notary_key, &notary_nonce, &server_name);
    let (net, stats) = tcp_net(0, vec![None, Some(stream)]).map_err(|_| MpcError::PeerAborted)?;
    let roster = vec![identity.public_key(), notary_key];
    Ok(Session::remote_prover(cfg, policy, Party::new(net, sid), stats, identity, roster))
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
    let identity = std::mem::replace(&mut sp.identity, mldsa::SigningKey::from_seed(&[0; 32]));
    let (cfg, roster, policy) = (sp.cfg, sp.roster.clone(), sp.policy.clone());
    // The old session state (key shares, pads, records) is dropped, and wiped, here.
    *sp = SessionParty::new(party, cfg, identity, roster, policy);
}

impl Session {
    /// End this session and start the next one between the same parties, paying only the
    /// session's own preprocessing again: links, base OTs and Ferret setup carry over. With a
    /// remote notary, tells it to do the same.
    pub fn renew(&mut self) -> Result<()> {
        if self.remote {
            self.parties[0].party.net.send(1, opcode("renew", &[]))?;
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
    /// Seed of the notary's long-term ML-DSA-87 identity.
    pub identity_seed: [u8; 32],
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
}

impl Default for NotaryLimits {
    fn default() -> Self {
        Self { max_request_len: (1 << 14) - 1, allow_unsealed: false, provers: None, min_rho: crate::triple::RHO, split_hybrid: false }
    }
}

impl NotaryConfig {
    /// The notary's ML-DSA-87 verification key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        mldsa::SigningKey::from_seed(&self.identity_seed).public_key()
    }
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
pub fn serve_notary(mut stream: TcpStream, notary: &NotaryConfig, mut hook: impl FnMut(&Phase)) -> Result<NotaryReport> {
    if read_block(&mut stream, 64)? != MAGIC {
        return Err(MpcError::Malformed("remote hello"));
    }
    let cfg_bytes = read_block(&mut stream, 64)?;
    let prover_key = read_block(&mut stream, 4096)?;
    let prover_nonce = read_block(&mut stream, 32)?;
    let server_name = String::from_utf8(read_block(&mut stream, 255)?).map_err(|_| MpcError::Malformed("server name"))?;
    let cfg = decode_config(&cfg_bytes)?;
    if !notary.engines.contains(&cfg.engine) {
        write_block(&mut stream, b"engine not served")?;
        return Err(MpcError::Refused("the prover asked for an engine this notary does not serve"));
    }
    if cfg.key_exchange == KeyExchange::SplitHybrid && !notary.limits.split_hybrid {
        write_block(&mut stream, b"key exchange not served")?;
        return Err(MpcError::Refused("the prover asked for the split-hybrid key exchange, which this notary does not serve"));
    }
    let refusal = if cfg.max_request_len > notary.limits.max_request_len {
        Some((&b"request too long"[..], "the prover asked for more request bytes than this notary preprocesses"))
    } else if cfg.rho < notary.limits.min_rho || cfg.rho > 128 {
        Some((&b"rho out of range"[..], "the prover asked for a statistical parameter this notary does not run"))
    } else if !cfg.seal_links && !notary.limits.allow_unsealed {
        Some((&b"links must be sealed"[..], "the prover asked for unsealed links"))
    } else if notary.limits.provers.as_ref().is_some_and(|p| !p.contains(&pqtlsn_crypto::keccak::sha3_256(&prover_key))) {
        Some((&b"prover not served"[..], "the prover's key is not one this notary serves"))
    } else {
        None
    };
    if let Some((verdict, why)) = refusal {
        write_block(&mut stream, verdict)?;
        return Err(MpcError::Refused(why));
    }
    let Some(policy) = (notary.policy)(&server_name) else {
        write_block(&mut stream, b"server not served")?;
        return Err(MpcError::Refused("the prover asked for a server this notary does not attest"));
    };
    write_block(&mut stream, b"ok")?;
    let mut prg = Prg::from_os();
    let nonce = prg.seed();
    let identity = mldsa::SigningKey::from_seed(&notary.identity_seed);
    write_block(&mut stream, &identity.public_key())?;
    write_block(&mut stream, &nonce)?;
    let sid = session_id(&cfg_bytes, &prover_key, &prover_nonce, &identity.public_key(), &nonce, &server_name);
    let (net, stats) = tcp_net(1, vec![Some(stream), None]).map_err(|_| MpcError::PeerAborted)?;
    let roster = vec![prover_key, identity.public_key()];
    let mut sp = SessionParty::new(Party::new(net, sid), cfg, identity, roster, policy);
    let mut phases = Vec::new();
    let (mut linked, mut setup, mut released) = (false, false, false);
    // Between sessions (before the first phase, after a release, right after a renew) a hang-up
    // is the normal end of the connection.
    let mut idle = true;
    loop {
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
                renew_party(&mut sp);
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
        let before = stats.snapshot();
        let start = Instant::now();
        let r = match name {
            "links" => sp.link().map(|()| linked = true),
            "base-ot" => sp.party.setup_ot().map(|()| setup = true),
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
    Ok(NotaryReport { cfg, phases, signed: sp.signed_statement().map(<[u8]>::to_vec) })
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
}
