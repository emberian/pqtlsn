//! The asymmetric two-party engine (garble-then-prove, `pqtlsn_mpc::gtp`).
//!
//! * `same_inputs_*`: the session's real stage circuits with identical party inputs through the
//!   asymmetric engine, the authenticated engine and the native (`ClearEngine`) key schedule.

mod common;

use pqtlsn_crypto::field::Fe1305;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mlkem::{self, ML_KEM_1024};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{self, CipherSuite, NamedGroup};
use pqtlsn_crypto::{chacha20, poly1305};
use pqtlsn_mpc::garble::{Stage, StageResult};
use pqtlsn_mpc::gtp::{Gtp, NOTARY, PROVER};
use pqtlsn_mpc::keyupdate::{key_update_stage, next_traffic_secret};
use pqtlsn_mpc::party::{all_ok, local_parties, run_all, AsParty, Party};
use pqtlsn_mpc::session::{application_stage, handshake_stage, open_stage, request_stage, transcript_bits, Config, Mode};
use pqtlsn_tls::request::ByteClass;

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

fn bearer_range() -> std::ops::Range<usize> {
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    start..end
}

fn to_bits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
}

fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

/// Either engine behind one stage-running interface.
enum Engine {
    Authenticated,
    Asymmetric(Gtp),
}

struct Seat {
    party: Party,
    engine: Engine,
}

impl AsParty for Seat {
    fn party(&mut self) -> &mut Party {
        &mut self.party
    }
}

impl Seat {
    fn run(&mut self, stage: &Stage, inputs: &[u8]) -> pqtlsn_mpc::error::Result<StageResult> {
        match &mut self.engine {
            Engine::Authenticated => self.party.run_stage(stage, inputs),
            Engine::Asymmetric(g) => g.run_stage(&mut self.party, stage, inputs),
        }
    }
}

/// Inputs both engines get: real ML-KEM-1024 key shares, a stock encapsulation to the joint key,
/// each party's `DecLin` share, transcript hashes, the Poly1305 and pad randomness.
struct Fixture {
    cfg: Config,
    ek_hash: [u8; 32],
    shared_secret: [u8; 32],
    w_bits: [Vec<u8>; 2],
    hello_hash: Vec<u8>,
    handshake_hash: Vec<u8>,
    pad: Vec<u8>,
    r_notary: Fe1305,
}

fn fixture() -> Fixture {
    let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    let mut prg = Prg::from_os();
    let rho = prg.seed();
    let (s0, t0) = mlkem::keygen_share(&ML_KEM_1024, &rho, &mut prg);
    let (s1, t1) = mlkem::keygen_share(&ML_KEM_1024, &rho, &mut prg);
    let ek = mlkem::combine_public_shares(&ML_KEM_1024, &rho, &[t0, t1]);
    let (ct, shared_secret) = mlkem::encapsulate(&ML_KEM_1024, &ek, &mut prg).unwrap();
    let w = |s, holds_v| -> Vec<u8> {
        let p = mlkem::decaps_share(s, &ct, holds_v).unwrap();
        // Each party rounds its own share locally (session.rs does the same).
        let k = pqtlsn_mpc::gadgets::decode_rounding_bits(2).unwrap();
        p.iter()
            .flat_map(|c| {
                let r = pqtlsn_mpc::gadgets::round_share(k, *c);
                (0..k).map(move |j| ((r >> j) & 1) as u8)
            })
            .collect()
    };
    let w_bits = [w(s0, true), w(s1, false)];
    Fixture {
        cfg,
        ek_hash: sha3_256(&ek),
        shared_secret,
        w_bits,
        hello_hash: prg.bytes(32),
        handshake_hash: prg.bytes(32),
        pad: prg.bytes(32),
        r_notary: Fe1305::random(&mut prg),
    }
}

/// The opened handshake secrets, the notary's share of `SATS_0 xor pad`, the request ciphertext and
/// the prover's share of `r`, from one engine.
struct Outcome {
    chts_shts: Vec<u8>,
    sats_commitment: Vec<u8>,
    sats_share: Vec<u8>,
    ciphertext: Vec<u8>,
    r_prover: Vec<u8>,
    /// The notary's `CATS_1` from the key-update stage on the kept `CATS_0`.
    cats1: Vec<u8>,
}

fn run(f: &Fixture, asymmetric: bool) -> (Vec<Seat>, Outcome) {
    let (parties, _) = local_parties(2);
    let mut seats: Vec<Seat> = parties
        .into_iter()
        .map(|mut party| {
            party.triple_batch = 1 << 20;
            if asymmetric && party.me() == PROVER {
                party.pre.delta |= 1;
            }
            Seat { party, engine: if asymmetric { Engine::Asymmetric(Gtp::new()) } else { Engine::Authenticated } }
        })
        .collect();
    all_ok(run_all(&mut seats, |s| s.party.setup_ot())).unwrap();
    let cfg = f.cfg;
    let mut inner = REQUEST.to_vec();
    inner.push(0x17);
    let mut flags = vec![false; inner.len()];
    flags[bearer_range()].fill(true);
    let private: Vec<u8> = inner.iter().zip(&flags).filter(|(_, p)| **p).flat_map(|(b, _)| to_bits(&[*b])).collect();
    let outs = all_ok(run_all(&mut seats, |s| {
        let me = s.party.me();
        let hs = handshake_stage(&cfg, &f.ek_hash);
        let mut w = f.w_bits[me].clone();
        w.extend(transcript_bits(me, &f.hello_hash));
        let r = s.run(&hs, &w)?;
        let (secrets, master) = r.kept.split_at(16 * 32);
        let opened = s.run(&open_stage(&cfg, "handshake-secrets", secrets, b"flight"), &[])?;
        let ap = application_stage(&cfg, master);
        let a = s.run(&ap, &if me == PROVER { to_bits(&f.pad) } else { transcript_bits(me, &f.handshake_hash) })?;
        let classes: Vec<ByteClass> = flags.iter().map(|p| if *p { ByteClass::Printable } else { ByteClass::Public }).collect();
        // The application stage keeps CATS_0 || key || iv || SATS_0; the request stage carries key || iv.
        let rq = request_stage(&cfg, &a.kept[8 * 32..8 * 32 + 352], 0, &inner, &classes);
        let mine = if me == PROVER { private.clone() } else { (0..130).map(|i| u8::from(f.r_notary.bit(i))).collect() };
        let q = s.run(&rq, &mine)?;
        let ku = s.run(&key_update_stage(&cfg, &a.kept[..8 * 32]), &[])?;
        Ok((opened, a, q, ku))
    }))
    .unwrap();
    let (p, n) = (&outs[PROVER], &outs[NOTARY]);
    assert_eq!(p.0.outputs[0], n.0.outputs[0], "both parties see the same handshake secrets");
    assert_eq!(p.2.outputs[0], n.2.outputs[0], "both parties see the same ciphertext");
    assert!(p.1.outputs[0].is_none() && p.2.outputs[1].as_ref().is_some() && n.2.outputs[1].is_none());
    assert_eq!(p.1.outputs[1], n.1.outputs[1], "both parties see the same SATS_0 commitment");
    assert!(p.3.outputs[0].is_none(), "CATS_1 goes to the notary only");
    let outcome = Outcome {
        sats_commitment: from_bits(p.1.outputs[1].as_ref().unwrap()),
        chts_shts: from_bits(p.0.outputs[0].as_ref().unwrap()),
        sats_share: from_bits(n.1.outputs[0].as_ref().unwrap()),
        ciphertext: from_bits(p.2.outputs[0].as_ref().unwrap()),
        cats1: from_bits(n.3.outputs[0].as_ref().unwrap()),
        r_prover: from_bits(&{
            let mut b = p.2.outputs[1].clone().unwrap();
            b.resize(136, 0);
            b
        }),
    };
    (seats, outcome)
}

/// The native key schedule (`ClearEngine` runs the same functions) on the same secret.
fn check_against_native(f: &Fixture, o: &Outcome, engine: &str) {
    let alg = f.cfg.suite.hash();
    let hs = tls13::handshake_secret(alg, &f.shared_secret);
    let (chts, shts) = tls13::handshake_traffic_secrets(alg, &hs, &f.hello_hash);
    assert_eq!(o.chts_shts, [chts, shts].concat(), "{engine}: CHTS || SHTS");
    let ms = tls13::master_secret(alg, &hs);
    let (cats, sats) = tls13::application_traffic_secrets(alg, &ms, &f.handshake_hash);
    let padded: Vec<u8> = sats.iter().zip(&f.pad).map(|(s, p)| s ^ p).collect();
    assert_eq!(o.sats_share, padded, "{engine}: the notary's (t = 1) share of SATS_0 xor pad");
    assert_eq!(o.sats_commitment, pqtlsn_mpc::quorum::sats_commitment(&sats), "{engine}: the public commitment to SATS_0");
    assert_eq!(o.cats1, next_traffic_secret(alg, &cats), "{engine}: CATS_1 from the kept CATS_0");
    let (key, iv) = tls13::traffic_keys(alg, &cats, 32);
    let key: [u8; 32] = key.try_into().unwrap();
    let nonce = tls13::record_nonce(&iv, 0);
    let mut want = REQUEST.to_vec();
    want.push(0x17);
    chacha20::xor_keystream(&key, 1, &nonce, &mut want);
    assert_eq!(o.ciphertext, want, "{engine}: request ciphertext under the real client key");
    let block0 = chacha20::block(&key, 0, &nonce);
    let r = Fe1305::from_bytes_le(&poly1305::clamp_r(&block0[..16].try_into().unwrap()));
    let sum = Fe1305::from_bytes_le(&o.r_prover).add(&f.r_notary);
    assert_eq!(sum.to_bytes_le(), r.to_bytes_le(), "{engine}: additive shares of the Poly1305 r");
}

/// Differential test on the real stage circuits: same inputs, three implementations.
#[test]
fn same_inputs_same_outputs_across_engines_and_native() {
    let _g = common::serial();
    let f = fixture();
    let (mut seats, asym) = run(&f, true);
    check_against_native(&f, &asym, "asymmetric");
    // The proof of all four stages verifies.
    let v = run_all(&mut seats, |s| {
        let me = s.party.me();
        let Engine::Asymmetric(g) = &mut s.engine else { unreachable!() };
        if me == PROVER {
            g.prover_prove(&mut s.party)
        } else {
            g.notary_reveal_and_verify(&mut s.party, true)
        }
    });
    assert_eq!(v, vec![Ok(true), Ok(true)]);
    drop(seats);
    let (_, auth) = run(&f, false);
    check_against_native(&f, &auth, "authenticated");
    assert_eq!(asym.chts_shts, auth.chts_shts);
    assert_eq!(asym.sats_share, auth.sats_share);
    assert_eq!(asym.ciphertext, auth.ciphertext);
}

// ---------------------------------------------------------------------------------------------
// End to end: a TLS 1.3 server over a real socket, driven by `notarize`.
// ---------------------------------------------------------------------------------------------

use common::server::{ServerFault, RESPONSE};
use common::{run_against_test_server, serial, test_pki};
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::gtp::GtpFault;
use pqtlsn_mpc::quorum::{verify_release, SignedMessage};
use pqtlsn_mpc::session::{Engine as SessionEngine, Session};

fn asymmetric(group: NamedGroup) -> Config {
    let mut cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = SessionEngine::Asymmetric;
    cfg
}

fn asymmetric_session(group: NamedGroup) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(asymmetric(group), policy).unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert!(seen.client_finished_ok);
    assert_eq!(seen.request, REQUEST, "the server decrypted the request the garbled stage encrypted");
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    verify_release(&session.seat_keys(), 1, &n.release).unwrap();
    assert_eq!(SignedMessage::parse(&n.release.signed_message).unwrap().engine, SessionEngine::Asymmetric, "the receipt names its engine");
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().proven(), "the notary signed after the proof");
    assert!(session.key_consumed_everywhere());
    assert_eq!(session.pool().1, 0, "no AND triples");
    println!("{}", session.report());
}

#[test]
fn asymmetric_mlkem1024_session() {
    asymmetric_session(NamedGroup::MlKem1024);
}

#[test]
fn asymmetric_x25519mlkem768_session() {
    asymmetric_session(NamedGroup::X25519MlKem768);
}

/// Stage indices of a session with one request: key-generation noise, the five stages of the
/// opened-inner-state key schedule (`pqtlsn_mpc::kschedule`: H1, H2, Ms, A1, A2), request, tag.
const REQUEST_STAGE: usize = 6;

/// A session that completes on the wire (the server accepts the request and answers) but whose
/// prover cheated in a way only the proof sees: the notary refuses to sign and nothing is released.
fn refused_after_the_session(fault: GtpFault, stage: usize) {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(asymmetric(NamedGroup::MlKem1024), policy).unwrap();
    let g = session.parties[PROVER].gtp.as_mut().unwrap();
    g.inject_fault(fault, stage);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "{fault:?}: the TLS session itself succeeded");
    assert!(r.is_err(), "{fault:?}: no receipt");
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }), "{fault:?}");
    assert!(!session.parties[NOTARY].gtp.as_ref().unwrap().proven());
    assert!(session.parties[NOTARY].signed_statement().is_none(), "{fault:?}: nothing signed");
}

/// The prover commits to a pad other than the decoding bit of its private Poly1305 share: the
/// channel through which a cheating garbler could read a secret.
#[test]
fn asymmetric_prover_with_a_wrong_pad_gets_no_receipt() {
    refused_after_the_session(GtpFault::WrongPad, REQUEST_STAGE);
}

#[test]
fn asymmetric_prover_with_a_false_proof_gets_no_receipt() {
    refused_after_the_session(GtpFault::ProofD, 0);
}

/// A notary that opens inputs other than the ones it evaluated with is caught by the prover,
/// which then refuses to prove; nothing is signed.
#[test]
fn asymmetric_notary_opening_a_wrong_share_is_refused() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut session = Session::new(asymmetric(NamedGroup::MlKem1024), policy).unwrap();
    session.parties[NOTARY].gtp.as_mut().unwrap().inject_fault(GtpFault::NotaryWrongReveal, 0);
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert!(r.is_err());
    assert_eq!(session.last_errors[PROVER], Some(MpcError::Cheat { check: Check::Label, peer: Some(NOTARY) }));
}

/// Prover and notary connected only by a TCP socket (each would be its own process; here two
/// threads that share nothing but the socket): the notary verifies the flight itself, signs after
/// the proof, and each side reports its own traffic.
fn remote_session(engine: SessionEngine) -> Vec<(&'static str, u64, u64)> {
    remote_session_on(engine, false)
}

/// A [`pqtlsn_mpc::net::Link`] over a loopback socket, writing in `chunk`-byte pieces: a stand-in
/// for a browser tab's WebSocket or data channel.
struct SocketLink(std::net::TcpStream, usize);

impl pqtlsn_mpc::net::Link for SocketLink {
    fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        bytes.chunks(self.1).try_for_each(|c| self.0.write_all(c))
    }
    fn recv(&mut self, buf: &mut [u8], timeout: std::time::Duration) -> std::io::Result<usize> {
        use std::io::Read;
        self.0.set_read_timeout(Some(timeout.max(std::time::Duration::from_millis(1))))?;
        self.0.read(buf)
    }
    fn close(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

/// [`remote_session`], over TCP or with both ends on host links; the notary's (phase, bytes sent,
/// rounds).
fn remote_session_on(engine: SessionEngine, links: bool) -> Vec<(&'static str, u64, u64)> {
    use pqtlsn_mpc::remote::{connect_prover, connect_prover_link, serve_notary, serve_notary_link, NotaryConfig};
    let _g = serial();
    let (pki, policy) = test_pki();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let notary_policy = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![SessionEngine::Asymmetric, SessionEngine::Authenticated],
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])),
        limits: pqtlsn_mpc::remote::NotaryLimits::default(),
    };
    let notary_key = notary.public_key();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        if links {
            serve_notary_link(Box::new(SocketLink(stream, 16 << 10)), &notary, |_| {})
        } else {
            serve_notary(stream, &notary, |_| {})
        }
    });
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = engine;
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let mut session = if links {
        connect_prover_link(cfg, policy, Box::new(SocketLink(stream, 1000))).unwrap()
    } else {
        connect_prover(cfg, policy, stream).unwrap()
    };
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(seen.request, REQUEST);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(session.seat_keys(), vec![notary_key.clone()]);
    verify_release(&[notary_key], 1, &n.release).unwrap();
    assert_eq!(SignedMessage::parse(&n.release.signed_message).unwrap().engine, engine);
    println!("prover\n{}", session.report());
    drop(session);
    let report = server.join().unwrap().unwrap();
    assert_eq!(report.signed.as_deref(), Some(&n.release.signed_message[..]), "the notary signed the message the prover holds");
    println!("notary");
    for p in &report.phases {
        println!(
            "  {:<18} {:>8.1} ms {:>10} B {:>4} rounds, waiting {:.1} ms",
            p.name,
            p.wall.as_secs_f64() * 1e3,
            p.traffic.bytes,
            p.traffic.rounds,
            p.traffic.wait_ns as f64 / 1e6
        );
    }
    report.phases.iter().map(|p| (p.name, p.traffic.bytes, p.traffic.rounds)).collect()
}

#[test]
fn remote_asymmetric_notary_over_tcp() {
    remote_session(SessionEngine::Asymmetric);
}

/// The same session with prover and notary each on a host link (frames decoded inside `recv`,
/// written in 1000- and 16384-byte pieces), as a seat in a browser tab runs it: every phase
/// sends the same bytes in the same rounds as over TCP.
#[test]
fn remote_asymmetric_notary_over_host_links_matches_tcp() {
    let tcp = remote_session_on(SessionEngine::Asymmetric, false);
    let links = remote_session_on(SessionEngine::Asymmetric, true);
    assert_eq!(links, tcp);
}

/// A persistent pair: two sessions on one TCP connection. The second pays no link or OT setup;
/// both are notarized and verify.
#[test]
fn remote_pair_serves_two_sessions_on_one_setup() {
    use pqtlsn_mpc::remote::{connect_prover, serve_notary, NotaryConfig};
    let _g = serial();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // Two server PKIs (each test server consumes its own), one policy that trusts both roots.
    let mut pkis = vec![common::server::pki(), common::server::pki()];
    let mut policy = common::policy(&pkis[0].root_der);
    policy.roots = pqtlsn_tls::webpki::Roots::Custom(pkis.iter().map(|p| p.root_der.clone()).collect());
    let notary_policy = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![SessionEngine::Asymmetric],
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[8; 32])),
        limits: pqtlsn_mpc::remote::NotaryLimits::default(),
    };
    let key = notary.public_key();
    let server = std::thread::spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {}));
    let mut session = connect_prover(asymmetric(NamedGroup::MlKem1024), policy, std::net::TcpStream::connect(addr).unwrap()).unwrap();
    session.prepare().unwrap();
    let mut sids = Vec::new();
    for round in 0..2 {
        let pki = pkis.remove(0);
        let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
        let Ok(n) = r else {
            drop(session);
            panic!("session {round}: prover {:?}, notary {:?}", r.err(), server.join().unwrap().err());
        };
        assert_eq!(seen.request, REQUEST, "session {round}");
        assert_eq!(n.release.server_application_traffic_secret, seen.sats, "session {round}");
        verify_release(std::slice::from_ref(&key), 1, &n.release).unwrap();
        sids.push(SignedMessage::parse(&n.release.signed_message).unwrap().sid);
        let names: Vec<&str> = session.phases.iter().map(|p| p.name).collect();
        assert_eq!(names.contains(&"base-ot"), round == 0, "{names:?}");
        if let Err(e) = session.renew() {
            drop(session);
            panic!(
                "renew after session {round}: {e:?}; notary {:?}",
                server.join().unwrap().map(|r| r.phases.iter().map(|p| p.name).collect::<Vec<_>>())
            );
        }
    }
    assert_ne!(sids[0], sids[1], "each session signs under its own session id");
    drop(session);
    server.join().unwrap().unwrap();
}

/// GLM audit B2: a persistent pair whose second server's certificate expires between the two
/// sessions. The notary's policy was made when the pair was set up, while the certificate was
/// still valid; a renewed session validates at the notary's clock now and refuses.
#[test]
fn a_certificate_that_expires_between_sessions_is_refused_in_the_second() {
    use pqtlsn_mpc::remote::{connect_prover, serve_notary, NotaryConfig};
    let _g = serial();
    let set_up = pqtlsn_mpc::quorum::unix_now();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut pkis = vec![common::server::pki(), common::server::pki_until(Some(set_up + 1))];
    let mut policy = common::policy(&pkis[0].root_der);
    policy.now_unix = set_up;
    policy.roots = pqtlsn_tls::webpki::Roots::Custom(pkis.iter().map(|p| p.root_der.clone()).collect());
    let notary_policy = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![SessionEngine::Asymmetric],
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[8; 32])),
        limits: pqtlsn_mpc::remote::NotaryLimits::default(),
    };
    let server = std::thread::spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {}));
    let mut session = connect_prover(asymmetric(NamedGroup::MlKem1024), policy, std::net::TcpStream::connect(addr).unwrap()).unwrap();
    session.prepare().unwrap();
    let (r, _) = run_against_test_server(&mut session, pkis.remove(0), ServerFault::None, REQUEST, &[bearer_range()]);
    r.expect("the first session, with a valid certificate");
    // The second certificate was valid at set-up and is expired now.
    while pqtlsn_mpc::quorum::unix_now() <= set_up + 1 {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    session.renew().unwrap();
    let (r, _) = run_against_test_server(&mut session, pkis.remove(0), ServerFault::None, REQUEST, &[bearer_range()]);
    assert!(r.is_err(), "a session with an expired certificate was notarized");
    drop(session);
    let notary = server.join().unwrap();
    assert!(matches!(notary, Err(MpcError::Refused("the server flight does not verify"))), "notary: {:?}", notary.err());
}

// ---------------------------------------------------------------------------------------------
// Chain-ordered release (`pqtlsn_mpc::chain`) under the asymmetric engine: the order is
// commitment finalized on-chain -> the notary opens its inputs -> the proof verifies -> it signs.
// ---------------------------------------------------------------------------------------------

use pqtlsn_mpc::chain::{ChainView, Committer, FakeChain};
use pqtlsn_mpc::identity::{JortsSeat, SeatIdentity};
use std::sync::{Arc, Mutex};

const ACCT: [u8; 32] = [0xac; 32];
/// The secret seed of the Solana key that claimed [`ACCT`]: the prover signs the chain-ordered
/// hello with it (`connect_prover_with`).
const SUBMITTER_SEED: [u8; 32] = [0x5b; 32];
/// Its public key, the request's submitter.
fn submitter() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&SUBMITTER_SEED).verifying_key().to_bytes()
}
/// The notary's seat, and the Solana key that owns it.
const SEAT: [u8; 32] = [0x5e; 32];
const OWNER: [u8; 32] = [0x0e; 32];
/// The seat's ML-DSA-87 link key, which its seat account names: the notary of every chain-ordered
/// session here holds it, and a prover in another process accepts no other.
fn seat_link() -> pqtlsn_crypto::mldsa::SigningKey {
    pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])
}

/// Request account [`ACCT`] for [`REQUEST`], claimed by [`submitter`], naming a seat that holds
/// the notary's Jorts key `pk` with [`OWNER`] and names its link key ([`seat_link`]).
fn register(chain: &FakeChain, pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN]) {
    register_for(chain, pk, REQUEST);
}

/// [`register`], the account naming the template of `request` (its bearer token private).
fn register_for(chain: &FakeChain, pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN], request: &[u8]) {
    use pqtlsn_tls::request::{encode_template, redact, template_digest};
    let private = [bearer_range()];
    chain.add_seat(SEAT, OWNER, pk, &seat_link().public_key());
    chain.register(ACCT, submitter(), 1_000, template_digest(&encode_template(&redact(request, &private), &private)));
}

/// The prover's committer: posts to the chain the records it is given, or, forging, those
/// records with the last byte of the last one's ciphertext flipped (a record it would make up
/// after reading the response under keys it peeked). Keeps what it posted.
struct Posting {
    chain: Arc<FakeChain>,
    forge: bool,
    posted: Mutex<Option<Vec<Vec<u8>>>>,
}

impl Committer for Posting {
    fn commit(
        &self,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        resp: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> pqtlsn_mpc::error::Result<()> {
        let mut records = records.to_vec();
        let mut resp = *resp;
        if self.forge {
            let last = records.last_mut().unwrap();
            let at = last.len() - 17;
            last[at] ^= 1;
            resp = pqtlsn_mpc::quorum::chain_response_commitment(&records).unwrap();
        }
        let r = self.chain.commit(statement, &resp, &records, pad, salt);
        *self.posted.lock().unwrap() = Some(records);
        r
    }
}

/// An asymmetric two-party session under chain-ordered release for request account [`ACCT`] on
/// `chain`; the notary holds a Jorts key journaled at `journal`.
fn chain_ordered_asymmetric(chain: &Arc<FakeChain>, posting: Arc<Posting>, journal: &std::path::Path) -> (Session, common::server::TestPki) {
    let (mut s, pki) = chain_ordered_unprepared(chain, posting, journal, 0);
    s.prepare().unwrap();
    (s, pki)
}

/// [`chain_ordered_asymmetric`] before [`Session::prepare`], the notary working for a seat fee of
/// at least `min_seat_fee`.
fn chain_ordered_unprepared(
    chain: &Arc<FakeChain>,
    posting: Arc<Posting>,
    journal: &std::path::Path,
    min_seat_fee: u64,
) -> (Session, common::server::TestPki) {
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
    cfg.context = ACCT;
    let (pki, policy) = test_pki();
    let mut s = Session::unprepared(cfg, policy).unwrap();
    let jorts = JortsSeat::new(pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]), Some(journal)).unwrap();
    let mldsa = seat_link();
    s.set_identity(NOTARY, Arc::new(SeatIdentity { mldsa, jorts: Some(jorts) }));
    s.parties[PROVER].set_chain(chain.clone(), Some(posting));
    s.parties[NOTARY].set_chain(chain.clone(), None);
    s.parties[NOTARY].set_releaser(chain.clone(), OWNER);
    s.parties[NOTARY].set_min_seat_fee(min_seat_fee);
    for p in &mut s.parties {
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(20));
    }
    (s, pki)
}

/// Design ruling R6 and sol-review F7, for a notary in the prover's process (the remote hello is
/// [`remote_notary_serves_chain_order_only_for_an_open_request_it_can_watch`]): the notary admits
/// a request before any work only if it pays at least the notary's minimum seat fee and its seat
/// holds the notary's Jorts key with the notary's owner. A refused session stops at the links,
/// with the notary's reason: no base OT, nothing committed, no Jorts leaf spent. The control: the
/// same notary, the request paying exactly its minimum, runs the session and releases.
#[test]
fn a_seat_refuses_a_request_below_its_minimum_seat_fee_or_naming_another_owners_seat() {
    const MIN: u64 = 1_000_000;
    let _g = serial();
    let pk = pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pk);
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let journal = fresh_journal("seat-fee");
    let refused = |why: &str| {
        let (mut session, _) = chain_ordered_unprepared(&chain, posting.clone(), &journal, MIN);
        match session.prepare() {
            Err(MpcError::Refused(r)) => assert_eq!(r, why),
            r => panic!("{r:?}"),
        }
        assert_eq!(session.phases.iter().map(|p| p.name).collect::<Vec<_>>(), ["links"], "refused before any OT");
        assert!(chain.pending.lock().unwrap().is_empty(), "nothing committed");
        assert_eq!(leaves_spent(&journal), 0, "nothing signed");
    };
    chain.set_seat_fee(ACCT, MIN);
    // A request whose seat holds this notary's key but is owned by another key.
    chain.add_seat(SEAT, [0xee; 32], pk, &seat_link().public_key());
    refused("the request's seat does not hold this seat's key and owner");
    chain.add_seat(SEAT, OWNER, pk, &seat_link().public_key());
    // One base unit below the minimum.
    chain.set_seat_fee(ACCT, MIN - 1);
    refused("the request's seat fee is below this seat's minimum");
    // Exactly the minimum: served, and released.
    chain.set_seat_fee(ACCT, MIN);
    let (mut session, pki) = chain_ordered_unprepared(&chain, posting.clone(), &journal, MIN);
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap();
    let resp = pqtlsn_mpc::quorum::chain_response_commitment(&n.response_records).unwrap();
    check_release(&chain, &pk, &digest, &resp, n.response_records.len() as u32, &seen.sats);
    let _ = std::fs::remove_file(&journal);
}

/// Design row 6: a seat refuses a session whose request differs by one byte from the template the
/// request account names, before any request record is made, and nothing is committed. The
/// control is [`asymmetric_chain_ordered_session_signs_after_the_finalized_commitment`].
#[test]
fn a_seat_refuses_a_request_one_byte_off_the_request_accounts_template() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    let mut other = REQUEST.to_vec();
    other[1] ^= 0x20; // "GET" -> "GeT"
    register_for(&chain, pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key(), &other);
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let journal = fresh_journal("template");
    let (mut session, pki) = chain_ordered_asymmetric(&chain, posting.clone(), &journal);
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let Err(e) = r else { panic!("a request off the account's template ran") };
    assert!(format!("{e:?}").contains("template the request account names"), "{e:?}");
    assert!(chain.pending.lock().unwrap().is_empty(), "nothing committed");
    assert_eq!(leaves_spent(&journal), 0, "nothing signed");
}

/// The notary's one release on `chain`: signed with `pk` over the commitment the prover posted
/// (`digest`, `resp`, `n_records`), and its masked secret xor the posted pad is the secret.
fn check_release(chain: &FakeChain, pk: &[u8; 40], digest: &[u8; 32], resp: &[u8; 32], n_records: u32, sats: &[u8]) {
    use pqtlsn_sol_wire::release::SeatRelease;
    let posted = chain.releases.lock().unwrap().clone();
    assert_eq!(posted.len(), 1, "one release, posted by the notary itself");
    let (req, masked, sig) = &posted[0];
    let rel = SeatRelease { program_id: [0; 32], request: *req, statement_digest: *digest, resp_commit: *resp, n_records, masked: *masked };
    let h = pqtlsn_crypto::keccak::Keccak256;
    assert_eq!(pqtlsn_sol_wire::jorts::verify(&h, pk, &rel.digest(&h), sig.as_slice().try_into().unwrap()), Some(0));
    // The seat's release is SATS_0 xor the prover's pad, which went on-chain with the commitment.
    assert_ne!(&masked[..], sats, "the seat never held SATS_0");
    let pad = chain.pad(req).expect("the commitment carried the pad");
    assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), sats, "masked xor pad is SATS_0");
}

/// Leaves the seat's Jorts journal at `journal` records as spent; the journal must be the one the
/// seat opened (its first line names the key).
fn leaves_spent(journal: &std::path::Path) -> usize {
    let text = std::fs::read_to_string(journal).expect("the seat's journal");
    assert!(text.starts_with("key "), "a journal the seat opened");
    text.lines().filter(|l| l.starts_with("release ") || l.starts_with("release-d ") || l.starts_with("leaf ")).count()
}

fn fresh_journal(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("pqtlsn-asym-chain-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// The honest control: the commitment lands finalized before anything is opened, the proof
/// verifies, the notary signs (ML-DSA over the statement) and posts its own release (its share,
/// Jorts-signed over the commitment it read); the records the prover posted are the server's, and
/// the response opens.
#[test]
fn asymmetric_chain_ordered_session_signs_after_the_finalized_commitment() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let journal = fresh_journal("honest");
    let (mut session, pki) = chain_ordered_asymmetric(&chain, posting.clone(), &journal);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap();
    assert_eq!(*chain.pending.lock().unwrap(), vec![(ACCT, digest, true)], "one finalized commitment, of the signed statement");
    assert_eq!(posting.posted.lock().unwrap().as_deref(), Some(&n.response_records[..]));
    let pk = pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key();
    let resp = pqtlsn_mpc::quorum::chain_response_commitment(&n.response_records).unwrap();
    check_release(&chain, &pk, &digest, &resp, n.response_records.len() as u32, &seen.sats);
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().proven(), "the notary signed after the proof");
    // sol-review-3 H1: nothing the seat holds in the clear opens a request record (the client
    // traffic secret is never the seat's) or a response record: its share is of SATS_0 xor the
    // prover's pad, so it cannot seal records an on-path party could inject in the server's place.
    // The control: its share xor the pad the prover posted at commit opens the response.
    let held = session.parties[NOTARY].clear_secrets();
    assert!(!held.is_empty());
    let opens = |secret: &[u8], record: &[u8], seq: u64| {
        secret.len() == 32 && {
            let (key, iv) = pqtlsn_crypto::tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
            pqtlsn_crypto::aead::chacha20_poly1305_open(
                &key.try_into().unwrap(),
                &pqtlsn_crypto::tls13::record_nonce(&iv, seq),
                &record[..5],
                &record[5..],
            )
            .is_some()
        }
    };
    for (seq, rec) in n.request_records.iter().enumerate() {
        assert!(held.iter().all(|s| !opens(s, rec, seq as u64)), "a seat's secret opens request record {seq}");
    }
    for (seq, rec) in n.response_records.iter().enumerate() {
        assert!(held.iter().all(|s| !opens(s, rec, seq as u64)), "a seat's secret opens response record {seq}");
    }
    let pad = chain.pad(&ACCT).unwrap();
    let unpad = |h: &Vec<u8>| -> Vec<u8> { h.iter().zip(&pad).map(|(a, b)| a ^ b).collect() };
    assert!(held.iter().any(|h| opens(&unpad(h), &n.response_records[0], 0)), "the control: share xor the posted pad opens the response");
    let _ = std::fs::remove_file(&journal);
}

/// The coordinator's test: a prover that used the asymmetric engine's peek channel (a wrong pad
/// on its private output, the way a cheating garbler reads a secret) and commits fabricated
/// records gets the commitment on-chain, finalized, and nothing else: the notary opens its inputs
/// only after it, the proof fails, and it neither signs (ML-DSA or Jorts: no leaf is spent) nor
/// releases. The program opens nothing without the seat's signature.
#[test]
fn asymmetric_prover_fabricating_records_gets_no_signature_under_chain_ordering() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    let posting = Arc::new(Posting { chain: chain.clone(), forge: true, posted: Mutex::new(None) });
    let journal = fresh_journal("forge");
    let (mut session, pki) = chain_ordered_asymmetric(&chain, posting.clone(), &journal);
    session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err(), "no receipt");
    // The fabricated records were committed, finalized, before the notary opened anything.
    assert!(posting.posted.lock().unwrap().is_some());
    assert_eq!(chain.pending.lock().unwrap().len(), 1);
    assert!(chain.pending.lock().unwrap()[0].2, "finalized");
    let reg = pqtlsn_mpc::chain::Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
    assert_eq!(reg.state, pqtlsn_sol_wire::account::request::COMMITTED);
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }));
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary opened its inputs, after the finalization");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert!(chain.releases.lock().unwrap().is_empty(), "nothing released on-chain");
    assert_eq!(leaves_spent(&journal), 0, "no Jorts leaf spent");
    let _ = std::fs::remove_file(&journal);
}

/// One TLS 1.3 application-data record, sequence 0, sealed under `secret` (SHA-256,
/// ChaCha20-Poly1305), and the same opened: how anyone holding the secret seals and the program
/// opens.
fn seal_record(secret: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let (key, iv) = tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
    let mut inner = plaintext.to_vec();
    inner.push(0x17);
    let header = [0x17, 0x03, 0x03, ((inner.len() + 16) >> 8) as u8, (inner.len() + 16) as u8];
    let mut rec = header.to_vec();
    rec.extend(pqtlsn_crypto::aead::chacha20_poly1305_seal(&key.try_into().unwrap(), &tls13::record_nonce(&iv, 0), &header, &inner));
    rec
}

/// Design row 7 and D7, two parties: the notary's view of the chain lies (one endpoint at
/// confirmed commitment is its operator's choice to make): before anything is committed it
/// shows the request committed with the session's statement digest `D` and a response commitment
/// `R*` the prover chose. The notary opens its inputs, the proof verifies, and it releases over
/// `R*`; the prover learns `SATS_0`, seals records of its choosing under it and commits their
/// `R'` on the real chain. No release under `R'` exists or can be had: the notary's journal holds
/// one release for `(request account, D)`, over `R*`, and refuses any other, so the request is
/// never released, and never fulfilled. Asked again over `R*`, the journal gives the very
/// signature, spending no leaf.
#[test]
fn a_lying_view_makes_the_two_party_notary_release_early_and_nothing_releases_the_landed_commitment() {
    use pqtlsn_mpc::chain::Registration;
    use pqtlsn_mpc::identity::Identity;
    use pqtlsn_sol_wire::release::SeatRelease;
    use pqtlsn_sol_wire::Keccak;
    let _g = serial();
    let key = || pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]);
    let (real, lying) = (Arc::new(FakeChain::default()), Arc::new(FakeChain::default()));
    register(&real, key().public_key());
    register(&lying, key().public_key());
    /// The prover's side: shows the lying view a commitment of the session's statement over `R*`
    /// and commits nothing on the real chain.
    struct Lie {
        lying: Arc<FakeChain>,
        posted: Mutex<Option<([u8; 32], [u8; 32])>>,
    }
    impl Committer for Lie {
        fn commit(
            &self,
            statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
            _resp: &[u8; 32],
            records: &[Vec<u8>],
            pad: &[u8; 32],
            _salt: &[u8; 32],
        ) -> pqtlsn_mpc::error::Result<()> {
            let d = pqtlsn_crypto::keccak::Keccak256.hash(statement);
            assert!(self.lying.post_commitment(&ACCT, &submitter(), &d, &[0xbb; 32], records.len() as u32, pad));
            *self.posted.lock().unwrap() = Some((d, *pad));
            Ok(())
        }
    }
    let lie = Arc::new(Lie { lying: lying.clone(), posted: Mutex::new(None) });
    let journal = fresh_journal("lying");
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
    cfg.context = ACCT;
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg, policy).unwrap();
    let id = Arc::new(SeatIdentity { mldsa: seat_link(), jorts: Some(JortsSeat::new(key(), Some(&journal)).unwrap()) });
    session.set_identity(NOTARY, id.clone());
    session.parties[PROVER].set_chain(real.clone(), Some(lie.clone()));
    session.parties[NOTARY].set_chain(lying.clone(), None);
    session.parties[NOTARY].set_releaser(lying.clone(), OWNER);
    for p in &mut session.parties {
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(20));
    }
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    // The prover holds SATS_0, from the early release, and nothing is committed on the real chain.
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert!(real.pending.lock().unwrap().is_empty());
    let (d, pad) = lie.posted.lock().unwrap().unwrap();
    let early = lying.releases.lock().unwrap().clone();
    assert_eq!(early.len(), 1, "the notary released into the lying view");
    let (_, masked, early_sig) = early[0].clone();
    assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), seen.sats, "the early release and the pad give SATS_0");
    // The prover seals a response of its choosing under SATS_0 and commits it on the real chain.
    let forged = seal_record(&seen.sats, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let resp = pqtlsn_mpc::quorum::chain_response_commitment(std::slice::from_ref(&forged)).unwrap();
    assert!(real.post_commitment(&ACCT, &submitter(), &d, &resp, 1, &pad));
    // No release under it: the journal holds the one for (ACCT, D), over R*.
    let shown = Registration::read(&lying.account(&ACCT).unwrap().unwrap()).unwrap();
    let rel = |resp_commit, n_records| SeatRelease { program_id: [0; 32], request: ACCT, statement_digest: d, resp_commit, n_records, masked };
    assert!(id.release_jorts(&n.release.signed_message, &rel(resp, 1)).is_err(), "a release over the landed commitment");
    assert_eq!(id.release_jorts(&n.release.signed_message, &rel(shown.resp_commit, shown.n_records)).unwrap(), early_sig, "the journaled one");
    assert_eq!(leaves_spent(&journal), 1);
    assert!(real.releases.lock().unwrap().is_empty(), "nothing released on the real chain");
    let reg = Registration::read(&real.account(&ACCT).unwrap().unwrap()).unwrap();
    assert_eq!(reg.state, pqtlsn_sol_wire::account::request::COMMITTED, "committed, never released");
    let _ = std::fs::remove_file(&journal);
}

/// Record 0 of `secret`'s server direction opened, as the program opens it; `None` if its tag
/// fails under `secret`.
fn open_record(secret: &[u8], rec: &[u8]) -> Option<Vec<u8>> {
    let (key, iv) = tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
    let key: [u8; 32] = key.try_into().ok()?;
    pqtlsn_crypto::aead::chacha20_poly1305_open(&key, &tls13::record_nonce(&iv, 0), rec.get(..5)?, rec.get(5..)?)
}

/// Coordinator #10944, the strong form of the lying-view question for two parties under the
/// asymmetric engine: a prover that deviates in its garbling (the peek channel, `WrongPad`) and
/// is handed `SATS_0` before its commitment (the test server's own secret: the most any deviation
/// could teach it) seals a forged response under that secret, shows the notary's view `R*` =
/// Keccak of those records, and commits exactly them on the real chain too, so the view the notary
/// reads is the chain. The notary reveals its inputs only after it reads the commitment, the
/// proof of the deviating garbling fails, and nothing is signed or released on either chain: the
/// real request stays committed, never released, and no Jorts leaf is spent.
///
/// The control (`deviate` false) hands the same oracle to a prover that garbles honestly, which
/// no real prover could have (the next test shows what an honest one holds at its commitment):
/// then the proof verifies, the release lands over `R*` and the real request is RELEASED, so the
/// proof is what refuses the forgery, and the test would see a release if it did not.
#[test]
fn a_prover_that_learned_the_secret_early_commits_its_forgery_and_gets_no_release() {
    for deviate in [true, false] {
        early_secret_forgery(deviate);
    }
}

fn early_secret_forgery(deviate: bool) {
    use pqtlsn_mpc::chain::Registration;
    use pqtlsn_sol_wire::Keccak;
    const FORGED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n{\"balance\":1000000}";
    /// The forging prover's committer: what it holds at its commitment is the oracle's `SATS_0`.
    struct Forge {
        real: Arc<FakeChain>,
        view: Arc<FakeChain>,
        held: Mutex<Option<(Vec<u8>, Vec<u8>, [u8; 32])>>,
    }
    impl Committer for Forge {
        fn commit(
            &self,
            statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
            _resp: &[u8; 32],
            _records: &[Vec<u8>],
            pad: &[u8; 32],
            _salt: &[u8; 32],
        ) -> pqtlsn_mpc::error::Result<()> {
            let sats = common::server::SATS_ORACLE.lock().unwrap().clone().expect("the server derived SATS_0");
            let forged = seal_record(&sats, FORGED);
            let r = pqtlsn_mpc::quorum::chain_response_commitment(std::slice::from_ref(&forged)).unwrap();
            let d = pqtlsn_crypto::keccak::Keccak256.hash(statement);
            assert!(self.view.post_commitment(&ACCT, &submitter(), &d, &r, 1, pad));
            assert!(self.real.post_commitment(&ACCT, &submitter(), &d, &r, 1, pad));
            *self.held.lock().unwrap() = Some((sats, forged, r));
            Ok(())
        }
    }
    let _g = serial();
    *common::server::SATS_ORACLE.lock().unwrap() = None;
    let key = || pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]);
    let (real, view) = (Arc::new(FakeChain::default()), Arc::new(FakeChain::default()));
    register(&real, key().public_key());
    register(&view, key().public_key());
    let forge = Arc::new(Forge { real: real.clone(), view: view.clone(), held: Mutex::new(None) });
    let journal = fresh_journal("early-secret");
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
    cfg.context = ACCT;
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg, policy).unwrap();
    let mldsa = seat_link();
    session.set_identity(NOTARY, Arc::new(SeatIdentity { mldsa, jorts: Some(JortsSeat::new(key(), Some(&journal)).unwrap()) }));
    session.parties[PROVER].set_chain(real.clone(), Some(forge.clone()));
    session.parties[NOTARY].set_chain(view.clone(), None);
    // A release, if one were made, would land: it goes to the real chain.
    session.parties[NOTARY].set_releaser(real.clone(), OWNER);
    for p in &mut session.parties {
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(20));
    }
    session.prepare().unwrap();
    if deviate {
        session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    }
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    // The attack's precondition held: at its commitment the prover had SATS_0, and the records it
    // committed open under it to the forged answer.
    let (sats, forged, r_star) = forge.held.lock().unwrap().clone().expect("the prover committed");
    assert_eq!(sats, seen.sats, "the prover held SATS_0 before the notary revealed anything");
    assert_eq!(open_record(&sats, &forged).unwrap(), [FORGED, &[0x17]].concat(), "the forgery opens under the secret");
    // R* is on both chains. The notary releases only to the real chain, and a release moves the
    // request to RELEASED at once: the real one is RELEASED exactly when a release landed.
    use pqtlsn_sol_wire::account::request::{COMMITTED, RELEASED};
    for (chain, state) in [(&real, if deviate { COMMITTED } else { RELEASED }), (&view, COMMITTED)] {
        let reg = Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
        assert_eq!((reg.state, reg.resp_commit, reg.n_records), (state, r_star, 1), "R* is on the chain (deviate={deviate})");
    }
    if !deviate {
        // The on-chain release is what a forgery needs. (The notary then waits to see it on its own
        // view, which this test does not feed, so the off-chain receipt does not complete.)
        assert_eq!(real.releases.lock().unwrap().len(), 1, "the control: released over R* ({:?})", r.as_ref().err());
        assert!(view.releases.lock().unwrap().is_empty());
        assert_eq!(
            real.releases.lock().unwrap()[0].1.iter().zip(&real.pad(&ACCT).unwrap()).map(|(a, b)| a ^ b).collect::<Vec<u8>>(),
            seen.sats,
            "masked xor pad is SATS_0"
        );
        assert_eq!(leaves_spent(&journal), 1);
        let _ = std::fs::remove_file(&journal);
        return;
    }
    assert!(r.is_err(), "no receipt");
    // And nothing came of it: the proof failed after the reveal, nothing was signed or released.
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }));
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary revealed after reading the commitment");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert!(real.releases.lock().unwrap().is_empty() && view.releases.lock().unwrap().is_empty(), "no release on either chain");
    assert_eq!(leaves_spent(&journal), 0, "no Jorts leaf spent");
    let _ = std::fs::remove_file(&journal);
}

/// The control for the test above: an honestly garbling prover, at its commitment, holds nothing
/// that opens a response record (its pad, and every 32 bytes of the statement it commits, the
/// handshake traffic secret among them), so it could not have fixed records of its own choosing
/// under `SATS_0`; it learns `SATS_0` only from the notary's release, which is over the records it
/// committed, and that release with its pad is the secret.
#[test]
fn an_honest_prover_holds_nothing_that_opens_the_response_before_the_release() {
    /// The honest committer, recording what the prover holds when it commits.
    struct Capture {
        chain: Arc<FakeChain>,
        held: Mutex<Option<(Vec<u8>, [u8; 32], Vec<Vec<u8>>)>>,
    }
    impl Committer for Capture {
        fn commit(
            &self,
            statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
            resp: &[u8; 32],
            records: &[Vec<u8>],
            pad: &[u8; 32],
            salt: &[u8; 32],
        ) -> pqtlsn_mpc::error::Result<()> {
            // At this moment: nothing the prover holds opens record 0.
            let opens = |c: &[u8]| open_record(c, &records[0]).is_some();
            assert!(!opens(pad), "the pad opens the response");
            assert!(statement.windows(32).all(|w| !opens(w)), "a value in the statement opens the response");
            *self.held.lock().unwrap() = Some((statement.to_vec(), *pad, records.to_vec()));
            self.chain.commit(statement, resp, records, pad, salt)
        }
    }
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    let capture = Arc::new(Capture { chain: chain.clone(), held: Mutex::new(None) });
    let journal = fresh_journal("honest-holds");
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
    cfg.context = ACCT;
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg, policy).unwrap();
    let mldsa = seat_link();
    let jorts = JortsSeat::new(pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]), Some(&journal)).unwrap();
    session.set_identity(NOTARY, Arc::new(SeatIdentity { mldsa, jorts: Some(jorts) }));
    session.parties[PROVER].set_chain(chain.clone(), Some(capture.clone()));
    session.parties[NOTARY].set_chain(chain.clone(), None);
    session.parties[NOTARY].set_releaser(chain.clone(), OWNER);
    for p in &mut session.parties {
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(20));
    }
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    let (_, pad, records) = capture.held.lock().unwrap().clone().expect("the prover committed");
    // Only the release gave it SATS_0: the posted masked secret xor its pad.
    let released = chain.releases.lock().unwrap().clone();
    assert_eq!(released.len(), 1);
    let masked = released[0].1;
    assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), seen.sats);
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    // Over the records it committed, which are the server's.
    assert!(open_record(&seen.sats, &records[0]).is_some(), "the committed records open under the released secret");
    let _ = std::fs::remove_file(&journal);
}

/// The order behind the test above: the same fabricating prover, with a chain on which the
/// commitment lands but never finalizes. The notary must open nothing (its inputs stay
/// unrevealed, so the prover cannot complete the proof or read anything from the openings), sign
/// nothing and release nothing. A notary that opened its inputs before the finalized commitment
/// fails here.
#[test]
fn asymmetric_notary_opens_nothing_before_the_commitment_is_finalized() {
    let _g = serial();
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    *chain.never_finalize.lock().unwrap() = true;
    let posting = Arc::new(Posting { chain: chain.clone(), forge: true, posted: Mutex::new(None) });
    let journal = fresh_journal("unfinalized");
    let (mut session, pki) = chain_ordered_asymmetric(&chain, posting.clone(), &journal);
    for p in &mut session.parties {
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(1));
    }
    session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err(), "no receipt");
    assert!(posting.posted.lock().unwrap().is_some(), "the prover posted");
    let pending = chain.pending.lock().unwrap().clone();
    assert!(pending.len() == 1 && pending[0].0 == ACCT && !pending[0].2, "posted, never finalized: {pending:?}");
    assert!(!session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary opened its inputs before finalization");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert!(chain.releases.lock().unwrap().is_empty(), "nothing released on-chain");
    assert_eq!(leaves_spent(&journal), 0, "no Jorts leaf spent");
    let _ = std::fs::remove_file(&journal);
}

/// A notary in another process (here a thread behind a TCP socket) serves chain-ordered release
/// only with a chain to watch, and only for a request account that is claimed and open on it,
/// refusing at the hello before anything is allocated; for an open one it waits for the
/// finalized commitment and signs with its Jorts key, which the prover checks.
#[test]
fn remote_notary_serves_chain_order_only_for_an_open_request_it_can_watch() {
    use pqtlsn_mpc::chain::ChainSeat;
    use pqtlsn_mpc::remote::{serve_notary, NotaryConfig, NotaryLimits};
    // Under chain order the prover proves the request's submitter key in the hello, and runs only
    // with the link key the request's seat account names.
    let connect_prover = |cfg, policy, stream| {
        pqtlsn_mpc::remote::connect_prover_with(
            cfg,
            policy,
            stream,
            pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os()),
            Some(SUBMITTER_SEED),
            pqtlsn_mpc::remote::SeatKey::OnChain(pqtlsn_mpc::chain::link_key_hash(&seat_link().public_key())),
        )
    };
    let _g = serial();
    let (pki, policy) = test_pki();
    let chain = Arc::new(FakeChain::default());
    let key = || pqtlsn_crypto::jorts::JortsKey::generate([6; 32], [7; 20]);
    register(&chain, key().public_key());
    let watch = ChainSeat {
        view: chain.clone(),
        poll: std::time::Duration::from_millis(5),
        timeout: std::time::Duration::from_secs(20),
        releaser: Some(chain.clone()),
        owner: OWNER,
        min_seat_fee: 1_000_000,
    };
    chain.set_seat_fee(ACCT, 1_000_000);
    let journal = fresh_journal("remote");
    let serve = |chain: Option<ChainSeat>, sessions: usize| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let notary_policy = policy.clone();
        let jorts = JortsSeat::new(key(), Some(&journal)).unwrap();
        let notary = NotaryConfig {
            policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
            engines: vec![SessionEngine::Asymmetric],
            identity: Arc::new(SeatIdentity { mldsa: seat_link(), jorts: Some(jorts) }),
            limits: NotaryLimits { chain, ..NotaryLimits::default() },
        };
        let t = std::thread::spawn(move || (0..sessions).map(|_| serve_notary(listener.accept().unwrap().0, &notary, |_| {})).collect::<Vec<_>>());
        (addr, t)
    };
    let cfg = |context| {
        let mut c = asymmetric(NamedGroup::MlKem1024);
        c.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
        c.context = context;
        c
    };
    let refused = |r: pqtlsn_mpc::error::Result<Session>| match r {
        Err(MpcError::Refused(why)) => why,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("served"),
    };

    // No chain to watch: refused.
    let (addr, t) = serve(None, 1);
    let why = refused(connect_prover(cfg(ACCT), policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert_eq!(why, "the notary does not watch a chain, so it cannot release in chain order");
    assert!(t.join().unwrap()[0].is_err());
    // A request account the chain does not hold: refused.
    let (addr, t) = serve(Some(watch.clone()), 1);
    let why = refused(connect_prover(cfg([0x01; 32]), policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert!(why.starts_with("the request account is not claimed"), "{why}");
    assert!(t.join().unwrap()[0].is_err());
    // sol-review-3 L7: a request whose seat has another owner is refused at the hello, before any
    // work.
    chain.add_seat(SEAT, [0xee; 32], key().public_key(), &seat_link().public_key());
    let (addr, t) = serve(Some(watch.clone()), 1);
    let why = refused(connect_prover(cfg(ACCT), policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert!(why.starts_with("the request's seat does not hold"), "{why}");
    assert!(t.join().unwrap()[0].is_err());
    chain.add_seat(SEAT, OWNER, key().public_key(), &seat_link().public_key());
    // R6: a request paying one base unit less than the notary's minimum seat fee is refused at
    // the hello, with the reason sent to the prover.
    chain.set_seat_fee(ACCT, 1_000_000 - 1);
    let (addr, t) = serve(Some(watch.clone()), 1);
    let why = refused(connect_prover(cfg(ACCT), policy.clone(), std::net::TcpStream::connect(addr).unwrap()));
    assert_eq!(why, "the request's seat fee is below the least this notary works for");
    assert!(t.join().unwrap()[0].is_err());
    assert!(chain.pending.lock().unwrap().is_empty(), "nothing committed");
    chain.set_seat_fee(ACCT, 1_000_000);

    // Open, paying exactly the minimum: served, signed after the finalized commitment, Jorts signature checked by the prover.
    let (addr, t) = serve(Some(watch), 1);
    let mut session = connect_prover(cfg(ACCT), policy.clone(), std::net::TcpStream::connect(addr).unwrap()).unwrap();
    session.prepare().unwrap();
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    session.parties[0].set_chain(chain.clone(), Some(posting));
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap();
    assert_eq!(*chain.pending.lock().unwrap(), vec![(ACCT, digest, true)]);
    let resp = pqtlsn_mpc::quorum::chain_response_commitment(&n.response_records).unwrap();
    check_release(&chain, &key().public_key(), &digest, &resp, n.response_records.len() as u32, &seen.sats);
    drop(session);
    let report = t.join().unwrap().remove(0).unwrap();
    assert_eq!(report.signed.as_deref(), Some(&n.release.signed_message[..]));
    let _ = std::fs::remove_file(&journal);
}

/// A chain-ordered proved-tail session for request account [`ACCT`] of shape `shape`: a 20 kB body
/// after the credential line, split at a client `KeyUpdate` with `update_requested`.
fn proved_tail_under_chain_order(
    shape: u8,
    tag: &str,
) -> (Arc<FakeChain>, Arc<Posting>, std::path::PathBuf, Session, Vec<u8>, common::server::TestPki) {
    use pqtlsn_mpc::keyupdate::RequestSplit;
    use pqtlsn_tls::request::{encode_template, redact, template_digest};
    let body = common::server::large_body(20_000);
    let mut req = format!(
        "POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nHost: notary.test\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let chain = Arc::new(FakeChain::default());
    let pk = pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key();
    chain.add_seat(SEAT, OWNER, pk, &seat_link().public_key());
    let private = [proved_tail_bearer(&req)];
    chain.register(ACCT, submitter(), 1_000, template_digest(&encode_template(&redact(&req, &private), &private)));
    chain.set_shape(ACCT, shape);
    let posting = Arc::new(Posting { chain: chain.clone(), forge: false, posted: Mutex::new(None) });
    let journal = fresh_journal(tag);
    let mut cfg = asymmetric(NamedGroup::X25519MlKem768);
    cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
    cfg.context = ACCT;
    cfg.request_split = RequestSplit::ProvedTail { ask_server: true };
    cfg.max_request_len = 200;
    let (pki, policy) = test_pki();
    let mut session = Session::unprepared(cfg, policy).unwrap();
    let jorts = JortsSeat::new(pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]), Some(&journal)).unwrap();
    let mldsa = seat_link();
    session.set_identity(NOTARY, Arc::new(SeatIdentity { mldsa, jorts: Some(jorts) }));
    session.parties[PROVER].set_chain(chain.clone(), Some(posting.clone()));
    session.parties[NOTARY].set_chain(chain.clone(), None);
    session.parties[NOTARY].set_releaser(chain.clone(), OWNER);
    for p in &mut session.parties {
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(20));
    }
    (chain, posting, journal, session, req, pki)
}

fn proved_tail_bearer(req: &[u8]) -> std::ops::Range<usize> {
    let start = req.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    start..start + req[start..].iter().position(|b| *b == b'\r').unwrap()
}

/// The proved tail under chain-ordered release (`pqtlsn_mpc::tailproof`), for a request whose
/// account asks for it (`REQUEST_SHAPE` proved tail): the notary seals the two tail records and
/// proves their keystream to the prover before they are sent. The server receives exactly the
/// request, the commitment lands finalized, the notary signs after its forward proof and releases,
/// and the signed statement names the policy (split byte 4).
#[test]
fn a_proved_tail_is_accepted_under_chain_order() {
    use pqtlsn_mpc::keyupdate::RequestSplit;
    let _g = serial();
    let (chain, _posting, journal, mut session, req, pki) =
        proved_tail_under_chain_order(pqtlsn_sol_wire::account::request::SHAPE_PROVED_TAIL, "proved-tail");
    session.prepare().unwrap();
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, &req, &[proved_tail_bearer(&req)]);
    let n = r.unwrap();
    assert_eq!(seen.request, req, "the server received exactly the request");
    assert_eq!(seen.client_updates, 1);
    assert_eq!(n.request_records.len(), 4, "head, KeyUpdate, two proved tail records");
    assert_eq!(n.response_plaintext, RESPONSE);
    let parsed = SignedMessage::parse(&n.release.signed_message).unwrap();
    assert_eq!(parsed.request_split, RequestSplit::ProvedTail { ask_server: true }, "the statement names the policy");
    let digest = pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap();
    assert_eq!(*chain.pending.lock().unwrap(), vec![(ACCT, digest, true)]);
    let resp = pqtlsn_mpc::quorum::chain_response_commitment(&n.response_records).unwrap();
    let pk = pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key();
    check_release(&chain, &pk, &digest, &resp, n.response_records.len() as u32, &seen.sats);
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().proven(), "the notary signed after the forward proof");
    let _ = std::fs::remove_file(&journal);
}

/// Nothing is forced on the requester: the same session for a request account that asked for a
/// joint request is refused by the notary before any work (at the links, before any OT), and
/// nothing is committed or signed.
#[test]
fn a_proved_tail_is_refused_for_a_request_that_asked_for_a_joint_one() {
    let _g = serial();
    let (chain, _posting, journal, mut session, _req, _pki) =
        proved_tail_under_chain_order(pqtlsn_sol_wire::account::request::SHAPE_JOINT, "proved-tail-refused");
    let Err(e) = session.prepare() else { panic!("a proved tail was prepared for a joint request") };
    assert!(format!("{e:?}").contains("shape does not allow"), "{e:?}");
    assert_eq!(session.phases.iter().map(|p| p.name).collect::<Vec<_>>(), ["links"], "refused before any OT");
    assert!(chain.pending.lock().unwrap().is_empty(), "nothing committed");
    assert_eq!(leaves_spent(&journal), 0, "nothing signed");
    let _ = std::fs::remove_file(&journal);
}

// ---------------------------------------------------------------------------------------------
// A fact under chain order (`pqtlsn_mpc::fact`): the session entry end to end on a fake chain.
// ---------------------------------------------------------------------------------------------

/// A JSON answer with a number (the fact's value) and a member of the same object naming whose
/// it is (the subject).
const FACT_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 41\r\nConnection: close\r\n\r\n{\"data\":{\"balance\":1500,\"owner\":\"alice\"}}";

/// The prover's committer for a fact: posts the commitment to the chain, and the fact it is given,
/// or, lying, the same fact with another subject.
struct FactPosting {
    chain: Arc<FakeChain>,
    lie_subject: Option<&'static [u8]>,
}

impl Committer for FactPosting {
    fn commit(
        &self,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        resp: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> pqtlsn_mpc::error::Result<()> {
        self.chain.commit(statement, resp, records, pad, salt)
    }

    fn post_fact(&self, request: &[u8; 32], post: &[u8]) -> pqtlsn_mpc::error::Result<()> {
        use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, FactSubject, POLICY_BYTES};
        let Some(lie) = self.lie_subject else { return self.chain.post_fact(request, post) };
        let data = self.chain.account(request)?.unwrap();
        let rq = pqtlsn_sol_wire::account::request::FACT_POLICY;
        let policy = FactPolicy::from_bytes(&data[rq..rq + POLICY_BYTES]).unwrap();
        let body = FactBody::from_post_bytes(policy, post).unwrap();
        let lied = FactBody { subject: FactSubject::new(body.subject.kind, lie).unwrap(), ..body };
        let (b, n) = lied.post_bytes();
        self.chain.post_fact(request, &b[..n])
    }
}

/// A session for request account [`ACCT`] disclosing only "balance >= 1000" about the subject at
/// `/data/owner`, answered with [`FACT_RESPONSE`].
fn fact_session(
    lie_subject: Option<&'static [u8]>,
    tag: &str,
) -> (Arc<FakeChain>, std::path::PathBuf, pqtlsn_sol_wire::fact::FactPolicy, pqtlsn_mpc::error::Result<pqtlsn_mpc::Notarized>) {
    use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER, TYPE_STRING};
    use pqtlsn_sol_wire::fact::{FactPolicy, AT_LEAST};
    let chain = Arc::new(FakeChain::default());
    register(&chain, pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key());
    let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap().with_subject();
    let value = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"balance")], TYPE_NUMBER, 1 << 16, false).unwrap();
    let subject = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"owner")], TYPE_STRING, 1 << 16, false).unwrap();
    chain.set_fact(ACCT, &policy, &[&value.encode(), &subject.encode()]);
    let journal = fresh_journal(tag);
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_mpc::quorum::ReleaseOrder::ChainOrdered;
    cfg.context = ACCT;
    let (pki, policy_tls) = test_pki();
    let mut s = Session::unprepared(cfg, policy_tls).unwrap();
    let jorts = JortsSeat::new(pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]), Some(&journal)).unwrap();
    let mldsa = seat_link();
    s.set_identity(NOTARY, Arc::new(SeatIdentity { mldsa, jorts: Some(jorts) }));
    s.parties[PROVER].set_chain(chain.clone(), Some(Arc::new(FactPosting { chain: chain.clone(), lie_subject })));
    s.parties[NOTARY].set_chain(chain.clone(), None);
    s.parties[NOTARY].set_releaser(chain.clone(), OWNER);
    for p in &mut s.parties {
        // The seat waits for the post only so long (a lying post is never followed by another).
        p.set_chain_poll(std::time::Duration::from_millis(5), std::time::Duration::from_secs(5));
    }
    s.prepare().unwrap();
    let (r, seen) = common::run_shaped(&mut s, pki, ServerFault::None, common::server::Shape::Bytes(FACT_RESPONSE), REQUEST, &[bearer_range()]);
    if let Ok(n) = &r {
        assert_eq!(n.release.server_application_traffic_secret, seen.sats, "the prover holds SATS_0 from the reveal");
        assert!(s.parties[NOTARY].clear_secrets().iter().all(|h| *h != seen.sats), "the seat never held SATS_0");
    }
    (chain, journal, policy, r)
}

/// The honest fact: the prover commits with no pad, proves "1500 >= 1000" about "alice", posts
/// it; the seat checks the proof and the post (subject and date included), signs its
/// `FactRelease` over the posted digest, which concludes the request, and only then signs the
/// statement. Nothing on-chain carries a secret.
#[test]
fn a_fact_runs_end_to_end_under_chain_order() {
    use pqtlsn_sol_wire::fact::{FactBody, FactRelease, FactSubject};
    let _g = serial();
    let (chain, journal, policy, r) = fact_session(None, "fact-honest");
    let n = r.unwrap();
    let alice = FactSubject::new(pqtlsn_sol_extract::TYPE_STRING, b"alice").unwrap();
    let want = FactBody::new(policy, 1, Some(alice), 0).unwrap();
    assert_eq!(n.release.fact.as_deref(), Some(&want), "the fact posted: true, about alice, no Date header");
    assert_eq!(n.response_plaintext, FACT_RESPONSE);
    let d = chain.account(&ACCT).unwrap().unwrap();
    let reg = pqtlsn_mpc::chain::Registration::read(&d).unwrap();
    assert_eq!(reg.state, pqtlsn_sol_wire::account::request::FULFILLED);
    assert_eq!(chain.pad(&ACCT), Some([0; 32]), "no pad posted under a fact");
    assert_eq!(reg.fact_digest, want.digest(&pqtlsn_crypto::keccak::Keccak256));
    let posted = chain.releases.lock().unwrap().clone();
    assert_eq!(posted.len(), 1, "one release, the seat's FactRelease");
    let rel = FactRelease {
        program_id: [0; 32],
        request: ACCT,
        statement_digest: pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap(),
        resp_commit: pqtlsn_mpc::quorum::chain_response_commitment(&n.response_records).unwrap(),
        n_records: n.response_records.len() as u32,
        fact: reg.fact_digest,
    };
    let h = pqtlsn_crypto::keccak::Keccak256;
    let pk = pqtlsn_crypto::jorts::JortsKey::generate([4; 32], [5; 20]).public_key();
    assert!(pqtlsn_sol_wire::jorts::verify(&h, &pk, &rel.digest(&h), posted[0].2.as_slice().try_into().unwrap()).is_some());
    assert_eq!(leaves_spent(&journal), 1);
    let _ = std::fs::remove_file(&journal);
}

/// A prover that posts the fact with another subject than the response names ("mallory" for
/// "alice"): the proof and the seat's checks pass, the post lands, and the seat signs nothing (no
/// Jorts leaf, no statement signature) and says why; the request stays committed, unconcluded.
#[test]
fn a_fact_posted_with_another_subject_gets_no_release() {
    let _g = serial();
    let (chain, journal, _policy, r) = fact_session(Some(b"mallory"), "fact-subject-lie");
    match r {
        Err(MpcError::Refused(why)) => assert_eq!(why, "the posted fact is not the one the seat checked"),
        r => panic!("{:?}", r.map(|n| n.release.fact)),
    }
    let reg = pqtlsn_mpc::chain::Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
    assert_eq!((reg.state, reg.fact_posted), (pqtlsn_sol_wire::account::request::COMMITTED, 2), "posted, not concluded");
    assert!(chain.releases.lock().unwrap().is_empty(), "nothing released");
    assert_eq!(leaves_spent(&journal), 0, "nothing signed");
    let _ = std::fs::remove_file(&journal);
}
