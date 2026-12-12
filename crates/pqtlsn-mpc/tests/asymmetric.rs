//! The asymmetric two-party engine (garble-then-prove, `pqtlsn_mpc::gtp`).
//!
//! * `same_inputs_*`: the session's real stage circuits with identical party inputs through the
//!   asymmetric engine, the authenticated engine and the native (`ClearEngine`) key schedule.

use pqtlsn_test_support as common;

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
        w.extend(transcript_bits(&f.hello_hash));
        let r = s.run(&hs, &w)?;
        let (secrets, master) = r.kept.split_at(16 * 32);
        let opened = s.run(&open_stage(&cfg, "handshake-secrets", secrets, b"flight"), &[])?;
        let ap = application_stage(&cfg, master);
        let mut x = transcript_bits(&f.handshake_hash);
        if me == PROVER {
            x.extend(to_bits(&f.pad));
        }
        let a = s.run(&ap, &x)?;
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

/// Audit N12: the prover reads at most the session's `max_response_len` of response (as relayed)
/// from the server; a longer response fails the session, nothing is signed, rather than being
/// buffered without bound or cut and committed as if the server had stopped there. The same
/// server under the default bound is the first test's session.
#[test]
fn a_response_past_the_sessions_bound_fails_the_session() {
    let _g = serial();
    let (pki, policy) = test_pki();
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.max_response_len = RESPONSE.len();
    let mut session = Session::new(cfg, policy).unwrap();
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(r.err(), Some(MpcError::Refused("the response is longer than the session's max_response_len")));
    assert!(session.parties[NOTARY].signed_statement().is_none());
}

#[test]
fn asymmetric_mlkem1024_session() {
    asymmetric_session(NamedGroup::MlKem1024);
}

#[test]
fn asymmetric_x25519mlkem768_session() {
    asymmetric_session(NamedGroup::X25519MlKem768);
}

/// Stage indices of a session with one request: key-generation noise, handshake, application keys,
/// request, tag.
const REQUEST_STAGE: usize = 3;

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
/// for a browser tab's WebSocket or WebTransport stream.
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

/// Audit N11: a release round in which the seat released nothing is the prover key's failure,
/// not a success because a phase named "release" ran. Here the prover withholds the quorum
/// certificate (the seat signed, so it does not release); under a budget of one failure the next
/// session of that key, on the same connection or a new one, is refused.
#[test]
fn a_release_round_that_released_nothing_is_the_provers_failure() {
    use pqtlsn_mpc::remote::{connect_prover_as, serve_notary, NotaryConfig, NotaryLimits, ProverBudget, ProverLedger};
    let _g = serial();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (pki, policy) = test_pki();
    let notary_policy = policy.clone();
    let budget = ProverBudget { sessions: 8, failures: 1, window: std::time::Duration::from_secs(60) };
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![SessionEngine::Asymmetric],
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[8; 32])),
        limits: NotaryLimits { per_prover: Some((budget, Arc::new(ProverLedger::default()))), ..NotaryLimits::default() },
    };
    let server = std::thread::spawn(move || {
        listener.incoming().take(2).map(|c| serve_notary(c.unwrap(), &notary, |_| {}).map(|r| r.signed.is_some())).collect::<Vec<_>>()
    });
    let key = || pqtlsn_crypto::mldsa::SigningKey::from_seed(&[0x44; 32]);
    let connect = || connect_prover_as(asymmetric(NamedGroup::MlKem1024), policy.clone(), std::net::TcpStream::connect(addr).unwrap(), key());
    let mut session = connect().unwrap();
    session.prepare().unwrap();
    session.parties[0].party.inject_fault(Fault::ShortCertificate);
    let (r, _) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert!(r.is_err(), "no certificate, no release: {r:?}");
    let failed =
        Some(MpcError::Refused("too many of this prover's sessions at the notary ended without a release; refused until they leave the window"));
    assert_eq!(session.renew().err(), failed, "the renewal after the unreleased round");
    drop(session);
    assert_eq!(connect().err(), failed, "the next hello of the key");
    let served = server.join().unwrap();
    assert_eq!(served[0].as_ref().err(), failed.as_ref(), "the seat signed, then refused the renewal");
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
// Deferred release under the asymmetric engine, against the in-memory application
// (`pqtlsn_mpc::release::Ledger`): the order is commitment fixed -> the notary opens its inputs
// -> the proof verifies -> it releases and signs. (With a chain: `pqtlsn-sol-seat`'s
// `tests/chain_asymmetric.rs`.)
// ---------------------------------------------------------------------------------------------

use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::release::{DeferredProver, Ledger, Verdict};
use std::sync::Arc;

const CONTEXT: [u8; 32] = [0xac; 32];

/// The prover's side of the ledger, deviating: `forge` commits the records with the last byte of
/// the first one flipped (a record it would make up after reading the response under keys it
/// peeked), the same flip `Fault::OtherRecords` shows the seat for its endorsement; `withhold`
/// commits nothing and says it did.
struct Deviating {
    ledger: Arc<Ledger>,
    forge: bool,
    withhold: bool,
}

impl DeferredProver for Deviating {
    fn admission(&self, cfg: &Config, sid: &[u8; 32]) -> pqtlsn_mpc::error::Result<Vec<u8>> {
        self.ledger.prover().admission(cfg, sid)
    }
    fn request(&self, _cfg: &Config, _template: &[u8; 32], _count: usize) -> pqtlsn_mpc::error::Result<()> {
        Ok(())
    }
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        !records.is_empty()
    }
    fn commit(&self, message: &[u8], endorsement: &[u8], records: &[Vec<u8>], pad: &[u8], salt: Option<&[u8; 32]>) -> pqtlsn_mpc::error::Result<()> {
        if self.withhold {
            return Ok(());
        }
        let mut records = records.to_vec();
        if self.forge {
            *records[0].last_mut().unwrap() ^= 1;
        }
        self.ledger.prover().commit(message, endorsement, &records, pad, salt)
    }
    fn verdicts(&self) -> &'static [Verdict] {
        pqtlsn_mpc::release::LEDGER_VERDICTS
    }
}

/// An asymmetric two-party session under deferred release for [`CONTEXT`], served by `ledger`
/// (the seat waits `wait` for the commitment), the prover committing through `prover`.
fn deferred_asymmetric(ledger: &Arc<Ledger>, prover: Arc<dyn DeferredProver>) -> (Session, common::server::TestPki) {
    let mut cfg = asymmetric(NamedGroup::MlKem1024);
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    cfg.context = CONTEXT;
    ledger.open(CONTEXT);
    let (pki, policy) = test_pki();
    let mut s = Session::unprepared(cfg, policy).unwrap();
    s.parties[PROVER].set_deferred_prover(prover);
    s.parties[NOTARY].set_deferred_seat(ledger.seat());
    s.prepare().unwrap();
    (s, pki)
}

/// The honest control: the commitment is fixed before anything is opened, the proof verifies, the
/// notary releases its share where the application holds it and signs; the committed records are
/// the server's, and the response opens. Nothing the seat holds in the clear opens a record
/// (sol-review-3 H1: its share is of `SATS_0 xor pad`); its share xor the committed pad does.
#[test]
fn asymmetric_deferred_session_releases_after_the_commitment() {
    let _g = serial();
    let ledger = Ledger::new(std::time::Duration::from_secs(20));
    let (mut session, pki) = deferred_asymmetric(&ledger, ledger.prover());
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    let n = r.unwrap();
    assert_eq!(n.release.server_application_traffic_secret, seen.sats);
    assert_eq!(n.response_plaintext, RESPONSE);
    let entry = ledger.entry(&CONTEXT).unwrap();
    let (digest, records, pad) = entry.commitment.expect("committed");
    assert_eq!(digest, pqtlsn_mpc::quorum::statement_digest(&n.release.signed_message).unwrap(), "the commitment is the signed statement's");
    assert_eq!(records, n.response_records);
    let masked = entry.release.expect("released");
    assert_eq!(masked.iter().zip(&pad).map(|(a, b)| a ^ b).collect::<Vec<u8>>(), seen.sats);
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().proven(), "the notary signed after the proof");
    let held = session.parties[NOTARY].clear_secrets();
    assert!(!held.is_empty());
    let opens = |secret: &[u8], record: &[u8], seq: u64| {
        secret.len() == 32 && {
            let (key, iv) = tls13::traffic_keys(pqtlsn_crypto::kdf::HashAlg::Sha256, secret, 32);
            pqtlsn_crypto::aead::chacha20_poly1305_open(&key.try_into().unwrap(), &tls13::record_nonce(&iv, seq), &record[..5], &record[5..])
                .is_some()
        }
    };
    for (seq, rec) in n.request_records.iter().chain(&n.response_records).enumerate() {
        let seq = if seq < n.request_records.len() { seq } else { seq - n.request_records.len() };
        assert!(held.iter().all(|s| !opens(s, rec, seq as u64)), "a seat's secret opens a record");
    }
    let unpad = |h: &Vec<u8>| -> Vec<u8> { h.iter().zip(&pad).map(|(a, b)| a ^ b).collect() };
    assert!(held.iter().any(|h| opens(&unpad(h), &n.response_records[0], 0)), "the control: share xor the committed pad opens the response");
}

/// The coordinator's test: a prover that used the asymmetric engine's peek channel (a wrong pad
/// on its private output) and fabricates records gets them committed only by showing the seat the
/// same records for its endorsement (an unchecked request: the seat holds none to compare), and
/// then nothing else: the notary opens its inputs only after the commitment, the proof fails, and
/// it neither releases nor signs.
#[test]
fn asymmetric_prover_fabricating_records_gets_no_release_under_deferred_release() {
    let _g = serial();
    let ledger = Ledger::new(std::time::Duration::from_secs(20));
    let prover = Arc::new(Deviating { ledger: ledger.clone(), forge: true, withhold: false });
    let (mut session, pki) = deferred_asymmetric(&ledger, prover);
    session.parties[PROVER].party.inject_fault(Fault::OtherRecords);
    session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err(), "no receipt");
    let entry = ledger.entry(&CONTEXT).unwrap();
    assert!(entry.commitment.is_some(), "the fabricated records the seat endorsed were committed");
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Cheat { check: Check::Proof, peer: Some(PROVER) }));
    assert!(session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary opened its inputs, after the commitment");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert_eq!(entry.release, None, "nothing released");
}

/// The same fabricating prover, committing other records than it showed the seat: the endorsement
/// names the shown records' commitment, so the commitment is refused and nothing lands; the
/// notary opens nothing, signs nothing and releases nothing, and says it had no commitment.
#[test]
fn asymmetric_prover_committing_other_records_than_it_showed_commits_nothing() {
    let _g = serial();
    let ledger = Ledger::new(std::time::Duration::from_secs(1));
    let prover = Arc::new(Deviating { ledger: ledger.clone(), forge: true, withhold: false });
    let (mut session, pki) = deferred_asymmetric(&ledger, prover);
    session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err(), "no receipt");
    assert_eq!(ledger.entry(&CONTEXT).unwrap(), pqtlsn_mpc::release::Entry::default(), "nothing committed, nothing released");
    assert!(!session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary opened its inputs without a commitment");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Refused("no commitment within the wait")), "the notary says why it stopped");
}

/// The order behind the tests above: the same fabricating prover, committing nothing. The notary
/// must open nothing (its inputs stay unrevealed, so the prover cannot complete the proof or read
/// anything from the openings), sign nothing and release nothing. A notary that opened its inputs
/// before the commitment fails here.
#[test]
fn asymmetric_notary_opens_nothing_before_the_commitment() {
    let _g = serial();
    let ledger = Ledger::new(std::time::Duration::from_secs(1));
    let prover = Arc::new(Deviating { ledger: ledger.clone(), forge: true, withhold: true });
    let (mut session, pki) = deferred_asymmetric(&ledger, prover);
    session.parties[PROVER].gtp.as_mut().unwrap().inject_fault(GtpFault::WrongPad, REQUEST_STAGE);
    let (r, seen) = run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[bearer_range()]);
    assert_eq!(seen.request, REQUEST, "the TLS session itself succeeded");
    assert!(r.is_err(), "no receipt");
    assert!(!session.parties[NOTARY].gtp.as_ref().unwrap().revealed(), "the notary opened its inputs before the commitment");
    assert!(session.parties[NOTARY].signed_statement().is_none(), "nothing signed");
    assert_eq!(ledger.entry(&CONTEXT).unwrap(), pqtlsn_mpc::release::Entry::default(), "nothing committed, nothing released");
    assert_eq!(session.last_errors[NOTARY], Some(MpcError::Refused("no commitment within the wait")), "the notary says why it stopped");
}
