//! Large requests split at a client `KeyUpdate`, two parties (`pqtlsn_mpc::keyupdate`,
//! `pqtlsn_mpc::tailproof`):
//!
//! * review F2 as a test: the split as built (the notary seals the tail, the prover sends it
//!   unchecked) lets the notary choose the body the server executes under the prover's
//!   credential;
//! * the proved tail: the same notary is refused by the prover before one request byte is sent,
//!   and an honest session notarizes the exact request;
//! * the prover-held tail: a private body sealed by the prover alone, attested by length.
//!
//! Run: `cargo test --release -p pqtlsn-mpc --features fault-injection --test proved_tail`
//! (each session peaks near 1 GB; they run one at a time). `--ignored measure_` prints the
//! request-phase cost of a 10 kB and a 100 kB body.

mod common;

use common::server::{large_body, ServerFault, Shape};
use common::{run_shaped, serial, test_pki};
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::error::{Check, MpcError};
use pqtlsn_mpc::keyupdate::{self, RequestSplit};
use pqtlsn_mpc::party::Fault;
use pqtlsn_mpc::session::{Config, Engine, Mode, Session};
use pqtlsn_mpc::Receipt;
use std::ops::Range;

const PROVER: usize = 0;
const NOTARY: usize = 1;

/// A `POST` with a private `x-api-key` on the line after the request line and a JSON body of
/// `body_len` bytes; the credential's range, and the body's.
fn request(body_len: usize) -> (Vec<u8>, Range<usize>, Range<usize>) {
    let key = format!("sk-ant-api03-{}", "Q".repeat(95));
    let body = large_body(body_len);
    let mut r = format!(
        "POST /v1/messages HTTP/1.1\r\nx-api-key: {key}\r\nHost: notary.test\r\nanthropic-version: 2023-06-01\r\n\
         content-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let at = r.windows(key.len()).position(|w| w == key.as_bytes()).unwrap();
    let head = r.len();
    r.extend_from_slice(&body);
    let n = r.len();
    (r, at..at + key.len(), head..n)
}

fn config(split: RequestSplit, engine: Engine) -> Config {
    let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = engine;
    cfg.request_split = split;
    cfg.max_request_len = 400;
    cfg
}

const PROVED: RequestSplit = RequestSplit::ProvedTail { ask_server: true };

/// Item 1, review F2 as built: the notary seals another body of the same length (one byte of the
/// JSON changed) and reports that tail's digest; the prover sends what it was handed without
/// checking the proof (`Fault::SkipTailProof`, which is the split as it was before the proof). The
/// server executes the notary's body under the prover's credential and answers it; the prover
/// finds out only when `CATS_1` is handed over after the response is committed.
#[test]
fn the_split_as_built_lets_the_notary_choose_the_body() {
    let _g = serial();
    let (req, cred, _) = request(2_000);
    let (pki, policy) = test_pki();
    let mut s = Session::new(config(PROVED, Engine::Asymmetric), policy).unwrap();
    s.parties[PROVER].party.inject_fault(Fault::SkipTailProof);
    s.parties[NOTARY].party.inject_fault(Fault::SubstituteTail);
    let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
    assert_eq!(seen.request.len(), req.len());
    let diff: Vec<usize> = (0..req.len()).filter(|i| seen.request[*i] != req[*i]).collect();
    assert_eq!(diff, vec![req.len() - 3], "the server executed the notary's body under the prover's credential");
    assert_eq!(seen.request[cred.clone()], req[cred], "with the prover's credential");
    assert!(!seen.response.is_empty(), "and answered it");
    assert!(r.is_err());
    assert_eq!(s.last_errors[PROVER], Some(MpcError::Cheat { check: Check::PublicInput, peer: Some(NOTARY) }), "found out after the fact");
}

/// The same notary under the proved tail: the prover checks the notary's proof and refuses before
/// one request byte reaches the server; so does a notary that commits to another key.
#[test]
fn a_substituted_tail_is_refused_before_anything_is_sent() {
    let _g = serial();
    // WrongTailKey: the notary re-inputs another CATS_1 to prove from; the equality stage shows
    // the prover a nonzero output and it stops there.
    for fault in [Fault::SubstituteTail, Fault::TailTamper, Fault::WrongTailKey] {
        let (req, cred, _) = request(2_000);
        let (pki, policy) = test_pki();
        let mut s = Session::new(config(PROVED, Engine::Asymmetric), policy).unwrap();
        s.parties[NOTARY].party.inject_fault(fault);
        let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
        assert!(r.is_err(), "{fault:?}");
        assert_eq!(s.last_errors[PROVER], Some(MpcError::Cheat { check: Check::Proof, peer: Some(NOTARY) }), "{fault:?}");
        assert!(seen.request.is_empty(), "{fault:?}: request bytes reached the server");
    }
}

/// The honest proved tail: the server receives exactly the request across one client key update,
/// the receipt verifies and names the policy, and the tail opens under the `CATS_1` handed over
/// after the commitment.
#[test]
fn the_proved_tail_notarizes_the_exact_request() {
    let _g = serial();
    // Two tail records (the body is longer than one record's content).
    let (req, cred, _) = request(keyupdate::MAX_RECORD_CONTENT + 1_000);
    let (pki, policy) = test_pki();
    let mut s = Session::new(config(PROVED, Engine::Asymmetric), policy).unwrap();
    let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, Shape::Fixed, &req, std::slice::from_ref(&cred));
    let n = r.unwrap();
    assert_eq!(seen.request, req);
    assert_eq!(seen.client_updates, 1);
    assert_eq!(n.request_records.len(), 4, "head, KeyUpdate, two tail records");
    let v = Receipt::new(&n, s.seat_keys(), true).verify().unwrap();
    assert_eq!(v.request_split, PROVED);
    let cats1 = pqtlsn_mpc::session::HandshakeEngine::client_update_secret(&s).unwrap();
    let split = keyupdate::split_point(&pqtlsn_tls::request::redact(&req, std::slice::from_ref(&cred)), std::slice::from_ref(&cred));
    assert_eq!(keyupdate::open_tail(CipherSuite::ChaCha20Poly1305Sha256, &cats1, &n.request_records[2..]).unwrap(), req[split..]);
    assert!(s.parties[NOTARY].gtp.as_ref().unwrap().proven(), "the notary signed after the forward proof");
    println!("proved tail, {} B request:\n{}", req.len(), s.report());
}

/// The proved tail is two-party, asymmetric, ChaCha20-Poly1305-SHA256, the prover on the socket.
#[test]
fn the_proved_tail_is_refused_outside_its_profile() {
    let mut ok = config(PROVED, Engine::Asymmetric);
    assert!(ok.check().is_ok());
    ok.wire_seat = Some(1);
    assert!(ok.check().is_err());
    assert!(config(PROVED, Engine::Authenticated).check().is_err());
    let mut aes = config(PROVED, Engine::Asymmetric);
    aes.suite = CipherSuite::Aes256GcmSha384;
    assert!(aes.check().is_err());
    let mut q = config(PROVED, Engine::Authenticated);
    q.mode = Mode::Quorum { seats: 3, threshold: 2 };
    assert!(q.check().is_err());
    // The seats sealing the tail unchecked stay refused with one notary.
    assert!(config(RequestSplit::KeyUpdate { ask_server: true }, Engine::Asymmetric).check().is_err());
}

/// The prover-held tail: the body is one private range of class `Any`; the head (with the
/// credential) is made by the computation, the body sealed by the prover alone under a `CATS_1`
/// no seat holds. Both engines.
#[test]
fn the_prover_held_tail_sends_a_private_body_no_seat_sees() {
    let _g = serial();
    for engine in [Engine::Asymmetric, Engine::Authenticated] {
        let (req, cred, body) = request(3_000);
        let private = [cred.clone(), body.clone()];
        let (pki, policy) = test_pki();
        let split = RequestSplit::ProverTail { ask_server: true };
        let mut s = Session::new(config(split, engine), policy).unwrap();
        let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, Shape::Fixed, &req, &private);
        let n = r.unwrap();
        assert_eq!(seen.request, req, "{engine:?}");
        assert_eq!(seen.client_updates, 1);
        let v = Receipt::new(&n, s.seat_keys(), true).verify().unwrap();
        assert_eq!(v.request_split, split);
        // No seat ever held CATS_1, and the body is a hole in the template every seat signed.
        assert!(s.parties[NOTARY].client_update_commitment() == [0; 32], "{engine:?}: a seat holds CATS_1");
        let template = pqtlsn_tls::request::encode_template(&pqtlsn_tls::request::redact(&req, &private), &private);
        assert_eq!(n.statement.request_template, pqtlsn_tls::request::template_digest(&template));
        println!("{engine:?} prover-held tail, {} B request:\n{}", req.len(), s.report());
    }
}

/// A prover-held tail must be a private body of class `Any` that ends the request; anything else
/// is refused before a record is made.
#[test]
fn a_prover_held_tail_that_is_not_a_private_body_is_refused() {
    let (req, cred, body) = request(100);
    let t = pqtlsn_tls::request::redact(&req, &[cred.clone(), body.clone()]);
    let classes = pqtlsn_tls::request::check_request(&t, &[cred.clone(), body.clone()], common::HOST).unwrap().classes;
    assert_eq!(keyupdate::prover_tail_point(&t, &[cred.clone(), body.clone()], &classes), Some(body.start));
    // Only the credential private: there is no private body to leave unattested.
    let t = pqtlsn_tls::request::redact(&req, std::slice::from_ref(&cred));
    let classes = pqtlsn_tls::request::check_request(&t, std::slice::from_ref(&cred), common::HOST).unwrap().classes;
    assert_eq!(keyupdate::prover_tail_point(&t, std::slice::from_ref(&cred), &classes), None);
    // A private range that stops short of the end.
    let short = body.start..body.end - 1;
    let t = pqtlsn_tls::request::redact(&req, &[cred.clone(), short.clone()]);
    let classes = pqtlsn_tls::request::check_request(&t, &[cred.clone(), short.clone()], common::HOST).unwrap().classes;
    assert_eq!(keyupdate::prover_tail_point(&t, &[cred, short], &classes), None);
}

/// Request-phase cost of the proved tail and the prover-held tail at 10 kB and 100 kB, against the
/// study's estimates (proved tail 4 to 5 MB at 10 kB, 8 to 9 MB at 100 kB; prover-held 3.7 MB) and
/// the joint 10 kB figure (44.4 MB asymmetric).
#[test]
#[ignore = "measurement"]
fn measure_large_requests() {
    let _g = serial();
    for body in [10_000, 100_000] {
        for split in [PROVED, RequestSplit::ProverTail { ask_server: true }] {
            let (req, cred, b) = request(body);
            let private = if split == PROVED { vec![cred] } else { vec![cred, b] };
            let (pki, policy) = test_pki();
            let mut s = Session::new(config(split, Engine::Asymmetric), policy).unwrap();
            let t = std::time::Instant::now();
            let (r, seen) = run_shaped(&mut s, pki, ServerFault::None, Shape::Fixed, &req, &private);
            r.unwrap();
            assert_eq!(seen.request, req);
            println!("{split:?}, body {body} B, session {:.2?}:\n{}", t.elapsed(), s.report());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Live servers. Ignored by default (network): `cargo test --release -p pqtlsn-mpc --features
// fault-injection --test proved_tail live_ -- --ignored --nocapture --test-threads=1`.
// ---------------------------------------------------------------------------------------------

/// A live target: a `POST` with a private probe header on the line after the request line (the
/// head the computation encrypts), then a public body of about `len` bytes.
struct Live {
    host: &'static str,
    target: &'static str,
    /// The credential line's name.
    header: &'static str,
    content_type: &'static str,
    body: fn(usize) -> Vec<u8>,
}

/// A DNS query for `example.com` `A` with an EDNS(0) padding option (RFC 7830) making the message
/// `len` bytes: a body a DNS-over-HTTPS server (RFC 8484) answers with `200` and no credential.
fn dns_query(len: usize) -> Vec<u8> {
    let mut m = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    m.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    let pad = len.saturating_sub(m.len() + 15);
    m.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0]);
    m.extend_from_slice(&((4 + pad) as u16).to_be_bytes());
    m.extend_from_slice(&[0, 12]);
    m.extend_from_slice(&(pad as u16).to_be_bytes());
    m.extend(std::iter::repeat_n(0u8, pad));
    m
}

fn json_prompt(len: usize) -> Vec<u8> {
    large_body(len)
}

const LIVE: [Live; 6] = [
    Live { host: "cloudflare-dns.com", target: "/dns-query", header: "x-pqtlsn-probe", content_type: "application/dns-message", body: dns_query },
    Live { host: "dns.google", target: "/dns-query", header: "x-pqtlsn-probe", content_type: "application/dns-message", body: dns_query },
    Live { host: "pq.cloudflareresearch.com", target: "/", header: "x-pqtlsn-probe", content_type: "application/json", body: json_prompt },
    Live { host: "api.anthropic.com", target: "/v1/messages", header: "x-api-key", content_type: "application/json", body: json_prompt },
    Live { host: "api.openai.com", target: "/v1/chat/completions", header: "Authorization", content_type: "application/json", body: json_prompt },
    Live {
        host: "generativelanguage.googleapis.com",
        target: "/v1beta/models/gemini-2.0-flash:generateContent",
        header: "x-goog-api-key",
        content_type: "application/json",
        body: json_prompt,
    },
];

fn live_request(t: &Live, len: usize) -> (Vec<u8>, Range<usize>) {
    let secret = format!("pq{}", "x".repeat(60));
    let body = (t.body)(len);
    let mut r = format!("POST {} HTTP/1.1\r\n{}: ", t.target, t.header).into_bytes();
    let start = r.len();
    r.extend_from_slice(secret.as_bytes());
    let end = r.len();
    r.extend_from_slice(
        format!(
            "\r\nHost: {}\r\ncontent-type: {}\r\naccept: */*\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            t.host,
            t.content_type,
            body.len()
        )
        .as_bytes(),
    );
    r.extend_from_slice(&body);
    (r, start..end)
}

fn live_policy(host: &str) -> pqtlsn_tls::flight::FlightPolicy {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    pqtlsn_tls::flight::FlightPolicy::web(host, now)
}

fn status(n: &pqtlsn_mpc::Notarized) -> String {
    let p = &n.response_plaintext;
    String::from_utf8_lossy(&p[..p.iter().position(|b| *b == b'\r').unwrap_or(p.len().min(60))]).into_owned()
}

/// Whether the server sent its own `KeyUpdate` before any application data (after any
/// `NewSessionTicket`s, possibly in the same record): the acknowledgement that it read every record
/// before the client's.
fn server_updated_first(n: &pqtlsn_mpc::Notarized) -> bool {
    let keys = pqtlsn_tls::record::RecordKeys::new(CipherSuite::ChaCha20Poly1305Sha256, &n.release.server_application_traffic_secret);
    for (seq, raw) in n.response_records.iter().enumerate() {
        let Some((content, ty)) = pqtlsn_tls::record::parse_record(raw).ok().and_then(|r| keys.open(seq as u64, &r).ok()) else { return false };
        if ty != pqtlsn_tls::wire::CONTENT_HANDSHAKE {
            return false;
        }
        let mut at = 0;
        while at + 4 <= content.len() {
            if content[at] == 24 {
                return true;
            }
            at += 4 + ((usize::from(content[at + 1]) << 16) | (usize::from(content[at + 2]) << 8) | usize::from(content[at + 3]));
        }
    }
    false
}

fn live_run(engine: &mut dyn pqtlsn_mpc::session::HandshakeEngine, t: &Live, len: usize) -> pqtlsn_mpc::error::Result<pqtlsn_mpc::Notarized> {
    let (req, cred) = live_request(t, len);
    let mut tcp = std::net::TcpStream::connect((t.host, 443)).map_err(|_| MpcError::Protocol("connect"))?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    pqtlsn_mpc::notarize::notarize(engine, &mut tcp, t.host, &req, std::slice::from_ref(&cred), pqtlsn_mpc::notarize::Timing::default())
}

/// Which servers accept a client `KeyUpdate` inside a request, and what they answer: the clear
/// engine (the same records the computation and the notary make) with `update_requested`.
#[test]
#[ignore = "live Internet test"]
fn live_key_update_inside_a_request_probe() {
    for t in &LIVE {
        for len in [10_000, 100_000] {
            let mut e = pqtlsn_mpc::ClearEngine::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, live_policy(t.host));
            e.request_split = RequestSplit::KeyUpdate { ask_server: true };
            match live_run(&mut e, t, len) {
                Ok(n) => println!(
                    "{} {len} B: {} ({} request records, {} response records), server KeyUpdate first: {}",
                    t.host,
                    status(&n),
                    n.request_records.len(),
                    n.response_records.len(),
                    server_updated_first(&n)
                ),
                Err(err) => println!("{} {len} B: refused or failed: {err:?}", t.host),
            }
        }
    }
}

/// The proved tail against live servers, two parties, asymmetric engine, 10 kB and 100 kB.
#[test]
#[ignore = "live Internet test"]
fn live_proved_tail() {
    let hosts: Vec<String> = std::env::var("PQTLSN_LIVE_HOSTS").map(|v| v.split(',').map(str::to_string).collect()).unwrap_or_default();
    for t in LIVE.iter().filter(|t| hosts.is_empty() || hosts.iter().any(|h| h == t.host)) {
        for len in [10_000, 100_000] {
            let mut cfg = config(PROVED, Engine::Asymmetric);
            cfg.max_request_len = 200;
            let mut s = Session::new(cfg, live_policy(t.host)).unwrap();
            let start = std::time::Instant::now();
            match live_run(&mut s, t, len) {
                Ok(n) => {
                    let v = Receipt::new(&n, s.seat_keys(), true).verify().unwrap();
                    println!(
                        "{} {len} B proved tail: {} ({} request records), server KeyUpdate first: {}, split {:?}, {:.2} s\n{}",
                        t.host,
                        status(&n),
                        n.request_records.len(),
                        server_updated_first(&n),
                        v.request_split,
                        start.elapsed().as_secs_f64(),
                        s.report()
                    );
                }
                Err(err) => println!("{} {len} B proved tail: failed: {err:?} {:?}", t.host, s.last_errors),
            }
        }
    }
}
