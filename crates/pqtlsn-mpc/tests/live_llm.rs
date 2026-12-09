//! A notarized call to each LLM API this notary is for, live: `POST` with a 10 kB JSON prompt and a
//! private credential header, the request split at a client `KeyUpdate` with `update_requested`
//! (so the server's response comes after its own `KeyUpdate`). The credential is
//! `PQTLSN_DEMO_API_KEY` for api.anthropic.com if that is set, else a syntactically valid dummy
//! key, and the session notarizes the server's 401: every step runs either way. The key is never
//! printed, logged or written. Ignored by default (network, and the MPC runs take seconds and
//! gigabytes): `cargo test --release -p pqtlsn-mpc --test live_llm -- --ignored --test-threads=1
//! --nocapture`.

use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::keyupdate::RequestSplit;
use pqtlsn_mpc::notarize::{notarize, Notarized, Timing};
use pqtlsn_mpc::session::{Config, Engine, HandshakeEngine, Mode, Session};
use pqtlsn_mpc::{ClearEngine, Receipt};
use pqtlsn_tls::flight::FlightPolicy;
use std::ops::Range;
use std::time::Instant;

struct Api {
    host: &'static str,
    target: &'static str,
    /// The credential header's name and the value's prefix.
    header: &'static str,
    prefix: &'static str,
    /// Further headers, after the credential and `Host`.
    extra: &'static str,
}

const APIS: [Api; 3] = [
    Api {
        host: "api.anthropic.com",
        target: "/v1/messages",
        header: "x-api-key",
        prefix: "sk-ant-api03-",
        extra: "anthropic-version: 2023-06-01\r\n",
    },
    Api { host: "api.openai.com", target: "/v1/chat/completions", header: "Authorization", prefix: "Bearer sk-proj-", extra: "" },
    Api {
        host: "generativelanguage.googleapis.com",
        target: "/v1beta/models/gemini-2.0-flash:generateContent",
        header: "x-goog-api-key",
        prefix: "AIza",
        extra: "",
    },
];

/// A prompt of about `len` bytes of prose, JSON-safe.
fn prompt(len: usize) -> String {
    let words = ["notarize", "the", "response", "of", "a", "post-quantum", "TLS", "session", "with", "a", "quorum"];
    let mut s = String::with_capacity(len + 16);
    let mut i = 0;
    while s.len() < len {
        s.push_str(words[i % words.len()]);
        s.push(' ');
        i += 1;
    }
    s
}

/// The request and the range of the credential value. The credential header comes first, so the
/// computation encrypts only the request line and that line.
fn request(api: &Api, prompt_len: usize) -> (Vec<u8>, Range<usize>) {
    let p = prompt(prompt_len);
    let body = if api.host.starts_with("generativelanguage") {
        format!("{{\"contents\":[{{\"parts\":[{{\"text\":\"{p}\"}}]}}],\"generationConfig\":{{\"maxOutputTokens\":16}}}}")
    } else if api.host == "api.openai.com" {
        format!("{{\"model\":\"gpt-4o-mini\",\"max_tokens\":16,\"messages\":[{{\"role\":\"user\",\"content\":\"{p}\"}}]}}")
    } else {
        format!("{{\"model\":\"claude-haiku-4-5\",\"max_tokens\":16,\"messages\":[{{\"role\":\"user\",\"content\":\"{p}\"}}]}}")
    };
    let real = (api.host == "api.anthropic.com").then(|| std::env::var("PQTLSN_DEMO_API_KEY").ok()).flatten();
    let secret = real.unwrap_or_else(|| format!("{}{}", api.prefix.rsplit(' ').next().unwrap(), "x".repeat(80)));
    let value = match api.prefix.split_once(' ') {
        Some((scheme, _)) => format!("{scheme} {secret}"),
        None => secret,
    };
    let head = format!("{} {} HTTP/1.1\r\n{}: ", "POST", api.target, api.header);
    let start = head.len() + value.find(' ').map_or(0, |i| i + 1);
    let mut r = head.into_bytes();
    r.extend_from_slice(value.as_bytes());
    let end = r.len();
    r.extend_from_slice(
        format!(
            "\r\nHost: {}\r\n{}content-type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            api.host,
            api.extra,
            body.len()
        )
        .as_bytes(),
    );
    (r, start..end)
}

fn policy(host: &str) -> FlightPolicy {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    FlightPolicy::web(host, now)
}

fn status_line(n: &Notarized) -> String {
    let p = &n.response_plaintext;
    String::from_utf8_lossy(&p[..p.iter().position(|b| *b == b'\r').unwrap_or(p.len().min(60))]).into_owned()
}

fn run(engine: &mut dyn HandshakeEngine, api: &Api) -> Notarized {
    let (req, cred) = request(api, 10_000);
    let mut tcp = std::net::TcpStream::connect((api.host, 443)).unwrap();
    let start = Instant::now();
    let n = notarize(engine, &mut tcp, api.host, &req, std::slice::from_ref(&cred), Timing::default()).unwrap();
    println!(
        "{}: {} request records ({} bytes), {} response records ({} bytes plaintext), close_notify {}, {} ({:.2} s)",
        api.host,
        n.request_records.len(),
        req.len(),
        n.response_records.len(),
        n.response_plaintext.len(),
        n.response_close_notify,
        status_line(&n),
        start.elapsed().as_secs_f64()
    );
    assert!(n.response_plaintext.starts_with(b"HTTP/1.1 "));
    let body_at = n.response_plaintext.windows(4).position(|w| w == b"\r\n\r\n").map_or(0, |i| i + 4);
    println!(
        "  body: {}",
        String::from_utf8_lossy(&n.response_plaintext[body_at..(body_at + 240).min(n.response_plaintext.len())]).replace('\n', " ")
    );
    // Head, KeyUpdate, one tail record.
    assert_eq!(n.request_records.len(), 3);
    n
}

#[test]
#[ignore = "live Internet test"]
fn live_llm_apis_clear_engine_key_update_split() {
    for api in &APIS {
        let mut e = ClearEngine::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy(api.host));
        e.request_split = RequestSplit::KeyUpdate { ask_server: true };
        run(&mut e, api);
    }
}

fn mpc(engine: Engine) {
    for api in &APIS {
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = engine;
        cfg.request_split = RequestSplit::KeyUpdate { ask_server: true };
        cfg.max_request_len = 200;
        let mut s = Session::new(cfg, policy(api.host)).unwrap();
        let n = run(&mut s, api);
        let v = Receipt::from_bytes(&Receipt::new(&n, s.seat_keys(), true).to_bytes()).unwrap().verify().unwrap();
        println!("  receipt verifies: engine {:?}, http {:?}, close_notify {:?}\n{}", v.engine, v.http, v.close_notify, s.report());
    }
}

#[test]
#[ignore = "live Internet test"]
fn live_llm_apis_two_party_asymmetric_key_update_split() {
    mpc(Engine::Asymmetric);
}

#[test]
#[ignore = "live Internet test"]
fn live_llm_apis_two_party_authenticated_key_update_split() {
    mpc(Engine::Authenticated);
}
