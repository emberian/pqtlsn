//! One party of a remote two-party session in this process, with heap readings per phase
//! (measurement; `peak_alloc` is a dev-dependency).
//!
//! ```text
//! cargo run --release -p pqtlsn-mpc --example party_heap -- notary 127.0.0.1:47811
//! cargo run --release -p pqtlsn-mpc --example party_heap -- prover 127.0.0.1:47811 www.google.com 0202 asymmetric
//! ```

use peak_alloc::PeakAlloc;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::notarize::{notarize, Timing};
use pqtlsn_mpc::remote::{connect_prover, serve_notary, NotaryConfig};
use pqtlsn_mpc::session::{Config, Engine, Mode, Phase};
use pqtlsn_tls::flight::FlightPolicy;
use std::time::{SystemTime, UNIX_EPOCH};

#[global_allocator]
static HEAP: PeakAlloc = PeakAlloc;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn line(p: &Phase) {
    eprintln!(
        "  {:<18} {:>8.1} ms  waiting {:>7.1} ms  sent {:>10} B  heap now {:>7.1} MB  peak {:>7.1} MB",
        p.name,
        p.wall.as_secs_f64() * 1e3,
        p.traffic.wait_ns as f64 / 1e6,
        p.traffic.bytes,
        HEAP.current_usage() as f64 / 1e6,
        HEAP.peak_usage() as f64 / 1e6
    );
    HEAP.reset_peak_usage();
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "notary" => {
            let listener = std::net::TcpListener::bind(&a[2]).unwrap();
            let notary = NotaryConfig {
                policy: Box::new(|name| Some(FlightPolicy::web(name.to_string(), now()))),
                engines: vec![Engine::Asymmetric, Engine::Authenticated],
                identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[5; 32])),
                limits: pqtlsn_mpc::remote::NotaryLimits::default(),
            };
            let (stream, _) = listener.accept().unwrap();
            HEAP.reset_peak_usage();
            let r = serve_notary(stream, &notary, line).unwrap();
            eprintln!("notary signed: {}", r.signed.is_some());
        }
        _ => {
            let host = &a[3];
            let group = if a[4] == "0202" { NamedGroup::MlKem1024 } else { NamedGroup::X25519MlKem768 };
            let mut cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            cfg.engine = if a[5] == "asymmetric" { Engine::Asymmetric } else { Engine::Authenticated };
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes();
            cfg.max_request_len = request.len();
            let mut s = connect_prover(cfg, FlightPolicy::web(host.clone(), now()), std::net::TcpStream::connect(&a[2]).unwrap()).unwrap();
            s.phase_hook = Some(Box::new(line));
            HEAP.reset_peak_usage();
            s.prepare().unwrap();
            let mut tls = std::net::TcpStream::connect((host.as_str(), 443)).unwrap();
            let n = notarize(&mut s, &mut tls, host, &request, &[], Timing::default()).unwrap();
            eprintln!("prover: {} response bytes, {} receipts", n.response_plaintext.len(), n.release.signatures.len());
            let w = n.windows;
            eprintln!(
                "windows: ClientHello->ServerHello {:.1} ms, ServerHello->client Finished (handshake timeout) {:.1} ms, Finished->request {:.1} ms",
                w.hello.as_secs_f64() * 1e3,
                w.handshake.as_secs_f64() * 1e3,
                w.request.as_secs_f64() * 1e3
            );
        }
    }
}
