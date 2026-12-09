//! Record both sides' traffic of one real asymmetric notarized session (ML-KEM-1024, ChaCha20,
//! the offline test server of pqtlsn-mpc's tests) into `<dir>/prover.trace` and
//! `<dir>/notary.trace`, for `transport_bench replay` and the browser replayer.
//!
//! `cargo run -p pqtlsn-transport --example record_trace -- <dir>`

#[path = "../../pqtlsn-mpc/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use common::server::ServerFault;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::net::Link;
use pqtlsn_mpc::remote::{connect_prover_link, serve_notary_link, NotaryConfig, NotaryLimits};
use pqtlsn_mpc::session::{Config, Engine, Mode};
use pqtlsn_transport::trace::Recording;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const REQUEST: &[u8] =
    b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer sk-live-0123456789abcdefghijklmnop\r\nConnection: close\r\n\r\n";

/// A TCP socket as a [`Link`].
struct TcpLink(TcpStream);

impl Link for TcpLink {
    fn send(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.0.write_all(b)
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize> {
        self.0.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        self.0.read(buf)
    }
    fn close(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("usage: record_trace <dir>"));
    let (pki, policy) = common::test_pki();
    let notary_policy = policy.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| notary_policy.clone())),
        engines: vec![Engine::Asymmetric],
        identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[7; 32])),
        limits: NotaryLimits::default(),
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (rec, trace) = Recording::new(Box::new(TcpLink(listener.accept().unwrap().0)));
        let r = serve_notary_link(Box::new(rec), &notary, |_| {});
        (r, trace)
    });
    let (rec, prover_trace) = Recording::new(Box::new(TcpLink(TcpStream::connect(addr).unwrap())));
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = Engine::Asymmetric;
    let mut session = connect_prover_link(cfg, policy, Box::new(rec)).unwrap();
    session.prepare().unwrap();
    let start = REQUEST.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
    let end = start + REQUEST[start..].iter().position(|b| *b == b'\r').unwrap();
    let (r, _) = common::run_against_test_server(&mut session, pki, ServerFault::None, REQUEST, &[start..end]);
    r.unwrap();
    drop(session);
    let (report, notary_trace) = server.join().unwrap();
    let report = report.unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    for (name, t) in [("prover", prover_trace), ("notary", notary_trace)] {
        let t = t.lock().unwrap().clone();
        let (s, r) = t.totals();
        println!("{name}: {} events, sent {s} B, received {r} B", t.0.len());
        std::fs::write(dir.join(format!("{name}.trace")), t.to_text()).unwrap();
    }
    for p in &report.phases {
        println!("  notary {:<18} {:>10} B {:>4} rounds", p.name, p.traffic.bytes, p.traffic.rounds);
    }
}
