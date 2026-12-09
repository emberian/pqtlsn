//! A steady two-party load for an external sampler, with the system allocator (no counting):
//! `PQTLSN_LOOP=10 target/release/deps/asym_loop-* --ignored --exact remote_session_loop` and
//! `sample <pid> 12`.

mod common;

use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::session::{Config, Mode};

/// Eight asymmetric sessions back to back, the notary on its own named thread reached only by
/// TCP: a steady load for an external sampler (`sample <pid> 10`).
#[test]
#[ignore = "measurement"]
fn remote_session_loop() {
    use common::server::ServerFault;
    use common::{run_against_test_server, test_pki};
    use pqtlsn_mpc::remote::{connect_prover, serve_notary, NotaryConfig};
    use pqtlsn_mpc::session::{Engine, Session};
    const REQ: &[u8] = b"GET / HTTP/1.1\r\nHost: notary.test\r\nAuthorization: Bearer 0123456789\r\n\r\n";
    let rounds: usize = std::env::var("PQTLSN_LOOP").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    for _ in 0..rounds {
        let (pki, policy) = test_pki();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let np = policy.clone();
        let notary = NotaryConfig {
            policy: Box::new(move |_| Some(np.clone())),
            engines: vec![Engine::Asymmetric],
            identity: std::sync::Arc::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[9; 32])),
            limits: pqtlsn_mpc::remote::NotaryLimits::default(),
        };
        let h = std::thread::Builder::new().name("notary".into()).spawn(move || serve_notary(listener.accept().unwrap().0, &notary, |_| {})).unwrap();
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = Engine::Asymmetric;
        let mut s: Session = connect_prover(cfg, policy, std::net::TcpStream::connect(addr).unwrap()).unwrap();
        s.prepare().unwrap();
        let start = REQ.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
        run_against_test_server(&mut s, pki, ServerFault::None, REQ, &[start..start + 10]).0.unwrap();
        drop(s);
        h.join().unwrap().unwrap();
    }
}
