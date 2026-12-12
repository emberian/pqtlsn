//! A relay that reads the chain (`pqtlsn_sol_client::relay`), end to end over its real endpoints:
//! a browser over WebTransport and a prover over TCP, the prover proving with its Solana key that
//! it may commit an OPEN request (the proof kind the relay asks for, through
//! `pqtlsn_transport::relay::RelayLinks` as `ask` dials it). A key the request does not allow is
//! refused, and a request committed by another key cuts the splice.

use pqtlsn_cli::relay_host::{self, HostConfig};
use pqtlsn_sol_client::relay::{vouch, Conflicts, RequestVouched};
use pqtlsn_sol_seat::chain::{ChainView, Cluster};
use pqtlsn_sol_seat::soltx::Keypair;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_transport::relay::{join, refusal_of, End, Limits, Refusal, RelayDial, RelayLinks};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const REQUEST: [u8; 32] = [7; 32];

/// One request account, at [`REQUEST`].
struct View(Mutex<Vec<u8>>);

impl ChainView for View {
    fn cluster(&self) -> Cluster {
        Cluster { program_id: [0; 32], genesis: [0; 32] }
    }
    fn account(&self, a: &[u8; 32]) -> pqtlsn_mpc::error::Result<Option<Vec<u8>>> {
        Ok((*a == REQUEST).then(|| self.0.lock().unwrap().clone()))
    }
    fn owner(&self, _: &[u8; 32]) -> pqtlsn_mpc::error::Result<Option<[u8; 32]>> {
        Ok(None)
    }
    fn slot(&self) -> pqtlsn_mpc::error::Result<u64> {
        Ok(10)
    }
}

/// An OPEN self request of `requester`, deadline slot 1000.
fn self_request(requester: [u8; 32]) -> Vec<u8> {
    let mut d = vec![0u8; rq::HEAD_LEN];
    d[..8].copy_from_slice(&rq::MAGIC);
    d[rq::STATE] = rq::OPEN;
    d[rq::MODE] = rq::MODE_SELF;
    d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&requester);
    d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].copy_from_slice(&1000u64.to_le_bytes());
    d
}

fn dial_for(host: &relay_host::Host, dir: &std::path::Path, key: &Keypair) -> RelayDial {
    let reg = dir.join("relay.hex");
    std::fs::write(&reg, format!("{}\n", host.registration)).unwrap();
    RelayDial {
        at: host.provers.to_string(),
        registration: reg,
        pairing: None,
        fragment_out: None,
        wait: Duration::from_secs(30),
        vouch: Some(vouch(key, REQUEST)),
    }
}

#[test]
fn a_prover_whose_key_may_commit_an_open_request_is_spliced_and_others_are_not() {
    let me = Keypair::from_seed(&[1; 32]);
    let view = Arc::new(View(Mutex::new(self_request(me.address()))));
    let check = Arc::new(RequestVouched { view: view.clone() as Arc<dyn ChainView>, min_fees: 0, conflicts: Conflicts::default() });
    let dir = std::env::temp_dir().join(format!("pqtlsn-sol-relay-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = HostConfig {
        webtransport: "127.0.0.1:0".parse().unwrap(),
        public: None,
        secret: dir.join("secret"),
        registration_out: None,
        wss: None,
        provers_listen: "127.0.0.1:0".parse().unwrap(),
        limits: Limits { recheck: Duration::from_millis(100), ..Limits::default() },
    };
    let host = relay_host::start(cfg, check, Arc::new(|_| {})).unwrap();
    let addr = host.provers;
    let connect = move || std::net::TcpStream::connect(addr);

    // A key the request does not allow: refused with its reason.
    let stranger = Keypair::from_seed(&[2; 32]);
    let links = RelayLinks::new(&dial_for(&host, &dir, &stranger), None, Box::new(connect)).unwrap();
    let e = links.wait_first().expect_err("a key that may not commit is refused");
    assert_eq!(refusal_of(&e), Some(Refusal::NotTheProver as u8), "{e}");

    // The requester: spliced with the browser that holds the fragment's ticket.
    let links = RelayLinks::new(&dial_for(&host, &dir, &me), None, Box::new(connect)).unwrap();
    let pairing = pqtlsn_crypto::parse_hex(links.fragment.split("&relay=").nth(1).unwrap()).unwrap();
    let reg = pqtlsn_transport::registration::Registration::decode(&pqtlsn_crypto::parse_hex(&host.registration).unwrap()).unwrap();
    let browser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let l = pqtlsn_transport::wt::dial(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
        join(l, &pairing[..32].try_into().unwrap(), &pairing[32..].try_into().unwrap(), None, Duration::from_secs(10)).unwrap()
    });
    links.wait_first().unwrap();
    let (mut p, ()) = links.next(Duration::from_millis(10), |e| panic!("{e}")).unwrap();
    let mut b = browser.join().unwrap();
    let mut buf = [0u8; 4];
    b.send(b"ping").unwrap();
    let mut got = 0;
    while got < 4 {
        got += p.recv(&mut buf[got..], Duration::from_secs(5)).unwrap();
    }
    assert_eq!(&buf, b"ping");

    // Another key commits the request: the relay cuts the session at its next look.
    {
        let mut d = view.0.lock().unwrap();
        d[rq::STATE] = rq::COMMITTED;
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&[9; 32]);
    }
    let t = std::time::Instant::now();
    while host.relay.total_finished() == 0 && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(host.relay.finished().last().map(|s| s.ended), Some(End::Vouch));
    std::fs::remove_dir_all(&dir).unwrap();
}
