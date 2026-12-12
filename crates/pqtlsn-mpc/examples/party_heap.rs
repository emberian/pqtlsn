//! A seat and a prover of one remote two-party session under deferred release, in two processes,
//! for what each party holds (measurement; Linux for the resident set, `peak_alloc` for the heap).
//! The prover notarizes against the offline stand-in server of `pqtlsn-test-support`, whose
//! certificate the seat writes; the application is a stand-in that admits and commits everything
//! (`Trusting`), so the session runs every phase a chain seat runs, with no chain.
//!
//! ```text
//! party_heap seat 127.0.0.1:47811 /tmp/ph            # serves one session, then prints SEAT {json}
//! party_heap prover 127.0.0.1:47811 /tmp/ph authenticated tags-close 1x3x1900 [idle_s]
//! ```
//!
//! The run is `requests x records per answer x body bytes`; the request records are sized for 96
//! bytes each, or `PQTLSN_MAX_REQUEST_LEN`; the suite is ChaCha20-Poly1305, or AES-128-GCM under
//! `PQTLSN_SUITE=aes128`. `PQTLSN_SHAPE=updated<n>` answers one request with the
//! stand-in's short answer behind `n` server `KeyUpdate`s (`Shape::Updated`), `cut<n>` with the same
//! answer in `n` records and none (`Shape::Cut`, its control). `idle_s` makes the session a prepared
//! one: prepared ahead, held unbound for that many seconds, then bound and run. The seat's line
//! has its resident high-water mark over the session (`hwm_mib`, from `VmHWM`), its resident set
//! before the session and while a prepared session waits (`rss_*_mib`), its heap peak, and what
//! its daemon admission booked (`booked_mib`, `pqtlsn_mpc::daemon::session_memory`).

use peak_alloc::PeakAlloc;
use pqtlsn_crypto::mldsa::SigningKey;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::daemon::{Admission, DaemonConfig, Deadlines};
use pqtlsn_mpc::release::{DeferredProver, DeferredSeat, SeatHold, Verdict};
use pqtlsn_mpc::remote::{bind_prover, connect_prover_with, prepare_prover, serve_notary_admitted, NotaryConfig, NotaryLimits, Prepared, SeatKey};
use pqtlsn_mpc::session::{Binding, Config, Engine, Mode, Phase, ResponseCheck};
use pqtlsn_test_support as common;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[global_allocator]
static HEAP: PeakAlloc = PeakAlloc;

const SEAT_SEED: [u8; 32] = [7; 32];

/// `VmHWM` or `VmRSS` of this process, MiB (0 where `/proc` has none).
fn proc_mib(field: &str) -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with(field)).and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok()))
        .map_or(0.0, |kb| kb / 1024.0)
}

/// The application of a measurement: admits every session and sees every commitment at once.
struct Trusting;
struct TrustingHold(Option<(u32, u32)>);

impl DeferredSeat for Trusting {
    fn admit(&self, _: &pqtlsn_mpc::release::Admission<'_>) -> Result<(Box<dyn SeatHold>, Option<[u8; 32]>), pqtlsn_mpc::release::Refusal> {
        Ok((Box::new(TrustingHold(None)), None))
    }
    fn prepares_for(&self, _: &[u8; 32]) -> Option<bool> {
        Some(true)
    }
    fn verdicts(&self) -> &'static [Verdict] {
        &[]
    }
}

impl SeatHold for TrustingHold {
    fn request(&mut self, cfg: &Config, _: &[u8; 32], _: usize) -> pqtlsn_mpc::error::Result<()> {
        self.0 = Some((cfg.max_response_records, cfg.max_response_bytes));
        Ok(())
    }
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        let (r, b) = self.0.unwrap_or((u32::MAX, u32::MAX));
        !records.is_empty() && pqtlsn_wire::records::over_limit(records.iter().map(Vec::len), r, b) != pqtlsn_wire::records::Over::Past
    }
    fn endorse(&mut self, _: &[u8], _: &[Vec<u8>], _: &[u8]) -> pqtlsn_mpc::error::Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn committed(&mut self, _: &[u8]) -> pqtlsn_mpc::error::Result<()> {
        Ok(())
    }
    fn release(&mut self, _: &[u8], _: &[u8]) -> pqtlsn_mpc::error::Result<()> {
        Ok(())
    }
    fn wait(&self) -> Duration {
        Duration::from_secs(60)
    }
}

impl DeferredProver for Trusting {
    fn admission(&self, _: &Config, _: &[u8; 32]) -> pqtlsn_mpc::error::Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn request(&self, _: &Config, _: &[u8; 32], _: usize) -> pqtlsn_mpc::error::Result<()> {
        Ok(())
    }
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        !records.is_empty()
    }
    fn commit(&self, _: &[u8], _: &[u8], _: &[Vec<u8>], _: &[u8], _: Option<&[u8; 32]>) -> pqtlsn_mpc::error::Result<()> {
        Ok(())
    }
    fn verdicts(&self) -> &'static [Verdict] {
        &[]
    }
}

fn seat(listen: &str, dir: &Path) {
    let (pki, key_der) = common::server::pki_named(common::HOST);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("root.der"), &pki.root_der).unwrap();
    std::fs::write(dir.join("leaf.der"), pki.leaf_der()).unwrap();
    std::fs::write(dir.join("leaf.key"), &key_der).unwrap();
    let root = pki.root_der.clone();
    let notary = NotaryConfig {
        policy: Box::new(move |name| (name == common::HOST).then(|| common::policy(&root))),
        engines: vec![Engine::Asymmetric, Engine::Authenticated],
        identity: Arc::new(SigningKey::from_seed(&SEAT_SEED)),
        limits: NotaryLimits {
            deferred: Some(Arc::new(Trusting)),
            prepared: Some(Prepared::new(1, 1, Duration::from_secs(600))),
            ..NotaryLimits::default()
        },
    };
    let admission = Admission::new(4, usize::MAX);
    let daemon = DaemonConfig { admission: admission.clone(), deadlines: Deadlines::default(), quorum: None };
    let listener = std::net::TcpListener::bind(listen).unwrap();
    std::fs::write(dir.join("ready"), b"").unwrap();
    let (stream, _) = listener.accept().unwrap();
    let rss_before = proc_mib("VmRSS:");
    let _ = std::fs::write("/proc/self/clear_refs", b"5");
    HEAP.reset_peak_usage();
    let heap_before = HEAP.current_usage();
    // (phase, resident MiB at its end, heap MiB at its end) for every phase.
    let seen: Arc<Mutex<Vec<(String, f64, f64)>>> = Arc::default();
    let booked = Arc::new(Mutex::new(0usize));
    let (s, b, a) = (seen.clone(), booked.clone(), admission.clone());
    let r = serve_notary_admitted(stream, &notary, Some(&daemon), move |p: &Phase| {
        let mut b = b.lock().unwrap();
        *b = (*b).max(a.in_use().1);
        s.lock().unwrap().push((p.name.to_string(), proc_mib("VmRSS:"), HEAP.current_usage() as f64 / f64::from(1 << 20)));
    });
    let seen = seen.lock().unwrap();
    let at = |name: &str| seen.iter().find(|(n, _, _)| n == name).map_or(0.0, |(_, rss, _)| *rss);
    let phases: Vec<String> =
        seen.iter().map(|(n, rss, heap)| format!("{{\"phase\":\"{n}\",\"rss_mib\":{rss:.1},\"heap_mib\":{heap:.1}}}")).collect();
    let cfg = r.as_ref().map(|r| r.cfg).ok();
    println!(
        "SEAT {{\"ok\":{},\"engine\":\"{:?}\",\"check\":\"{:?}\",\"requests\":{},\"hwm_mib\":{:.1},\"rss_before_mib\":{rss_before:.1},\"rss_prepared_mib\":{:.1},\"rss_bound_mib\":{:.1},\"heap_peak_mib\":{:.1},\"booked_mib\":{:.1},\"error\":\"{}\",\"phases\":[{}]}}",
        r.is_ok(),
        cfg.map(|c| c.engine),
        cfg.map(|c| c.response_check),
        cfg.map_or(0, |c| c.requests),
        proc_mib("VmHWM:"),
        at("garble-ahead"),
        at("bind"),
        (HEAP.peak_usage() - heap_before) as f64 / f64::from(1 << 20),
        *booked.lock().unwrap() as f64 / f64::from(1 << 20),
        r.as_ref().err().map(|e| format!("{e:?}")).unwrap_or_default().replace('"', "'"),
        phases.join(",")
    );
}

fn prover(addr: &str, dir: &Path, engine: &str, check: &str, run: &str, idle: Option<u64>) {
    let read = |f: &str| std::fs::read(dir.join(f)).unwrap();
    let pki = common::server::pki_from_der(read("root.der"), read("leaf.der"), &read("leaf.key"));
    let policy = common::policy(&pki.root_der);
    let v: Vec<usize> = run.split('x').map(|x| x.parse().unwrap()).collect();
    let (n, records, body) = (v[0], v[1], v[2]);
    let suite =
        if std::env::var("PQTLSN_SUITE").as_deref() == Ok("aes128") { CipherSuite::Aes128GcmSha256 } else { CipherSuite::ChaCha20Poly1305Sha256 };
    let mut cfg = Config::new(NamedGroup::MlKem1024, suite, Mode::TwoParty);
    cfg.engine = if engine == "asymmetric" { Engine::Asymmetric } else { Engine::Authenticated };
    cfg.release = pqtlsn_wire::table::Release::Deferred;
    let response_check = if check == "tags-close" { ResponseCheck::TagsAndClose } else { ResponseCheck::Off };
    cfg.requests = u8::try_from(n).unwrap();
    cfg.max_request_len = std::env::var("PQTLSN_MAX_REQUEST_LEN").ok().and_then(|v| v.parse().ok()).unwrap_or(96);
    let seat = SeatKey::Keccak256({
        use pqtlsn_wire::Keccak;
        pqtlsn_crypto::keccak::Keccak256.hash(&SigningKey::from_seed(&SEAT_SEED).public_key())
    });
    let key = SigningKey::from_seed(&[8; 32]);
    let app: Arc<dyn DeferredProver> = Arc::new(Trusting);
    let requests = common::gets(n);
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let mut s = match idle {
        None => {
            cfg.context = [0x77; 32];
            cfg.response_check = response_check;
            let mut s = connect_prover_with(cfg, policy.clone(), stream, key, Some(app), seat).unwrap();
            s.prepare().unwrap();
            s
        }
        Some(idle) => {
            let mut s = prepare_prover(cfg, stream, key, seat).unwrap();
            s.prepare_ahead().unwrap();
            std::thread::sleep(Duration::from_secs(idle));
            s.garble_request(common::HOST, &requests).unwrap();
            let binding = Binding {
                context: [0x77; 32],
                template: pqtlsn_tls::request::list_digest(&requests),
                release: cfg.release,
                response_check,
                max_response_records: u32::MAX,
                max_response_bytes: u32::MAX,
                server_name: common::HOST.into(),
            };
            bind_prover(&mut s, &binding, policy.clone(), Some(app), seat).unwrap();
            s
        }
    };
    let named = std::env::var("PQTLSN_SHAPE").unwrap_or_default();
    let http = common::server::RESPONSE;
    let shape = if let Some(n) = named.strip_prefix("updated") {
        common::server::Shape::Updated { http, updates: n.parse().unwrap(), stale: false }
    } else if let Some(n) = named.strip_prefix("cut") {
        common::server::Shape::Cut { http, records: n.parse().unwrap() }
    } else {
        common::server::Shape::KeepAlive(common::server::KeepAlive { records, body, too_many_at: None, close_after: None })
    };
    let timing = pqtlsn_mpc::Timing { request_gap: Duration::ZERO, ..Default::default() };
    let (r, _) = common::run_timed(&mut s, pki, common::server::ServerFault::None, shape, &requests, timing);
    let n = r.unwrap_or_else(|e| panic!("{e:?} {:?}", s.last_errors));
    println!(
        "PROVER {{\"response_records\":{},\"hwm_mib\":{:.1},\"heap_peak_mib\":{:.1}}}",
        n.response_records.len(),
        proc_mib("VmHWM:"),
        HEAP.peak_usage() as f64 / f64::from(1 << 20)
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "seat" => seat(&a[2], Path::new(&a[3])),
        _ => prover(&a[2], Path::new(&a[3]), &a[4], &a[5], &a[6], a.get(7).map(|s| s.parse().unwrap())),
    }
}
