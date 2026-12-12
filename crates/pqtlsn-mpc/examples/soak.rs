//! Soak a notary daemon: `pqtlsn notary serve --config` as a child process, the offline test server in
//! this process, sequential and then concurrent two-party sessions; prints the daemon's resident
//! set size after every session (measurement; the test server is the test suite's).
//!
//! ```text
//! cargo build --release -p pqtlsn-cli -p pqtlsn-mpc --example soak
//! target/release/examples/soak target/release/pqtlsn asymmetric 50 8 47960 /tmp/soak
//! ```

use pqtlsn_test_support as common;

use common::server;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::notarize::{notarize, Timing};
use pqtlsn_mpc::remote::connect_prover;
use pqtlsn_mpc::session::{Config, Engine, Mode};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Resident set size of `pid` in MiB (`ps`, available on Linux and macOS).
fn rss_mib(pid: u32) -> f64 {
    let out = Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().unwrap_or(0.0) / 1024.0
}

fn session(engine: Engine, daemon: &str, server_port: u16, root: &[u8]) -> Result<Duration, String> {
    let t = Instant::now();
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = engine;
    let request = b"GET / HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n".to_vec();
    cfg.max_request_len = request.len();
    let stream = std::net::TcpStream::connect(daemon).map_err(|e| e.to_string())?;
    let mut s = connect_prover(cfg, common::policy(root), stream).map_err(|e| format!("{e:?}"))?;
    s.prepare().map_err(|e| format!("{e:?}"))?;
    let mut tls = std::net::TcpStream::connect(("127.0.0.1", server_port)).map_err(|e| e.to_string())?;
    let n = notarize(&mut s, &mut tls, common::HOST, &[pqtlsn_mpc::notarize::Request::new(&request, &[])], Timing::default())
        .map_err(|e| format!("{e:?}"))?;
    if n.release.signatures.is_empty() {
        return Err("no receipt".into());
    }
    Ok(t.elapsed())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (bin, engine, seq, conc, port, dir) = (&a[1], &a[2], a[3].parse::<usize>().unwrap(), a[4].parse::<usize>().unwrap(), &a[5], &a[6]);
    let engine = if engine == "asymmetric" { Engine::Asymmetric } else { Engine::Authenticated };
    std::fs::create_dir_all(dir).unwrap();
    let pki = server::pki();
    let root = pki.root_der.clone();
    std::fs::write(format!("{dir}/root.der"), &root).unwrap();
    std::fs::write(format!("{dir}/seed"), "11".repeat(32)).unwrap();
    // A seed is read only if its owner alone can read it.
    #[cfg(unix)]
    std::fs::set_permissions(format!("{dir}/seed"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let server_port = server::serve_forever(pki, NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256);
    let config = format!(
        r#"listen = "127.0.0.1:{port}"
engines = ["asymmetric", "authenticated"]
servers = ["notary.test"]
roots = ["{dir}/root.der"]
max_sessions = {conc}
memory_budget_mb = {budget}
log = "{dir}/daemon.log"
[identity]
seed_file = "{dir}/seed"
[deadlines_s]
hello = 20
phase = 120
idle = 60
[limits]
puzzle_bits = 12
"#,
        budget = conc * 1100
    );
    std::fs::write(format!("{dir}/daemon.toml"), config).unwrap();
    let mut child: Child =
        Command::new(bin).args(["notary", "serve", "--config", &format!("{dir}/daemon.toml")]).stderr(Stdio::inherit()).spawn().expect("daemon");
    let pid = child.id();
    std::fs::write(format!("{dir}/daemon.pid"), pid.to_string()).unwrap();
    let daemon = format!("127.0.0.1:{port}");
    while std::net::TcpStream::connect(&daemon).is_err() {
        std::thread::sleep(Duration::from_millis(50));
    }
    println!("daemon pid {pid}, idle rss {:.1} MiB", rss_mib(pid));
    let mut failures = 0;
    for i in 0..seq {
        let r = session(engine, &daemon, server_port, &root);
        std::thread::sleep(Duration::from_millis(300));
        let rss = rss_mib(pid);
        match r {
            Ok(t) => println!("seq {i:>3}: {:>6.0} ms  daemon rss {rss:>7.1} MiB", t.as_secs_f64() * 1e3),
            Err(e) => {
                failures += 1;
                println!("seq {i:>3}: FAILED {e}  daemon rss {rss:>7.1} MiB");
            }
        }
    }
    let peak = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let (peak, done) = (peak.clone(), done.clone());
        std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                peak.fetch_max((rss_mib(pid) * 1024.0) as u64, std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };
    let t = Instant::now();
    let results: Vec<Result<Duration, String>> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..conc).map(|_| sc.spawn(|| session(engine, &daemon, server_port, &root))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    sampler.join().unwrap();
    let ok = results.iter().filter(|r| r.is_ok()).count();
    failures += conc - ok;
    for r in results.iter().filter_map(|r| r.as_ref().err()) {
        println!("concurrent: FAILED {r}");
    }
    std::thread::sleep(Duration::from_millis(500));
    println!(
        "concurrent {conc}: {ok} ok in {:.1} s, daemon peak rss {:.1} MiB, after {:.1} MiB",
        t.elapsed().as_secs_f64(),
        peak.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1024.0,
        rss_mib(pid)
    );
    for i in 0..5 {
        let r = session(engine, &daemon, server_port, &root);
        std::thread::sleep(Duration::from_millis(300));
        println!("after {i}: {:?}  daemon rss {:.1} MiB", r.map(|t| t.as_millis()), rss_mib(pid));
    }
    println!("failures: {failures}");
    child.kill().unwrap();
    child.wait().unwrap();
}
