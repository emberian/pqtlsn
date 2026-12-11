//! A tier 1 prover endpoint for browser tests, on loopback, optionally behind a userspace link
//! emulator (one-way delay and a rate limit with a drop-tail queue, both directions).
//!
//! ```text
//! transport_bench echo   [--delay-ms D] [--rate-mbit R] [--queue-kb Q] [--webtransport PORT]
//! transport_bench replay --trace prover.trace [--delay-ms D] [--rate-mbit R] [--queue-kb Q]
//! transport_bench replay --trace prover.trace --bind 0.0.0.0:P --public A.B.C.D:P --probe out.txt
//! transport_bench dial <registration hex> --trace notary.trace [--bind 0.0.0.0:0] [--probe out.txt]
//! ```
//!
//! `--probe` records, for a measurement on a real path: every datagram this end sent and received
//! (time, size, direction), and sctp-proto's congestion log (cwnd changes, fast retransmits,
//! retransmission timeouts) when this end sends with it. Counting both ends' datagrams gives the
//! path's loss in each direction without a packet capture.
//!
//! Prints `REG <hex>` (the 54-byte registration, ticket included; its address is the emulator's when one runs),
//! then serves every browser that dials: `echo` sends back what it gets, `replay` plays the
//! prover's side of a recorded session (`record_trace`) and prints `RESULT {json}`. `D` is the
//! one-way delay, so the round trip is `2 D`. The process exits when its stdin closes, so no
//! listener outlives the test that started it.
//!
//! `--webtransport PORT` (echo and replay, without the emulator): also a WebTransport endpoint on
//! the same IP at UDP `PORT` (0: any), with the same ticket; `REG` is then the 120-byte form and a
//! browser picks either. `PEER` lines say which carried each link.

use pqtlsn_transport::admission::{Admission, Bounds};
use pqtlsn_transport::datagram::{Datagrams, Udp, Wake};
use pqtlsn_transport::registration::Registration;
use pqtlsn_transport::rtc::{generate_certificate, DirectConfig, DirectEndpoint};
use pqtlsn_transport::trace::{replay, Trace};
use std::collections::{BinaryHeap, HashMap};
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "echo".into());
    if mode == "speed-dial" {
        // `speed-dial <registration hex> <bytes> <up|down> [webtransport|webrtc-direct] [--rcvbuf N]`: the
        // browser's side of `speed` natively (quinn or str0m as the browser), to tell a browser's
        // own sender from the path.
        let a: Vec<String> = std::env::args().collect();
        let bytes: Vec<u8> = (0..a[2].len()).step_by(2).map(|i| u8::from_str_radix(&a[2][i..i + 2], 16).unwrap()).collect();
        let reg = Registration::decode(&bytes).expect("a registration");
        let n: u64 = a[3].parse().unwrap();
        let up = a[4] == "up";
        let bind: SocketAddr = arg("--bind").unwrap_or_else(|| "0.0.0.0:0".into()).parse().unwrap();
        let t0 = Instant::now();
        let mut link = if a.get(5).map(String::as_str) == Some("webrtc-direct") {
            // --rcvbuf N: a receive buffer as small as Chromium's WebRTC socket (64 KB), as in `dial`.
            let sock = std::net::UdpSocket::bind(bind).unwrap();
            let udp = Udp::new(sock.try_clone().unwrap()).unwrap();
            if let Some(n) = arg("--rcvbuf") {
                rustix::net::sockopt::set_socket_recv_buffer_size(&sock, n.parse().unwrap()).unwrap();
                println!("RCVBUF {}", rustix::net::sockopt::socket_recv_buffer_size(&sock).unwrap_or(0));
            }
            pqtlsn_transport::rtc::dial_direct_on(&reg, Box::new(udp), Duration::from_secs(10)).unwrap()
        } else {
            pqtlsn_transport::wt::dial(&reg, bind, Duration::from_secs(10)).unwrap()
        };
        let opened = t0.elapsed();
        let mut h = vec![u8::from(!up)];
        h.extend_from_slice(&n.to_be_bytes());
        let t = Instant::now();
        link.send(&h).unwrap();
        let mut b = vec![0u8; 1 << 16];
        let mut want = if up { 1 } else { n };
        if up {
            let chunk = vec![0x33u8; 1 << 16];
            let mut left = n as usize;
            while left > 0 {
                let k = left.min(chunk.len());
                link.send(&chunk[..k]).unwrap();
                left -= k;
            }
        }
        while want > 0 {
            match link.recv(&mut b, Duration::from_secs(600)) {
                Ok(0) | Err(_) => panic!("ended with {want} bytes to go"),
                Ok(k) => want = want.saturating_sub(k as u64),
            }
        }
        let ms = t.elapsed().as_secs_f64() * 1e3;
        println!(
            "SPEEDDIAL dir={} bytes={n} opened_ms={:.0} ms={ms:.0} mb_s={:.2}",
            if up { "up" } else { "down" },
            opened.as_secs_f64() * 1e3,
            n as f64 / 1e3 / ms
        );
        drop(link);
        return;
    }
    if mode == "dial" {
        // The browser's side natively (str0m as the offerer): dial a registration and replay a
        // trace (normally notary.trace).
        let hex = std::env::args().nth(2).expect("dial <registration hex>");
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let reg = Registration::decode(&bytes).expect("a 54- or 66-byte registration");
        let t = Trace::from_text(&std::fs::read_to_string(arg("--trace").expect("--trace")).unwrap()).unwrap();
        let bind: SocketAddr = arg("--bind").unwrap_or_else(|| "127.0.0.1:0".into()).parse().unwrap();
        let sock = std::net::UdpSocket::bind(bind).unwrap();
        let udp = Udp::new(sock.try_clone().unwrap()).unwrap();
        // --rcvbuf N: a receive buffer as small as a browser's (Chromium's WebRTC socket), to
        // tell its drops from the path's (set through a duplicate of the same socket, after
        // `Udp::new` widened it).
        if let Some(n) = arg("--rcvbuf") {
            rustix::net::sockopt::set_socket_recv_buffer_size(&sock, n.parse().unwrap()).unwrap();
            println!("RCVBUF {}", rustix::net::sockopt::socket_recv_buffer_size(&sock).unwrap_or(0));
        }
        let net = probed(udp);
        let t0 = Instant::now();
        let mut link = pqtlsn_transport::rtc::dial_direct_on(&reg, net, Duration::from_secs(10)).unwrap();
        let opened = t0.elapsed();
        let r = replay(link.as_mut(), &t, Duration::from_secs(120)).unwrap();
        println!(
            "DIAL opened_ms={:.0} wall_ms={:.0} slowest_event={} slowest_bytes={} slowest_ms={:.0}",
            opened.as_secs_f64() * 1e3,
            r.wall.as_secs_f64() * 1e3,
            r.slowest.0,
            r.slowest.1,
            r.slowest.2.as_secs_f64() * 1e3
        );
        drop(link);
        probe_summary();
        return;
    }
    let trace = arg("--trace").map(|p| Trace::from_text(&std::fs::read_to_string(p).expect("trace file")).expect("trace text"));
    let delay = Duration::from_micros((arg("--delay-ms").map_or(0.0, |s| s.parse::<f64>().unwrap()) * 1e3) as u64);
    let rate = arg("--rate-mbit").map(|s| s.parse::<f64>().unwrap() * 1e6 / 8.0);
    let queue = arg("--queue-kb").map_or(1 << 20, |s| s.parse::<usize>().unwrap() * 1024);
    if mode == "ice" {
        return ice_answerer();
    }
    if mode == "wss" {
        return wss_echo(arg("--bind").unwrap_or_else(|| "127.0.0.1:0".into()).parse().unwrap());
    }
    let bind: SocketAddr = arg("--bind").unwrap_or_else(|| "127.0.0.1:0".into()).parse().unwrap();
    let shimmed = !delay.is_zero() || rate.is_some();
    let bounds = Bounds { max_per_source: 64, new_per_source: (1000, Duration::from_secs(60)), ..Bounds::default() };
    // With an emulator in front, the endpoint stays on loopback and `--bind` is the emulator's
    // address (Firefox runs no ICE to loopback, so its tests bind a LAN address).
    let sock = if shimmed { "127.0.0.1:0".parse().unwrap() } else { bind };
    let public = arg("--public").map(|s| s.parse::<SocketAddr>().unwrap());
    let cert = generate_certificate();
    let ep_secret = cert.private_key.clone();
    let ep = DirectEndpoint::bind_on(
        DirectConfig { bind: sock, public, cert, admission: Admission::new(bounds.clone()) },
        probed(Udp::bind(sock).unwrap()),
    )
    .unwrap();
    let mut reg = ep.registration();
    if shimmed {
        reg = Registration { addr: emulator(bind, reg.addr, delay, rate, queue), ..reg };
    }
    let wt = arg("--webtransport").map(|port| {
        assert!(!shimmed, "--webtransport runs without the emulator");
        let port: u16 = port.parse().expect("--webtransport PORT");
        let wt = pqtlsn_transport::wt::WtEndpoint::bind(pqtlsn_transport::wt::WtConfig {
            bind: SocketAddr::new(bind.ip(), port),
            public: public.map(|p| SocketAddr::new(p.ip(), port)),
            secret: ep_secret.clone(),
            admission: Admission::new(bounds.clone()),
        })
        .unwrap();
        reg.webtransport = Some(wt.offer().unwrap());
        assert_eq!(wt.ticket(), reg.ticket);
        wt
    });
    println!("REG {}", reg.encode().iter().map(|b| format!("{b:02x}")).collect::<String>());
    std::thread::spawn(|| {
        // Exit when the parent closes our stdin.
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        std::process::exit(0);
    });
    loop {
        let (a, how) = match ep.accept(Duration::from_millis(50)) {
            Some(a) => (a, "webrtc-direct"),
            None => match wt.as_ref().and_then(|w| w.accept(Duration::from_millis(50))) {
                Some(a) => (a, "webtransport"),
                None => continue,
            },
        };
        let _ = a.permit.claimed(Instant::now());
        println!("PEER {} {how}", a.peer);
        let mode = mode.clone();
        let trace = trace.clone();
        std::thread::spawn(move || {
            let mut link = a.link;
            match mode.as_str() {
                "replay" => {
                    let t = trace.expect("--trace");
                    match replay(link.as_mut(), &t, Duration::from_secs(120)) {
                        Ok(r) => println!(
                            "RESULT {{\"wall_ms\":{:.1},\"slowest_event\":{},\"slowest_bytes\":{},\"slowest_ms\":{:.1},\"events\":{},\"dropped_up\":{},\"dropped_down\":{}}}",
                            r.wall.as_secs_f64() * 1e3,
                            r.slowest.0,
                            r.slowest.1,
                            r.slowest.2.as_secs_f64() * 1e3,
                            r.flights,
                            DROPPED[0].load(std::sync::atomic::Ordering::Relaxed),
                            DROPPED[1].load(std::sync::atomic::Ordering::Relaxed)
                        ),
                        Err(e) => println!("RESULT {{\"error\":\"{e}\"}}"),
                    }
                    probe_summary();
                    // Wait for the browser to close once it has everything.
                    let mut b = [0u8; 64];
                    while matches!(link.recv(&mut b, Duration::from_secs(30)), Ok(n) if n > 0) {}
                }
                // `speed`: the browser sends `dir (1 byte) || n (u64 BE)`; dir 0: it uploads n
                // bytes and this end answers one byte once all are in; dir 1: this end sends n.
                "speed" => {
                    let mut h = [0u8; 9];
                    let mut got = 0;
                    while got < 9 {
                        match link.recv(&mut h[got..], Duration::from_secs(60)) {
                            Ok(0) | Err(_) => return,
                            Ok(k) => got += k,
                        }
                    }
                    let n = u64::from_be_bytes(h[1..].try_into().unwrap());
                    let t = Instant::now();
                    if h[0] == 0 {
                        let mut b = vec![0u8; 1 << 16];
                        let mut left = n;
                        while left > 0 {
                            match link.recv(&mut b, Duration::from_secs(600)) {
                                Ok(0) | Err(_) => return,
                                Ok(k) => left = left.saturating_sub(k as u64),
                            }
                        }
                        let _ = link.send(&[1]);
                    } else {
                        let b = vec![0x5a; 1 << 16];
                        let mut left = n as usize;
                        while left > 0 {
                            let k = left.min(b.len());
                            if link.send(&b[..k]).is_err() {
                                return;
                            }
                            left -= k;
                        }
                    }
                    println!("SPEED dir={} bytes={n} ms={:.0}", h[0], t.elapsed().as_secs_f64() * 1e3);
                    let mut b = [0u8; 64];
                    while matches!(link.recv(&mut b, Duration::from_secs(30)), Ok(k) if k > 0) {}
                }
                _ => {
                    let mut b = vec![0u8; 1 << 16];
                    loop {
                        match link.recv(&mut b, Duration::from_secs(600)) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if link.send(&b[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
    }
}

/// `--probe <file>`: what crossed the socket, one line per datagram (`<t_us> S|R <bytes>`), and
/// sctp-proto's congestion log (`<t_us> L <message>`).
struct Probe {
    t0: Instant,
    out: Mutex<std::io::BufWriter<std::fs::File>>,
    /// Datagrams and bytes sent, received.
    counts: [std::sync::atomic::AtomicU64; 4],
}

static PROBE: std::sync::OnceLock<Probe> = std::sync::OnceLock::new();

impl Probe {
    fn line(&self, kind: &str, what: std::fmt::Arguments<'_>) {
        use std::io::Write;
        let t = self.t0.elapsed().as_micros();
        let _ = writeln!(self.out.lock().unwrap(), "{t} {kind} {what}");
    }
    fn count(&self, i: usize, n: usize) {
        self.counts[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.counts[i + 1].fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The UDP endpoint, counted (and logged with `--probe`).
struct Probed(Udp);

impl Datagrams for Probed {
    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }
    fn send_to(&self, b: &[u8], to: SocketAddr) {
        if let Some(p) = PROBE.get() {
            p.count(0, b.len());
            p.line("S", format_args!("{}", b.len()));
        }
        self.0.send_to(b, to);
    }
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<Option<(usize, SocketAddr)>> {
        let r = self.0.recv(buf, timeout)?;
        if let (Some((n, _)), Some(p)) = (r, PROBE.get()) {
            p.count(2, n);
            // A DTLS 1.2 record header carries its epoch and sequence number in the clear: the
            // order datagrams arrive in against the order they were sent.
            let b = &buf[..n];
            if n > 13 && b[1] == 0xfe && b[2] == 0xfd {
                let seq = b[5..11].iter().fold(0u64, |a, &x| (a << 8) | u64::from(x));
                p.line("R", format_args!("{n} {} {seq}", u16::from_be_bytes([b[3], b[4]])));
            } else {
                p.line("R", format_args!("{n} x{:02x}", b[0]));
            }
        }
        Ok(r)
    }
    fn waker(&self) -> Wake {
        self.0.waker()
    }
}

/// sctp-proto's congestion and retransmission log, into the probe file.
struct SctpLog;

impl log::Log for SctpLog {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        m.target().starts_with("sctp_proto")
    }
    fn log(&self, r: &log::Record<'_>) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let msg = r.args().to_string();
        let keep = ["cwnd", "T3-rtx", "fast retransmit", "retransmit", "RTO", "srtt", "a_rwnd"];
        if let Some(p) = PROBE.get().filter(|_| keep.iter().any(|k| msg.contains(k))) {
            p.line("L", format_args!("{msg}"));
        }
    }
    fn flush(&self) {}
}

fn probed(u: Udp) -> Box<dyn Datagrams> {
    if let Some(path) = arg("--probe") {
        let f = std::fs::File::create(path).expect("probe file");
        let z = || std::sync::atomic::AtomicU64::new(0);
        let _ = PROBE.set(Probe { t0: Instant::now(), out: Mutex::new(std::io::BufWriter::new(f)), counts: [z(), z(), z(), z()] });
        if log::set_logger(&SctpLog).is_ok() {
            log::set_max_level(log::LevelFilter::Trace);
        }
    }
    Box::new(Probed(u))
}

/// `PROBE {...}`: datagrams and bytes this end sent and received.
fn probe_summary() {
    use std::io::Write;
    let Some(p) = PROBE.get() else { return };
    let _ = p.out.lock().unwrap().flush();
    let c: Vec<u64> = p.counts.iter().map(|a| a.load(std::sync::atomic::Ordering::Relaxed)).collect();
    println!("PROBE {{\"sent_datagrams\":{},\"sent_bytes\":{},\"received_datagrams\":{},\"received_bytes\":{}}}", c[0], c[1], c[2], c[3]);
}

/// Packets the emulator's queue dropped, up and down.
static DROPPED: [std::sync::atomic::AtomicU64; 2] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];

struct Packet {
    at: Instant,
    seq: u64,
    via: Arc<UdpSocket>,
    to: SocketAddr,
    data: Vec<u8>,
}
impl PartialEq for Packet {
    fn eq(&self, o: &Self) -> bool {
        (self.at, self.seq) == (o.at, o.seq)
    }
}
impl Eq for Packet {}
impl PartialOrd for Packet {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Packet {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (o.at, o.seq).cmp(&(self.at, self.seq))
    }
}

/// One direction's bottleneck: the time its queue drains.
struct Lane {
    busy_until: Instant,
}

struct Sched {
    heap: Mutex<(BinaryHeap<Packet>, u64, [Lane; 2])>,
    cv: Condvar,
    delay: Duration,
    rate: Option<f64>,
    queue: usize,
}

impl Sched {
    /// Enqueue `data` in direction `dir` (0 up, 1 down); drop it if the queue is full.
    fn push(&self, dir: usize, via: Arc<UdpSocket>, to: SocketAddr, data: Vec<u8>) {
        let now = Instant::now();
        let mut g = self.heap.lock().unwrap();
        let depart = match self.rate {
            None => now,
            Some(r) => {
                let lane = &mut g.2[dir];
                let start = lane.busy_until.max(now);
                let backlog = start.saturating_duration_since(now).as_secs_f64() * r;
                if backlog + data.len() as f64 > self.queue as f64 {
                    DROPPED[dir].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                lane.busy_until = start + Duration::from_secs_f64(data.len() as f64 / r);
                lane.busy_until
            }
        };
        g.1 += 1;
        let seq = g.1;
        g.0.push(Packet { at: depart + self.delay, seq, via, to, data });
        drop(g);
        self.cv.notify_one();
    }

    fn run(&self) {
        let mut g = self.heap.lock().unwrap();
        loop {
            let now = Instant::now();
            match g.0.peek().map(|p| p.at) {
                Some(at) if at <= now => {
                    let p = g.0.pop().unwrap();
                    drop(g);
                    let _ = p.via.send_to(&p.data, p.to);
                    g = self.heap.lock().unwrap();
                }
                Some(at) => g = self.cv.wait_timeout(g, at - now).unwrap().0,
                None => g = self.cv.wait(g).unwrap(),
            }
        }
    }
}

/// A UDP relay in front of `target` that delays and rate-limits both directions; its address.
fn emulator(bind: SocketAddr, target: SocketAddr, delay: Duration, rate: Option<f64>, queue: usize) -> SocketAddr {
    let front = Arc::new(wide(UdpSocket::bind(bind).unwrap()));
    let addr = front.local_addr().unwrap();
    let now = Instant::now();
    let sched = Arc::new(Sched {
        heap: Mutex::new((BinaryHeap::new(), 0, [Lane { busy_until: now }, Lane { busy_until: now }])),
        cv: Condvar::new(),
        delay,
        rate,
        queue,
    });
    let s = sched.clone();
    std::thread::spawn(move || s.run());
    std::thread::spawn(move || {
        let mut backs: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, client)) = front.recv_from(&mut buf) else { continue };
            let back = backs
                .entry(client)
                .or_insert_with(|| {
                    // One upstream socket per browser address, so replies find their way back.
                    let b = Arc::new(wide(UdpSocket::bind("127.0.0.1:0").unwrap()));
                    let (b2, f2, s2) = (b.clone(), front.clone(), sched.clone());
                    std::thread::spawn(move || {
                        let mut buf = vec![0u8; 65536];
                        while let Ok((n, _)) = b2.recv_from(&mut buf) {
                            s2.push(1, f2.clone(), client, buf[..n].to_vec());
                        }
                    });
                    b
                })
                .clone();
            sched.push(0, back, target, buf[..n].to_vec());
        }
    });
    addr
}

/// The emulator must not be where packets drop: widen its socket buffers as the endpoint does.
fn wide(s: UdpSocket) -> UdpSocket {
    #[cfg(unix)]
    {
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&s, 8 << 20);
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&s, 8 << 20);
    }
    s
}

/// `wss` mode: a WebSocket-over-TLS echo listener with a fresh self-signed IP-address certificate.
/// Prints `WSS <url> <base64 sha256 of the SPKI>` (Chromium's `--ignore-certificate-errors-spki-list`
/// trusts exactly that key) and a placeholder `REG` line.
/// The benchmark's wss ticket: nothing it carries is secret.
const BENCH_TICKET: [u8; pqtlsn_transport::registration::TICKET_LEN] = [0xbe; 16];

fn wss_echo(bind: SocketAddr) {
    use pqtlsn_transport::wss::{WssConfig, WssListener};
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![bind.ip().to_string()]).unwrap().self_signed(&key).unwrap();
    let spki = pqtlsn_crypto::sha2::sha256(&rcgen::PublicKeyData::subject_public_key_info(&key));
    let l = WssListener::bind(WssConfig {
        bind,
        chain: vec![cert.der().to_vec()],
        key: key.serialize_der(),
        admission: Admission::new(Bounds { max_per_source: 64, new_per_source: (1000, Duration::from_secs(60)), ..Bounds::default() }),
        // The benchmark page is served from a loopback port chosen at run time.
        origins: pqtlsn_transport::wss::Origins::Any,
        ticket: BENCH_TICKET,
    })
    .unwrap();
    println!("WSS wss://{}{} {}", l.local_addr(), pqtlsn_transport::wt::path(&BENCH_TICKET), base64(&spki));
    println!("REG -");
    std::thread::spawn(|| {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        std::process::exit(0);
    });
    loop {
        let Some(a) = l.accept(Duration::from_secs(3600)) else { continue };
        let _ = a.permit.claimed(Instant::now());
        std::thread::spawn(move || {
            let mut link = a.link;
            let mut b = vec![0u8; 1 << 16];
            while let Ok(n) = link.recv(&mut b, Duration::from_secs(600)) {
                if n == 0 || link.send(&b[..n]).is_err() {
                    break;
                }
            }
        });
    }
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() { A[((n >> (18 - 6 * i)) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

/// `ice` mode: a tier 2 prover (full ICE) on loopback with a STUN responder beside it. Prints
/// `STUN <addr>`; for each `OFFER <hex>` line on stdin prints `ANSWER <hex>`, then echoes on the
/// link that opens. Exits when stdin closes.
fn ice_answerer() {
    use pqtlsn_transport::ice::{Contact, IceEndpoint};
    use std::io::BufRead;
    let stun = UdpSocket::bind("127.0.0.1:0").unwrap();
    let stun_addr = stun.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut b = [0u8; 1500];
        while let Ok((n, src)) = stun.recv_from(&mut b) {
            if let Some(txid) = pqtlsn_transport::stun::plain_binding_request(&b[..n]) {
                let _ = stun.send_to(&pqtlsn_transport::stun::binding_response(txid, src), src);
            }
        }
    });
    let bounds = Bounds { max_per_source: 64, new_per_source: (1000, Duration::from_secs(60)), ..Bounds::default() };
    let ep = Arc::new(
        IceEndpoint::new(
            Box::new(pqtlsn_transport::datagram::Udp::bind("127.0.0.1:0".parse().unwrap()).unwrap()),
            generate_certificate(),
            Admission::new(bounds),
            vec![stun_addr],
        )
        .unwrap(),
    );
    println!("STUN {stun_addr}");
    println!("REG -");
    let ep2 = ep.clone();
    std::thread::spawn(move || loop {
        let Some(a) = ep2.accept(Duration::from_secs(3600)) else { continue };
        let _ = a.permit.claimed(Instant::now());
        std::thread::spawn(move || {
            let mut link = a.link;
            let mut b = vec![0u8; 1 << 16];
            while let Ok(n) = link.recv(&mut b, Duration::from_secs(600)) {
                if n == 0 || link.send(&b[..n]).is_err() {
                    break;
                }
            }
        });
    });
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Some(hex) = line.strip_prefix("OFFER ") else { continue };
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).filter_map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()).collect();
        match Contact::decode(&bytes).map(|o| ep.answer(&o)) {
            Some(Ok(a)) => println!("ANSWER {}", a.encode().unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()),
            other => println!("ANSWER-ERROR {other:?}"),
        }
    }
    std::process::exit(0);
}
