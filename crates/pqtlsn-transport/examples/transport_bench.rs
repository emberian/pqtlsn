//! A tier 1 prover endpoint for browser tests, on loopback, optionally behind a userspace link
//! emulator (one-way delay and a rate limit with a drop-tail queue, both directions).
//!
//! ```text
//! transport_bench echo   [--delay-ms D] [--rate-mbit R] [--queue-kb Q]
//! transport_bench replay --trace prover.trace [--delay-ms D] [--rate-mbit R] [--queue-kb Q]
//! ```
//!
//! Prints `REG <hex>` (the 38-byte registration; its address is the emulator's when one runs),
//! then serves every browser that dials: `echo` sends back what it gets, `replay` plays the
//! prover's side of a recorded session (`record_trace`) and prints `RESULT {json}`. `D` is the
//! one-way delay, so the round trip is `2 D`. The process exits when its stdin closes, so no
//! listener outlives the test that started it.

use pqtlsn_transport::admission::{Admission, Bounds};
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
    if mode == "dial" {
        // The browser's side natively (str0m as the offerer): dial a registration and replay a
        // trace (normally notary.trace).
        let hex = std::env::args().nth(2).expect("dial <registration hex>");
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let reg = Registration::decode(&bytes).expect("a 38- or 50-byte registration");
        let t = Trace::from_text(&std::fs::read_to_string(arg("--trace").expect("--trace")).unwrap()).unwrap();
        let t0 = Instant::now();
        let mut link = pqtlsn_transport::rtc::dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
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
        return;
    }
    let trace = arg("--trace").map(|p| Trace::from_text(&std::fs::read_to_string(p).expect("trace file")).expect("trace text"));
    let delay = Duration::from_micros((arg("--delay-ms").map_or(0.0, |s| s.parse::<f64>().unwrap()) * 1e3) as u64);
    let rate = arg("--rate-mbit").map(|s| s.parse::<f64>().unwrap() * 1e6 / 8.0);
    let queue = arg("--queue-kb").map_or(1 << 20, |s| s.parse::<usize>().unwrap() * 1024);
    let bind: SocketAddr = arg("--bind").unwrap_or_else(|| "127.0.0.1:0".into()).parse().unwrap();
    let shimmed = !delay.is_zero() || rate.is_some();
    let bounds = Bounds { max_per_source: 64, new_per_source: (1000, Duration::from_secs(60)), ..Bounds::default() };
    let ep = DirectEndpoint::bind(DirectConfig {
        // With an emulator in front, the endpoint stays on loopback and `--bind` is the
        // emulator's address (Firefox runs no ICE to loopback, so its tests bind a LAN address).
        bind: if shimmed { "127.0.0.1:0".parse().unwrap() } else { bind },
        public: None,
        cert: generate_certificate(),
        admission: Admission::new(bounds),
    })
    .unwrap();
    let mut reg = ep.registration();
    if shimmed {
        reg = Registration { addr: emulator(bind, reg.addr, delay, rate, queue), certhash: reg.certhash };
    }
    println!("REG {}", reg.encode().iter().map(|b| format!("{b:02x}")).collect::<String>());
    std::thread::spawn(|| {
        // Exit when the parent closes our stdin.
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        std::process::exit(0);
    });
    loop {
        let Some(a) = ep.accept(Duration::from_secs(3600)) else { continue };
        let _ = a.permit.claimed(Instant::now());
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
                    // Wait for the browser to close once it has everything.
                    let mut b = [0u8; 64];
                    while matches!(link.recv(&mut b, Duration::from_secs(30)), Ok(n) if n > 0) {}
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
