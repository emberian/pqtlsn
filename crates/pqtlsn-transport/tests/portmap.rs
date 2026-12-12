//! Port mapping against routers in this process: a PCP router, a NAT-PMP-only one, a UPnP
//! Internet gateway device (SSDP, description, SOAP), and hostile or useless ones.

use pqtlsn_transport::portmap::{map, Gateway, Method, Protocol};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Log = Arc<Mutex<Vec<String>>>;

fn lines(l: &Log) -> Vec<String> {
    l.lock().unwrap().clone()
}

/// Wait up to 5 s for `want` to be logged.
fn logged(l: &Log, want: &str) -> bool {
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        if lines(l).iter().any(|x| x == want) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[derive(Clone, Copy, PartialEq)]
enum Speaks {
    Pcp,
    /// PCP, but a removal (lifetime 0) is logged and never answered.
    PcpDeafToRemoval,
    NatPmp,
}

/// A router's PCP / NAT-PMP server on loopback: it grants `lifetime_s` at most, maps to
/// `external`, and logs `map <proto> <internal> <external port> <lifetime>` (lifetime 0: a removal),
/// with PCP's nonce in hex.
fn router(speaks: Speaks, external: Ipv4Addr, lifetime_s: u32) -> (SocketAddr, Log) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = s.local_addr().unwrap();
    let log: Log = Arc::default();
    let l2 = log.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 1100];
        while let Ok((n, from)) = s.recv_from(&mut b) {
            let r = &b[..n];
            let reply = match (speaks, r[0]) {
                (Speaks::NatPmp, 2) => vec![0, 0x80 | r[1], 0, 1, 0, 0, 0, 9],
                (Speaks::Pcp | Speaks::PcpDeafToRemoval, 2) if n == 60 && r[1] == 1 => {
                    let requested = u32::from_be_bytes(r[4..8].try_into().unwrap());
                    let client = Ipv6Addr::from(<[u8; 16]>::try_from(&r[8..24]).unwrap());
                    let ok = client.to_ipv4_mapped().map(IpAddr::V4) == Some(from.ip());
                    let (internal, suggested) = (u16::from_be_bytes([r[40], r[41]]), u16::from_be_bytes([r[42], r[43]]));
                    let granted = requested.min(lifetime_s);
                    let proto = if r[36] == 17 { "udp" } else { "tcp" };
                    let nonce: String = r[24..36].iter().map(|b| format!("{b:02x}")).collect();
                    l2.lock().unwrap().push(format!("map {proto} {internal} {suggested} {granted} nonce {nonce}"));
                    if granted == 0 && speaks == Speaks::PcpDeafToRemoval {
                        continue;
                    }
                    let mut o = vec![2, 0x81, 0, if ok { 0 } else { 12 }];
                    o.extend_from_slice(&granted.to_be_bytes());
                    o.extend_from_slice(&[0; 16]);
                    o.extend_from_slice(&r[24..44]);
                    o.extend_from_slice(&external.to_ipv6_mapped().octets());
                    o
                }
                (Speaks::NatPmp, 0) if n == 2 && r[1] == 0 => {
                    let mut o = vec![0, 128, 0, 0, 0, 0, 0, 9];
                    o.extend_from_slice(&external.octets());
                    o
                }
                (Speaks::NatPmp, 0) if n == 12 && (r[1] == 1 || r[1] == 2) => {
                    let (internal, suggested) = (u16::from_be_bytes([r[4], r[5]]), u16::from_be_bytes([r[6], r[7]]));
                    let granted = u32::from_be_bytes(r[8..12].try_into().unwrap()).min(lifetime_s);
                    let proto = if r[1] == 1 { "udp" } else { "tcp" };
                    l2.lock().unwrap().push(format!("map {proto} {internal} {suggested} {granted}"));
                    let mut o = vec![0, 128 + r[1], 0, 0, 0, 0, 0, 9];
                    o.extend_from_slice(&internal.to_be_bytes());
                    o.extend_from_slice(&(if granted == 0 { 0 } else { internal + 1000 }).to_be_bytes());
                    o.extend_from_slice(&granted.to_be_bytes());
                    o
                }
                _ => continue,
            };
            let _ = s.send_to(&reply, from);
        }
    });
    (at, log)
}

/// A UDP port nothing listens on.
fn closed_udp() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

/// What a fake UPnP device answers with.
#[derive(Clone)]
struct Igd {
    /// The `LOCATION` its SSDP answer gives; `None`: its own description.
    location: Option<String>,
    /// The control URL its description gives.
    control: String,
    external: Ipv4Addr,
    /// External ports whose `AddPortMapping` fails with error 718 (taken).
    taken: Vec<u16>,
}

/// An Internet gateway device on loopback: an SSDP responder (its address, for
/// `Gateway::ssdp`) and an HTTP server for its description and SOAP control, logging each HTTP
/// request's first line and each action.
fn igd(cfg: Igd) -> (SocketAddr, Log) {
    let log: Log = Arc::default();
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_at = http.local_addr().unwrap();
    let l2 = log.clone();
    let cfg2 = cfg.clone();
    std::thread::spawn(move || {
        for c in http.incoming() {
            let Ok(mut c) = c else { return };
            let mut req = Vec::new();
            let mut b = [0u8; 4096];
            // The head, then Content-Length bytes of body.
            loop {
                let n = c.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&b[..n]);
                let t = String::from_utf8_lossy(&req).to_string();
                if let Some(h) = t.find("\r\n\r\n") {
                    let len = t[..h]
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if req.len() >= h + 4 + len {
                        break;
                    }
                }
            }
            let t = String::from_utf8_lossy(&req).to_string();
            l2.lock().unwrap().push(t.lines().next().unwrap_or("").to_string());
            let field = |name: &str| t.split(&format!("<{name}>")).nth(1).and_then(|r| r.split('<').next()).unwrap_or("").to_string();
            let (status, body) = if t.starts_with("GET /desc.xml") {
                (200, format!("<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>{}</controlURL></service></serviceList></device></deviceList></device></root>", cfg2.control))
            } else if t.contains("#GetExternalIPAddress") {
                (200, format!("<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>{}</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>", cfg2.external))
            } else if t.contains("#AddPortMapping") {
                let port: u16 = field("NewExternalPort").parse().unwrap();
                l2.lock().unwrap().push(format!(
                    "add {} {} {} -> {}",
                    field("NewProtocol"),
                    port,
                    field("NewInternalClient"),
                    field("NewInternalPort")
                ));
                if cfg2.taken.contains(&port) {
                    (500, "<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>718</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>".to_string())
                } else {
                    (200, "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>".to_string())
                }
            } else if t.contains("#DeletePortMapping") {
                l2.lock().unwrap().push(format!("delete {} {}", field("NewProtocol"), field("NewExternalPort")));
                (200, String::new())
            } else {
                (404, String::new())
            };
            // Chunked, as many devices answer.
            let _ =
                write!(c, "HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
        }
    });
    let ssdp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ssdp_at = ssdp.local_addr().unwrap();
    let location = cfg.location.unwrap_or_else(|| format!("http://{http_at}/desc.xml"));
    std::thread::spawn(move || {
        let mut b = [0u8; 2048];
        while let Ok((n, from)) = ssdp.recv_from(&mut b) {
            if String::from_utf8_lossy(&b[..n]).starts_with("M-SEARCH") {
                let _ = ssdp.send_to(
                    format!("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: {location}\r\n\r\n").as_bytes(),
                    from,
                );
            }
        }
    });
    (ssdp_at, log)
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// A PCP router: the mapping is made for this host's address (the router checks it against the
/// request's source), renewed under the same nonce before its lifetime ends, and removed when the
/// lease is dropped.
#[test]
fn pcp_maps_renews_and_removes() {
    let (at, log) = router(Speaks::Pcp, ip("203.0.113.7"), 4);
    let lease = map(&Gateway { pmp: Some(at), ssdp: None }, Protocol::Udp, HERE, 4433).unwrap();
    assert_eq!((lease.method(), lease.external()), (Method::Pcp, "203.0.113.7:4433".parse().unwrap()));
    let first = lines(&log);
    assert_eq!(first.len(), 1);
    assert!(first[0].starts_with("map udp 4433 4433 4 nonce"), "{first:?}");
    // Granted 4 s: renewed after 2 s, with the same nonce (so the router keeps the one mapping).
    std::thread::sleep(Duration::from_millis(2600));
    let renewed = lines(&log);
    assert_eq!(renewed.len(), 2, "{renewed:?}");
    assert_eq!(renewed[1], renewed[0]);
    assert!(lease.error().is_none());
    drop(lease);
    let nonce = renewed[0].rsplit(' ').next().unwrap().to_string();
    assert!(logged(&log, &format!("map udp 4433 4433 0 nonce {nonce}")), "removed on drop: {:?}", lines(&log));
}

/// A router that speaks NAT-PMP only answers PCP with "unsupported version": the mapping is then
/// made in NAT-PMP, its external address asked for separately, and removed on drop.
#[test]
fn a_nat_pmp_router_is_asked_in_its_own_protocol() {
    let (at, log) = router(Speaks::NatPmp, ip("203.0.113.8"), 7200);
    let lease = map(&Gateway { pmp: Some(at), ssdp: None }, Protocol::Tcp, HERE, 8443).unwrap();
    assert_eq!((lease.method(), lease.external()), (Method::NatPmp, "203.0.113.8:9443".parse().unwrap()));
    drop(lease);
    assert!(logged(&log, "map tcp 8443 0 0"), "{:?}", lines(&log));
}

/// A router whose own public side is a carrier-grade NAT's (or a second NAT's) address gives a
/// mapping no tab can reach: it is removed at once and refused.
#[test]
fn a_router_behind_another_nat_is_refused_and_its_mapping_removed() {
    for (speaks, external) in [(Speaks::Pcp, "100.64.3.4"), (Speaks::NatPmp, "192.168.0.2")] {
        let (at, log) = router(speaks, ip(external), 7200);
        let e = map(&Gateway { pmp: Some(at), ssdp: None }, Protocol::Udp, HERE, 4433).unwrap_err();
        assert!(e.contains("another NAT"), "{e}");
        let l = lines(&log);
        assert!(l.first().is_some_and(|m| m.starts_with("map udp 4433 4433 7200")), "{l:?}");
        assert!(l.last().is_some_and(|m| m.starts_with("map udp 4433") && m.contains(" 0")), "the mapping was removed: {l:?}");
    }
}

/// No PCP or NAT-PMP server: UPnP is next. The device's description is fetched from the address
/// that answered the search, its WANIPConnection maps the next external port when the first is
/// taken (error 718), and the mapping is deleted when the lease is dropped.
#[test]
fn upnp_is_tried_after_pcp_and_takes_the_next_free_port() {
    let (ssdp, log) = igd(Igd { location: None, control: "/ctl/IPConn".into(), external: ip("203.0.113.9"), taken: vec![4433] });
    let lease = map(&Gateway { pmp: Some(closed_udp()), ssdp: Some(ssdp) }, Protocol::Udp, HERE, 4433).unwrap();
    assert_eq!((lease.method(), lease.external()), (Method::Upnp, "203.0.113.9:4434".parse().unwrap()));
    let l = lines(&log);
    assert!(l.contains(&"add UDP 4433 127.0.0.1 -> 4433".to_string()) && l.contains(&"add UDP 4434 127.0.0.1 -> 4433".to_string()), "{l:?}");
    drop(lease);
    assert!(logged(&log, "delete UDP 4434"), "{:?}", lines(&log));
}

/// A search answer cannot send the prover to another host: a `LOCATION` at an address other than
/// the one that answered, or a description whose control URL is on another host, is not
/// followed, and nothing is asked of that host.
#[test]
fn upnp_follows_no_answer_to_another_host() {
    let (ssdp, log) =
        igd(Igd { location: Some("http://198.51.100.20:80/desc.xml".into()), control: "/c".into(), external: ip("203.0.113.9"), taken: vec![] });
    let e = map(&Gateway { pmp: None, ssdp: Some(ssdp) }, Protocol::Tcp, HERE, 8443).unwrap_err();
    assert!(e.contains("LOCATION elsewhere"), "{e}");
    assert!(lines(&log).is_empty());
    let (ssdp, log) = igd(Igd { location: None, control: "http://198.51.100.20:80/ctl".into(), external: ip("203.0.113.9"), taken: vec![] });
    let e = map(&Gateway { pmp: None, ssdp: Some(ssdp) }, Protocol::Tcp, HERE, 8443).unwrap_err();
    assert!(e.contains("another host"), "{e}");
    assert_eq!(lines(&log), vec!["GET /desc.xml HTTP/1.1".to_string()], "only the description was fetched");
    // And a device behind another NAT maps nothing.
    let (ssdp, log) = igd(Igd { location: None, control: "/c".into(), external: ip("100.100.1.1"), taken: vec![] });
    let e = map(&Gateway { pmp: None, ssdp: Some(ssdp) }, Protocol::Tcp, HERE, 8443).unwrap_err();
    assert!(e.contains("another NAT"), "{e}");
    assert!(!lines(&log).iter().any(|x| x.starts_with("add")));
}

/// The router this process maps through when it runs as [`a_child_holding_a_mapping`].
const CHILD_ROUTER: &str = "PQTLSN_PORTMAP_TEST_CHILD_ROUTER";

/// Not a test of its own: run by the signal tests as a child process (this test binary, this test
/// only, with [`CHILD_ROUTER`] set), it maps a port through that router, says so on stdout, and
/// waits to be signalled. Without the variable it does nothing.
#[test]
fn a_child_holding_a_mapping() {
    let Ok(at) = std::env::var(CHILD_ROUTER) else { return };
    let lease = map(&Gateway { pmp: Some(at.parse().unwrap()), ssdp: None }, Protocol::Udp, HERE, 4433).unwrap();
    // On a line of its own: libtest may have written the test's name without a newline.
    println!("\nholding a mapping at {}", lease.external());
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(60));
    // Not reached when a signal ends the process; a clean end would remove it by dropping.
    drop(lease);
}

/// This test binary run as [`a_child_holding_a_mapping`] against the router at `at` (`how` sets
/// the rest of its start), once it holds its mapping.
fn holder(at: SocketAddr, how: impl FnOnce(&mut std::process::Command)) -> std::process::Child {
    use std::io::BufRead;
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "a_child_holding_a_mapping", "--nocapture", "--test-threads", "1"])
        .env(CHILD_ROUTER, at.to_string())
        .stdout(std::process::Stdio::piped());
    how(&mut cmd);
    let mut c = cmd.spawn().unwrap();
    let out = std::io::BufReader::new(c.stdout.take().unwrap());
    for l in out.lines() {
        if l.unwrap().starts_with("holding a mapping at ") {
            return c;
        }
    }
    panic!("the child ended without mapping: {:?}", c.wait());
}

/// How the child ended, within `limit`; it is killed (by its handle) and the test fails if not.
fn ended(c: &mut std::process::Child, limit: Duration) -> std::process::ExitStatus {
    let until = Instant::now() + limit;
    while Instant::now() < until {
        if let Some(s) = c.try_wait().unwrap() {
            return s;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = c.kill();
    panic!("the child did not end within {limit:?}");
}

/// The nonce of the mapping the router logged first.
fn made(log: &Log) -> String {
    let l = lines(log);
    assert!(l.first().is_some_and(|m| m.starts_with("map udp 4433 4433 7200 nonce ")), "{l:?}");
    l[0].rsplit(' ').next().unwrap().to_string()
}

#[cfg(unix)]
mod signals {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Child;

    fn signal(c: &Child, sig: i32) {
        // By the PID of the child this test started.
        assert_eq!(unsafe { libc::kill(i32::try_from(c.id()).unwrap(), sig) }, 0);
    }

    /// A prover holding a mapping and ended by SIGTERM, SIGINT or SIGHUP asks the router to remove
    /// it (PCP lifetime 0, under the mapping's own nonce) before it exits, and still dies of the
    /// signal.
    #[test]
    fn a_signal_removes_the_mapping_before_exit() {
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let (at, log) = router(Speaks::Pcp, ip("203.0.113.7"), 7200);
            let mut child = holder(at, |_| {});
            let nonce = made(&log);
            signal(&child, sig);
            assert_eq!(ended(&mut child, Duration::from_secs(5)).signal(), Some(sig));
            assert!(lines(&log).contains(&format!("map udp 4433 4433 0 nonce {nonce}")), "signal {sig}: {:?}", lines(&log));
        }
    }

    /// A router that does not answer the removal holds the exit up to `SIGNAL_CLEANUP` and no
    /// longer; a second signal meanwhile ends the process at once.
    #[test]
    fn a_silent_router_delays_the_exit_a_bounded_time_and_a_second_signal_none() {
        use pqtlsn_transport::portmap::SIGNAL_CLEANUP;
        let (at, log) = router(Speaks::PcpDeafToRemoval, ip("203.0.113.7"), 7200);
        let mut child = holder(at, |_| {});
        let nonce = made(&log);
        let t = Instant::now();
        signal(&child, libc::SIGTERM);
        let s = ended(&mut child, SIGNAL_CLEANUP + Duration::from_secs(3));
        assert_eq!(s.signal(), Some(libc::SIGTERM));
        assert!(t.elapsed() >= SIGNAL_CLEANUP && t.elapsed() < SIGNAL_CLEANUP + Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(lines(&log).contains(&format!("map udp 4433 4433 0 nonce {nonce}")), "{:?}", lines(&log));

        let (at, log) = router(Speaks::PcpDeafToRemoval, ip("203.0.113.7"), 7200);
        let mut child = holder(at, |_| {});
        let nonce = made(&log);
        signal(&child, libc::SIGTERM);
        assert!(logged(&log, &format!("map udp 4433 4433 0 nonce {nonce}")), "the removal is under way: {:?}", lines(&log));
        let t = Instant::now();
        signal(&child, libc::SIGINT);
        assert_eq!(ended(&mut child, Duration::from_secs(2)).signal(), Some(libc::SIGINT));
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }
}

/// Windows: the console's Ctrl-Break in place of the signals. The child leads a console process
/// group of its own, so the event sent to that group reaches it and not this test process.
#[cfg(windows)]
mod console {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Child;
    use windows_sys::Win32::System::Console::{AllocConsole, GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};

    /// CREATE_NEW_PROCESS_GROUP.
    const NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    /// STATUS_CONTROL_C_EXIT: how the default handler ends a process on Ctrl-C or Ctrl-Break.
    const CONTROL_C_EXIT: u32 = 0xC000_013A;

    fn console_holder(at: SocketAddr) -> Child {
        // The event reaches only processes attached to the sender's console, and the child takes
        // this one's: make one if this process was started with none (it fails, harmlessly, if
        // there is one).
        // SAFETY: no arguments; at worst it fails.
        unsafe { AllocConsole() };
        holder(at, |c| {
            c.creation_flags(NEW_PROCESS_GROUP);
        })
    }

    fn ctrl_break(c: &Child) {
        // To the process group of the child this test started (its PID is the group's id).
        // SAFETY: plain values.
        let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, c.id()) };
        assert_ne!(ok, 0, "GenerateConsoleCtrlEvent: {}", std::io::Error::last_os_error());
    }

    fn by_the_event(s: std::process::ExitStatus) -> bool {
        s.code().map(|c| c as u32) == Some(CONTROL_C_EXIT)
    }

    /// A prover holding a mapping and ended by Ctrl-Break asks the router to remove it (PCP lifetime
    /// 0, under the mapping's own nonce) before it exits, and still ends as the event ends a process.
    #[test]
    fn a_ctrl_break_removes_the_mapping_before_exit() {
        let (at, log) = router(Speaks::Pcp, ip("203.0.113.7"), 7200);
        let mut child = console_holder(at);
        let nonce = made(&log);
        ctrl_break(&child);
        let s = ended(&mut child, Duration::from_secs(5));
        assert!(by_the_event(s), "{s:?}");
        assert!(lines(&log).contains(&format!("map udp 4433 4433 0 nonce {nonce}")), "{:?}", lines(&log));
    }

    /// A router that does not answer the removal holds the exit up to `SIGNAL_CLEANUP` and no
    /// longer; a second Ctrl-Break meanwhile ends the process at once.
    #[test]
    fn a_silent_router_delays_the_exit_a_bounded_time_and_a_second_ctrl_break_none() {
        use pqtlsn_transport::portmap::SIGNAL_CLEANUP;
        let (at, log) = router(Speaks::PcpDeafToRemoval, ip("203.0.113.7"), 7200);
        let mut child = console_holder(at);
        let nonce = made(&log);
        let t = Instant::now();
        ctrl_break(&child);
        let s = ended(&mut child, SIGNAL_CLEANUP + Duration::from_secs(3));
        assert!(by_the_event(s), "{s:?}");
        assert!(t.elapsed() >= SIGNAL_CLEANUP && t.elapsed() < SIGNAL_CLEANUP + Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(lines(&log).contains(&format!("map udp 4433 4433 0 nonce {nonce}")), "{:?}", lines(&log));

        let (at, log) = router(Speaks::PcpDeafToRemoval, ip("203.0.113.7"), 7200);
        let mut child = console_holder(at);
        let nonce = made(&log);
        ctrl_break(&child);
        assert!(logged(&log, &format!("map udp 4433 4433 0 nonce {nonce}")), "the removal is under way: {:?}", lines(&log));
        let t = Instant::now();
        ctrl_break(&child);
        let s = ended(&mut child, Duration::from_secs(2));
        assert!(by_the_event(s), "{s:?}");
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }
}
