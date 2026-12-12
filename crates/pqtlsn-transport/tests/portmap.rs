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
    NatPmp,
}

/// A router's PCP / NAT-PMP server on loopback: it grants `lifetime_s` at most, maps to
/// `external`, and logs `map <proto> <internal> <external port> <lifetime>` (lifetime 0: a removal).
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
                (Speaks::Pcp, 2) if n == 60 && r[1] == 1 => {
                    let requested = u32::from_be_bytes(r[4..8].try_into().unwrap());
                    let client = Ipv6Addr::from(<[u8; 16]>::try_from(&r[8..24]).unwrap());
                    let ok = client.to_ipv4_mapped().map(IpAddr::V4) == Some(from.ip());
                    let (internal, suggested) = (u16::from_be_bytes([r[40], r[41]]), u16::from_be_bytes([r[42], r[43]]));
                    let granted = requested.min(lifetime_s);
                    let proto = if r[36] == 17 { "udp" } else { "tcp" };
                    l2.lock().unwrap().push(format!("map {proto} {internal} {suggested} {granted} nonce {:02x}", r[24]));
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
