//! The `wss://` listener on a bare IP carries link bytes intact, swaps its certificate
//! while running, answers the ACME tls-alpn-01 challenge on the same port, and holds the
//! admission bounds; behind a proxy on loopback, it speaks plain WebSocket and counts the
//! source the proxy reports.

mod wsscommon;

use pqtlsn_mpc::net::Link;
use pqtlsn_transport::admission::{Admission, Bounds};
use pqtlsn_transport::wss::{Origins, Tls, WssConfig, WssListener, ACME_TLS_ALPN};
use std::time::{Duration, Instant};
use wsscommon::{client_config, dial, dial_from, dial_path, dial_plain, pki, proxy, tls, TICKET};

fn listener(p: &wsscommon::Pki, bounds: Bounds) -> WssListener {
    WssListener::bind(WssConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        tls: pqtlsn_transport::wss::Tls::Here { chain: p.leaf.0.clone(), key: p.leaf.1.clone() },
        admission: Admission::new(bounds),
        origins: Origins::Only(vec!["https://seat.example".into()]),
        ticket: TICKET,
        buffers: pqtlsn_transport::pipe::Buffers::PROVER,
    })
    .unwrap()
}

/// The page the tests' listeners allow.
const SEAT: Option<&str> = Some("https://seat.example");

fn read_exact(l: &mut dyn Link, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match l.recv(&mut out[got..], Duration::from_secs(10)) {
            Ok(0) => panic!("closed after {got} of {n}"),
            Ok(k) => got += k,
            Err(e) => panic!("recv after {got} of {n}: {e}"),
        }
    }
    out
}

fn pattern(n: usize, seed: u32) -> Vec<u8> {
    (0..n).map(|i| (i as u32).wrapping_mul(2_654_435_761).rotate_left(seed) as u8).collect()
}

#[test]
fn wss_link_carries_megabytes_both_ways_and_closes() {
    let p = pki("127.0.0.1");
    let l = listener(&p, Bounds::default());
    let addr = l.local_addr();
    // Both sides send 8 MiB before reading a byte: more than any socket buffers hold, so a link
    // that cannot read while it writes deadlocks here.
    let down = pattern(8 << 20, 5);
    let up = pattern(8 << 20, 9);
    let (d2, u2) = (down.clone(), up.clone());
    let prover = std::thread::spawn(move || {
        let mut a = l.accept(Duration::from_secs(10)).expect("a link");
        // A session would complete its hello first; this link carries raw bytes for longer
        // than the hello timeout allows an unproved link.
        a.permit.proved();
        for c in d2.chunks(100_003) {
            a.link.send(c).unwrap();
        }
        assert_eq!(read_exact(&mut a.link, u2.len()), u2);
        drop(a);
        l
    });
    let mut c = dial_from(addr, &p.root, SEAT).unwrap();
    let up2 = up.clone();
    c.send(&up2).unwrap();
    assert_eq!(read_exact(&mut c, down.len()), down);
    let _l = prover.join().unwrap();
    let mut b = [0u8; 8];
    assert_eq!(c.recv(&mut b, Duration::from_secs(5)).unwrap(), 0, "the prover's close is end of stream");
}

#[test]
fn certificate_swaps_and_tls_alpn_01_is_answered_on_the_same_port() {
    let p = pki("127.0.0.1");
    let l = listener(&p, Bounds { max_per_source: 8, new_per_source: (100, Duration::from_secs(60)), ..Bounds::default() });
    let addr = l.local_addr();
    let (_, leaf) = tls(addr, client_config(&p.root, &[b"http/1.1"])).unwrap();
    assert_eq!(leaf, p.leaf.0[0]);
    // No challenge installed: an acme-tls/1 handshake is refused.
    assert!(tls(addr, client_config(&p.root, &[ACME_TLS_ALPN])).is_err());
    // A challenge certificate (here any certificate the client trusts) answers acme-tls/1 only.
    let ch = pki("127.0.0.1");
    l.set_acme_challenge(Some((ch.leaf.0[0].clone(), ch.leaf.1.clone()))).unwrap();
    let (mut s, leaf) = tls(addr, client_config(&ch.root, &[ACME_TLS_ALPN])).unwrap();
    assert_eq!(leaf, ch.leaf.0[0]);
    assert_eq!(s.conn.alpn_protocol(), Some(ACME_TLS_ALPN));
    let mut b = [0u8; 1];
    assert_eq!(std::io::Read::read(&mut s, &mut b).unwrap(), 0, "closed (close_notify) after the validation handshake");
    let (_, leaf) = tls(addr, client_config(&p.root, &[b"http/1.1"])).unwrap();
    assert_eq!(leaf, p.leaf.0[0], "ordinary clients still get the real certificate");
    // Renewal: later connections get the new certificate.
    let renewed = pki("127.0.0.1");
    l.set_certificate(renewed.leaf.0.clone(), renewed.leaf.1.clone()).unwrap();
    let (_, leaf) = tls(addr, client_config(&renewed.root, &[b"http/1.1"])).unwrap();
    assert_eq!(leaf, renewed.leaf.0[0]);
}

#[test]
fn certbot_style_pem_files_load() {
    let p = pki("127.0.0.1");
    let dir = std::env::temp_dir().join(format!("pqtlsn-transport-pem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = |tag: &str, der: &[u8]| {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b = String::new();
        for c in der.chunks(3) {
            let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                b.push(if i <= c.len() { A[((n >> (18 - 6 * i)) & 63) as usize] as char } else { '=' });
            }
        }
        let body: Vec<String> = b.as_bytes().chunks(64).map(|l| String::from_utf8(l.to_vec()).unwrap()).collect();
        format!("-----BEGIN {tag}-----\n{}\n-----END {tag}-----\n", body.join("\n"))
    };
    let chain = dir.join("fullchain.pem");
    let key = dir.join("privkey.pem");
    std::fs::write(&chain, pem("CERTIFICATE", &p.leaf.0[0]) + &pem("CERTIFICATE", &p.root)).unwrap();
    std::fs::write(&key, pem("PRIVATE KEY", &p.leaf.1)).unwrap();
    let (c, k) = pqtlsn_transport::wss::load_pem(&chain, &key).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(c, vec![p.leaf.0[0].clone(), p.root.clone()]);
    assert_eq!(k, p.leaf.1);
}

#[test]
fn a_source_gets_one_unclaimed_wss_link() {
    let p = pki("127.0.0.1");
    let l = listener(&p, Bounds::default());
    let addr = l.local_addr();
    let _c1 = dial_from(addr, &p.root, SEAT).unwrap();
    let a = l.accept(Duration::from_secs(5)).expect("first link");
    // The second connection from 127.0.0.1 is closed before TLS.
    assert!(dial_from(addr, &p.root, SEAT).is_err());
    a.permit.claimed(Instant::now()).unwrap();
    let _c2 = dial_from(addr, &p.root, SEAT).unwrap();
    assert!(l.accept(Duration::from_secs(5)).is_some());
}

/// A page that is not in the listener's origins cannot make its visitors dial the prover, nor
/// can a client that sends no `Origin` once there is a list; the allowed page can. With
/// [`Origins::Any`] a client without `Origin` (a native seat) can.
#[test]
fn only_allowed_origins_open_a_link() {
    let p = pki("127.0.0.1");
    let bounds = Bounds { max_per_source: 8, new_per_source: (100, Duration::from_secs(60)), ..Bounds::default() };
    let l = listener(&p, bounds.clone());
    let addr = l.local_addr();
    assert!(dial_from(addr, &p.root, Some("https://elsewhere.example")).is_err(), "another page is refused");
    assert!(dial(addr, &p.root).is_err(), "no Origin under a list is refused");
    assert!(l.accept(Duration::from_millis(500)).is_none());
    let _c = dial_from(addr, &p.root, Some("https://SEAT.example")).unwrap();
    assert!(l.accept(Duration::from_secs(5)).is_some(), "the seat's page opens a link");
    let any = WssListener::bind(WssConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        tls: pqtlsn_transport::wss::Tls::Here { chain: p.leaf.0.clone(), key: p.leaf.1.clone() },
        admission: Admission::new(bounds),
        origins: Origins::Any,
        ticket: TICKET,
        buffers: pqtlsn_transport::pipe::Buffers::PROVER,
    })
    .unwrap();
    let _d = dial(any.local_addr(), &p.root).unwrap();
    assert!(any.accept(Duration::from_secs(5)).is_some(), "no Origin and no list: a native seat");
}

/// Only an upgrade to the registration's ticket path opens a link (review V4): a stranger who
/// finds the port, without the ticket, under another ticket or at the root, gets nothing the
/// prover takes; the ticket holder then does.
#[test]
fn only_the_tickets_path_opens_a_link() {
    let p = pki("127.0.0.1");
    let l = listener(&p, Bounds { max_per_source: 8, new_per_source: (100, Duration::from_secs(60)), ..Bounds::default() });
    let addr = l.local_addr();
    let mut other = TICKET;
    other[15] ^= 1;
    for path in ["/", "/pqtlsn/", &pqtlsn_transport::wt::path(&other), &format!("{}0", pqtlsn_transport::wt::path(&TICKET))] {
        assert!(dial_path(addr, &p.root, SEAT, path).is_err(), "{path} is refused");
    }
    assert!(l.accept(Duration::from_millis(500)).is_none(), "no link reached the prover");
    let _c = dial_from(addr, &p.root, SEAT).unwrap();
    assert!(l.accept(Duration::from_secs(5)).is_some(), "the ticket's path opens one");
}

/// An opened link whose session hello never completes gives its unclaimed slot back at the hello
/// timeout; the next dialer from anywhere then gets it.
#[test]
fn a_silent_link_gives_its_slot_back_at_the_hello_timeout() {
    let p = pki("127.0.0.1");
    let l = listener(&p, Bounds { max_unclaimed: 1, max_per_source: 8, hello_timeout: Duration::from_millis(600), ..Bounds::default() });
    let addr = l.local_addr();
    let _c1 = dial_from(addr, &p.root, SEAT).unwrap();
    let a = l.accept(Duration::from_secs(5)).expect("first link");
    // The pool is full while the first link is young.
    let _c2 = dial_from(addr, &p.root, SEAT);
    assert!(l.accept(Duration::from_millis(200)).is_none());
    std::thread::sleep(Duration::from_millis(700));
    assert!(a.permit.expired(Instant::now()), "no hello: expired at the hello timeout");
    drop(a);
    let _c3 = dial_from(addr, &p.root, SEAT).unwrap();
    assert!(l.accept(Duration::from_secs(5)).is_some());
}

/// Feed `write` one byte of `bytes` every 50 ms, and after each see whether the server has closed
/// (`open` false). The time from `start` to the close, or `None` if it stayed open past `within`.
fn trickle(mut write: impl FnMut(u8) -> std::io::Result<()>, mut open: impl FnMut() -> bool, start: Instant, within: Duration) -> Option<Duration> {
    for b in std::iter::repeat(b"X-Pad: abcdefgh\r\n").flatten() {
        if start.elapsed() > within {
            return None;
        }
        if write(*b).is_err() || !open() {
            return Some(start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// Whether a read within 20 ms finds the connection still open (no bytes yet, no end).
fn still_open(r: std::io::Result<usize>) -> bool {
    matches!(r, Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
}

/// Audit N17: one absolute deadline, the admission's handshake timeout, covers TLS and the
/// WebSocket upgrade. A peer that completes TLS and then trickles its upgrade request a byte at
/// a time (each byte far inside any per-read timeout), or that trickles its ClientHello, is
/// closed at that timeout, not held for as long as it keeps dripping.
#[test]
fn a_trickled_handshake_is_closed_at_the_handshake_timeout() {
    use std::io::{Read, Write};
    let p = pki("127.0.0.1");
    let timeout = Duration::from_millis(800);
    let l =
        listener(&p, Bounds { handshake_timeout: timeout, max_per_source: 8, new_per_source: (100, Duration::from_secs(60)), ..Bounds::default() });
    let addr = l.local_addr();
    let within = Duration::from_secs(5);
    // After TLS: an upgrade request that never ends.
    let start = Instant::now();
    let (s, _) = tls(addr, client_config(&p.root, &[b"http/1.1"])).unwrap();
    s.sock.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let s = std::cell::RefCell::new(s);
    s.borrow_mut().write_all(b"GET /pqtlsn/ HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
    let closed = trickle(
        |b| {
            let mut s = s.borrow_mut();
            s.write_all(&[b]).and_then(|()| s.flush())
        },
        || still_open(s.borrow_mut().read(&mut [0u8; 1])),
        start,
        within,
    );
    assert!(closed.is_some_and(|t| t < timeout + Duration::from_secs(1)), "upgrade trickle: closed after {closed:?}");
    // Before TLS: a ClientHello record header announcing 16 KiB, then its body a byte at a time.
    let start = Instant::now();
    let tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    (&tcp).write_all(&[0x16, 0x03, 0x01, 0x40, 0x00, 0x01]).unwrap();
    let closed = trickle(|b| (&tcp).write_all(&[b]), || still_open((&tcp).read(&mut [0u8; 1])), start, within);
    assert!(closed.is_some_and(|t| t < timeout + Duration::from_secs(1)), "ClientHello trickle: closed after {closed:?}");
}

/// A plain listener behind a proxy, counting the client address the proxy reports in `header`.
fn proxied(header: Option<&str>, bounds: Bounds) -> WssListener {
    WssListener::bind(WssConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        tls: Tls::Proxy { client_header: header.map(str::to_string) },
        admission: Admission::new(bounds),
        origins: Origins::Only(vec!["https://seat.example".into()]),
        ticket: TICKET,
        buffers: pqtlsn_transport::pipe::Buffers::PROVER,
    })
    .unwrap()
}

fn ticket_path() -> String {
    pqtlsn_transport::wt::path(&TICKET)
}

/// A plain listener binds loopback only (its proxy is on this host, and the ticket must not
/// cross a network in the clear), and holds no certificate to swap.
#[test]
fn a_plain_listener_binds_loopback_only() {
    let cfg = |bind: &str| WssConfig {
        bind: bind.parse().unwrap(),
        tls: Tls::Proxy { client_header: None },
        admission: Admission::new(Bounds::default()),
        origins: Origins::Any,
        ticket: TICKET,
        buffers: pqtlsn_transport::pipe::Buffers::PROVER,
    };
    for public in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        assert!(WssListener::bind(cfg(public)).is_err(), "{public}");
    }
    let l = WssListener::bind(cfg("[::1]:0")).or_else(|_| WssListener::bind(cfg("127.0.0.1:0"))).unwrap();
    let p = pki("127.0.0.1");
    assert!(l.set_certificate(p.leaf.0.clone(), p.leaf.1.clone()).is_err());
}

/// Behind a proxy that reports each browser's address, a link carries bytes both ways and its
/// peer is the reported address; the per-source bound applies to that address (a second link
/// from the same browser is refused, one from another browser opens), not to the proxy's
/// loopback address that every connection comes from.
#[test]
fn behind_a_proxy_the_reported_address_is_the_source() {
    let l = proxied(Some("X-Forwarded-For"), Bounds::default());
    let a = proxy(l.local_addr(), Some("x-forwarded-for"), "203.0.113.1");
    let b = proxy(l.local_addr(), Some("x-forwarded-for"), "2001:db8:5::9");
    let mut c1 = dial_plain(a, SEAT, &ticket_path(), &[]).unwrap();
    let mut l1 = l.accept(Duration::from_secs(5)).expect("a link");
    assert_eq!(l1.peer.ip().to_string(), "203.0.113.1");
    let up = pattern(300_000, 3);
    c1.send(&up).unwrap();
    assert_eq!(read_exact(&mut l1.link, up.len()), up);
    l1.link.send(b"down").unwrap();
    assert_eq!(read_exact(&mut c1, 4), b"down");
    assert!(dial_plain(a, SEAT, &ticket_path(), &[]).is_err(), "the same browser again: its one slot is taken");
    assert!(l.accept(Duration::from_millis(300)).is_none());
    let _c2 = dial_plain(b, SEAT, &ticket_path(), &[]).unwrap();
    assert_eq!(l.accept(Duration::from_secs(5)).expect("another browser's link").peer.ip().to_string(), "2001:db8:5::9");
}

/// A browser that sends its own `X-Forwarded-For` does not choose its source: the listener takes
/// the element the proxy appended. A missing or malformed report is refused, and a listener with
/// no client header counts every connection as the proxy's, one source.
#[test]
fn a_reported_address_is_the_proxys_not_the_browsers() {
    let l = proxied(Some("x-forwarded-for"), Bounds::default());
    let a = proxy(l.local_addr(), Some("x-forwarded-for"), "203.0.113.1");
    let _c1 = dial_plain(a, SEAT, &ticket_path(), &[("x-forwarded-for", "198.51.100.9")]).unwrap();
    assert_eq!(l.accept(Duration::from_secs(5)).expect("a link").peer.ip().to_string(), "203.0.113.1");
    for spoof in ["198.51.100.10", "198.51.100.11, 198.51.100.12"] {
        assert!(dial_plain(a, SEAT, &ticket_path(), &[("x-forwarded-for", spoof)]).is_err(), "{spoof}: still 203.0.113.1");
    }
    // A proxy that reports nothing, or something that is no address.
    let silent = proxy(l.local_addr(), None, "203.0.113.2");
    assert!(dial_plain(silent, SEAT, &ticket_path(), &[]).is_err());
    let garbled = proxy(l.local_addr(), Some("x-forwarded-for"), "unknown");
    assert!(dial_plain(garbled, SEAT, &ticket_path(), &[]).is_err());
    assert!(l.accept(Duration::from_millis(300)).is_none(), "none of these reached the prover");
    // No client header: the proxy is the one source.
    let one = proxied(None, Bounds::default());
    let p = proxy(one.local_addr(), Some("x-forwarded-for"), "203.0.113.3");
    let q = proxy(one.local_addr(), Some("x-forwarded-for"), "203.0.113.4");
    let _d1 = dial_plain(p, SEAT, &ticket_path(), &[]).unwrap();
    assert!(one.accept(Duration::from_secs(5)).expect("a link").peer.ip().is_loopback());
    assert!(dial_plain(q, SEAT, &ticket_path(), &[]).is_err(), "every browser shares the proxy's one slot");
}

/// The source is attributed after the ticket and origin checks: dialers without the ticket, or
/// from another page, spend none of a source's rate, so the seat behind the same address still
/// gets its link.
#[test]
fn behind_a_proxy_refused_requests_spend_no_source_rate() {
    let l = proxied(Some("x-forwarded-for"), Bounds::default());
    let a = proxy(l.local_addr(), Some("x-forwarded-for"), "203.0.113.1");
    let mut other = TICKET;
    other[0] ^= 1;
    for _ in 0..6 {
        assert!(dial_plain(a, SEAT, &pqtlsn_transport::wt::path(&other), &[]).is_err());
        assert!(dial_plain(a, Some("https://elsewhere.example"), &ticket_path(), &[]).is_err());
    }
    assert!(l.accept(Duration::from_millis(300)).is_none());
    let _c = dial_plain(a, SEAT, &ticket_path(), &[]).unwrap();
    assert!(l.accept(Duration::from_secs(5)).is_some(), "the default 4 per minute were not spent by refused requests");
}
