//! Tier 1 against the native dialer (str0m in the browser's role, built exactly as
//! `seat/web/rtc-direct.js` builds its side): the link carries bytes intact and in order both
//! ways under backpressure, and the endpoint's admission bounds hold.

use pqtlsn_mpc::net::Link;
use pqtlsn_transport::admission::{Admission, Bounds};
use pqtlsn_transport::rtc::{dial_direct, generate_certificate, DirectConfig, DirectEndpoint};
use std::time::Duration;

fn endpoint(bounds: Bounds) -> DirectEndpoint {
    DirectEndpoint::bind(DirectConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        public: None,
        cert: generate_certificate(),
        admission: Admission::new(bounds),
    })
    .unwrap()
}

fn read_exact(l: &mut dyn Link, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match l.recv(&mut out[got..], Duration::from_secs(90)) {
            Ok(0) => panic!("closed after {got} of {n} bytes"),
            Ok(k) => got += k,
            Err(e) => panic!("recv after {got} of {n}: {e}"),
        }
    }
    out
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u32).wrapping_mul(2_654_435_761).rotate_left(seed as u32) as u8).collect()
}

#[test]
fn direct_link_carries_megabytes_both_ways_in_order() {
    let ep = endpoint(Bounds::default());
    let reg = ep.registration();
    assert_eq!(reg.encode().len(), 54);
    let down = pattern(6 << 20, 3);
    let up = pattern(1 << 20, 11);
    let (d2, u2) = (down.clone(), up.clone());
    let prover = std::thread::spawn(move || {
        let mut a = ep.accept(Duration::from_secs(10)).expect("a browser link");
        // A session would complete its hello first; this link carries raw bytes for longer than
        // the hello timeout may allow an unproved link on a slow machine.
        a.permit.proved();
        assert!(a.remote_certhash.as_ref().is_some_and(|h| h.len() == 32));
        // Odd write sizes: message boundaries mean nothing.
        for c in d2.chunks(100_003) {
            a.link.send(c).unwrap();
        }
        assert_eq!(read_exact(a.link.as_mut(), u2.len()), u2);
        a.link.send(b"bye").unwrap();
        // Hold the endpoint until the dialer has read everything.
        std::thread::sleep(Duration::from_millis(300));
        drop(a);
        ep
    });
    let mut l = dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    for c in up.chunks(7_777) {
        l.send(c).unwrap();
    }
    assert_eq!(read_exact(l.as_mut(), down.len()), down);
    assert_eq!(read_exact(l.as_mut(), 3), b"bye");
    let ep = prover.join().unwrap();
    drop(l);
    drop(ep);
}

/// Review D1 (Devin, transports): a dialer that knows the endpoint's address and certificate hash
/// but not its ticket (a stranger who found the port, or holds an old ticketless registration)
/// gets no data channel at all, so it cannot take the place of the seat that holds the ticket,
/// which then connects.
#[test]
fn a_dialer_without_the_ticket_gets_no_channel_and_the_ticket_holder_does() {
    use pqtlsn_transport::registration::Registration;
    let ep = endpoint(Bounds { max_per_source: 4, ..Bounds::default() });
    let reg = ep.registration();
    for wrong in [[0u8; 16], {
        let mut t = reg.ticket;
        t[15] ^= 1;
        t
    }] {
        let stranger = Registration { ticket: wrong, ..reg };
        assert!(dial_direct(&stranger, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(3)).is_err(), "a channel without the ticket");
        assert!(ep.accept(Duration::from_millis(200)).is_none(), "the endpoint accepted a ticketless dialer");
    }
    let _seat = dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).expect("the ticket holder connects");
    assert!(ep.accept(Duration::from_secs(5)).is_some());
}

#[test]
fn a_source_gets_one_unclaimed_link_and_a_dropped_link_frees_it() {
    let ep = endpoint(Bounds { max_per_source: 1, ..Bounds::default() });
    let reg = ep.registration();
    let first = dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let a = ep.accept(Duration::from_secs(5)).expect("first link");
    // Same source (127.0.0.1), still unclaimed: the endpoint never answers the second.
    assert!(dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(3)).is_err());
    // Claiming moves the first out of the source's count.
    a.permit.claimed(std::time::Instant::now()).unwrap();
    let _second = dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let _b = ep.accept(Duration::from_secs(5)).expect("second link after the claim");
    drop(first);
}

/// A claimed link stays open past the admission's hello timeout at both ends: the endpoint's
/// (claimed) and the dialer's own, which no stranger's admission governs.
#[test]
fn a_claimed_link_outlives_the_hello_timeout_at_both_ends() {
    let ep = endpoint(Bounds::default());
    let reg = ep.registration();
    let mut b = dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let mut a = ep.accept(Duration::from_secs(5)).expect("a link");
    a.permit.claimed(std::time::Instant::now()).unwrap();
    std::thread::sleep(Bounds::default().hello_timeout + Duration::from_secs(1));
    a.link.send(b"after").unwrap();
    assert_eq!(read_exact(b.as_mut(), 5), b"after");
    b.send(b"back").unwrap();
    assert_eq!(read_exact(a.link.as_mut(), 4), b"back");
}

/// A prover that closes its link and drops its endpoint at once (a process exiting after its
/// session) still delivers the last bytes and the end of stream: the stopping driver finishes the
/// close instead of leaving the browser to notice when ICE consent runs out.
#[test]
fn an_endpoint_dropped_right_after_its_link_closes_still_ends_the_stream() {
    let ep = endpoint(Bounds::default());
    let reg = ep.registration();
    let tail = pattern(256 << 10, 5);
    let t2 = tail.clone();
    let prover = std::thread::spawn(move || {
        let mut a = ep.accept(Duration::from_secs(10)).expect("a browser link");
        a.permit.proved();
        a.link.send(&t2).unwrap();
        drop(a);
        drop(ep);
    });
    let mut l = dial_direct(&reg, "127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    assert_eq!(read_exact(l.as_mut(), tail.len()), tail);
    let t0 = std::time::Instant::now();
    let mut b = [0u8; 16];
    loop {
        match l.recv(&mut b, Duration::from_secs(20)) {
            Ok(0) => break,
            Ok(n) => panic!("{n} bytes past the end"),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(t0.elapsed() < Duration::from_secs(20), "no end of stream");
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert!(t0.elapsed() < Duration::from_secs(3), "end of stream after {:?}", t0.elapsed());
    prover.join().unwrap();
}
