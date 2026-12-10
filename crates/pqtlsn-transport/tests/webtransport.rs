//! Tier 1c against the native dialer (quinn-proto in the browser's role, asking for the session
//! the way `seat/web/wt.js` does): the link carries bytes intact and in order both ways, a dialer
//! without the ticket or with another certificate hash gets no link, and the admission bounds
//! hold.

use pqtlsn_mpc::net::Link;
use pqtlsn_transport::admission::{Admission, Bounds};
use pqtlsn_transport::registration::Registration;
use pqtlsn_transport::wt::{dial, WtConfig, WtEndpoint};
use std::time::{Duration, Instant};

fn endpoint(bounds: Bounds, secret: &[u8]) -> (WtEndpoint, Registration) {
    let ep =
        WtEndpoint::bind(WtConfig { bind: "127.0.0.1:0".parse().unwrap(), public: None, secret: secret.to_vec(), admission: Admission::new(bounds) })
            .unwrap();
    let reg = Registration { addr: ep.addr(), certhash: [0; 32], ticket: ep.ticket(), webtransport: Some(ep.offer().unwrap()) };
    (ep, reg)
}

fn here() -> std::net::SocketAddr {
    "127.0.0.1:0".parse().unwrap()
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
fn webtransport_link_carries_megabytes_both_ways_in_order() {
    let (ep, reg) = endpoint(Bounds::default(), b"endpoint one");
    assert_eq!(reg.encode().len(), 120);
    let down = pattern(6 << 20, 3);
    let up = pattern(8 << 20, 11);
    let (d2, u2) = (down.clone(), up.clone());
    let prover = std::thread::spawn(move || {
        let mut a = ep.accept(Duration::from_secs(10)).expect("a browser link");
        a.permit.proved();
        for c in d2.chunks(100_003) {
            a.link.send(c).unwrap();
        }
        assert_eq!(read_exact(a.link.as_mut(), u2.len()), u2);
        a.link.send(b"bye").unwrap();
        drop(a);
        ep
    });
    let t = Instant::now();
    let mut l = dial(&reg, here(), Duration::from_secs(10)).unwrap();
    for c in up.chunks(7_777) {
        l.send(c).unwrap();
    }
    assert_eq!(read_exact(l.as_mut(), down.len()), down);
    assert_eq!(read_exact(l.as_mut(), 3), b"bye");
    // The prover closed its end after the last byte: the dialer sees the end of the stream.
    let mut b = [0u8; 1];
    assert_eq!(l.recv(&mut b, Duration::from_secs(10)).unwrap(), 0);
    eprintln!("14 MB over loopback in {:?}", t.elapsed());
    let ep = prover.join().unwrap();
    drop(l);
    drop(ep);
}

/// A dialer that has the address and the certificate hashes but not the ticket is refused at
/// the session request and the endpoint hands out nothing; the ticket holder then connects.
#[test]
fn a_dialer_without_the_ticket_gets_no_link_and_the_ticket_holder_does() {
    let (ep, reg) = endpoint(Bounds { max_per_source: 4, new_per_source: (16, Duration::from_secs(60)), ..Bounds::default() }, b"endpoint two");
    for wrong in [[0u8; 16], {
        let mut t = reg.ticket;
        t[15] ^= 1;
        t
    }] {
        let stranger = Registration { ticket: wrong, ..reg };
        assert!(dial(&stranger, here(), Duration::from_secs(3)).is_err(), "a link without the ticket");
        assert!(ep.accept(Duration::from_millis(200)).is_none(), "the endpoint accepted a ticketless dialer");
    }
    let _seat = dial(&reg, here(), Duration::from_secs(10)).expect("the ticket holder connects");
    assert!(ep.accept(Duration::from_secs(5)).is_some());
}

/// The dialer checks the certificate against the registration's hashes, as a browser does with
/// `serverCertificateHashes`: another endpoint's hashes do not reach this one.
#[test]
fn the_certificate_must_be_one_the_registration_names() {
    let (ep, reg) = endpoint(Bounds::default(), b"endpoint three");
    let other = pqtlsn_transport::wt::offer(b"someone else", reg.webtransport.unwrap().port).unwrap();
    let pinned_elsewhere = Registration { webtransport: Some(other), ..reg };
    assert!(dial(&pinned_elsewhere, here(), Duration::from_secs(3)).is_err());
    assert!(ep.accept(Duration::from_millis(200)).is_none());
    // The next epoch's hash alone is not the one served now.
    let mut next_only = reg.webtransport.unwrap();
    next_only.certhashes[0] = next_only.certhashes[1];
    assert!(dial(&Registration { webtransport: Some(next_only), ..reg }, here(), Duration::from_secs(3)).is_err());
}

#[test]
fn a_source_gets_one_unclaimed_link_and_a_claim_frees_its_place() {
    let (ep, reg) = endpoint(Bounds { max_per_source: 1, ..Bounds::default() }, b"endpoint four");
    let first = dial(&reg, here(), Duration::from_secs(10)).unwrap();
    let a = ep.accept(Duration::from_secs(5)).expect("first link");
    // Same source (127.0.0.1), still unclaimed: the second is never admitted.
    assert!(dial(&reg, here(), Duration::from_secs(3)).is_err());
    a.permit.claimed(Instant::now()).unwrap();
    let _second = dial(&reg, here(), Duration::from_secs(10)).unwrap();
    let _b = ep.accept(Duration::from_secs(5)).expect("second link after the claim");
    drop(first);
}

/// A prover that sends, drops its link and its endpoint at once still delivers the tail, and the
/// dialer sees the end promptly rather than at the idle timeout.
#[test]
fn an_endpoint_dropped_right_after_its_link_closes_still_delivers_the_tail() {
    let (ep, reg) = endpoint(Bounds::default(), b"endpoint five");
    let tail = pattern(1 << 20, 5);
    let t2 = tail.clone();
    let prover = std::thread::spawn(move || {
        let mut a = ep.accept(Duration::from_secs(10)).expect("a link");
        a.permit.proved();
        a.link.send(&t2).unwrap();
        drop(a);
        drop(ep);
    });
    let mut l = dial(&reg, here(), Duration::from_secs(10)).unwrap();
    assert_eq!(read_exact(l.as_mut(), tail.len()), tail);
    let t = Instant::now();
    let mut b = [0u8; 1];
    assert_eq!(l.recv(&mut b, Duration::from_secs(20)).unwrap(), 0);
    assert!(t.elapsed() < Duration::from_secs(5), "the end took {:?}", t.elapsed());
    prover.join().unwrap();
}
