//! Tier 2: hole punching between a browser-role offerer and a prover, each public or behind its
//! own NAT, over the simulated network (`pqtlsn_transport::sim`), with the offer and answer passed
//! through their compact on-chain encoding. Which NAT pairs connect must match ICE without a
//! relay: an endpoint-independent mapping on either side punches through any filter on the other
//! except a port-dependent one facing a symmetric NAT; two symmetric NATs never connect.

use pqtlsn_transport::admission::{Admission, Bounds};
use pqtlsn_transport::ice::{Contact, IceEndpoint, IceOfferer};
use pqtlsn_transport::rtc::generate_certificate;
use pqtlsn_transport::sim::{Fabric, Nat};
use std::time::{Duration, Instant};

const KINDS: [(&str, Option<Nat>); 5] = [
    ("public", None),
    ("full-cone", Some(Nat::FULL_CONE)),
    ("restricted", Some(Nat::RESTRICTED_CONE)),
    ("port-restricted", Some(Nat::PORT_RESTRICTED_CONE)),
    ("symmetric", Some(Nat::SYMMETRIC)),
];

/// Connect, then echo 64 KiB; the time to an open channel, or why not.
fn attempt(browser: Option<Nat>, prover: Option<Nat>) -> Result<(Duration, usize, usize), String> {
    let f = Fabric::new();
    let stun = vec![f.stun_server(), f.stun_server()];
    let ep = IceEndpoint::new(Box::new(f.host(prover)), generate_certificate(), Admission::new(Bounds::default()), stun.clone())
        .map_err(|e| e.to_string())?;
    let off = IceOfferer::new(Box::new(f.host(browser)), &stun).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    // Through the on-chain encoding both ways, without host candidates (as the page sends).
    let mut offer = off.offer();
    offer.candidates.retain(|c| browser.is_none() || c.0 != pqtlsn_transport::ice::Kind::Host);
    let offer_bytes = offer.encode().ok_or("offer encoding")?;
    let mut answer = ep.answer(&Contact::decode(&offer_bytes).ok_or("offer decoding")?).map_err(|e| e.to_string())?;
    answer.candidates.retain(|c| prover.is_none() || c.0 != pqtlsn_transport::ice::Kind::Host);
    let answer_bytes = answer.encode().ok_or("answer encoding")?;
    let answer = Contact::decode(&answer_bytes).ok_or("answer decoding")?;
    let dialer = std::thread::spawn(move || off.connect(&answer, Duration::from_secs(10)));
    let accepted = ep.accept(Duration::from_secs(10));
    let mut link = dialer.join().unwrap().map_err(|e| format!("browser: {e}"))?;
    let mut a = accepted.ok_or("prover accepted nothing")?;
    let opened = t0.elapsed();
    let data: Vec<u8> = (0..65536u32).map(|i| (i * 7) as u8).collect();
    link.send(&data).map_err(|e| e.to_string())?;
    let mut got = vec![0u8; data.len()];
    let mut n = 0;
    while n < got.len() {
        match a.link.recv(&mut got[n..], Duration::from_secs(10)) {
            Ok(0) | Err(_) => return Err(format!("echo stopped at {n}")),
            Ok(k) => n += k,
        }
    }
    if got != data {
        return Err("bytes differ".into());
    }
    Ok((opened, offer_bytes.len(), answer_bytes.len()))
}

/// Whether ICE without a relay should connect this pair (both ends send checks).
fn expected(browser: Option<Nat>, prover: Option<Nat>) -> bool {
    match (browser, prover) {
        (None, _) | (_, None) => true,
        (Some(b), Some(p)) => {
            let sym = |n: Nat| n == Nat::SYMMETRIC;
            let port_filter = |n: Nat| n.filtering == pqtlsn_transport::sim::Dependence::AddressAndPortDependent;
            !(sym(b) && (sym(p) || port_filter(p))) && !(sym(p) && port_filter(b))
        }
    }
}

#[test]
fn nat_matrix_connects_exactly_where_ice_can() {
    let mut runs = Vec::new();
    for (bn, b) in KINDS {
        for (pn, p) in KINDS {
            runs.push((bn, pn, b, p, std::thread::spawn(move || attempt(b, p))));
        }
    }
    let mut connected = 0;
    let mut wrong = Vec::new();
    for (bn, pn, b, p, h) in runs {
        let r = h.join().unwrap();
        let ok = r.is_ok();
        connected += usize::from(ok);
        match &r {
            Ok((t, o, a)) => println!("browser {bn:<15} prover {pn:<15} connected in {:>5.0} ms (offer {o} B, answer {a} B)", t.as_secs_f64() * 1e3),
            Err(e) => println!("browser {bn:<15} prover {pn:<15} no connection: {e}"),
        }
        if ok != expected(b, p) {
            wrong.push(format!("{bn} x {pn}: {r:?}"));
        }
    }
    println!("{connected} of {} pairs connected", KINDS.len() * KINDS.len());
    assert!(wrong.is_empty(), "differs from ICE's expectation: {wrong:#?}");
}
