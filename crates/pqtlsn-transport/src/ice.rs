//! Tier 2: a prover with no public address, reached by hole punching. Both ends run full ICE with
//! public STUN; the browser's offer and the prover's answer travel on-chain, so each is reduced to
//! a [`Contact`]: the ICE credentials, the DTLS fingerprint and the candidates, and nothing that a
//! fixed SDP template can supply. The page rebuilds SDP from it (`seat/web/rtc-ice.js`).
//!
//! **Encoding** (version 1):
//!
//! ```text
//! header   1 byte   0x10 | hex << 3 | candidate count (0..=7)
//! lengths  2 bytes  ufrag and password lengths in characters
//! ufrag, password   decoded from base64 (hex = 0: 4 chars -> 3 bytes) or hex (hex = 1: 2 -> 1)
//! fingerprint 32 bytes  SHA-256 of the DTLS certificate
//! candidate 7 or 19 bytes  kind | v6 << 2, IPv4 or IPv6 address, port (BE)
//! ```
//!
//! Chromium's and Safari's credentials are 4 and 24 base64 characters (21 bytes), Firefox's 8 and
//! 32 hex characters (20 bytes), this prover's 4 and 24. So one IPv4 server-reflexive candidate
//! makes a contact of 1 + 2 + 21 + 32 + 7 = **63 bytes** (62 from Firefox); each further IPv4
//! candidate adds 7. Host candidates are useless across the internet (and Chromium hides them
//! behind mDNS names), so the page sends only reflexive ones.
//!
//! The prover verifies the browser's DTLS fingerprint here (it is in the offer), unlike tier 1.

use crate::admission::Admission;
use crate::datagram::Datagrams;
use crate::pipe::Pipe;
use crate::rtc::{self, certhash, Cmd, Peer, Role, Running};
use crate::Accepted;
use pqtlsn_mpc::net::Link;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};
use str0m::config::DtlsCert;
use str0m::{Candidate, IceCreds};

/// A candidate's kind, as ICE names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Host = 0,
    ServerReflexive = 1,
    PeerReflexive = 2,
    Relayed = 3,
}

/// One side's half of an offer/answer, in the fewest bytes that still connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub ufrag: String,
    pub pwd: String,
    pub fingerprint: [u8; 32],
    pub candidates: Vec<(Kind, SocketAddr)>,
}

const VERSION: u8 = 0x10;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let v: Option<Vec<u32>> = s.bytes().map(|c| B64.iter().position(|&x| x == c).map(|p| p as u32)).collect();
    let v = v?;
    Some(
        v.chunks(4)
            .flat_map(|c| {
                let n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3];
                [(n >> 16) as u8, (n >> 8) as u8, n as u8]
            })
            .collect(),
    )
}

fn b64_encode(b: &[u8]) -> String {
    b.chunks(3)
        .flat_map(|c| {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            (0..4).map(move |i| B64[((n >> (18 - 6 * i)) & 63) as usize] as char)
        })
        .collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

impl Contact {
    /// `None` if the credentials are neither lowercase hex nor base64 (length a multiple of 4),
    /// or there are more than 7 candidates.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.candidates.len() > 7 || self.ufrag.len() > 255 || self.pwd.len() > 255 {
            return None;
        }
        // Hex when both credentials are lowercase hex (Firefox's), as it is always the shorter.
        let (hex, u, p) = match (hex_decode(&self.ufrag), hex_decode(&self.pwd)) {
            (Some(u), Some(p)) => (1, u, p),
            _ => (0, b64_decode(&self.ufrag)?, b64_decode(&self.pwd)?),
        };
        let mut out = vec![VERSION | (hex << 3) | self.candidates.len() as u8, self.ufrag.len() as u8, self.pwd.len() as u8];
        out.extend_from_slice(&u);
        out.extend_from_slice(&p);
        out.extend_from_slice(&self.fingerprint);
        for (k, a) in &self.candidates {
            match a.ip() {
                IpAddr::V4(ip) => {
                    out.push(*k as u8);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(*k as u8 | 4);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        Some(out)
    }

    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (&h, rest) = b.split_first()?;
        if h & 0xf0 != VERSION {
            return None;
        }
        let hex = h & 8 != 0;
        let n = (h & 7) as usize;
        let (&ul, rest) = rest.split_first()?;
        let (&pl, mut rest) = rest.split_first()?;
        let mut take = |k: usize| -> Option<&[u8]> {
            let (a, r) = rest.split_at_checked(k)?;
            rest = r;
            Some(a)
        };
        let text = |raw: &[u8], chars: usize| -> Option<String> {
            let s = if hex { raw.iter().map(|x| format!("{x:02x}")).collect::<String>() } else { b64_encode(raw) };
            (s.len() == chars).then_some(s)
        };
        let bytes = |chars: usize| if hex { chars / 2 } else { chars / 4 * 3 };
        let (ul, pl) = (ul as usize, pl as usize);
        if (hex && (ul % 2 != 0 || pl % 2 != 0)) || (!hex && (ul % 4 != 0 || pl % 4 != 0)) {
            return None;
        }
        let ufrag = text(take(bytes(ul))?, ul)?;
        let pwd = text(take(bytes(pl))?, pl)?;
        let fingerprint: [u8; 32] = take(32)?.try_into().ok()?;
        let mut candidates = Vec::with_capacity(n);
        for _ in 0..n {
            let k = take(1)?[0];
            let kind = [Kind::Host, Kind::ServerReflexive, Kind::PeerReflexive, Kind::Relayed][(k & 3) as usize];
            let ip = if k & 4 == 0 {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(take(4)?).ok()?))
            } else {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(take(16)?).ok()?))
            };
            let p = take(2)?;
            candidates.push((kind, SocketAddr::new(ip, u16::from_be_bytes([p[0], p[1]]))));
        }
        if !rest.is_empty() || ufrag.len() < 4 || pwd.len() < 22 {
            return None;
        }
        Some(Self { ufrag, pwd, fingerprint, candidates })
    }
}

/// Fresh ICE credentials in the browser's own shape: a 4-character ufrag and a 24-character
/// password (144 bits), both base64, so they pack into 21 bytes.
fn fresh_creds() -> IceCreds {
    let mut r = [0u8; 21];
    pqtlsn_crypto::rng::os_random(&mut r);
    IceCreds { ufrag: b64_encode(&r[..3]), pass: b64_encode(&r[3..]) }
}

/// Ask every STUN server for this socket's reflexive address; the distinct answers within `wait`.
fn gather(running: &Running, stun: &[SocketAddr], wait: Duration) -> Vec<SocketAddr> {
    let (tx, rx) = mpsc::channel();
    for (i, s) in stun.iter().enumerate() {
        let mut txid = [0u8; 12];
        pqtlsn_crypto::rng::os_random(&mut txid);
        txid[0] = i as u8;
        running.send(Cmd::Stun { server: *s, txid, reply: tx.clone() });
    }
    drop(tx);
    let until = Instant::now() + wait;
    let mut out = Vec::new();
    while out.len() < stun.len() {
        let Some(left) = until.checked_duration_since(Instant::now()) else { break };
        match rx.recv_timeout(left) {
            Ok(a) if !out.contains(&a) => out.push(a),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    out
}

fn contact_candidates(rtc: &mut str0m::Rtc, local: SocketAddr, reflexive: &[SocketAddr]) -> Vec<(Kind, SocketAddr)> {
    let mut cands = vec![(Kind::Host, local)];
    for &m in reflexive {
        if m != local {
            if let Ok(c) = Candidate::server_reflexive(m, local, "udp") {
                rtc.add_local_candidate(c);
            }
            cands.push((Kind::ServerReflexive, m));
        }
    }
    cands
}

fn add_remote(rtc: &mut str0m::Rtc, contact: &Contact) {
    for (_, a) in &contact.candidates {
        if let Ok(c) = Candidate::host(*a, "udp") {
            rtc.add_remote_candidate(c);
        }
    }
}

/// How long to wait for STUN answers while gathering.
pub const GATHER: Duration = Duration::from_secs(2);

/// The prover's side of tier 2: one socket, answering offers.
pub struct IceEndpoint {
    running: Running,
    cert: DtlsCert,
    admission: Admission,
    stun: Vec<SocketAddr>,
    tx: SyncSender<Accepted>,
    /// Shared so one thread can answer offers while another accepts.
    accepted: std::sync::Mutex<Receiver<Accepted>>,
}

impl IceEndpoint {
    pub fn new(net: Box<dyn Datagrams>, cert: DtlsCert, admission: Admission, stun: Vec<SocketAddr>) -> io::Result<Self> {
        let running = rtc::spawn(net, None, cert.clone(), None)?;
        let (tx, accepted) = mpsc::sync_channel(16);
        Ok(Self { running, cert, admission, stun, tx, accepted: std::sync::Mutex::new(accepted) })
    }

    /// Answer `offer`: a peer that starts its checks now, and the contact to publish. The
    /// admission source is the offer's first reflexive address (the browser's public address).
    pub fn answer(&self, offer: &Contact) -> io::Result<Contact> {
        let now = Instant::now();
        let source =
            offer.candidates.iter().find(|c| c.0 != Kind::Host).or(offer.candidates.first()).map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.1.ip());
        let permit = self.admission.begin(source, now).map_err(|r| io::Error::new(ErrorKind::ConnectionRefused, format!("{r:?}")))?;
        let reflexive = gather(&self.running, &self.stun, GATHER);
        let setup = rtc::PeerSetup { cert: self.cert.clone(), local: self.running.local };
        let creds = fresh_creds();
        let remote = IceCreds { ufrag: offer.ufrag.clone(), pass: offer.pwd.clone() };
        let (mut r, channel) = setup.rtc(creds.clone(), remote, Some(offer.fingerprint), Role::Answer { lite: false }, now);
        let candidates = contact_candidates(&mut r, self.running.local, &reflexive);
        add_remote(&mut r, offer);
        let w = self.running.wake.clone();
        let remote_addr = offer.candidates.first().map_or(SocketAddr::from(([0, 0, 0, 0], 0)), |c| c.1);
        let peer = Peer::new(r, channel, Pipe::new(Box::new(move || w())), permit, remote_addr, Some(self.tx.clone()));
        self.running.send(Cmd::Add(Box::new(peer)));
        Ok(Contact { ufrag: creds.ufrag, pwd: creds.pass, fingerprint: certhash(&self.cert), candidates })
    }

    /// The next opened link, waiting at most `timeout`.
    pub fn accept(&self, timeout: Duration) -> Option<Accepted> {
        self.accepted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).recv_timeout(timeout).ok()
    }
}

/// The browser's side of tier 2, natively (for tests and native seats): gather, offer, then
/// connect with the prover's answer.
pub struct IceOfferer {
    running: Running,
    cert: DtlsCert,
    creds: IceCreds,
    reflexive: Vec<SocketAddr>,
}

impl IceOfferer {
    pub fn new(net: Box<dyn Datagrams>, stun: &[SocketAddr]) -> io::Result<Self> {
        let cert = rtc::generate_certificate();
        let running = rtc::spawn(net, None, cert.clone(), None)?;
        let reflexive = gather(&running, stun, GATHER);
        Ok(Self { running, cert, creds: fresh_creds(), reflexive })
    }

    /// The offer to publish.
    #[must_use]
    pub fn offer(&self) -> Contact {
        let mut candidates = vec![(Kind::Host, self.running.local)];
        candidates.extend(self.reflexive.iter().filter(|&&m| m != self.running.local).map(|&m| (Kind::ServerReflexive, m)));
        Contact { ufrag: self.creds.ufrag.clone(), pwd: self.creds.pass.clone(), fingerprint: certhash(&self.cert), candidates }
    }

    /// Run ICE against `answer` and wait for the channel.
    pub fn connect(self, answer: &Contact, timeout: Duration) -> io::Result<Box<dyn Link>> {
        let Self { running, cert, creds, reflexive } = self;
        let answer = answer.clone();
        let local = running.local;
        rtc::dial_on(
            running,
            cert,
            move |setup, wake, now| {
                let remote = IceCreds { ufrag: answer.ufrag.clone(), pass: answer.pwd.clone() };
                let (mut r, channel) = setup.rtc(creds, remote, Some(answer.fingerprint), Role::Offer, now);
                contact_candidates(&mut r, local, &reflexive);
                add_remote(&mut r, &answer);
                let w = wake.clone();
                let target = answer.candidates.first().map_or(SocketAddr::from(([0, 0, 0, 0], 0)), |c| c.1);
                let admission = Admission::new(crate::admission::Bounds::default());
                let permit = admission.begin(target.ip(), now).expect("a fresh admission admits one");
                // The dialer's own link: no stranger's hello to wait for, so it keeps its slot as a proved one.
                permit.proved();
                Peer::new(r, channel, Pipe::new(Box::new(move || w())), permit, target, None)
            },
            timeout,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contacts_are_63_bytes_from_chromium_and_62_from_firefox() {
        let srflx = (Kind::ServerReflexive, "203.0.113.9:61000".parse().unwrap());
        let chromium = Contact { ufrag: "Ab+/".into(), pwd: "abcdefghijklmnopqrstuvwx".into(), fingerprint: [9; 32], candidates: vec![srflx] };
        let e = chromium.encode().unwrap();
        assert_eq!(e.len(), 63);
        assert_eq!(Contact::decode(&e), Some(chromium.clone()));
        let firefox =
            Contact { ufrag: "0a1b2c3d".into(), pwd: "00112233445566778899aabbccddeeff".into(), fingerprint: [1; 32], candidates: vec![srflx] };
        let e = firefox.encode().unwrap();
        assert_eq!(e.len(), 62);
        assert_eq!(Contact::decode(&e), Some(firefox));
        let mut two = chromium.clone();
        two.candidates.push((Kind::ServerReflexive, "[2001:db8::5]:7".parse().unwrap()));
        let e = two.encode().unwrap();
        assert_eq!(e.len(), 63 + 19);
        assert_eq!(Contact::decode(&e), Some(two));
        assert_eq!(Contact::decode(&e[..e.len() - 1]), None);
        // Credentials too short for ICE are refused.
        let short = Contact { ufrag: "Ab+/".into(), pwd: "abcd".into(), fingerprint: [0; 32], candidates: vec![] };
        assert_eq!(Contact::decode(&short.encode().unwrap()), None);
        let creds = fresh_creds();
        assert_eq!((creds.ufrag.len(), creds.pass.len()), (4, 24));
    }
}
