//! What a prover gives the seats it invites so a browser can dial it with nothing else: its public
//! UDP address, the SHA-256 of its DTLS certificate, and a ticket.
//!
//! `ip (4 or 16 bytes) || port (u16 BE) || sha256(DTLS certificate DER) (32 bytes) || ticket (16
//! bytes)`: 54 bytes for IPv4, 66 for IPv6; the length says which. From these alone the page builds
//! the prover's SDP answer (`seat/web/rtc-direct.js`), so no per-request signalling is needed. The
//! certificate hash pins the DTLS endpoint the browser talks to; pqtlsn trusts nothing about that
//! DTLS session (its own link layer authenticates the prover by its ML-DSA key) — the pin only
//! stops an on-path host from terminating DTLS in the prover's place.
//!
//! **WebTransport** (`crate::wt`): a prover that also runs a WebTransport endpoint on the same
//! address appends `port (u16 BE) || sha256(current certificate) || sha256(next certificate)`
//! (66 bytes: 120 for IPv4, 132 for IPv6). Its certificates last at most 14 days (the W3C limit
//! for `serverCertificateHashes`) and rotate every [`crate::wt::EPOCH_SECS`]; both hashes are
//! here so a registration stays good across one rotation. A browser that has
//! `serverCertificateHashes` dials WebTransport with the same ticket, others WebRTC Direct.
//!
//! **The registration is a secret** the prover hands its seats, not something to publish. The
//! ticket ([`ticket`]) goes into the ICE ufrag the browser picks, and the prover admits only a
//! connectivity check whose ufrag carries it (`crate::rtc`): a stranger who knows the address
//! never gets a DTLS handshake, let alone the prover's first data channel (review D1, 2026-12-10;
//! before, the first channel anyone opened was taken, so a third party could pre-empt every retry).
//! The ticket is derived from the DTLS private key, not stored: a prover that keeps its
//! certificate (a pool prover's `--seat-direct-cert`) keeps its registration; a generated
//! certificate gives a fresh ticket each run.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Bytes of a registration's ticket.
pub const TICKET_LEN: usize = 16;

/// A prover's WebRTC Direct contact point, and its WebTransport endpoint if it runs one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub addr: SocketAddr,
    /// SHA-256 of the DER certificate the endpoint presents in DTLS.
    pub certhash: [u8; 32],
    /// What a browser's ICE ufrag must carry for the endpoint to answer it ([`ticket`]), and the
    /// path a WebTransport session must ask for.
    pub ticket: [u8; TICKET_LEN],
    pub webtransport: Option<WebTransport>,
}

/// A WebTransport endpoint on the registration's address (`crate::wt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebTransport {
    /// Its UDP port.
    pub port: u16,
    /// SHA-256 of the certificate it serves now and of the one it serves next: what a browser
    /// passes as `serverCertificateHashes`.
    pub certhashes: [[u8; 32]; 2],
}

/// Bytes the WebTransport part adds.
pub const WT_LEN: usize = 2 + 32 + 32;

/// Domain of [`ticket`].
pub const TICKET_DOMAIN: &[u8] = b"pqtlsn/webrtc-direct/ticket";

/// The ticket of the endpoint whose DTLS private key (DER) is `private_key_der`: the first 16
/// bytes of `SHA-256(TICKET_DOMAIN || private_key_der)`. Nobody without the key can compute it, and
/// the registration's certificate hash says nothing about it.
#[must_use]
pub fn ticket(private_key_der: &[u8]) -> [u8; TICKET_LEN] {
    let mut m = Vec::with_capacity(TICKET_DOMAIN.len() + private_key_der.len());
    m.extend_from_slice(TICKET_DOMAIN);
    m.extend_from_slice(private_key_der);
    let h = pqtlsn_crypto::sha2::sha256(&m);
    h[..TICKET_LEN].try_into().expect("16 of 32 bytes")
}

/// Encoded length for an IPv4 address.
pub const LEN_V4: usize = 4 + 2 + 32 + TICKET_LEN;
/// Encoded length for an IPv6 address.
pub const LEN_V6: usize = 16 + 2 + 32 + TICKET_LEN;
/// Encoded lengths with a WebTransport endpoint.
pub const LEN_V4_WT: usize = LEN_V4 + WT_LEN;
pub const LEN_V6_WT: usize = LEN_V6 + WT_LEN;

impl Registration {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEN_V6_WT);
        match self.addr.ip() {
            IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
            IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
        }
        out.extend_from_slice(&self.addr.port().to_be_bytes());
        out.extend_from_slice(&self.certhash);
        out.extend_from_slice(&self.ticket);
        if let Some(wt) = &self.webtransport {
            out.extend_from_slice(&wt.port.to_be_bytes());
            out.extend_from_slice(&wt.certhashes[0]);
            out.extend_from_slice(&wt.certhashes[1]);
        }
        out
    }

    /// `None` unless `b` is exactly [`LEN_V4`], [`LEN_V6`], [`LEN_V4_WT`] or [`LEN_V6_WT`] bytes
    /// with nonzero ports.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (ip_len, wt) = match b.len() {
            LEN_V4 => (4, false),
            LEN_V6 => (16, false),
            LEN_V4_WT => (4, true),
            LEN_V6_WT => (16, true),
            _ => return None,
        };
        let (b, wt) = if wt { (&b[..b.len() - WT_LEN], Some(&b[b.len() - WT_LEN..])) } else { (b, None) };
        let ip = if ip_len == 4 {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&b[..4]).ok()?))
        } else {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).ok()?))
        };
        let port = u16::from_be_bytes([b[ip_len], b[ip_len + 1]]);
        if port == 0 {
            return None;
        }
        let certhash = <[u8; 32]>::try_from(&b[ip_len + 2..ip_len + 34]).ok()?;
        let ticket = <[u8; TICKET_LEN]>::try_from(&b[ip_len + 34..]).ok()?;
        let webtransport = match wt {
            None => None,
            Some(w) => {
                let port = u16::from_be_bytes([w[0], w[1]]);
                if port == 0 {
                    return None;
                }
                Some(WebTransport { port, certhashes: [w[2..34].try_into().ok()?, w[34..66].try_into().ok()?] })
            }
        };
        Some(Self { addr: SocketAddr::new(ip, port), certhash, ticket, webtransport })
    }

    /// The ICE ufrag prefix a browser dialing this registration starts its ufrag with: the
    /// common prefix, then the ticket in lowercase hex.
    #[must_use]
    pub fn ufrag_prefix(&self) -> String {
        ufrag_prefix(&self.ticket)
    }
}

/// `pqtlsn+` then `ticket` in lowercase hex: what an endpoint's ufrag must start with.
#[must_use]
pub fn ufrag_prefix(ticket: &[u8; TICKET_LEN]) -> String {
    let mut s = String::from(crate::rtc::UFRAG_PREFIX);
    for b in ticket {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_54_and_66_bytes_and_round_trips() {
        let r4 = Registration { addr: "198.51.100.7:4433".parse().unwrap(), certhash: [0xab; 32], ticket: [0x5c; 16], webtransport: None };
        let e4 = r4.encode();
        assert_eq!(e4.len(), 54);
        assert_eq!(&e4[..6], &[198, 51, 100, 7, 0x11, 0x51]);
        assert_eq!(&e4[38..], &[0x5c; 16]);
        assert_eq!(Registration::decode(&e4), Some(r4));
        let r6 = Registration { addr: "[2001:db8::1]:443".parse().unwrap(), certhash: [7; 32], ticket: [9; 16], webtransport: None };
        let e6 = r6.encode();
        assert_eq!(e6.len(), 66);
        assert_eq!(Registration::decode(&e6), Some(r6));
        assert_eq!(Registration::decode(&e4[..53]), None);
        // The ticketless 38- and 50-byte forms are refused.
        assert_eq!(Registration::decode(&e4[..38]), None);
        assert_eq!(Registration::decode(&e6[..50]), None);
        let mut zero_port = e4.clone();
        zero_port[4] = 0;
        zero_port[5] = 0;
        assert_eq!(Registration::decode(&zero_port), None);
        assert_eq!(r4.ufrag_prefix(), format!("pqtlsn+{}", "5c".repeat(16)));
    }

    #[test]
    fn a_webtransport_endpoint_adds_its_port_and_two_hashes() {
        let wt = WebTransport { port: 4434, certhashes: [[1; 32], [2; 32]] };
        let r4 = Registration { addr: "198.51.100.7:4433".parse().unwrap(), certhash: [0xab; 32], ticket: [0x5c; 16], webtransport: Some(wt) };
        let e4 = r4.encode();
        assert_eq!(e4.len(), 120);
        assert_eq!(&e4[54..56], &[0x11, 0x52]);
        assert_eq!(&e4[56..88], &[1; 32]);
        assert_eq!(&e4[88..], &[2; 32]);
        assert_eq!(Registration::decode(&e4), Some(r4));
        // Without the WebTransport part it is the plain registration of the same endpoint.
        assert_eq!(Registration::decode(&e4[..54]), Some(Registration { webtransport: None, ..r4 }));
        let r6 = Registration { addr: "[2001:db8::1]:443".parse().unwrap(), webtransport: Some(wt), ..r4 };
        assert_eq!(r6.encode().len(), 132);
        assert_eq!(Registration::decode(&r6.encode()), Some(r6));
        let mut zero_port = e4.clone();
        zero_port[54] = 0;
        zero_port[55] = 0;
        assert_eq!(Registration::decode(&zero_port), None);
        assert_eq!(Registration::decode(&e4[..119]), None);
    }

    #[test]
    fn the_ticket_is_the_keys_and_only_the_keys() {
        assert_eq!(ticket(b"key one"), ticket(b"key one"));
        assert_ne!(ticket(b"key one"), ticket(b"key two"));
    }
}
