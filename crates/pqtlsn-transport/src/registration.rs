//! What a prover publishes so a browser can dial it with nothing else: its public UDP address and
//! the SHA-256 of its DTLS certificate.
//!
//! `ip (4 or 16 bytes) || port (u16 BE) || sha256(DTLS certificate DER) (32 bytes)`: 38 bytes for
//! IPv4, 50 for IPv6; the length says which. From these alone the page builds the prover's SDP
//! answer (`seat/web/rtc-direct.js`), so no per-request signalling is needed. The certificate hash
//! pins the DTLS endpoint the browser talks to; pqtlsn trusts nothing about that DTLS session
//! (its own link layer authenticates the prover by its ML-DSA key) — the pin only stops an
//! on-path host from terminating DTLS in the prover's place.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// A prover's WebRTC Direct contact point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub addr: SocketAddr,
    /// SHA-256 of the DER certificate the endpoint presents in DTLS.
    pub certhash: [u8; 32],
}

/// Encoded length for an IPv4 address.
pub const LEN_V4: usize = 4 + 2 + 32;
/// Encoded length for an IPv6 address.
pub const LEN_V6: usize = 16 + 2 + 32;

impl Registration {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEN_V6);
        match self.addr.ip() {
            IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
            IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
        }
        out.extend_from_slice(&self.addr.port().to_be_bytes());
        out.extend_from_slice(&self.certhash);
        out
    }

    /// `None` unless `b` is exactly 38 or 50 bytes with a nonzero port.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let ip_len = match b.len() {
            LEN_V4 => 4,
            LEN_V6 => 16,
            _ => return None,
        };
        let ip = if ip_len == 4 {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&b[..4]).ok()?))
        } else {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).ok()?))
        };
        let port = u16::from_be_bytes([b[ip_len], b[ip_len + 1]]);
        if port == 0 {
            return None;
        }
        let certhash = <[u8; 32]>::try_from(&b[ip_len + 2..]).ok()?;
        Some(Self { addr: SocketAddr::new(ip, port), certhash })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_38_and_50_bytes_and_round_trips() {
        let r4 = Registration { addr: "198.51.100.7:4433".parse().unwrap(), certhash: [0xab; 32] };
        let e4 = r4.encode();
        assert_eq!(e4.len(), 38);
        assert_eq!(&e4[..6], &[198, 51, 100, 7, 0x11, 0x51]);
        assert_eq!(Registration::decode(&e4), Some(r4));
        let r6 = Registration { addr: "[2001:db8::1]:443".parse().unwrap(), certhash: [7; 32] };
        let e6 = r6.encode();
        assert_eq!(e6.len(), 50);
        assert_eq!(Registration::decode(&e6), Some(r6));
        assert_eq!(Registration::decode(&e4[..37]), None);
        let mut zero_port = e4.clone();
        zero_port[4] = 0;
        zero_port[5] = 0;
        assert_eq!(Registration::decode(&zero_port), None);
    }
}
