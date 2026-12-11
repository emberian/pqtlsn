//! What a prover gives the seats it invites so a browser can dial it with nothing else: its
//! WebTransport endpoint's public UDP address, a ticket, and the SHA-256 of the endpoint's current
//! and next certificates.
//!
//! `ip (4 or 16 bytes) || port (u16 BE) || ticket (16 bytes) || sha256(certificate now) (32 bytes)
//! || sha256(certificate next) (32 bytes)`: 86 bytes for IPv4, 98 for IPv6; the length says which.
//! The two hashes are what the browser passes as `serverCertificateHashes` (`seat/web/wt.js`):
//! the endpoint's certificates last at most 14 days (the W3C limit) and rotate every
//! [`crate::wt::EPOCH_SECS`], so naming the next one keeps a registration good across one
//! rotation. The pin only stops an on-path host from terminating QUIC in the prover's place;
//! pqtlsn's own link layer authenticates the prover by its ML-DSA key.
//!
//! A tab whose network blocks UDP dials `wss://<this address's IP>:<the page's wss= port>/pqtlsn/<ticket,
//! hex>` instead (`crate::wss`): the same ticket admits it there.
//!
//! **The registration is a secret** the prover hands its seats, not something to publish. A
//! session must ask for the path `/pqtlsn/<ticket, hex>` (WebTransport's extended CONNECT, or the
//! wss upgrade); anything else is refused, so a stranger who knows the address never gets a link.
//! The ticket is derived from the endpoint's secret ([`ticket`]), not stored: a prover that keeps
//! its secret (`--seat-direct-secret`) keeps its registration, a fresh secret gives a fresh one.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Bytes of a registration's ticket.
pub const TICKET_LEN: usize = 16;

/// A prover's WebTransport endpoint, as its seats hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    /// The endpoint's public UDP address (its IP is also where a wss dial goes).
    pub addr: SocketAddr,
    /// The path a session must ask for ([`ticket`]).
    pub ticket: [u8; TICKET_LEN],
    /// SHA-256 of the certificate the endpoint serves now and of the one it serves next.
    pub certhashes: [[u8; 32]; 2],
}

/// Domain of [`ticket`].
pub const TICKET_DOMAIN: &[u8] = b"pqtlsn/transport/ticket";

/// The ticket of the endpoint whose secret is `secret`: the first 16 bytes of
/// `SHA-256(TICKET_DOMAIN || secret)`. Nobody without the secret can compute it, and the
/// certificate hashes say nothing about it.
#[must_use]
pub fn ticket(secret: &[u8]) -> [u8; TICKET_LEN] {
    let mut m = Vec::with_capacity(TICKET_DOMAIN.len() + secret.len());
    m.extend_from_slice(TICKET_DOMAIN);
    m.extend_from_slice(secret);
    let h = pqtlsn_crypto::sha2::sha256(&m);
    h[..TICKET_LEN].try_into().expect("16 of 32 bytes")
}

/// Bytes after the address and port.
const TAIL: usize = 2 + TICKET_LEN + 32 + 32;
/// Encoded length for an IPv4 address.
pub const LEN_V4: usize = 4 + TAIL;
/// Encoded length for an IPv6 address.
pub const LEN_V6: usize = 16 + TAIL;

impl Registration {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEN_V6);
        match self.addr.ip() {
            IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
            IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
        }
        out.extend_from_slice(&self.addr.port().to_be_bytes());
        out.extend_from_slice(&self.ticket);
        out.extend_from_slice(&self.certhashes[0]);
        out.extend_from_slice(&self.certhashes[1]);
        out
    }

    /// `None` unless `b` is exactly [`LEN_V4`] or [`LEN_V6`] bytes with a nonzero port.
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
        let b = &b[ip_len..];
        let port = u16::from_be_bytes([b[0], b[1]]);
        if port == 0 {
            return None;
        }
        Some(Self {
            addr: SocketAddr::new(ip, port),
            ticket: b[2..18].try_into().ok()?,
            certhashes: [b[18..50].try_into().ok()?, b[50..82].try_into().ok()?],
        })
    }
}

/// Write `bytes` to `path` owner-only (mode 0600 where the platform has modes), whole or not at all
/// (a temporary file, synced, then renamed): a registration, or anything else that admits a seat
/// (a relay pairing, a page fragment).
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    std::io::Write::write_all(&mut f, bytes).and_then(|()| f.sync_all())?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_86_and_98_bytes_and_round_trips() {
        let r4 = Registration { addr: "198.51.100.7:4433".parse().unwrap(), ticket: [0x5c; 16], certhashes: [[1; 32], [2; 32]] };
        let e4 = r4.encode();
        assert_eq!(e4.len(), 86);
        assert_eq!(&e4[..6], &[198, 51, 100, 7, 0x11, 0x51]);
        assert_eq!(&e4[6..22], &[0x5c; 16]);
        assert_eq!(&e4[22..54], &[1; 32]);
        assert_eq!(&e4[54..], &[2; 32]);
        assert_eq!(Registration::decode(&e4), Some(r4));
        let r6 = Registration { addr: "[2001:db8::1]:443".parse().unwrap(), ..r4 };
        let e6 = r6.encode();
        assert_eq!(e6.len(), 98);
        assert_eq!(Registration::decode(&e6), Some(r6));
        for n in [0, 54, 66, 85, 87, 97, 99, 120, 132] {
            assert_eq!(Registration::decode(&vec![7; n]), None, "{n} bytes");
        }
        let mut zero_port = e4.clone();
        zero_port[4] = 0;
        zero_port[5] = 0;
        assert_eq!(Registration::decode(&zero_port), None);
    }

    #[test]
    fn the_ticket_is_the_secrets_and_only_the_secrets() {
        assert_eq!(ticket(b"key one"), ticket(b"key one"));
        assert_ne!(ticket(b"key one"), ticket(b"key two"));
    }
}
