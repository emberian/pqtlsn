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
//! A tab whose network blocks UDP dials a `wss://` URL instead (`crate::wss`): the same ticket
//! admits it there, in the URL's path. A [`Link`] is what the tab is handed: the registration, a
//! wss URL, or both, as page-fragment parameters.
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

/// The path a wss URL ends with: `/pqtlsn/` and the ticket in hex (`crate::wt::path`).
const WSS_PATH: &str = "/pqtlsn/";

/// Whether `host` is a DNS name or an IPv4 address (letters, digits, hyphens and dots, each label
/// 1 to 63 characters, not starting or ending with a hyphen), or an IPv6 address in brackets.
fn valid_host(host: &str) -> bool {
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Split `wss://<host>[:port]<rest>` into its authority's parts and the rest (empty or starting
/// with `/`); `rest`'s segments are unreserved characters only, so the URL carries no query,
/// fragment or credentials and nothing a fragment parameter would have to escape.
fn split_wss(url: &str) -> Result<(&str, &str), String> {
    let bad = |why: &str| Err(format!("{url:?}: {why}"));
    let Some(rest) = url.strip_prefix("wss://") else { return bad("a wss URL starts with wss://") };
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = match authority.rfind(':') {
        Some(i) if !authority[i..].contains(']') => (&authority[..i], Some(&authority[i + 1..])),
        _ => (authority, None),
    };
    if !valid_host(host) {
        return bad("the host is a name, an IPv4 address or an IPv6 address in brackets");
    }
    if let Some(p) = port {
        if !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().map_or(true, |n| n == 0) {
            return bad("the port is a number from 1 to 65535");
        }
    }
    let segments_ok = path.is_empty()
        || (path.starts_with('/')
            && path[1..].split('/').all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))));
    if !segments_ok {
        return bad("the path is segments of letters, digits and -._~ only (no query, no fragment)");
    }
    Ok((authority, path))
}

/// The URL a tab dials for the wss listener reached at `base` (`wss://<host>[:port][/prefix]`: the
/// listener itself, or the proxy in front of it) with this ticket: `base` with
/// `/pqtlsn/<ticket, hex>` appended.
pub fn wss_url(base: &str, ticket: &[u8; TICKET_LEN]) -> Result<String, String> {
    let base = base.trim().trim_end_matches('/');
    split_wss(base)?;
    Ok(format!("{base}{WSS_PATH}{}", pqtlsn_crypto::hex(ticket)))
}

/// `wss://<ip>:<port>` (an IPv6 address in brackets): the base URL of a listener that terminates
/// TLS itself with a certificate for its IP address.
#[must_use]
pub fn wss_base_at(addr: SocketAddr) -> String {
    format!("wss://{addr}")
}

/// The ticket a wss URL asks for: its path must end with `/pqtlsn/<32 hex digits>`.
pub fn wss_ticket(url: &str) -> Result<[u8; TICKET_LEN], String> {
    let (_, path) = split_wss(url)?;
    let i = path.rfind(WSS_PATH).ok_or_else(|| format!("{url:?}: the path ends with {WSS_PATH}<the ticket, hex>"))?;
    let hex = &path[i + WSS_PATH.len()..];
    if hex.len() != 2 * TICKET_LEN || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("{url:?}: the path ends with {WSS_PATH}<the ticket: {} lower-case hex digits>", 2 * TICKET_LEN));
    }
    pqtlsn_crypto::parse_hex_array(hex).ok_or_else(|| format!("{url:?}: not hex"))
}

/// What a tab is handed to reach one endpoint (a prover's, or a relay's): its registration
/// (WebTransport), the URL of its wss listener, or both, tried in this order. A secret for that
/// tab, as the registration is: both carry the ticket.
///
/// As text it is the page fragment's parameters, `direct=<registration, hex>` and `wss=<URL>`, in
/// the order they are tried (`seat/web/page.js`); a registration's hex alone is a link too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub registration: Option<Registration>,
    /// `wss://<host>[:port][/prefix]/pqtlsn/<ticket, hex>` ([`wss_url`]).
    pub wss: Option<String>,
    /// The tab tries wss before WebTransport (a prover whose UDP port the tab cannot reach: behind
    /// a proxy or tunnel that carries TCP only).
    pub wss_first: bool,
}

impl Link {
    /// The registration alone.
    #[must_use]
    pub fn registration(registration: Registration) -> Self {
        Self { registration: Some(registration), wss: None, wss_first: false }
    }

    /// The page fragment's parameters (no `#`): `direct=<hex>` and `wss=<url>`, the first tried
    /// first.
    #[must_use]
    pub fn fragment(&self) -> String {
        let direct = self.registration.map(|r| format!("direct={}", pqtlsn_crypto::hex(&r.encode())));
        let wss = self.wss.as_ref().map(|u| format!("wss={u}"));
        let order = if self.wss_first { [wss, direct] } else { [direct, wss] };
        order.into_iter().flatten().collect::<Vec<_>>().join("&")
    }

    /// The link as a file or a form holds it: the registration's hex when that is all it names,
    /// else [`Link::fragment`]. [`Link::parse`] reads either.
    #[must_use]
    pub fn text(&self) -> String {
        match (&self.registration, &self.wss) {
            (Some(r), None) => pqtlsn_crypto::hex(&r.encode()),
            _ => self.fragment(),
        }
    }

    /// A link from its text: a registration's hex, or fragment parameters `direct=` and `wss=`
    /// (a leading `#` is ignored; nothing else may be named, and at least one of them must be),
    /// whose wss URL, beside a registration, asks for the registration's ticket.
    pub fn parse(text: &str) -> Result<Self, String> {
        let t = text.trim();
        let t = t.strip_prefix('#').unwrap_or(t);
        let decode =
            |h: &str| pqtlsn_crypto::parse_hex(h).and_then(|b| Registration::decode(&b)).ok_or_else(|| format!("{h:?}: not a registration in hex"));
        if !t.contains('=') {
            return decode(t).map(Self::registration);
        }
        let mut link = Self { registration: None, wss: None, wss_first: false };
        for kv in t.split('&') {
            let (k, v) = kv.split_once('=').ok_or_else(|| format!("{kv:?}: a parameter is name=value"))?;
            match k {
                "direct" if link.registration.is_none() => {
                    link.registration = Some(decode(v)?);
                }
                "wss" if link.wss.is_none() => {
                    wss_ticket(v)?;
                    link.wss_first = link.registration.is_none();
                    link.wss = Some(v.to_string());
                }
                _ => return Err(format!("{k}= is not a link's parameter (direct= once, wss= once)")),
            }
        }
        match (&link.registration, &link.wss) {
            (None, None) => Err("a link names direct= or wss=".into()),
            (Some(r), Some(u)) if wss_ticket(u)? != r.ticket => {
                Err("the wss URL asks for another ticket than the registration's: they are not one endpoint's".into())
            }
            _ => Ok(link),
        }
    }
}

/// The fragment of a prover reached at its own endpoint `own` first and through a relay after:
/// `own`'s parameters renamed `prover_direct=` and `prover_wss=` (in their order), then
/// `relayed`, the relay's fragment (its link and `relay=<session id><ticket>`,
/// `crate::relay::Pairing::fragment`). The tab tries the prover's endpoint, then the relay.
#[must_use]
pub fn prover_then_relay(own: &Link, relayed: &str) -> String {
    let mine: Vec<String> = own.fragment().split('&').map(|kv| format!("prover_{kv}")).collect();
    format!("{}&{relayed}", mine.join("&"))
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

    /// A link round-trips through its fragment in either order; its wss URL must be a plain
    /// `wss://` URL ending with the registration's ticket path; a bare registration is a link.
    #[test]
    fn links_round_trip_and_refuse_what_is_not_one_endpoint() {
        let r = Registration { addr: "198.51.100.7:4433".parse().unwrap(), ticket: [0x5c; 16], certhashes: [[1; 32], [2; 32]] };
        let url = wss_url("wss://prover.example.org/tunnel/", &r.ticket).unwrap();
        assert_eq!(url, format!("wss://prover.example.org/tunnel/pqtlsn/{}", "5c".repeat(16)));
        for first in [false, true] {
            let l = Link { registration: Some(r), wss: Some(url.clone()), wss_first: first };
            let f = l.fragment();
            assert_eq!(f.starts_with("wss="), first);
            assert_eq!(Link::parse(&format!("#{f}")), Ok(l));
        }
        let alone = Link::parse(&format!("wss={url}")).unwrap();
        assert!(alone.wss_first && alone.registration.is_none());
        assert_eq!(Link::parse(&pqtlsn_crypto::hex(&r.encode())), Ok(Link::registration(r)));
        assert_eq!(Link::registration(r).text(), pqtlsn_crypto::hex(&r.encode()));
        assert_eq!(Link::parse(&Link::registration(r).fragment()), Ok(Link::registration(r)));
        assert_eq!(
            wss_url(&wss_base_at("[2001:db8::1]:443".parse().unwrap()), &r.ticket).unwrap(),
            format!("wss://[2001:db8::1]:443/pqtlsn/{}", "5c".repeat(16))
        );
        let reg = pqtlsn_crypto::hex(&r.encode());
        let other = wss_url("wss://prover.example.org", &[0x5d; 16]).unwrap();
        for bad in [
            String::new(),
            format!("direct={reg}&wss={other}"),
            format!("direct={reg}&direct={reg}"),
            format!("direct={reg}&relay=00"),
            format!("wss={}", url.replace("wss://", "ws://")),
            format!("wss={}", url.replace("prover.example.org", "user@prover.example.org")),
            format!("wss={url}?x=1"),
            format!("wss={}", url.replace("/pqtlsn/", "/other/")),
            format!("wss={}", &url[..url.len() - 1]),
            format!("wss={}", url.replace("5c5c", "5C5C")),
            format!("wss={}", url.replace("example.org", "example.org:0")),
            format!("wss={}", url.replace("example.org", "exa_mple.org")),
            format!("wss={}", url.replace("/tunnel/", "/tun%20nel/")),
        ] {
            assert!(Link::parse(&bad).is_err(), "{bad}");
        }
        let both = Link { registration: Some(r), wss: Some(url.clone()), wss_first: true };
        assert_eq!(prover_then_relay(&both, "direct=ab&relay=cd"), format!("prover_wss={url}&prover_direct={reg}&direct=ab&relay=cd"));
        for base in ["https://prover.example.org", "wss://", "wss://-a.example", "wss://a.example:65536", "wss://a.example/x?y", "wss://[::g]"] {
            assert!(wss_url(base, &r.ticket).is_err(), "{base}");
        }
    }

    #[test]
    fn the_ticket_is_the_secrets_and_only_the_secrets() {
        assert_eq!(ticket(b"key one"), ticket(b"key one"));
        assert_ne!(ticket(b"key one"), ticket(b"key two"));
    }
}
