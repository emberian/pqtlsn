//! The native prover's end of the transports a browser notary seat dials, with no server operated
//! by anyone but the prover (research: `BROWSER_SEAT_TRANSPORT_2026-12-09.md`).
//!
//! | tier | transport | prover needs | module |
//! |---|---|---|---|
//! | 1 | WebRTC Direct: ICE-lite, certificate hash in the registration | a public UDP port | [`rtc`] |
//! | 1c | WebTransport over HTTP/3, certificate hashes in the registration (browsers with `serverCertificateHashes`) | a public UDP port | [`wt`] |
//! | 1b | WebSocket over TLS on a bare IP (short-lived IP-address certificate) | a public TCP port | [`wss`] |
//! | 2 | full ICE with public STUN, compact offer and answer on-chain | outbound UDP | [`ice`] |
//! | 3 | relay by another prover named in the on-chain claim | a relay prover | [`relay`] |
//!
//! Every tier yields a [`pqtlsn_mpc::net::Link`]: a reliable, ordered byte stream carrying exactly
//! the bytes of a TCP link, which `pqtlsn_mpc::remote` turns into the session's mesh. pqtlsn's own
//! ML-KEM-1024 / ML-DSA-87 link layer authenticates and seals everything; no transport's
//! cryptography (DTLS, TLS, QUIC) is relied on. All tiers share one [`admission::Admission`], which
//! bounds connections that arrive before their request is claimed.

pub mod admission;
pub mod datagram;
pub mod ice;
pub mod pipe;
pub mod registration;
pub mod relay;
pub mod rtc;
pub mod sim;
pub mod stun;
pub mod trace;
#[cfg(unix)]
pub mod wss;
pub mod wt;

use admission::Permit;
use pqtlsn_mpc::net::Link;
use std::net::SocketAddr;

/// A link a browser opened, from any tier.
pub struct Accepted {
    /// The connection as a byte stream; it holds `permit` while it lives.
    pub link: Box<dyn Link>,
    /// The connection's admission slot: call [`Permit::proved`] once the session hello on `link`
    /// completes, and [`Permit::claimed`] once the request is claimed.
    pub permit: Permit,
    /// The browser's address as this host saw it.
    pub peer: SocketAddr,
    /// SHA-256 of the browser's DTLS certificate (WebRTC tiers).
    pub remote_certhash: Option<Vec<u8>>,
}
