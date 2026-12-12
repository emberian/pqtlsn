//! The native prover's end of the transports a browser notary seat dials, with no server operated
//! by anyone but the prover.
//!
//! | transport | prover needs | module |
//! |---|---|---|
//! | WebTransport over HTTP/3, certificate hashes in the registration (`serverCertificateHashes`) | a public UDP port | [`wt`] |
//! | WebSocket over TLS on a bare IP (short-lived IP-address certificate), for networks that block UDP | a public TCP port | [`wss`] |
//! | the same WebSocket in plain behind a proxy or tunnel the prover already has, by its name | the proxy | [`wss`] |
//! | a relay that both dial, which splices the tab's link (either of the above) to the prover's outbound TCP | nothing inbound: someone else's relay | [`relay`] |
//!
//! A prover behind a home router can open its own port there ([`portmap`]: PCP, NAT-PMP, UPnP-IGD)
//! and serve the first two with nothing in the middle. What a tab is handed to reach an endpoint is
//! its [`registration::Link`].
//!
//! Each yields a [`pqtlsn_mpc::net::Link`]: a reliable, ordered byte stream carrying exactly the
//! bytes of a TCP link, which `pqtlsn_mpc::remote` turns into the session's mesh. pqtlsn's own
//! ML-KEM-1024 / ML-DSA-87 link layer authenticates and seals everything; no transport's
//! cryptography (TLS, QUIC) is relied on, and a relay carries that sealed link unread. A browser's
//! two transports share one [`admission::Admission`], which bounds connections that arrive before
//! their request is claimed, and one ticket ([`registration::ticket`]), which a dialer must name
//! before it gets a link; a relay applies the same to the browsers that dial it, and pairs each
//! with its prover by a second ticket of its own ([`relay::ticket_tag`]).

pub mod admission;
pub mod datagram;
pub mod pipe;
pub mod portmap;
pub mod registration;
pub mod relay;
pub mod trace;
#[cfg(unix)]
pub mod wss;
pub mod wt;

use admission::Permit;
use std::net::SocketAddr;

/// A link a browser opened, over either of its transports.
pub struct Accepted {
    /// The connection as a byte stream (a [`pqtlsn_mpc::net::Link`]); it holds `permit` while it
    /// lives.
    pub link: pipe::PipeLink,
    /// The connection's admission slot: call [`Permit::proved`] once the session hello on `link`
    /// completes, and [`Permit::claimed`] once the request is claimed.
    pub permit: Permit,
    /// The browser's address as this host saw it.
    pub peer: SocketAddr,
}
