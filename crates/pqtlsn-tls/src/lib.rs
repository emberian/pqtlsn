//! The TLS 1.3 layer of the post-quantum notary: what every party checks about a handshake it
//! helps complete, and the wire formats the prover speaks to the server.
//!
//! * [`flight`]: the `ClientHello` the distributed client sends ([`flight::build_client_hello`]),
//!   the check every party runs on the hellos before any secret computation
//!   ([`flight::check_hellos`]), and the verification of the encrypted server flight
//!   ([`flight::ServerFlight`], [`flight::verify_flight`]) against a [`flight::FlightPolicy`].
//! * [`webpki`]: certificate path validation to the Mozilla roots (or explicit ones) with the
//!   Chrome P-256 CA sunset, and the `CertificateVerify` signature.
//! * [`record`]: records on a stream and record protection.
//! * [`wire`]: handshake message and extension parsing.
//! * [`http`]: the HTTP/1.1 request.
//!
//! Key material is not this crate's: the groups, suites and the RFC 8446 key schedule are
//! [`pqtlsn_crypto::tls13`], and the client that holds key material is a
//! `pqtlsn_mpc::session::HandshakeEngine` (a multi-party session, or `pqtlsn_mpc::clear::ClearEngine`
//! for one ordinary client), driven over a socket by `pqtlsn_mpc::notarize::notarize`.
#![forbid(unsafe_code)]

pub mod error;
pub mod flight;
pub mod http;
pub mod record;
pub mod webpki;
pub mod wire;

pub use error::{Error, Result};
