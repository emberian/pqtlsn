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
//! * [`request`]: the request grammar every seat checks, and the byte class of each private byte.
//!
//! Key material is not this crate's: the groups, suites and the RFC 8446 key schedule are
//! [`pqtlsn_crypto::tls13`], and the client that holds key material is a
//! `pqtlsn_mpc::session::HandshakeEngine` (a multi-party session, or `pqtlsn_mpc::clear::ClearEngine`
//! for one ordinary client), driven over a socket by `pqtlsn_mpc::notarize::notarize`.
//!
//! # Example
//!
//! The check every party runs on the hellos before any secret computation: the `ClientHello`
//! must carry exactly the key share the parties generated, for the name being notarized.
//!
//! ```
//! use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
//! use pqtlsn_tls::flight::{build_client_hello, check_hellos};
//! use pqtlsn_tls::wire::*;
//!
//! let group = NamedGroup::MlKem1024;
//! let suite = CipherSuite::ChaCha20Poly1305Sha256;
//! let share = vec![7u8; group.client_share_len()]; // the jointly generated encapsulation key
//! let ch = build_client_hello("example.com", group, &share, &[1; 32], &[2; 32], &[b"http/1.1".to_vec()], &[suite])?;
//!
//! // A ServerHello answering it in the same group and suite (the ciphertext here is filler).
//! let mut body = vec![3, 3];
//! body.extend_from_slice(&[9; 32]);
//! encode_vec8(&mut body, &[2; 32]);
//! body.extend_from_slice(&suite.id().to_be_bytes());
//! body.push(0);
//! let mut exts = EXT_SUPPORTED_VERSIONS.to_be_bytes().to_vec();
//! exts.extend_from_slice(&[0, 2, 3, 4]);
//! let mut ks = group.id().to_be_bytes().to_vec();
//! encode_vec16(&mut ks, &vec![5; group.server_share_len()]);
//! exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
//! encode_vec16(&mut exts, &ks);
//! encode_vec16(&mut body, &exts);
//! let sh = handshake_message(HS_SERVER_HELLO, &body);
//!
//! let binding = check_hellos(&ch, &sh, group, &share, "example.com", &[suite])?;
//! assert_eq!(binding.transcript, [ch.clone(), sh.clone()].concat());
//! // Another share, or another name, is refused.
//! assert!(check_hellos(&ch, &sh, group, &vec![8u8; share.len()], "example.com", &[suite]).is_err());
//! assert!(check_hellos(&ch, &sh, group, &share, "example.org", &[suite]).is_err());
//! # Ok::<(), pqtlsn_tls::Error>(())
//! ```
#![forbid(unsafe_code)]

pub mod error;
pub mod flight;
pub mod http;
pub mod record;
pub mod request;
pub mod sigalgs;
pub mod webpki;
pub mod wire;

pub use error::{Error, Result};
