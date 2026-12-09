//! Post-quantum TLS 1.3 wire, verification, and notarization transcript support.
//!
//! This crate implements the RFC 8446 state machine itself rather than delegating the handshake to
//! a TLS library: notarization needs exact records, sequence numbers, plaintext commitments, and a
//! distributed-client key-exchange seam. Software cryptography is deliberately narrow: ML-KEM /
//! hybrid ECDH key establishment, the TLS 1.3 AEAD/key schedule, and WebPKI chain validation.
#![forbid(unsafe_code)]

pub mod aead;
pub mod client;
pub mod commitment;
pub mod error;
pub mod flight;
pub mod groups;
pub mod http;
pub mod key_schedule;
pub mod receipt;
pub mod webpki;
pub mod wire;

pub use client::{
    connect_tcp, handshake, handshake_with_key_exchange, ClientConfig, TlsConnection, TlsEvent,
};
pub use error::{Error, Result};
pub use groups::{NamedGroup, SoftwareKeyExchange, TlsClientKeyExchange};
pub use key_schedule::CipherSuite;
