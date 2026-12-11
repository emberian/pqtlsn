//! A TLS 1.3 client split between a prover and one notary, or a prover and a `(t, N)` quorum of
//! notary seats, for post-quantum key exchange (`X25519MLKEM768`, `MLKEM1024`, `MLKEM768`).
//!
//! What a downstream user needs:
//!
//! * [`Session`] (all parties in this process) or [`remote::connect_prover`] /
//!   [`remote::serve_notary`] (prover and notary in two processes over TCP), configured by a
//!   [`Config`]: group, suite, [`Mode`], [`Engine`] (authenticated garbling, or the lighter
//!   asymmetric garble-then-prove engine that is not peek resistant), and [`KeyExchange`] (the
//!   key-exchange secret shared among all parties, or for `X25519MLKEM768` with two parties split:
//!   ML-KEM-768 at the prover, X25519 at the notary, [`split_hybrid`]).
//! * [`notarize()`]: drive any [`HandshakeEngine`] through one connection to a real server.
//!   [`ClearEngine`] is one ordinary client behind the same trait (probing, reference).
//! * [`Receipt`]: what the seats signed and what a third party checks ([`Receipt::verify`]), with
//!   its byte format; [`receipt`] states exactly what a receipt attests and what it does not.
//!
//! The other modules are the protocol's layers (authenticated bits, triples, garbling, the
//! asymmetric engine, the release rule), public so they can be tested and measured on their own.
//!
//! # Example
//!
//! Two parties notarize a GET with a private bearer token against an in-process TLS 1.3 server;
//! the receipt goes through its byte format and verifies. The whole program is
//! `examples/notarize_offline.rs` (it borrows the end-to-end tests' server), run as
//! `cargo run --release -p pqtlsn-mpc --example notarize_offline`, and CI runs it:
//!
//! ```ignore
//! let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
//! cfg.engine = Engine::Asymmetric;
//! cfg.max_request_len = request.len();
//! let mut session = Session::new(cfg, policy)?; // links, base OTs, preprocessing
//! let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port))?;
//! let n = notarize(&mut session, &mut tcp, "notary.test", request, &[token_range], Timing::default())?;
//! let bytes = Receipt::new(&n, session.seat_keys(), true).to_bytes();
//! let verified = Receipt::from_bytes(&bytes)?.verify()?;
//! assert_eq!(verified.close_notify, Some(true));
//! ```
#![forbid(unsafe_code)]

pub use clear::ClearEngine;
pub use error::{MpcError, Result};
pub use notarize::{notarize, notarize_resumed, Notarized, Timing};
pub use quorum::Statement;
pub use receipt::{Receipt, Verified};
pub use session::{Config, Engine, HandshakeEngine, KeyExchange, Mode, Session};

pub mod abit;
pub mod aesgcm;
pub mod arith;
pub mod chain;
pub mod circuit;
pub mod clear;
pub mod daemon;
pub mod error;
pub mod fact;
pub mod gadgets;
pub mod garble;
pub mod gtp;
pub mod identity;
pub mod keyupdate;
pub mod krrw;
pub mod kschedule;
pub mod mesh;
pub mod net;
pub mod notarize;
pub mod party;
pub mod quicksilver;
pub mod quorum;
pub mod receipt;
pub mod relay;
pub mod remote;
pub mod reqtag;
pub mod respcheck;
pub mod resumption;
pub mod session;
pub mod shamir;
#[cfg(unix)]
pub mod signer;
pub mod sol;
pub mod soltx;
pub mod split_hybrid;
pub mod tailproof;
pub mod threehalves;
pub mod triple;
pub mod view;
pub mod xorand;
pub mod ywz;
