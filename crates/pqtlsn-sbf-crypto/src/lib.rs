//! The symmetric half of TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` as the sol-pqtlsn Solana program
//! runs it: no heap, no panicking path, every piece of state a `#[repr(C)]` struct of integers
//! (any bit pattern is a valid value), so it can live in place inside an account between
//! transactions.
//!
//! * [`chacha20`]: the RFC 8439 block function.
//! * [`poly1305`]: an incremental RFC 8439 Poly1305 in 26-bit limbs (32 x 32 -> 64-bit products
//!   only; SBF has no 64 x 64 -> 128-bit multiply in every deployed version).
//! * [`hkdf`]: HMAC-SHA-256 and HKDF-Expand-Label (RFC 8446 section 7.1) over a [`hkdf::Sha256`]
//!   oracle, which the program implements with the multi-slice `sol_sha256` syscall.
//! * [`record`]: one TLS 1.3 ChaCha20-Poly1305 record opened incrementally, fed any split of its
//!   ciphertext.
#![no_std]
#![forbid(unsafe_code)]

pub mod chacha20;
pub mod hkdf;
pub mod poly1305;
pub mod record;
