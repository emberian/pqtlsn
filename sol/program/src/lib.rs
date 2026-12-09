//! sol-pqtlsn: a Solana program that registers a web request, takes the commitment to the server's
//! encrypted response before anyone on the prover's side can read it, counts the notary seats'
//! Jorts Everyday80 signatures on the session's key schedule, and then opens the response itself:
//! ChaCha20-Poly1305 from record 0, HTTP/1.1 framing, and a JSON pointer or byte range, leaving the
//! value in the request account for any program to read.
//!
//! Zero heap; every frame under 4 KB. Instruction and account layouts are in
//! `pqtlsn_sol_wire::{ix, account}`.
#![cfg_attr(target_os = "solana", no_std)]

pub mod open;

/// The request account past its head (`pqtlsn_sol_wire::account::request::HEAD_LEN`): the
/// program's own state, laid out here for clients that resume a stream.
pub mod tail {
    use crate::open::OpenState;
    use pqtlsn_sol_extract::Query;
    use pqtlsn_sol_wire::account::{request as rq, seats as st};
    use pqtlsn_sol_wire::release::SHARE_LEN;

    pub const QUERY: usize = rq::QUERY;
    pub const QUERY_SPACE: usize = (core::mem::size_of::<Query>() + 7) & !7;
    /// Seat `k`'s released share at `SHARES + 32 k` (valid where bit `k` of `RELEASED_SEATS` is set).
    pub const SHARES: usize = QUERY + QUERY_SPACE; // 16 x 32
    pub const CLAIM_UNIX: usize = SHARES + st::MAX * SHARE_LEN; // i64
    pub const OPEN: usize = CLAIM_UNIX + 8;
    pub const LEN: usize = OPEN + core::mem::size_of::<OpenState>();
    const _: () = assert!(QUERY.is_multiple_of(8) && OPEN.is_multiple_of(8) && core::mem::align_of::<OpenState>() <= 8);
}

// Host builds compile it for its tests (the syscalls are not called off-chain).
#[cfg(any(target_os = "solana", test))]
pub mod chain;
#[cfg(target_os = "solana")]
mod process;

// The panic handler stays with the library: a crate linking it (the probes) uses this one.
#[cfg(target_os = "solana")]
pinocchio::nostd_panic_handler!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::no_allocator!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::program_entrypoint!(process::process, 16);
