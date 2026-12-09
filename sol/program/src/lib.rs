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
/// program's own state, laid out here for clients that resume an opening. Its length depends on
/// the number of queries `n` (`request::N_QUERIES`, 1 to `request::MAX_QUERIES`).
pub mod tail {
    use crate::open::OpenState;
    use pqtlsn_sol_extract::{Extractor, Query};
    use pqtlsn_sol_wire::account::{request as rq, seats as st};
    use pqtlsn_sol_wire::release::SHARE_LEN;

    pub const QUERY: usize = rq::QUERY;
    pub const EXT: usize = core::mem::size_of::<Extractor>();
    const _: () = assert!(
        core::mem::size_of::<Query>() == rq::QUERY_STRIDE
            && core::mem::size_of::<Query>() == rq::QUERY_SIZE
            && core::mem::align_of::<Query>() <= 4
            && EXT.is_multiple_of(8)
            && core::mem::align_of::<Extractor>() <= 8
            && crate::open::MAX_QUERIES == rq::MAX_QUERIES
    );

    /// Seat `k`'s released share at `shares(n) + 32 k` (valid where bit `k` of `RELEASED_SEATS`
    /// is set).
    #[must_use]
    pub const fn shares(n: usize) -> usize {
        QUERY + ((n * rq::QUERY_SIZE + 7) & !7)
    }
    /// The [`OpenState`].
    #[must_use]
    pub const fn open(n: usize) -> usize {
        shares(n) + st::MAX * SHARE_LEN
    }
    /// The queries' committed extractors, then their speculative ones (`crate::open::Readers`).
    #[must_use]
    pub const fn readers(n: usize) -> usize {
        open(n) + core::mem::size_of::<OpenState>()
    }
    /// Result rows of queries `1..n` (`request::RESULTS` holds this offset).
    #[must_use]
    pub const fn results(n: usize) -> usize {
        readers(n) + 2 * n * EXT
    }
    /// Where the template's bytes begin: the tail's length.
    #[must_use]
    pub const fn len(n: usize) -> usize {
        results(n) + (n - 1) * rq::RESULT_ROW_LEN
    }
    const _: () = assert!(QUERY.is_multiple_of(8) && open(1).is_multiple_of(8) && core::mem::align_of::<OpenState>() <= 8);

    /// The number of queries of a request account; `None` outside 1 to `MAX_QUERIES`.
    #[must_use]
    pub fn n_queries(r: &[u8]) -> Option<usize> {
        let n = usize::from(*r.get(rq::N_QUERIES)?);
        (1..=rq::MAX_QUERIES).contains(&n).then_some(n)
    }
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
