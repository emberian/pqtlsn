//! sol-pqtlsn: a Solana program that registers a web request, takes the commitment to the server's
//! encrypted response before anyone on the prover's side can read it, takes the notary seat's
//! Jorts Everyday80 signed release of the session's traffic secret, and then opens the response
//! itself: ChaCha20-Poly1305 or AES-128-GCM from record 0, HTTP/1.1 framing, and a JSON pointer or byte range,
//! leaving the value in the request account for any program to read.
//!
//! Zero heap; every frame under 4 KB. Instruction and account layouts are in
//! `pqtlsn_sol_wire::{ix, account}`.
#![cfg_attr(target_os = "solana", no_std)]

pub mod open;

/// The request account past its head (`pqtlsn_sol_wire::account::request::HEAD_LEN`): the
/// program's own state, laid out here for clients that resume an opening. Its length depends on
/// the number of queries `n` (`request::N_QUERIES`, 1 to `request::MAX_QUERIES`) and of requests
/// `r` (`request::N_REQUESTS`, 1 to `request::MAX_REQUESTS`).
pub mod tail {
    use crate::open::OpenState;
    use pqtlsn_sol_extract::{Extractor, Query};
    use pqtlsn_sol_wire::account::request as rq;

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

    /// The [`OpenState`], after the queries.
    #[must_use]
    pub const fn open(n: usize) -> usize {
        QUERY + ((n * rq::QUERY_SIZE + 7) & !7)
    }
    /// The queries' committed extractors, then their speculative ones (`crate::open::Readers`).
    #[must_use]
    pub const fn readers(n: usize) -> usize {
        open(n) + core::mem::size_of::<OpenState>()
    }
    /// Result rows of queries `1..n` of response 0 (`request::RESULTS` holds this offset).
    #[must_use]
    pub const fn results(n: usize) -> usize {
        readers(n) + 2 * n * EXT
    }
    /// Each response's entry (`request::ENTRY_LEN` bytes each), after the rows.
    #[must_use]
    pub const fn entries(n: usize) -> usize {
        results(n) + (n - 1) * rq::RESULT_ROW_LEN
    }
    /// The request account's length for `n` queries and `r` requests: its head and this tail.
    #[must_use]
    pub const fn len(n: usize, r: usize) -> usize {
        entries(n) + r * rq::ENTRY_LEN
    }
    const _: () = assert!(QUERY.is_multiple_of(8) && open(1).is_multiple_of(8) && core::mem::align_of::<OpenState>() <= 8);
    /// `CreateRequest` makes the request account by a `CreateAccount` it invokes, and a program makes
    /// at most 10,240 bytes of an account in one instruction (`tests/account_size.rs`): the largest
    /// request, every query and every request, fits.
    pub const LARGEST: usize = len(rq::MAX_QUERIES, rq::MAX_REQUESTS);
    const _: () = assert!(LARGEST <= 10_240);

    /// The number of queries of a request account; `None` outside 1 to `MAX_QUERIES`.
    #[must_use]
    pub fn n_queries(r: &[u8]) -> Option<usize> {
        let n = usize::from(*r.get(rq::N_QUERIES)?);
        (1..=rq::MAX_QUERIES).contains(&n).then_some(n)
    }

    /// The number of requests of a request account; `None` outside 1 to `MAX_REQUESTS`.
    #[must_use]
    pub fn n_requests(r: &[u8]) -> Option<usize> {
        let n = usize::from(*r.get(rq::N_REQUESTS)?);
        (1..=rq::MAX_REQUESTS).contains(&n).then_some(n)
    }
}

// A test-root build (`attest-test-root`) never pins mainnet's mint, set by default or named in
// `SOL_PQTLSN_DREGG_MINT`: such a build could otherwise take mainnet's tokens. Checked when the
// program is compiled, on any target (the attested-seat code itself compiles only for SBF).
#[cfg(feature = "attest-test-root")]
const _: () = {
    let mainnet = pqtlsn_sol_wire::cluster::MAINNET.mint.as_bytes();
    let mint = match option_env!("SOL_PQTLSN_DREGG_MINT") {
        Some(m) => m.as_bytes(),
        None => mainnet,
    };
    let mut same = mint.len() == mainnet.len();
    let mut i = 0;
    while same && i < mint.len() {
        same = mint[i] == mainnet[i];
        i += 1;
    }
    assert!(!same, "attest-test-root is never built with mainnet's mint: set SOL_PQTLSN_DREGG_MINT to a test mint");
    // Nor does it serve at any id but `pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM`, which has no
    // private key (review A4; the check is beside the instructions, `attest.rs`).
};

// Host builds compile it for its tests (the syscalls are not called off-chain).
#[cfg(any(target_os = "solana", test))]
pub mod chain;
// Reached only through the entrypoint: a crate linking the program as a library (an escrow, the
// probes) builds the chain helpers without it.
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
mod process;

// The panic handler stays with the library: a crate linking it (the probes) uses this one.
#[cfg(target_os = "solana")]
pinocchio::nostd_panic_handler!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::no_allocator!();
#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
pinocchio::program_entrypoint!(process::process, 16);
