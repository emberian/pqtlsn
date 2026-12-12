//! `pqtlsn-feeds` as its readers see it (`docs/FEEDS.md`): the feeds program's account layouts
//! ([`layout`]), the rule that makes a sol-pqtlsn request a reading of a topic ([`reading()`]),
//! the reader's calls [`agree`], [`median`] and [`signed`] over the reader's own pins ([`read`]),
//! the sponsorship bounty ([`bounty`]), idea K's key tree and signed message ([`k`]) and the
//! instructions' data ([`ix`]).
//!
//! The feeds program runs the same code on-chain, so a reader and the program cannot disagree on
//! an offset or a check. Hashes and program addresses are supplied by the caller
//! ([`pqtlsn_wire::Keccak`], [`Pda`]): the syscalls on-chain, software off-chain.

#![no_std]

pub mod bounty;
pub mod ix;
pub mod k;
pub mod layout;
pub mod read;
pub mod reading;

pub use read::{agree, median, signed, Account, Agreed, Median, Pins, Refusal, Signed};
pub use reading::{reading, Reading, Terms, View};

/// The notice on a cut of a sponsorship's terms and on a withdrawal, seconds.
pub const NOTICE_S: i64 = 600;
/// A reading this young (the chain clock less its server `Date`) is paid its bounty in full.
pub const FRESH_S: i64 = 60;
/// The most a reading's `Date`, or a source's timestamp, may be ahead of the chain clock.
pub const FUTURE_S: i64 = 60;
/// Seats a Sponsorship or a Tally lists by address (`pqtlsn_sol_wire::accept::MAX_SEATS`: a
/// sponsorship's pins are a byte over them); seats a Tally counts; seats of a SignedValue.
pub const MAX_SEATS: usize = pqtlsn_sol_wire::accept::MAX_SEATS;
/// The most slots a Sponsorship pays: each held by one machine at a time.
pub const MAX_SLOTS: usize = 16;
/// Server keys (SPKI hashes) pinned in a Tally; keys tracked per Latest.
pub const MAX_KEYS: usize = 4;
/// A key unseen this long starts a new run in a Latest's key history.
pub const RUN_GAP_S: i64 = 172_800;
/// The shortest Tally window, slots (about an hour).
pub const MIN_WINDOW_SLOTS: u64 = 9_000;
/// A query's bytes: the base's.
pub const QUERY_SIZE: usize = pqtlsn_sol_wire::account::request::QUERY_SIZE;
/// The longest template a Topic stores: the base's.
pub const MAX_TEMPLATE: usize = pqtlsn_sol_wire::account::request::MAX_TEMPLATE;
/// A topic's `max_skew_s` is in this range: above [`FRESH_S`], so the bounty's slope is defined.
pub const MIN_SKEW_S: u32 = 61;
pub const MAX_SKEW_S: u32 = 86_400;
/// How long an unrefreshed Latest, a SignedValue or an unused SourceKey is kept before anyone may
/// close it (90 days).
pub const RETENTION_S: i64 = 7_776_000;
/// The longest value a reading carries: the base's result field.
pub const MAX_VALUE: usize = 128;

/// `create_program_address`: the address of `seeds` (the bump included) under `program`, or `None`
/// when it is on the curve. The syscall on-chain; `solana_address::Address::create_program_address`
/// off-chain.
pub trait Pda {
    fn create_program_address(&self, seeds: &[&[u8]], program: &[u8; 32]) -> Option<[u8; 32]>;
}

#[inline]
pub(crate) fn arr<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}
#[inline]
pub(crate) fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    arr::<8>(b, at).map(u64::from_le_bytes)
}
#[inline]
pub(crate) fn i64_at(b: &[u8], at: usize) -> Option<i64> {
    arr::<8>(b, at).map(i64::from_le_bytes)
}
#[inline]
pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    arr::<4>(b, at).map(u32::from_le_bytes)
}

/// 64 lowercase hex characters as 32 bytes; `None` for anything else (upper case included, so a
/// value has one spelling).
#[must_use]
pub fn hex32(v: &[u8]) -> Option<[u8; 32]> {
    if v.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut o = [0u8; 32];
    for (i, b) in o.iter_mut().enumerate() {
        *b = nib(v[2 * i])? << 4 | nib(v[2 * i + 1])?;
    }
    Some(o)
}

#[cfg(test)]
pub(crate) mod test_support {
    pub struct H;
    impl pqtlsn_wire::Keccak for H {
        fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
            pqtlsn_crypto::keccak::keccak256_parts(parts)
        }
    }
    /// A stand-in address derivation for the library's own tests: a hash of the seeds and the
    /// program. It is not Solana's (no curve check); the LiteSVM tests use the real one.
    pub struct FakePda;
    impl crate::Pda for FakePda {
        fn create_program_address(&self, seeds: &[&[u8]], program: &[u8; 32]) -> Option<[u8; 32]> {
            let mut parts: [&[u8]; 8] = [&[]; 8];
            parts[..seeds.len()].copy_from_slice(seeds);
            parts[seeds.len()] = program;
            Some(pqtlsn_crypto::keccak::keccak256_parts(&parts[..=seeds.len()]))
        }
    }
}
