//! The program's syscalls: Keccak-256, the clock and program addresses (Token-2022 for the pinned
//! DREGG mint is `pqtlsn_sol_token`'s, as the base program's).

use pinocchio::{error::ProgramError, Address};
use pqtlsn_sol_wire::base58_32;

/// The sol-pqtlsn program whose requests and seats this program reads, fixed at build
/// (`PQTLSN_FEEDS_BASE_PROGRAM`, base58). An SBF build without it fails: there is no default, so
/// a build never reads another deployment's accounts by accident. Host builds (checks, the
/// client) get the system program, which owns no request.
pub const BASE_PROGRAM: Address = Address::new_from_array(base58_32(base_program_str().as_bytes()));

#[cfg(target_os = "solana")]
const fn base_program_str() -> &'static str {
    env!("PQTLSN_FEEDS_BASE_PROGRAM")
}
#[cfg(not(target_os = "solana"))]
const fn base_program_str() -> &'static str {
    match option_env!("PQTLSN_FEEDS_BASE_PROGRAM") {
        Some(s) => s,
        None => "11111111111111111111111111111111",
    }
}

/// The cluster's genesis hash, fixed at build (`PQTLSN_FEEDS_GENESIS`, base58): idea K's message
/// carries it, so a source's signature for one cluster is worthless on another. The program has no
/// other source for it.
pub const GENESIS: [u8; 32] = base58_32(genesis_str().as_bytes());

#[cfg(target_os = "solana")]
const fn genesis_str() -> &'static str {
    env!("PQTLSN_FEEDS_GENESIS")
}
#[cfg(not(target_os = "solana"))]
const fn genesis_str() -> &'static str {
    match option_env!("PQTLSN_FEEDS_GENESIS") {
        Some(s) => s,
        None => "11111111111111111111111111111111",
    }
}

#[repr(C)]
struct Slice {
    ptr: *const u8,
    len: u64,
}

/// The most parts one hash takes.
pub const MAX_PARTS: usize = 8;

/// Keccak-256 (`sol_keccak256`). Off-chain it panics: host builds never run the program.
pub struct SolKeccak;

impl pqtlsn_wire::Keccak for SolKeccak {
    #[inline(always)]
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        assert!(parts.len() <= MAX_PARTS, "more than MAX_PARTS parts for one syscall");
        let mut s: [Slice; MAX_PARTS] = core::array::from_fn(|_| Slice { ptr: core::ptr::null(), len: 0 });
        for (d, p) in s.iter_mut().zip(parts) {
            *d = Slice { ptr: p.as_ptr(), len: p.len() as u64 };
        }
        let mut out = [0u8; 32];
        #[cfg(target_os = "solana")]
        // SAFETY: `s[..n]` are valid slice descriptors for the duration of the call; `out` is 32 bytes.
        unsafe {
            pinocchio::syscalls::sol_keccak256(s.as_ptr().cast(), parts.len() as u64, out.as_mut_ptr());
        }
        #[cfg(not(target_os = "solana"))]
        {
            let _ = (&s, &mut out);
            unreachable!("the feeds program runs on-chain only");
        }
        #[allow(unreachable_code)]
        out
    }
}

/// Program addresses by the syscall (software off-chain).
pub struct SolPda;

impl pqtlsn_feeds_read::Pda for SolPda {
    fn create_program_address(&self, seeds: &[&[u8]], program: &[u8; 32]) -> Option<[u8; 32]> {
        Address::create_program_address(seeds, &Address::new_from_array(*program)).ok().map(|a| *a.as_array())
    }
}

/// `(slot, unix_timestamp)`.
pub fn clock() -> Result<(u64, i64), ProgramError> {
    use pinocchio::sysvars::{clock::Clock, Sysvar};
    let c = Clock::get()?;
    Ok((c.slot, c.unix_timestamp))
}
