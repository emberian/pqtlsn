//! The program's syscalls: Keccak-256, the clock and program addresses (Token-2022 for the pinned
//! DREGG mint is `pqtlsn_sol_token`'s, as the base program's).

use pinocchio::{error::ProgramError, Address};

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
