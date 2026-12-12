//! The program's syscalls: Keccak-256 and SHA-256 over the multi-slice hash syscalls (no part is
//! copied), the clock, and the builders' account. Token-2022 for the pinned DREGG mint is
//! `pqtlsn_sol_token`'s.

use pinocchio::{error::ProgramError, AccountView, Address};
use pqtlsn_sol_token::account_takes;
use pqtlsn_sol_wire::base58_32;

/// The wallet whose associated token account for [`pqtlsn_sol_token::DREGG_MINT`] receives the builders' fee
/// (`pqtlsn_sol_wire::account::request::BUILDER_BPS`): the mainnet builders', unless the build sets
/// `SOL_PQTLSN_BUILDER` (devnet and local builds set the deployer's; a fork sets its own). Like the
/// mint, a setting of the build and of nothing else: no account or instruction changes it.
pub const BUILDER_OWNER: Address = Address::new_from_array(base58_32(match option_env!("SOL_PQTLSN_BUILDER") {
    Some(s) => s.as_bytes(),
    None => pqtlsn_sol_wire::account::request::BUILDER_OWNER_MAINNET.as_bytes(),
}));

#[repr(C)]
struct Slice {
    ptr: *const u8,
    len: u64,
}

/// The most parts one hash or log syscall here takes (the descriptors live on the stack). The
/// longest caller is a request list's digest (`pqtlsn_wire::digest::requests_digest`): its domain,
/// its count and each request's digest.
pub const MAX_PARTS: usize = 2 + pqtlsn_wire::records::MAX_REQUESTS;

/// The syscall's slice descriptors for `parts`, and their count. More than [`MAX_PARTS`] parts abort
/// the transaction: hashing or logging only a prefix would give a value of other bytes than the
/// caller named.
#[inline(always)]
fn slices(parts: &[&[u8]]) -> ([Slice; MAX_PARTS], usize) {
    assert!(parts.len() <= MAX_PARTS, "more than MAX_PARTS parts for one syscall");
    let mut s: [Slice; MAX_PARTS] = core::array::from_fn(|_| Slice { ptr: core::ptr::null(), len: 0 });
    for (d, p) in s.iter_mut().zip(parts) {
        *d = Slice { ptr: p.as_ptr(), len: p.len() as u64 };
    }
    (s, parts.len())
}

/// Keccak-256 (`sol_keccak256`).
pub struct SolKeccak;

impl pqtlsn_wire::Keccak for SolKeccak {
    #[inline(always)]
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        let (s, n) = slices(parts);
        let mut out = [0u8; 32];
        #[cfg(target_os = "solana")]
        // SAFETY: `s[..n]` are valid slice descriptors for the duration of the call; `out` is 32 bytes.
        unsafe {
            pinocchio::syscalls::sol_keccak256(s.as_ptr().cast(), n as u64, out.as_mut_ptr());
        }
        #[cfg(not(target_os = "solana"))]
        let _ = (&s, n, &mut out);
        out
    }
}

/// SHA-256 (`sol_sha256`).
pub struct SolSha;

impl pqtlsn_sbf_crypto::hkdf::Sha256 for SolSha {
    #[inline(always)]
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        let (s, n) = slices(parts);
        let mut out = [0u8; 32];
        #[cfg(target_os = "solana")]
        // SAFETY: as for `SolKeccak`.
        unsafe {
            pinocchio::syscalls::sol_sha256(s.as_ptr().cast(), n as u64, out.as_mut_ptr());
        }
        #[cfg(not(target_os = "solana"))]
        let _ = (&s, n, &mut out);
        out
    }
}

/// `sol_log_data` of the concatenation of up to [`MAX_PARTS`] parts (an event; base64 in the transaction
/// logs).
pub fn log_data(parts: &[&[u8]]) {
    let (s, n) = slices(parts);
    #[cfg(target_os = "solana")]
    // SAFETY: `s[..n]` are valid slice descriptors for the duration of the call.
    unsafe {
        pinocchio::syscalls::sol_log_data(s.as_ptr().cast(), n as u64);
    }
    #[cfg(not(target_os = "solana"))]
    let _ = (&s, n);
}

/// `(slot, unix_timestamp)`.
pub fn clock() -> Result<(u64, i64), ProgramError> {
    use pinocchio::sysvars::{clock::Clock, Sysvar};
    let c = Clock::get()?;
    Ok((c.slot, c.unix_timestamp))
}

/// Whether `a`, at the builders' address, is a DREGG account of [`BUILDER_OWNER`] that takes a plain
/// transfer ([`pqtlsn_sol_token::account_takes`]). Anything else (closed, never made, changed by its owner) is not,
/// and `Settle` returns the builders' share to the requester.
pub fn builder_account_takes(a: &AccountView) -> Result<bool, ProgramError> {
    account_takes(a, BUILDER_OWNER.as_array())
}

/// Whether `a` is the builders' account: the associated Token-2022 account of [`BUILDER_OWNER`]
/// for [`pqtlsn_sol_token::DREGG_MINT`], derived here (a passed address is never trusted). Whether it takes a
/// transfer is [`builder_account_takes`].
#[cfg(target_os = "solana")]
pub fn is_builder_address(a: &AccountView) -> bool {
    a.address() == &builder_address(BUILDER_OWNER.as_array())
}

/// The associated Token-2022 account of the builders' wallet `owner` for [`pqtlsn_sol_token::DREGG_MINT`]: where
/// `Settle` pays a request's builders' shares, `owner` being the wallet the request stored
/// (`account::request::BUILDER_WALLET`).
#[cfg(target_os = "solana")]
pub fn builder_address(owner: &[u8; 32]) -> Address {
    pqtlsn_sol_token::associated_address(owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sbf_crypto::hkdf::Sha256;
    use pqtlsn_wire::Keccak;

    #[test]
    fn as_many_parts_as_supported_are_taken() {
        let parts: [&[u8]; MAX_PARTS] = [b"x"; MAX_PARTS];
        let _ = SolKeccak.hashv(&parts);
        let _ = SolSha.hashv(&parts);
        log_data(&parts);
        assert_eq!(slices(&parts).1, MAX_PARTS);
    }

    #[test]
    #[should_panic(expected = "more than MAX_PARTS parts")]
    fn keccak_refuses_more_parts_than_supported() {
        let parts: [&[u8]; MAX_PARTS + 1] = [b"x"; MAX_PARTS + 1];
        let _ = SolKeccak.hashv(&parts);
    }

    #[test]
    #[should_panic(expected = "more than MAX_PARTS parts")]
    fn sha256_refuses_more_parts_than_supported() {
        let parts: [&[u8]; MAX_PARTS + 1] = [b"x"; MAX_PARTS + 1];
        let _ = SolSha.hashv(&parts);
    }

    #[test]
    #[should_panic(expected = "more than MAX_PARTS parts")]
    fn log_data_refuses_more_parts_than_supported() {
        let parts: [&[u8]; MAX_PARTS + 1] = [b"x"; MAX_PARTS + 1];
        log_data(&parts);
    }
}
