//! The program's syscalls and cross-program calls: Keccak-256, the clock, program addresses, and
//! Token-2022 for the pinned DREGG mint. The same calls as the base program's `chain` module, for
//! a program that must stand alone (it is deployed immutable, beside the base).

use pinocchio::{
    cpi::{invoke_signed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

/// Token-2022.
pub const TOKEN_2022: Address = Address::new_from_array(five8_const_decode(b"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"));
/// The DREGG mint the program pins: mainnet's, unless the build sets `SOL_PQTLSN_DREGG_MINT` (as
/// the base program's build does: both must pin the same mint).
pub const DREGG_MINT: Address = Address::new_from_array(five8_const_decode(match option_env!("SOL_PQTLSN_DREGG_MINT") {
    Some(s) => s.as_bytes(),
    None => b"XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump",
}));

/// The sol-pqtlsn program whose requests and seats this program reads, fixed at build
/// (`PQTLSN_FEEDS_BASE_PROGRAM`, base58). An SBF build without it fails: there is no default, so
/// a build never reads another deployment's accounts by accident. Host builds (checks, the
/// client) get the system program, which owns no request.
pub const BASE_PROGRAM: Address = Address::new_from_array(five8_const_decode(base_program_str().as_bytes()));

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
pub const GENESIS: [u8; 32] = five8_const_decode(genesis_str().as_bytes());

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

/// Length of a Token-2022 account of a mint whose extensions require none on its accounts.
pub const TOKEN_ACCOUNT_LEN: usize = 165;

/// Base58 to 32 bytes at compile time (a malformed constant fails the build).
pub const fn five8_const_decode(s: &[u8]) -> [u8; 32] {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < s.len() {
        let mut v = 0usize;
        let mut found = false;
        while v < 58 {
            if ALPHABET[v] == s[i] {
                found = true;
                break;
            }
            v += 1;
        }
        assert!(found, "not base58");
        let mut carry = v as u32;
        let mut j = 32;
        while j > 0 {
            j -= 1;
            let x = out[j] as u32 * 58 + carry;
            out[j] = x as u8;
            carry = x >> 8;
        }
        assert!(carry == 0, "base58 value too large");
        i += 1;
    }
    out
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

impl pqtlsn_sol_wire::Keccak for SolKeccak {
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

/// Checks `a` is a DREGG token account (Token-2022), owned by `owner` if given; returns its amount.
pub fn token_account(a: &AccountView, owner: Option<&[u8; 32]>) -> Result<u64, ProgramError> {
    if !a.owned_by(&TOKEN_2022) || a.data_len() < TOKEN_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let d = a.try_borrow()?;
    if d[..32] != *DREGG_MINT.as_array() || owner.is_some_and(|o| d[32..64] != *o) {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(u64::from_le_bytes(d[64..72].try_into().map_err(|_| ProgramError::InvalidAccountData)?))
}

/// The mint's decimals, after checking it is the DREGG mint.
pub fn dregg_decimals(mint: &AccountView) -> Result<u8, ProgramError> {
    if mint.address() != &DREGG_MINT || !mint.owned_by(&TOKEN_2022) || mint.data_len() < 82 {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(mint.try_borrow()?[44])
}

fn check_token_program(p: &AccountView) -> ProgramResult {
    if p.address() != &TOKEN_2022 {
        return Err(ProgramError::IncorrectProgramId);
    }
    Ok(())
}

/// Token-2022 `TransferChecked` (12); nothing for 0.
#[allow(clippy::too_many_arguments)]
pub fn transfer(
    token_program: &AccountView,
    from: &AccountView,
    mint: &AccountView,
    to: &AccountView,
    authority: &AccountView,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
) -> ProgramResult {
    if amount == 0 {
        return Ok(());
    }
    check_token_program(token_program)?;
    let mut data = [0u8; 10];
    data[0] = 12;
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    let metas = [
        InstructionAccount::writable(from.address()),
        InstructionAccount::readonly(mint.address()),
        InstructionAccount::writable(to.address()),
        InstructionAccount::readonly_signer(authority.address()),
    ];
    let ix = InstructionView { program_id: &TOKEN_2022, data: &data, accounts: &metas };
    invoke_signed(&ix, &[from, mint, to, authority], signers)
}

/// Token-2022 `InitializeAccount3` (18) of `account` for `mint`, owned by `owner`.
pub fn init_token_account(token_program: &AccountView, account: &AccountView, mint: &AccountView, owner: &Address) -> ProgramResult {
    check_token_program(token_program)?;
    let mut data = [0u8; 33];
    data[0] = 18;
    data[1..].copy_from_slice(owner.as_ref());
    let metas = [InstructionAccount::writable(account.address()), InstructionAccount::readonly(mint.address())];
    let ix = InstructionView { program_id: &TOKEN_2022, data: &data, accounts: &metas };
    invoke_signed(&ix, &[account, mint], &[])
}

/// Token-2022 `CloseAccount` (9): rent to `dest`.
pub fn close_token_account(
    token_program: &AccountView,
    account: &AccountView,
    dest: &AccountView,
    authority: &AccountView,
    signers: &[Signer],
) -> ProgramResult {
    check_token_program(token_program)?;
    let data = [9u8];
    let metas = [
        InstructionAccount::writable(account.address()),
        InstructionAccount::writable(dest.address()),
        InstructionAccount::readonly_signer(authority.address()),
    ];
    let ix = InstructionView { program_id: &TOKEN_2022, data: &data, accounts: &metas };
    invoke_signed(&ix, &[account, dest, authority], signers)
}
