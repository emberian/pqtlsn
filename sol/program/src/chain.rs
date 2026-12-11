//! The program's syscalls and cross-program calls: Keccak-256 and SHA-256 over the multi-slice
//! hash syscalls (no part is copied), the clock, and Token-2022 transfers and account
//! initialisation for the pinned DREGG mint.

use pinocchio::{
    cpi::{invoke_signed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

/// Token-2022.
pub const TOKEN_2022: Address = Address::new_from_array(five8_const_decode(b"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"));
/// The DREGG mint (Token-2022, 6 decimals, no mint or freeze authority) on mainnet.
pub const DREGG_MINT_MAINNET: &str = "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump";
/// The mint the program pins: mainnet's, unless the build sets `SOL_PQTLSN_DREGG_MINT` (a test
/// mint of the same shape on devnet or a local validator, where mainnet's does not exist).
pub const DREGG_MINT: Address = Address::new_from_array(five8_const_decode(match option_env!("SOL_PQTLSN_DREGG_MINT") {
    Some(s) => s.as_bytes(),
    None => DREGG_MINT_MAINNET.as_bytes(),
}));
/// Length of a Token-2022 account of a mint whose extensions require none on its accounts.
pub const TOKEN_ACCOUNT_LEN: usize = 165;
/// The associated token account program.
pub const ATA_PROGRAM: Address = Address::new_from_array(five8_const_decode(b"ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"));
/// The wallet whose associated token account for [`DREGG_MINT`] receives the builders' fee
/// (`pqtlsn_sol_wire::account::request::BUILDER_BPS`): the mainnet builders', unless the build sets
/// `SOL_PQTLSN_BUILDER` (devnet and local builds set the deployer's; a fork sets its own). Like the
/// mint, a setting of the build and of nothing else: no account or instruction changes it.
pub const BUILDER_OWNER: Address = Address::new_from_array(five8_const_decode(match option_env!("SOL_PQTLSN_BUILDER") {
    Some(s) => s.as_bytes(),
    None => pqtlsn_sol_wire::account::request::BUILDER_OWNER_MAINNET.as_bytes(),
}));

/// Base58 to 32 bytes at compile time (a malformed constant fails the build).
pub(crate) const fn five8_const_decode(s: &[u8]) -> [u8; 32] {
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
        // out = out * 58 + v, big-endian.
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

/// The most parts one hash or log syscall here takes (the descriptors live on the stack). The
/// longest caller is an attested seat's measurement (`pqtlsn_attest::binding::measurement`): its
/// domain and nine fields of the TD report.
pub const MAX_PARTS: usize = 12;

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

impl pqtlsn_sol_wire::Keccak for SolKeccak {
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

/// Checks `a` is a DREGG token account (Token-2022) owned by `owner`.
pub fn check_token_account(a: &AccountView, owner: &[u8; 32]) -> ProgramResult {
    if !a.owned_by(&TOKEN_2022) || a.data_len() < TOKEN_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let d = a.try_borrow()?;
    if d[..32] != *DREGG_MINT.as_array() || d[32..64] != *owner {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

/// Token-2022's `ImmutableOwner` extension, which the associated token account program gives every
/// account it creates.
const EXT_IMMUTABLE_OWNER: u16 = 7;

/// Whether `a`, at the builders' address, is a DREGG account of [`BUILDER_OWNER`] that takes a plain
/// transfer ([`account_takes`]). Anything else (closed, never made, changed by its owner) is not,
/// and `Settle` returns the builders' share to the requester.
pub fn builder_account_takes(a: &AccountView) -> Result<bool, ProgramError> {
    account_takes(a, BUILDER_OWNER.as_array())
}

/// Whether `a` is a DREGG account of `owner` that takes a plain transfer: initialized (not
/// frozen), and carrying no extension but `ImmutableOwner`, so none (a required memo, say) can
/// refuse the transfer `Settle` makes. `Settle` pays a party whose account may not take it (the
/// builders, the requester's refund) only through this, so no state of that party's account can
/// hold the others' payments up.
pub fn account_takes(a: &AccountView, owner: &[u8; 32]) -> Result<bool, ProgramError> {
    if !a.owned_by(&TOKEN_2022) || a.data_len() < TOKEN_ACCOUNT_LEN {
        return Ok(false);
    }
    let d = a.try_borrow()?;
    if d[..32] != *DREGG_MINT.as_array() || d[32..64] != *owner || d[108] != 1 {
        return Ok(false);
    }
    if d.len() == TOKEN_ACCOUNT_LEN {
        return Ok(true);
    }
    // `AccountType::Account`, then the extensions as (type u16, length u16, value) entries.
    if d[TOKEN_ACCOUNT_LEN] != 2 {
        return Ok(false);
    }
    let mut at = TOKEN_ACCOUNT_LEN + 1;
    while at + 4 <= d.len() {
        let ty = u16::from_le_bytes([d[at], d[at + 1]]);
        let len = usize::from(u16::from_le_bytes([d[at + 2], d[at + 3]]));
        if ty == 0 {
            break;
        }
        if ty != EXT_IMMUTABLE_OWNER {
            return Ok(false);
        }
        at += 4 + len;
    }
    Ok(true)
}

/// Whether `a` is the builders' account: the associated Token-2022 account of [`BUILDER_OWNER`]
/// for [`DREGG_MINT`], derived here (a passed address is never trusted). Whether it takes a
/// transfer is [`builder_account_takes`].
#[cfg(target_os = "solana")]
pub fn is_builder_address(a: &AccountView) -> bool {
    a.address() == &builder_address(BUILDER_OWNER.as_array())
}

/// The associated Token-2022 account of the builders' wallet `owner` for [`DREGG_MINT`]: where
/// `Settle` pays a request's builders' shares, `owner` being the wallet the request stored
/// (`account::request::BUILDER_WALLET`).
#[cfg(target_os = "solana")]
pub fn builder_address(owner: &[u8; 32]) -> Address {
    Address::find_program_address(&[owner, TOKEN_2022.as_ref(), DREGG_MINT.as_ref()], &ATA_PROGRAM).0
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

/// Token-2022 `TransferChecked` (12).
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

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sbf_crypto::hkdf::Sha256;
    use pqtlsn_sol_wire::Keccak;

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
