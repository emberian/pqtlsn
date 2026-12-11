//! Token-2022 for sol-pqtlsn's programs: the pinned DREGG mint, the checks on its accounts and the
//! cross-program calls (`TransferChecked`, `InitializeAccount3`, `CloseAccount`) every program that
//! holds or pays DREGG makes. The base program, the feeds, the escrow and the lockfile link this
//! one copy; each SBF build pins the mint its own build environment names.

#![no_std]

use pinocchio::{
    cpi::{invoke_signed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};
use pqtlsn_sol_wire::base58_32;

/// Token-2022.
pub const TOKEN_2022: Address = Address::new_from_array(base58_32(b"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"));
/// The DREGG mint (Token-2022, 6 decimals, no mint or freeze authority) on mainnet.
pub const DREGG_MINT_MAINNET: &str = "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump";
/// The mint the programs pin: mainnet's, unless the build sets `SOL_PQTLSN_DREGG_MINT` (a test
/// mint of the same shape on devnet or a local validator, where mainnet's does not exist). Every
/// program of one deployment is built with the same setting.
pub const DREGG_MINT: Address = Address::new_from_array(base58_32(match option_env!("SOL_PQTLSN_DREGG_MINT") {
    Some(s) => s.as_bytes(),
    None => DREGG_MINT_MAINNET.as_bytes(),
}));
/// Length of a Token-2022 account of a mint whose extensions require none on its accounts.
pub const TOKEN_ACCOUNT_LEN: usize = 165;
/// The associated token account program.
pub const ATA_PROGRAM: Address = Address::new_from_array(base58_32(b"ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"));

/// Token-2022's `ImmutableOwner` extension, which the associated token account program gives every
/// account it creates.
const EXT_IMMUTABLE_OWNER: u16 = 7;

/// Checks `a` is a DREGG token account (Token-2022), owned by `owner` if one is given; returns its
/// amount.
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

/// Whether `a` is a DREGG account of `owner` that takes a plain transfer: initialized (not
/// frozen), and carrying no extension but `ImmutableOwner`, so none (a required memo, say) can
/// refuse the transfer. A program that pays a party whose account may not take it (the builders,
/// a requester's refund) pays only through this, so no state of that party's account can hold the
/// others' payments up.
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

/// The associated Token-2022 account of `owner` for [`DREGG_MINT`], derived here (a passed address
/// is never trusted).
#[cfg(target_os = "solana")]
#[must_use]
pub fn associated_address(owner: &[u8; 32]) -> Address {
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
