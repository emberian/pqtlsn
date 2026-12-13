//! Byte images of DREGG Token-2022 accounts for local tests (LiteSVM `set_account`, or
//! `solana-test-validator --account`): a mint of the mainnet mint's shape (6 decimals, no mint or
//! freeze authority, metadata-pointer and token-metadata extensions) and plain token accounts.

use pqtlsn_sol_seat::soltx::{AccountMeta, Address, Instruction};

pub const DECIMALS: u8 = 6;
pub const ACCOUNT_LEN: usize = 165;

/// Token-2022's `ImmutableOwner` extension (the only extension a plain associated token account
/// carries; matches `sol/token/src/lib.rs`).
const EXT_IMMUTABLE_OWNER: u16 = 7;

/// Maximum deterministic auxiliary Token-2022 account slots scanned if a payee's primary account
/// (or earlier auxiliary accounts) refuses plain transfers (e.g. `MemoTransfer` / `CpiGuard`).
pub const AUX_TOKEN_ATTEMPTS: u32 = 64;

fn borsh_str(out: &mut Vec<u8>, s: &str) {
    out.extend((s.len() as u32).to_le_bytes());
    out.extend(s.as_bytes());
}

/// The mint: `Mint` (82 bytes) padded to 165, account type `1`, then the `MetadataPointer` (18)
/// and `TokenMetadata` (19) extensions, pointing at the mint itself with no update authority.
pub fn mint(mint: &Address, supply: u64) -> Vec<u8> {
    let mut d = vec![0u8; 82];
    // mint_authority: COption::None (4 zero bytes + 32 zero bytes).
    d[36..44].copy_from_slice(&supply.to_le_bytes());
    d[44] = DECIMALS;
    d[45] = 1; // is_initialized
               // freeze_authority: None.
    d.resize(ACCOUNT_LEN, 0);
    d.push(1); // AccountType::Mint
               // MetadataPointer: authority (none = zeros) || metadata address.
    d.extend(18u16.to_le_bytes());
    d.extend(64u16.to_le_bytes());
    d.extend([0u8; 32]);
    d.extend(mint.as_ref());
    // TokenMetadata (borsh): update_authority, mint, name, symbol, uri, additional_metadata.
    let mut m = Vec::new();
    m.extend([0u8; 32]);
    m.extend(mint.as_ref());
    borsh_str(&mut m, "DREGG (test)");
    borsh_str(&mut m, "DREGG");
    borsh_str(&mut m, "");
    m.extend(0u32.to_le_bytes());
    d.extend(19u16.to_le_bytes());
    d.extend((m.len() as u16).to_le_bytes());
    d.extend(m);
    d
}

/// An initialized token account of `mint` owned by `owner` holding `amount`.
pub fn account(mint: &Address, owner: &Address, amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; ACCOUNT_LEN];
    d[..32].copy_from_slice(mint.as_ref());
    d[32..64].copy_from_slice(owner.as_ref());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1; // AccountState::Initialized
    d
}

/// The account the associated token program makes for `owner`: [`account`], then account type `2`
/// and the `ImmutableOwner` extension (7, no value): 170 bytes.
pub fn associated_account(mint: &Address, owner: &Address, amount: u64) -> Vec<u8> {
    let mut d = account(mint, owner, amount);
    d.push(2);
    d.extend(7u16.to_le_bytes());
    d.extend(0u16.to_le_bytes());
    d
}

/// What the account `acc` holds of `mint`: `None` unless it is a Token-2022 account of that mint
/// (anyone may send lamports to an address before its token account exists, so a system account
/// can sit at an associated address).
#[must_use]
pub fn held(acc: &crate::net::Account, mint: &Address) -> Option<u64> {
    (acc.owner == crate::TOKEN_2022 && acc.data.len() >= ACCOUNT_LEN && acc.data[..32] == mint[..]).then(|| amount(&acc.data))
}

/// Amount held by a token account image (one known to be a token account: [`held`] checks one
/// read from the chain).
pub fn amount(data: &[u8]) -> u64 {
    u64::from_le_bytes(data[64..72].try_into().expect("token account"))
}

/// Whether the account (`owner_program`, `data`) is an initialized Token-2022 account of `mint`
/// owned by `owner` that takes a plain transfer without a sibling memo or other blocking
/// extension: matches `sol/token/src/lib.rs::account_takes` (no extensions, or `ImmutableOwner`
/// alone).
#[must_use]
pub fn account_takes(owner_program: &Address, data: &[u8], mint: &Address, owner: &Address) -> bool {
    if *owner_program != crate::TOKEN_2022 || data.len() < ACCOUNT_LEN {
        return false;
    }
    if data[..32] != mint[..] || data[32..64] != owner[..] || data[108] != 1 {
        return false;
    }
    if data.len() == ACCOUNT_LEN {
        return true;
    }
    // `AccountType::Account` (2), then TLV extensions as `(type u16 LE, len u16 LE, value)`.
    if data[ACCOUNT_LEN] != 2 {
        return false;
    }
    let mut at = ACCOUNT_LEN + 1;
    while at + 4 <= data.len() {
        let ty = u16::from_le_bytes([data[at], data[at + 1]]);
        let len = usize::from(u16::from_le_bytes([data[at + 2], data[at + 3]]));
        if ty == 0 {
            break;
        }
        if ty != EXT_IMMUTABLE_OWNER {
            return false;
        }
        let Some(next) = at.checked_add(4).and_then(|x| x.checked_add(len)) else {
            return false;
        };
        if next > data.len() {
            return false;
        }
        at = next;
    }
    true
}

/// Deterministic 32-byte ASCII hex seed for `create_with_seed` auxiliary Token-2022 accounts
/// created when a payee's primary account refuses plain transfers (e.g. `MemoTransfer`).
#[must_use]
pub fn aux_seed(owner: &Address, mint: &Address, attempt: u32) -> String {
    let mut h = pqtlsn_crypto::sha2::Sha256::new();
    h.update(b"pqtlsn/aux-token/v1");
    h.update(owner);
    h.update(mint);
    h.update(&attempt.to_le_bytes());
    pqtlsn_crypto::hex(&h.finalize()[..16])
}

/// Deterministic clean auxiliary Token-2022 account address derived via
/// `create_with_seed(payer, aux_seed(owner, mint, attempt), TOKEN_2022)` and its seed string.
#[must_use]
pub fn aux_address(payer: &Address, owner: &Address, mint: &Address, attempt: u32) -> (Address, String) {
    let seed = aux_seed(owner, mint, attempt);
    let addr = pqtlsn_sol_seat::commit::create_with_seed(payer, seed.as_bytes(), &crate::TOKEN_2022);
    (addr, seed)
}

/// Instructions that create and initialize a clean 165-byte Token-2022 account (zero extensions,
/// zero `MemoTransfer`) at `aux = create_with_seed(payer, seed, TOKEN_2022)` owned by `owner`:
/// optional `SystemProgram::Transfer` (when `need_lamports > 0`), `SystemProgram::AllocateWithSeed`
/// (tolerates pre-funded dust lamports and assigns `TOKEN_2022`), and Token-2022
/// `InitializeAccount3` (needs no signature from `owner`).
#[must_use]
pub fn create_aux_instructions(payer: &Address, aux: &Address, seed: &str, owner: &Address, mint: &Address, need_lamports: u64) -> Vec<Instruction> {
    let mut ixs = Vec::with_capacity(3);
    if need_lamports > 0 {
        let mut fund = 2u32.to_le_bytes().to_vec();
        fund.extend(need_lamports.to_le_bytes());
        ixs.push(Instruction {
            program: crate::SYSTEM,
            accounts: vec![AccountMeta::writable_signer(*payer), AccountMeta::writable(*aux)],
            data: fund,
        });
    }
    let mut alloc = 9u32.to_le_bytes().to_vec();
    alloc.extend(payer);
    alloc.extend((seed.len() as u64).to_le_bytes());
    alloc.extend(seed.as_bytes());
    alloc.extend((ACCOUNT_LEN as u64).to_le_bytes());
    alloc.extend(crate::TOKEN_2022);
    ixs.push(Instruction { program: crate::SYSTEM, accounts: vec![AccountMeta::writable(*aux), AccountMeta::readonly_signer(*payer)], data: alloc });
    let mut init = Vec::with_capacity(33);
    init.push(18u8); // Token-2022 InitializeAccount3
    init.extend_from_slice(owner);
    ixs.push(Instruction { program: crate::TOKEN_2022, accounts: vec![AccountMeta::writable(*aux), AccountMeta::readonly(*mint)], data: init });
    ixs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Account;

    /// Audit #23: what sits at an associated address is read as DREGG only if it is a DREGG token
    /// account; a prefunded system account (no data) or another mint's account is none, not a
    /// panic or a balance.
    #[test]
    fn only_a_token_account_of_the_mint_holds_dregg() {
        let (mint, other, owner) = ([1; 32], [2; 32], [3; 32]);
        let tok = |data: Vec<u8>, program: Address| Account { owner: program, lamports: 1_000_000, data };
        assert_eq!(held(&tok(associated_account(&mint, &owner, 7), crate::TOKEN_2022), &mint), Some(7));
        assert_eq!(held(&tok(Vec::new(), crate::SYSTEM), &mint), None, "lamports sent before the account was made");
        assert_eq!(held(&tok(associated_account(&other, &owner, 7), crate::TOKEN_2022), &mint), None, "another mint");
        assert_eq!(held(&tok(associated_account(&mint, &owner, 7), crate::SYSTEM), &mint), None, "not the token program's");
        assert_eq!(held(&tok(vec![1; 64], crate::TOKEN_2022), &mint), None, "too short");
    }

    #[test]
    fn account_takes_accepts_plain_and_ata_and_rejects_memo_transfer_or_frozen() {
        let (mint, other, owner) = ([1; 32], [2; 32], [3; 32]);
        assert!(account_takes(&crate::TOKEN_2022, &account(&mint, &owner, 0), &mint, &owner));
        assert!(account_takes(&crate::TOKEN_2022, &associated_account(&mint, &owner, 0), &mint, &owner));
        // MemoTransfer extension (type 8, len 1, require_incoming_transfer_memos = 1) is rejected.
        let mut memo = associated_account(&mint, &owner, 0);
        memo.extend([8, 0, 1, 0, 1]);
        assert!(!account_takes(&crate::TOKEN_2022, &memo, &mint, &owner));
        // CpiGuard extension (type 10, len 1, lock_cpi = 1) is rejected.
        let mut cpi_guard = associated_account(&mint, &owner, 0);
        cpi_guard.extend([10, 0, 1, 0, 1]);
        assert!(!account_takes(&crate::TOKEN_2022, &cpi_guard, &mint, &owner));
        // Frozen account (AccountState::Frozen = 2) is rejected.
        let mut frozen = associated_account(&mint, &owner, 0);
        frozen[108] = 2;
        assert!(!account_takes(&crate::TOKEN_2022, &frozen, &mint, &owner));
        // Wrong owner, wrong mint, or non-token program.
        assert!(!account_takes(&crate::TOKEN_2022, &associated_account(&mint, &other, 0), &mint, &owner));
        assert!(!account_takes(&crate::TOKEN_2022, &associated_account(&other, &owner, 0), &mint, &owner));
        assert!(!account_takes(&crate::SYSTEM, &associated_account(&mint, &owner, 0), &mint, &owner));
        // Deterministic seed fits Solana's 32-byte create_with_seed limit and varies per attempt.
        let (a0, s0) = aux_address(&other, &owner, &mint, 0);
        let (a1, s1) = aux_address(&other, &owner, &mint, 1);
        assert_eq!(s0.len(), 32);
        assert_eq!(s1.len(), 32);
        assert_ne!(a0, a1);
        assert_eq!(create_aux_instructions(&other, &a0, &s0, &owner, &mint, 100).len(), 3);
        assert_eq!(create_aux_instructions(&other, &a0, &s0, &owner, &mint, 0).len(), 2);
    }
}
