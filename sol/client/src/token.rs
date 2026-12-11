//! Byte images of DREGG Token-2022 accounts for local tests (LiteSVM `set_account`, or
//! `solana-test-validator --account`): a mint of the mainnet mint's shape (6 decimals, no mint or
//! freeze authority, metadata-pointer and token-metadata extensions) and plain token accounts.

use pqtlsn_sol_seat::soltx::Address;

pub const DECIMALS: u8 = 6;
pub const ACCOUNT_LEN: usize = 165;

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
}
