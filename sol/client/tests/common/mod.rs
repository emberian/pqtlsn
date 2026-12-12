//! The boundary between the client and LiteSVM: the client builds `soltx` instructions over 32-byte
//! addresses (it links no Solana SDK); LiteSVM takes the SDK's types. Every test converts here and
//! nowhere else.

// Each test binary uses part of this module.
#![allow(dead_code, unused_imports)]

use litesvm::LiteSVM;

pub mod rpc;
pub use pqtlsn_sol_seat::soltx::{AccountMeta, Address, Instruction};
use solana_account::Account;
use solana_keypair::Keypair;
use solana_transaction::versioned::VersionedTransaction;
use std::ops::{Deref, DerefMut};

/// The SDK's address of `a`.
#[must_use]
pub fn sdk(a: &Address) -> solana_address::Address {
    solana_address::Address::new_from_array(*a)
}

/// The client's address of an SDK one.
#[must_use]
pub fn raw(a: &solana_address::Address) -> Address {
    a.to_bytes()
}

/// The SDK's instruction of `ix`.
#[must_use]
pub fn sdk_ix(ix: &Instruction) -> solana_instruction::Instruction {
    solana_instruction::Instruction {
        program_id: sdk(&ix.program),
        accounts: ix
            .accounts
            .iter()
            .map(|m| {
                if m.writable {
                    solana_instruction::AccountMeta::new(sdk(&m.address), m.signer)
                } else {
                    solana_instruction::AccountMeta::new_readonly(sdk(&m.address), m.signer)
                }
            })
            .collect(),
        data: ix.data.clone(),
    }
}

#[must_use]
pub fn sdk_ixs(ixs: &[Instruction]) -> Vec<solana_instruction::Instruction> {
    ixs.iter().map(sdk_ix).collect()
}

/// A test key's address, as the client takes it.
pub trait Pubkey {
    fn pubkey(&self) -> Address;
}

impl Pubkey for Keypair {
    fn pubkey(&self) -> Address {
        solana_signer::Signer::pubkey(self).to_bytes()
    }
}

/// A fresh address nobody holds a key for.
#[must_use]
pub fn unique() -> Address {
    raw(&solana_address::Address::new_unique())
}

/// An account image owned by `owner`.
#[must_use]
pub fn account(owner: &Address, lamports: u64, data: Vec<u8>) -> Account {
    Account { lamports, data, owner: sdk(owner), executable: false, rent_epoch: 0 }
}

/// A legacy transaction of `ixs`, `payer` paying, signed by it and `signers`.
#[must_use]
pub fn legacy_tx(ixs: &[Instruction], payer: &Keypair, signers: &[&Keypair], blockhash: solana_message::Hash) -> VersionedTransaction {
    let mut all: Vec<&Keypair> = vec![payer];
    all.extend(signers.iter().copied().filter(|s| Pubkey::pubkey(*s) != Pubkey::pubkey(payer)));
    solana_transaction::Transaction::new_signed_with_payer(&sdk_ixs(ixs), Some(&sdk(&Pubkey::pubkey(payer))), &all, blockhash).into()
}

/// The configuration a v1 transaction asking `limit` compute units carries, as the client's
/// (`soltx::V1Config::priced_for(limit, 0)`).
#[must_use]
pub fn v1_config(limit: u32) -> solana_message::v1::TransactionConfig {
    use pqtlsn_sol_seat::soltx::LOADED_ACCOUNTS_LIMIT;
    solana_message::v1::TransactionConfig::empty().with_compute_unit_limit(limit).with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_LIMIT)
}

/// A v1 transaction (SIMD-0385, up to 4,096 B) of `ixs`, `signers[0]` paying, asking the most
/// compute units a transaction may.
pub fn v1_tx(ixs: &[Instruction], signers: &[&Keypair], blockhash: solana_message::Hash) -> Result<VersionedTransaction, String> {
    v1_tx_asking(ixs, signers, blockhash, pqtlsn_sol_seat::soltx::CU_MAX)
}

/// [`v1_tx`] asking `limit` compute units.
pub fn v1_tx_asking(ixs: &[Instruction], signers: &[&Keypair], blockhash: solana_message::Hash, limit: u32) -> Result<VersionedTransaction, String> {
    use solana_message::v1::Message;
    let payer = sdk(&Pubkey::pubkey(*signers.first().ok_or("no signer")?));
    let msg = Message::try_compile_with_config(&payer, &sdk_ixs(ixs), blockhash, v1_config(limit)).map_err(|e| format!("v1 compile: {e:?}"))?;
    msg.validate().map_err(|e| format!("v1 message: {e:?}"))?;
    let tx = VersionedTransaction::try_new(solana_message::VersionedMessage::V1(msg), signers).map_err(|e| format!("v1 sign: {e}"))?;
    let len = wincode::serialized_size(&tx).map_err(|e| e.to_string())? as usize;
    if len > pqtlsn_sol_seat::soltx::V1_MAX {
        return Err(format!("v1 transaction of {len} B exceeds {} B", pqtlsn_sol_seat::soltx::V1_MAX));
    }
    Ok(tx)
}

/// LiteSVM, its account calls over the client's addresses; everything else as LiteSVM's.
pub struct Svm(pub LiteSVM);

impl Deref for Svm {
    type Target = LiteSVM;
    fn deref(&self) -> &LiteSVM {
        &self.0
    }
}

impl DerefMut for Svm {
    fn deref_mut(&mut self) -> &mut LiteSVM {
        &mut self.0
    }
}

impl Svm {
    #[must_use]
    pub fn get_account(&self, a: &Address) -> Option<Account> {
        self.0.get_account(&sdk(a))
    }
    pub fn set_account(&mut self, a: Address, acc: Account) -> Result<(), litesvm::error::LiteSVMError> {
        self.0.set_account(sdk(&a), acc)
    }
    #[must_use]
    pub fn get_balance(&self, a: &Address) -> Option<u64> {
        self.0.get_balance(&sdk(a))
    }
    /// LiteSVM's airdrop; a failure as its error, printed.
    pub fn airdrop(&mut self, a: &Address, lamports: u64) -> Result<(), String> {
        self.0.airdrop(&sdk(a), lamports).map(drop).map_err(|e| format!("{:?}", e.err))
    }
    pub fn add_program_from_file(&mut self, id: Address, path: impl AsRef<std::path::Path>) -> Result<(), litesvm::error::LiteSVMError> {
        self.0.add_program_from_file(sdk(&id), path)
    }
    pub fn add_program(&mut self, id: Address, bytes: &[u8]) -> Result<(), litesvm::error::LiteSVMError> {
        self.0.add_program(sdk(&id), bytes)
    }
    #[must_use]
    pub fn get_program_accounts(&self, program: &Address) -> Vec<(Address, Account)> {
        self.0.get_program_accounts(&sdk(program)).into_iter().map(|(a, acc)| (raw(&a), acc)).collect()
    }
}
