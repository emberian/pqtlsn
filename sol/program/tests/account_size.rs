//! How large an account a program can make in one instruction, measured in LiteSVM with the
//! compute-unit probes' program (`sol/bench`, ops `CREATE` and `GROW`), which decides where a
//! batch's per-response values live (`BATCH_BUILD_2026-12-12.md` §4): a program that creates an
//! account by `CreateAccount` it invokes, or grows one of its own, adds at most 10 KiB to it in one
//! instruction, while an account its maker creates in a top-level instruction (`create_with_seed`,
//! as a template buffer and a results account are made) may be far larger.
//!
//! `SOL_PQTLSN_BENCH_SO` names the probes' program (default `sol/target/deploy/pqtlsn_sol_bench.so`).

use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;

const BENCH: Address = Address::new_from_array([0xbe; 32]);
const SYSTEM: Address = Address::new_from_array([0; 32]);
/// The probes' ops (`sol/bench/src/lib.rs`).
const CREATE: u8 = 16;
const GROW: u8 = 17;
/// The runtime's bound on what an instruction adds to an account (`MAX_PERMITTED_DATA_INCREASE`).
const TEN_KIB: usize = 10_240;

fn svm() -> (LiteSVM, Keypair) {
    let so = std::env::var_os("SOL_PQTLSN_BENCH_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_bench.so"));
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(BENCH, &so).unwrap_or_else(|e| panic!("load {}: {e:?}", so.display()));
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    (svm, payer)
}

fn send(svm: &mut LiteSVM, payer: &Keypair, ixs: &[Instruction]) -> Result<u64, String> {
    svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &[payer], svm.latest_blockhash());
    svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|e| format!("{:?}: {}", e.err, e.meta.logs.join(" | ")))
}

fn op(code: u8, n: usize, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: BENCH, accounts, data: vec![code, n as u8, (n >> 8) as u8] }
}

/// A program creates, by a `CreateAccount` it signs for, an account of at most 10 KiB: 10,240
/// bytes are made, 10,241 refused. One of its accounts grows by at most 10 KiB in one instruction,
/// and by 10 KiB again in the next instruction of the same transaction. Its maker, signing a
/// top-level `CreateAccount`, makes 14,312 bytes (a 22-response, five-query results account) at
/// once.
#[test]
fn a_program_makes_at_most_ten_kib_of_an_account_in_one_instruction() {
    let (mut svm, payer) = svm();
    let pda = |n: usize| Address::find_program_address(&[b"probe", &(n as u16).to_le_bytes()], &BENCH).0;
    let create = |n: usize| op(CREATE, n, vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pda(n), false), AccountMeta::new_readonly(SYSTEM, false)]);
    let cu = send(&mut svm, &payer, &[create(TEN_KIB)]).expect("10 KiB is created");
    assert_eq!(svm.get_account(&pda(TEN_KIB)).unwrap().data.len(), TEN_KIB);
    let refused = send(&mut svm, &payer, &[create(TEN_KIB + 1)]).expect_err("one byte more is refused");
    eprintln!("CreateAccount by the program: {TEN_KIB} B made ({cu} CU); {} B refused: {refused}", TEN_KIB + 1);
    assert!(svm.get_account(&pda(TEN_KIB + 1)).is_none_or(|a| a.data.is_empty()));

    // Growing an account of its own, funded for the largest size beforehand.
    let target = Address::new_unique();
    let rent = svm.minimum_balance_for_rent_exemption(4 * TEN_KIB);
    svm.set_account(target, Account { lamports: rent, data: vec![0; 100], owner: BENCH, executable: false, rent_epoch: 0 }).unwrap();
    let grow = |n: usize| op(GROW, n, vec![AccountMeta::new(target, false)]);
    let refused = send(&mut svm, &payer, &[grow(TEN_KIB + 1)]).expect_err("past 10 KiB in one instruction");
    send(&mut svm, &payer, &[grow(TEN_KIB)]).expect("10 KiB in one instruction");
    send(&mut svm, &payer, &[grow(TEN_KIB), grow(TEN_KIB - 100)]).expect("10 KiB in each of two instructions of one transaction");
    let len = svm.get_account(&target).unwrap().data.len();
    eprintln!("Resize by the program: {} B refused in one instruction ({refused}); grown to {len} B over three instructions", TEN_KIB + 1);
    assert_eq!(len, 100 + 3 * TEN_KIB - 100);

    // The maker's own top-level `CreateAccount`: the results account of 22 responses, five queries.
    let results = Keypair::new();
    let n = pqtlsn_sol_wire::account::request::results_len(22, 5);
    let lamports = svm.minimum_balance_for_rent_exemption(n);
    let mut data = vec![0u8; 52];
    data[..4].copy_from_slice(&0u32.to_le_bytes());
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    data[12..20].copy_from_slice(&(n as u64).to_le_bytes());
    data[20..].copy_from_slice(BENCH.as_ref());
    let ix = Instruction {
        program_id: SYSTEM,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(results.pubkey(), true)],
        data,
    };
    svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&payer.pubkey()), &[&payer, &results], svm.latest_blockhash());
    svm.send_transaction(tx).expect("a top-level CreateAccount of 14,312 bytes");
    assert_eq!((n, svm.get_account(&results.pubkey()).unwrap().data.len()), (14_312, 14_312));
}
