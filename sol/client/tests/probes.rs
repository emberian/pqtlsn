//! Compute units of each on-chain primitive, measured one at a time in LiteSVM on the probe program
//! (`sol/bench`, built with `cargo-build-sbf --arch v3`). Each figure is
//! `(CU(n) - CU(0)) / n`, so instruction and entry overhead cancel.

use litesvm::LiteSVM;
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;

fn cu(svm: &mut LiteSVM, payer: &Keypair, prog: Address, op: u8, n: u16, input: &[u8]) -> u64 {
    svm.expire_blockhash();
    let mut data = vec![op];
    data.extend(n.to_le_bytes());
    data.extend(input);
    let ix = Instruction { program_id: prog, accounts: vec![], data };
    let tx = Transaction::new_signed_with_payer(
        &[ComputeBudgetInstruction::set_compute_unit_limit(1_400_000), ix],
        Some(&payer.pubkey()),
        &[payer],
        svm.latest_blockhash(),
    );
    let m = svm.send_transaction(tx).unwrap_or_else(|e| panic!("op {op}: {:?} {:?}", e.err, e.meta.logs));
    m.compute_units_consumed
}

#[test]
fn per_primitive_compute_units() {
    let mut svm = LiteSVM::new();
    let prog = Address::new_from_array([0xbe; 32]);
    let so = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_bench.so");
    svm.add_program_from_file(prog, so).unwrap();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    let block: Vec<u8> = (0..64u8).collect();
    let per = |svm: &mut LiteSVM, op: u8, n: u16, input: &[u8]| {
        let a = cu(svm, &payer, prog, op, 0, input);
        let b = cu(svm, &payer, prog, op, n, input);
        (b - a) as f64 / n as f64
    };
    let chacha = per(&mut svm, 0, 64, &block);
    let poly = per(&mut svm, 1, 64, &block);
    let aead = per(&mut svm, 2, 64, &block);
    let merkle = per(&mut svm, 4, 64, &block);
    let hkdf = per(&mut svm, 5, 8, &[]);
    let rw = per(&mut svm, 6, 8, &[]);
    let q = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let mut body = String::from("{\"meta\":{\"note\":\"");
    while body.len() < 900 {
        body.push_str("filler, \\\"x\\\" 12 ");
    }
    body.push_str("\"},\"data\":{\"symbol\":\"DREGG\",\"price\":0.0421}}");
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let mut input = q.encode().to_vec();
    input.extend(resp.as_bytes());
    let extract = per(&mut svm, 3, 4, &input) / resp.len() as f64 * 64.0;
    println!("CU per 64 B: ChaCha20 block {chacha:.0}, Poly1305 {poly:.0}, ChaCha20-Poly1305 (record open) {aead:.0}");
    println!("CU per 64 B: chunk leaf + frontier {merkle:.0}, HTTP+JSON extractor {extract:.0} ({} B response)", resp.len());
    println!("CU: HKDF key+iv {hkdf:.0}; RecordStream read+write {rw:.0}");
    assert!(aead < 6_000.0, "ChaCha20-Poly1305 costs {aead:.0} CU per 64 B, over the 6k gate");
}
