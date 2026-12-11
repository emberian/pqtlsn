//! `pqtlsn_sol_seat::soltx` builds, byte for byte, the transactions `sol/client` builds with
//! `solana-message` 4.6 and `solana-transaction` 4.3: the fixture `data/soltx_fixture.json` was
//! written by `sol/client/examples/soltx_fixture.rs` (instructions, signer seeds, blockhash, and the
//! serialized transaction), and these tests rebuild each transaction from the same inputs.

use pqtlsn_sol_seat::soltx::{self, AccountMeta, Instruction, Keypair};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn arr32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

fn instructions(c: &Value) -> Vec<Instruction> {
    c["instructions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ix| Instruction {
            program: arr32(ix["program"].as_str().unwrap()),
            accounts: ix["accounts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| AccountMeta { address: arr32(a[0].as_str().unwrap()), signer: a[1].as_bool().unwrap(), writable: a[2].as_bool().unwrap() })
                .collect(),
            data: unhex(ix["data"].as_str().unwrap()),
        })
        .collect()
}

fn cases() -> Vec<Value> {
    let doc: Value = serde_json::from_str(include_str!("data/soltx_fixture.json")).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

#[test]
fn transactions_match_sol_client_byte_for_byte() {
    let all = cases();
    assert_eq!(all.len(), 5);
    for c in &all {
        let kps: Vec<Keypair> = c["signer_seeds"].as_array().unwrap().iter().map(|s| Keypair::from_seed(&arr32(s.as_str().unwrap()))).collect();
        let signers: Vec<&Keypair> = kps.iter().collect();
        let bh = arr32(c["blockhash"].as_str().unwrap());
        let ixs = instructions(c);
        let want = unhex(c["transaction"].as_str().unwrap());
        let got = match c["version"].as_str().unwrap() {
            "legacy" => soltx::legacy(&ixs, &signers, &bh).unwrap(),
            _ => soltx::v1(&ixs, &signers, &bh).unwrap(),
        };
        assert_eq!(got.bytes, want, "{} ({})", c["name"], c["version"]);
        println!("{:<42} {:<6} {:>5} B", c["name"].as_str().unwrap(), c["version"].as_str().unwrap(), got.bytes.len());
    }
}

/// A change to any input changes the bytes: the comparison above is not vacuous.
#[test]
fn a_changed_input_changes_the_transaction() {
    let c = &cases()[3];
    let kp = Keypair::from_seed(&arr32(c["signer_seeds"][0].as_str().unwrap()));
    let bh = arr32(c["blockhash"].as_str().unwrap());
    let want = unhex(c["transaction"].as_str().unwrap());
    let mut ixs = instructions(c);
    assert_eq!(soltx::v1(&ixs, &[&kp], &bh).unwrap().bytes, want);
    let last = ixs.len() - 1;
    ixs[last].data[100] ^= 1;
    assert_ne!(soltx::v1(&ixs, &[&kp], &bh).unwrap().bytes, want);
    ixs[last].data[100] ^= 1;
    ixs[last].accounts[2].writable = false;
    assert_ne!(soltx::v1(&ixs, &[&kp], &bh).unwrap().bytes, want);
}
