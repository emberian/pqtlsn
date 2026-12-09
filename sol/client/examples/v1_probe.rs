//! Does a cluster accept a v1 transaction (SIMD-0385) over 1,232 bytes? Sends one, carrying
//! `--bytes` of instruction data to the SPL memo program, and prints its size, the compute units
//! it used and its signature.
//!
//! ```text
//! cargo run --example v1_probe -- --rpc URL --keypair FILE [--bytes 3900] [--airdrop LAMPORTS]
//! ```

use pqtlsn_sol_client::{rpc::Rpc, v1_transaction};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

const MEMO: Address = Address::from_str_const("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");

fn arg(args: &[String], k: &str) -> Option<String> {
    args.iter().position(|a| a == k).and_then(|i| args.get(i + 1).cloned())
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let rpc = Rpc::new(&arg(&args, "--rpc").ok_or("--rpc")?);
    let path = arg(&args, "--keypair").ok_or("--keypair")?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let bytes: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let payer = Keypair::new_from_array(bytes[..32].try_into().map_err(|_| "not a keypair")?);
    let n: usize = arg(&args, "--bytes").map_or(Ok(3900), |s| s.parse()).map_err(|_| "--bytes")?;
    if let Some(l) = arg(&args, "--airdrop") {
        rpc.airdrop(&payer.pubkey(), l.parse().map_err(|_| "--airdrop")?)?;
    }
    // The memo program needs UTF-8 and the signer named as an account.
    let data: Vec<u8> = (0..n).map(|i| b'a' + (i % 26) as u8).collect();
    let ix = Instruction { program_id: MEMO, accounts: vec![AccountMeta::new_readonly(payer.pubkey(), true)], data };
    let tx = v1_transaction(&[ix], &[&payer], rpc.latest_blockhash()?)?;
    let wire = wincode::serialize(&tx).map_err(|e| e.to_string())?;
    println!("v1 transaction: {} B, {n} B of memo data, version byte {} (message first, signatures last)", wire.len(), wire[0]);
    let cu = rpc.send(&wire, "confirmed")?;
    println!("landed: {cu} CU, signature {}", tx.signatures[0]);
    Ok(())
}
