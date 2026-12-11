//! Account files for `solana-test-validator --account ADDR FILE`: a DREGG-shaped mint at the mainnet
//! mint address (never on mainnet itself), a token account of `--owner`, the builders' account, and
//! with `--prover ADDR` that key's associated DREGG account (a pool prover's, for its bonds).
//! Prints one `--account ADDR FILE` per file, the validator's flags.
//!
//! ```text
//! cd sol && cargo run -q -p pqtlsn-sol-client --example local_accounts -- --out DIR --owner PUBKEY [--prover PUBKEY]
//! ```

use base64::Engine;
use pqtlsn_sol_client::{dregg_mint, token, token_2022};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::{Path, PathBuf};

fn main() {
    if let Err(e) = run() {
        eprintln!("local_accounts: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let (mut out, mut owner, mut prover) = (None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--out" => out = Some(PathBuf::from(value()?)),
            "--owner" => owner = Some(value()?.parse::<Address>().map_err(|e| format!("--owner: {e}"))?),
            "--prover" => prover = Some(value()?.parse::<Address>().map_err(|e| format!("--prover: {e}"))?),
            other => return Err(format!("unknown argument {other}: --out DIR --owner PUBKEY [--prover PUBKEY]")),
        }
    }
    let out = out.ok_or("--out DIR")?;
    let owner = owner.ok_or("--owner PUBKEY")?;
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let mint = dregg_mint();
    write(&out, "mint.json", &mint, token::mint(&mint, 1_000_000_000_000))?;
    // Fixed addresses (the validator only loads them locally).
    let tok = Keypair::new_from_array([0x71; 32]).pubkey();
    write(&out, "token.json", &tok, token::account(&mint, &owner, 500_000_000_000))?;
    // The builders' account the program's build names (`SOL_PQTLSN_BUILDER`), which a request needs.
    let builders = pqtlsn_sol_client::builder_token();
    write(&out, "builders.json", &builders, token::associated_account(&mint, &pqtlsn_sol_client::builder_owner(), 0))?;
    // A pool prover's associated account, which a checked request's claim posts its bond from.
    if let Some(prover) = prover {
        let ata = pqtlsn_sol_client::associated_token(&prover, &mint);
        write(&out, "prover_token.json", &ata, token::associated_account(&mint, &prover, 500_000_000_000))?;
    }
    Ok(())
}

fn write(out: &Path, name: &str, addr: &Address, data: Vec<u8>) -> Result<(), String> {
    let j = serde_json::json!({
        "pubkey": addr.to_string(),
        "account": {
            "lamports": 10_000_000u64,
            "data": [base64::engine::general_purpose::STANDARD.encode(&data), "base64"],
            "owner": token_2022().to_string(),
            "executable": false,
            "rentEpoch": 0,
            "space": data.len(),
        }
    });
    std::fs::write(out.join(name), j.to_string()).map_err(|e| e.to_string())?;
    println!("--account {addr} {}", out.join(name).display());
    Ok(())
}
