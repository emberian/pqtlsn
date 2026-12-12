//! A seat account with keys the caller names, made by a host that wants one: the attested-seat
//! end to end (`seat/image/e2e`) makes its hostile host's copies with it (a seat of another key
//! naming an attested seat's link key, to replay that seat's quote; a seat at the very address of
//! an attested seat on the host's own validator). `pqtlsn-sol seat create` makes a seat only with
//! keys it draws itself; this is not a seat anyone runs.
//!
//! ```text
//! hostile_seat --profiles FILE --profile NAME --keypair OWNER --pk HEX40 --link-key-hash HEX32 --expiry SLOT [--genesis BASE58]
//! ```
//!
//! Prints the seat's address.

use clap::Parser;
use pqtlsn_sol_client::ctx::{Ctx, Global};
use pqtlsn_sol_client::profile::Res;

/// A seat account with the keys given (a test's hostile host).
#[derive(Parser)]
struct Args {
    #[command(flatten)]
    global: Global,
    /// The release key (`pk_seed || pk_root`, 40 bytes hex).
    #[arg(long)]
    pk: String,
    /// Keccak-256 of the link key the seat account names (32 bytes hex).
    #[arg(long)]
    link_key_hash: String,
    /// The key's last slot (the address follows from it).
    #[arg(long)]
    expiry: u64,
    /// The key's height (`account::seat::HEIGHT`; a seat process's by default).
    #[arg(long, default_value_t = pqtlsn_sol_wire::jorts::SEAT_HEIGHT as u8)]
    height: u8,
    /// The genesis the seat declares (default: the profile's).
    #[arg(long)]
    genesis: Option<String>,
}

fn run(a: &Args) -> Res<String> {
    let ctx = Ctx::load(&a.global)?;
    let pk: [u8; 40] = pqtlsn_crypto::parse_hex_array(&a.pk).ok_or("--pk: 40 bytes of hex")?;
    let lkh: [u8; 32] = pqtlsn_crypto::parse_hex_array(&a.link_key_hash).ok_or("--link-key-hash: 32 bytes of hex")?;
    let genesis = pqtlsn_sol_client::net::addr("genesis", a.genesis.as_deref().unwrap_or(&ctx.profile.genesis))?;
    let owner = ctx.keypair()?;
    let ix = ctx.ix()?;
    let seat = ix.pdas.seat(&owner.address(), &genesis, &pk, a.height, a.expiry, &lkh);
    let landed = ctx.chain.send("create_seat", &[ix.create_seat(owner.address(), &genesis, &pk, a.height, a.expiry, &lkh)], &[&owner])?;
    eprintln!("{}", landed.line());
    Ok(pqtlsn_sol_seat::chain::base58(&seat))
}

fn main() -> std::process::ExitCode {
    match run(&Args::parse()) {
        Ok(seat) => {
            println!("seat {seat}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::from(1)
        }
    }
}
