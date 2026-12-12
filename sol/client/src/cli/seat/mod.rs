//! `pqtlsn-sol seat`: a seat's life on this machine. `create` makes its keys, its account and its
//! profile entry in one step; `run` serves it (the notary daemon with the chain's release rule,
//! posting its releases and settling its fees itself); `signer` holds its keys in a process of their
//! own; `rotate`, `expire` and `close` change its account; `attest` is its attestation in an Intel
//! TDX trust domain; `supervise` runs the attested seat identities of a seat image.

use crate::ctx::{Ctx, Global};
use crate::out::Out;
use crate::profile::Res;
use pqtlsn_sol_seat::soltx::Address;

pub mod attest;
mod create;
mod manage;
mod run;
mod supervise;

pub use create::create;

#[derive(clap::Subcommand)]
pub enum Cmd {
    /// Make a seat: its link key and release key (owner-only seeds in
    /// `$PQTLSN_SOL_HOME/<profile>/seat-<name>/`), its account on the chain (your keypair owns it
    /// and is paid its fees), and its entry in the profile, in one step.
    Create(create::Args),
    /// Serve a seat of the profile: the notary daemon with the chain's release rule. It posts its
    /// releases and settles the fees it is owed itself, through the profile's chain, and runs until
    /// stopped. A seat with an `attested` table is the seat of a trust domain, run as one identity
    /// of a seat image by `seat supervise`.
    Run(run::Args),
    /// Hold a seat's keys in a process of their own, on a Unix socket: its link key signs links and
    /// statements, its release key signs releases only for commitments this process reads on the
    /// chain itself. `seat run` uses it when the seat's `serve.identity` names the socket.
    Signer(run::SignerArgs),
    /// Replace a seat's release key with a new one: signed by the current key and posted in one
    /// step. Stop `seat run` (and `seat signer`) of the seat first; start it again after.
    Rotate(manage::RotateArgs),
    /// End a seat's key now (its owner): no release of it lands from this slot, and no consumer
    /// takes it again.
    Expire(manage::Target),
    /// Close a seat's account (its owner, once no unsettled request names it), its whole rent back,
    /// and an attested seat's record in the same transaction (its rent to the payer it names); each
    /// request it released recorded its owner, who is still paid for them.
    Close(manage::Target),
    /// A seat's attestation in an Intel TDX trust domain: its quote, its registration, its record,
    /// and Intel's collateral the program checks it against.
    #[command(subcommand)]
    Attest(attest::Cmd),
    /// What a seat image's `/init` runs: every attested seat identity its description
    /// (`image.toml`) names, each as its own `seat run`, a spent key replaced by a fresh identity.
    Supervise(supervise::Args),
}

pub fn run(g: &Global, c: Cmd, out: &mut Out) -> Res<()> {
    match c {
        Cmd::Create(a) => create::run(g, a, out),
        Cmd::Run(a) => run::run(g, a, out),
        Cmd::Signer(a) => run::signer(g, a, out),
        Cmd::Rotate(a) => manage::rotate(g, a, out),
        Cmd::Expire(t) => manage::expire(g, t, out),
        Cmd::Close(t) => manage::close(g, t, out),
        Cmd::Attest(c) => attest::run(g, c, out),
        Cmd::Supervise(a) => supervise::supervise(g, a, out),
    }
}

/// `pqtlsn-sol show` of a base-program account that is neither a request nor a seat: an
/// attestation record. `false` for anything else.
pub fn describe(ctx: &Ctx, address: &Address, data: &[u8], out: &mut Out) -> Res<bool> {
    attest::describe(ctx, address, data, out)
}

/// A seat name in a profile: lowercase letters, digits and `-`, at most 32 (it names a directory).
fn check_name(name: &str) -> Res<()> {
    if name.is_empty() || name.len() > 32 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(format!("seat name \"{name}\": 1 to 32 lowercase letters, digits or -"));
    }
    Ok(())
}

/// `1,023`: a count with thousands separated.
pub(crate) fn count(n: u64) -> String {
    n.to_string().as_bytes().rchunks(3).rev().map(|c| std::str::from_utf8(c).expect("digits")).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    /// `pqtlsn-sol seat`, alone.
    #[derive(Parser)]
    struct Seat {
        #[command(subcommand)]
        c: super::Cmd,
    }

    fn parses(args: &[&str]) -> bool {
        Seat::try_parse_from(std::iter::once("seat").chain(args.iter().copied())).is_ok()
    }

    #[test]
    fn the_seat_commands_are_consistent() {
        Seat::command().debug_assert();
    }

    /// What each command needs is refused at parse time when missing, never defaulted.
    #[test]
    fn a_command_without_what_it_needs_is_refused() {
        assert!(parses(&["create", "--name", "mine", "--listen", "0.0.0.0:47910"]));
        assert!(parses(&[
            "create",
            "--name",
            "mine",
            "--listen",
            "0.0.0.0:47910",
            "--server",
            "a.example",
            "--server",
            "b.example",
            "--engine",
            "asymmetric",
            "--min-fee",
            "300"
        ]));
        assert!(!parses(&["create", "--name", "mine", "--listen", "0.0.0.0:47910", "--servers", "a.example"]), "the plural");
        assert!(!parses(&["create", "--listen", "0.0.0.0:47910"]), "no name");
        assert!(!parses(&["create", "--name", "mine", "--listen", "0.0.0.0:47910", "--engine", "garbled"]), "an unknown engine");
        assert!(!parses(&["create", "--name", "mine", "--listen", "0.0.0.0:47910", "--min-fee", "1.0000001"]), "past 6 decimals");
        assert!(parses(&["run", "mine"]) && parses(&["run", "attested", "--identity", "mainnet/1", "--image", "/etc/pqtlsn-sol/image.toml"]));
        assert!(!parses(&["run", "attested", "--identity", "mainnet/1"]), "an identity without its image");
        assert!(!parses(&["run", "attested", "--identity", "mainnet", "--image", "i.toml"]), "an identity without its index");
        assert!(parses(&["supervise"]) && parses(&["supervise", "/stage/etc/pqtlsn-sol/image.toml", "--check-image", "/stage"]));
        assert!(parses(&["signer", "mine", "--socket", "/run/s.sock", "--allow-uid", "1000", "--allow-uid", "1001"]));
        assert!(!parses(&["signer", "mine"]), "no socket");
        assert!(parses(&["attest", "register", "mine", "--quote", "q.bin"]));
        assert!(parses(&["attest", "register", "--create", "--pk", "00", "--link-key-hash", "00", "--expiry", "9", "--quote", "q.bin"]));
        assert!(!parses(&["attest", "register", "--quote", "q.bin"]), "neither a seat nor --create");
        assert!(!parses(&["attest", "register", "--create", "--quote", "q.bin"]), "--create without the TD's keys");
        assert!(!parses(&["attest", "register", "mine", "--create", "--pk", "00", "--link-key-hash", "00", "--expiry", "9", "--quote", "q"]), "both");
        assert!(!parses(&["attest", "register", "mine", "--pk", "00", "--quote", "q.bin"]), "--pk without --create");
        assert!(parses(&["attest", "verify", "mine", "--quote", "q", "--collateral", "c"]));
        assert!(parses(&["attest", "verify", "--pk", "00", "--link-key-hash", "00", "--quote", "q", "--collateral", "c"]));
        assert!(!parses(&["attest", "verify", "--pk", "00", "--quote", "q", "--collateral", "c"]), "half the keys");
        assert!(parses(&["attest", "collateral", "fetch", "--fmspc", "b0c06f000000", "--out", "c.json"]));
        assert!(!parses(&["attest", "collateral", "fetch", "--out", "c.json"]), "no platform");
        assert!(!parses(&["attest", "collateral", "fetch", "--fmspc", "b0c06f000000:cloud", "--out", "c.json"]), "an unknown CA");
        assert!(!parses(&["attest", "collateral", "post", "--collateral", "c.json", "--fmspc", "b0c06f000000"]), "two sources");
        assert!(parses(&["attest", "collateral", "keep", "--fmspc", "b0c06f000000", "--fmspc", "00906ed50000:processor", "--rounds", "1"]));
        assert!(parses(&["rotate", "mine"]) && parses(&["expire", "mine"]) && parses(&["close", "HjSg"]));
    }
}
