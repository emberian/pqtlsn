//! `pqtlsn-sol`: everything sol-pqtlsn does on Solana, one program with groups.
//!
//! Every command reads its cluster, programs, keypair and commitment from a profile
//! ([`crate::profile`]); `--help` works at every level; an unknown option is refused; `--json`
//! prints one object and nothing else on stdout ([`crate::out`]).

use crate::ctx::Global;
use crate::out::Out;
use clap::{Parser, Subcommand};
use std::process::ExitCode;

pub mod ask;
pub mod consumer;
pub mod escrow;
pub mod feeds;
pub mod init;
pub mod local;
pub mod lockfile;
pub mod prover;
pub mod relay;
pub mod request;
pub mod seat;
pub mod sentry;
pub mod show;
pub mod verify;

/// sol-pqtlsn on Solana: ask the chain for a web value, run a seat or a prover, and the
/// applications built on it (escrow, feeds, the lockfile watchtower, the registry sentry).
///
/// Start with `pqtlsn-sol local up` (a validator on this machine with everything deployed) or
/// `pqtlsn-sol init --cluster devnet`.
#[derive(Parser)]
#[command(name = "pqtlsn-sol", version = crate::VERSION, propagate_version = true, arg_required_else_help = true)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Write a profile for a cluster: its endpoints, genesis hash, programs and your keypair, and
    /// create the keypair's DREGG account.
    Init(init::Args),
    /// A validator on this machine with every program deployed, a funded payer and a seat.
    #[command(subcommand)]
    Local(local::Cmd),
    /// Ask the chain for a value from a web page, as your own prover: create the request, run the
    /// session with the seat, commit, open, settle and close.
    Ask(ask::Args),
    /// Show any sol-pqtlsn account (a request, a seat, a bet, a topic, an attestation), recognised
    /// by its layout.
    Show(show::Args),
    /// Verify a receipt: the notary's checks, then the chain's binding of the response.
    Verify(verify::Args),
    /// A request's single steps (for scripts and for what `ask` does not cover).
    #[command(subcommand)]
    Request(request::Cmd),
    /// Create, run and retire a seat; its attestation in a trust domain.
    #[command(subcommand)]
    Seat(seat::Cmd),
    /// Answer other people's requests for their fees.
    #[command(subcommand)]
    Prover(prover::Cmd),
    /// A relay for provers without a public address, for anyone: it admits a prover that proves
    /// its key may commit an OPEN request (or, with `--provers`, the provers a file lists).
    Relay(relay::Args),
    /// Two-sided bets settled by a web value.
    #[command(subcommand)]
    Escrow(escrow::Cmd),
    /// Feeds: topics, sponsorships, readings.
    #[command(subcommand)]
    Feeds(feeds::Cmd),
    /// The lockfile watchtower: attest a program's Cargo.lock entries against crates.io.
    #[command(subcommand)]
    Lockfile(lockfile::Cmd),
    /// The registry sentry: what a registry served, recorded and contradicted.
    #[command(subcommand)]
    Sentry(sentry::Cmd),
    /// The example consumer program.
    #[command(subcommand)]
    Consumer(consumer::Cmd),
}

/// Parse, run, print, exit.
#[must_use]
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut out = Out::new(cli.global.json);
    let g = cli.global;
    let r = match cli.cmd {
        Cmd::Init(a) => init::run(&g, a, &mut out),
        Cmd::Local(c) => local::run(&g, c, &mut out),
        Cmd::Ask(a) => ask::run(&g, a, &mut out),
        Cmd::Show(a) => show::run(&g, a, &mut out),
        Cmd::Verify(a) => verify::run(&g, a, &mut out),
        Cmd::Request(c) => request::run(&g, c, &mut out),
        Cmd::Seat(c) => seat::run(&g, c, &mut out),
        Cmd::Prover(c) => prover::run(&g, c, &mut out),
        Cmd::Relay(a) => relay::run(&g, a, &mut out),
        Cmd::Escrow(c) => escrow::run(&g, c, &mut out),
        Cmd::Feeds(c) => feeds::run(&g, c, &mut out),
        Cmd::Lockfile(c) => lockfile::run(&g, c, &mut out),
        Cmd::Sentry(c) => sentry::run(&g, c, &mut out),
        Cmd::Consumer(c) => consumer::run(&g, c, &mut out),
    };
    out.finish(r)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn the_command_tree_is_consistent() {
        super::Cli::command().debug_assert();
    }

    #[test]
    fn an_unknown_option_is_refused() {
        use clap::Parser;
        assert!(super::Cli::try_parse_from(["pqtlsn-sol", "show", "11111111111111111111111111111111", "--no-such-flag"]).is_err());
    }
}
