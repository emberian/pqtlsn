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
pub mod measurements;
pub mod prover;
pub mod relay;
pub mod request;
pub mod seat;
pub mod sentry;
pub mod show;
pub mod status;
pub mod unseal;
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
    /// Show any sol-pqtlsn account (a request, a seat, a payment, a topic, an attestation), recognised
    /// by its layout.
    Show(show::Args),
    /// Verify a receipt: the notary's checks, then the chain's binding of the response.
    Verify(verify::Args),
    /// Read a sealed answer as its recipient: the pad sealed to your key opened and checked
    /// against the chain's commitments, the response decrypted and the queries read.
    Unseal(unseal::Args),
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
    /// Conditional payments: released to a payee if a web value meets a condition by a deadline, refunded otherwise.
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
    /// The published seat images and platforms (`seat/image/RELEASES.json`), checked from their
    /// evidence, and the lists of every application you administer kept to them.
    #[command(subcommand)]
    Measurements(measurements::Cmd),
    /// Whether a deployment is healthy, from the chain and the daemons' own state: its seats,
    /// Intel's collateral, its wallets, stuck requests, its daemons and the relay's budget. Exits 0
    /// healthy, 1 on a warning, 2 failing; `--watch --on-change <command>` tells you.
    Status(status::Args),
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
        Cmd::Unseal(a) => unseal::run(&g, a, &mut out),
        Cmd::Request(c) => request::run(&g, c, &mut out),
        Cmd::Seat(c) => seat::run(&g, c, &mut out),
        Cmd::Prover(c) => prover::run(&g, c, &mut out),
        Cmd::Relay(a) => relay::run(&g, a, &mut out),
        Cmd::Escrow(c) => escrow::run(&g, c, &mut out),
        Cmd::Feeds(c) => feeds::run(&g, c, &mut out),
        Cmd::Lockfile(c) => lockfile::run(&g, c, &mut out),
        Cmd::Sentry(c) => sentry::run(&g, c, &mut out),
        Cmd::Consumer(c) => consumer::run(&g, c, &mut out),
        Cmd::Measurements(c) => measurements::run(&g, c, &mut out),
        Cmd::Status(a) => status::run(&g, a, &mut out),
    };
    out.finish(r)
}

/// A date for an option: `YYYY-MM-DD` (midnight UTC) or Unix seconds.
pub fn parse_date(s: &str) -> Result<i64, String> {
    if let Ok(n) = s.parse::<i64>() {
        return Ok(n);
    }
    let bad = || format!("{s}: a date is YYYY-MM-DD or Unix seconds");
    let mut it = s.split('-');
    let (Some(y), Some(m), Some(d), None) = (it.next(), it.next(), it.next(), it.next()) else { return Err(bad()) };
    let (y, m, d): (i64, i64, i64) = (y.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?, d.parse().map_err(|_| bad())?);
    if y.to_string().len() != 4 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(bad());
    }
    // Days from 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok((era * 146_097 + doe - 719_468) * 86_400)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn the_command_tree_is_consistent() {
        super::Cli::command().debug_assert();
    }

    #[test]
    fn dates_are_days_or_seconds() {
        assert_eq!(super::parse_date("1970-01-01"), Ok(0));
        assert_eq!(super::parse_date("2026-08-12"), Ok(1_786_492_800), "Intel's TCB date of the GCP machines, 2026-12-12");
        assert_eq!(super::parse_date("2024-03-13"), Ok(1_710_288_000));
        assert_eq!(super::parse_date("1786492800"), Ok(1_786_492_800));
        assert!(super::parse_date("2026-13-01").is_err() && super::parse_date("26-08-12").is_err() && super::parse_date("2026-08").is_err());
    }

    #[test]
    fn an_unknown_option_is_refused() {
        use clap::Parser;
        assert!(super::Cli::try_parse_from(["pqtlsn-sol", "show", "11111111111111111111111111111111", "--no-such-flag"]).is_err());
    }
}
