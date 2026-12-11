//! `--cluster NAME`, the mainnet acknowledgement and `--priority-fee`, for every command of
//! `pqtlsn-sol`.
//!
//! [`prepare`] runs first in `main`, over a command's options: it takes `--cluster` and
//! `--mainnet-public-and-upgradeable` out, and fills `--rpc`, `--program`, the mint and the
//! builders' wallet from the named cluster ([`pqtlsn_sol_wire::cluster`]) where the user gave none.
//! [`check_send`] runs in [`crate::rpc::Rpc::send`] before the first transaction an endpoint gets:
//! the endpoint's genesis hash must be the named cluster's, and mainnet's is refused without the
//! acknowledgement, whichever URL or name led there.

use crate::rpc::Res;
use pqtlsn_sol_wire::cluster::{self, Cluster, MAINNET, MAINNET_ACK_FLAG, MAINNET_NOTICE};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

static ACKNOWLEDGED: AtomicBool = AtomicBool::new(false);
static NAMED: OnceLock<Cluster> = OnceLock::new();
static PRIORITY: AtomicU64 = AtomicU64::new(0);

/// Take `--cluster NAME`, `--mainnet-public-and-upgradeable` and `--priority-fee N` out of `args`
/// (a command's options), and for a named cluster fill `--rpc` and `--program` where absent and set
/// `SOL_PQTLSN_DREGG_MINT` and `SOL_PQTLSN_BUILDER` where unset. A mint or builders' wallet in the
/// environment that is not the named cluster's is refused: the program there would refuse it.
///
/// Call it first in `main`, before any thread starts (it sets environment variables).
pub fn prepare(args: &mut Vec<String>) -> Res<()> {
    let mut named = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].strip_prefix("--") {
            Some("cluster") => {
                let n = args.get(i + 1).filter(|v| !v.starts_with("--")).ok_or("--cluster: mainnet or devnet")?.clone();
                named = Some(cluster::named(&n).ok_or_else(|| format!("--cluster {n}: mainnet or devnet"))).transpose()?;
                args.drain(i..i + 2);
            }
            Some("priority-fee") => {
                let n = args.get(i + 1).and_then(|v| v.parse::<u64>().ok()).ok_or("--priority-fee: micro-lamports a compute unit")?;
                PRIORITY.store(n, Ordering::SeqCst);
                args.drain(i..i + 2);
            }
            Some(f) if f == MAINNET_ACK_FLAG => {
                ACKNOWLEDGED.store(true, Ordering::SeqCst);
                args.remove(i);
            }
            _ => i += 1,
        }
    }
    let Some(c) = named else { return Ok(()) };
    let has = |args: &[String], k: &str| args.iter().any(|a| a.strip_prefix("--") == Some(k));
    if !has(args, "rpc") {
        let rpc = c
            .rpc
            .ok_or_else(|| format!("--cluster {}: name your RPC endpoint with --rpc (the client does not choose a provider for you)", c.name))?;
        args.extend(["--rpc".into(), rpc.into()]);
    }
    if !has(args, "program") {
        let p = c.program.ok_or_else(|| format!("sol-pqtlsn is not deployed on {} yet: pass --program", c.name))?;
        args.extend(["--program".into(), p.into()]);
    }
    for (var, want) in [("SOL_PQTLSN_DREGG_MINT", c.mint), ("SOL_PQTLSN_BUILDER", c.builder)] {
        match std::env::var(var) {
            Ok(v) if v != want => return Err(format!("{var}={v} is not {}'s ({want}); unset it", c.name)),
            Ok(_) => {}
            Err(_) => std::env::set_var(var, want),
        }
    }
    let _ = NAMED.set(c);
    Ok(())
}

/// `--priority-fee`: micro-lamports a compute unit (a legacy transaction's `SetComputeUnitPrice`),
/// 0 if not given.
#[must_use]
pub fn priority_fee() -> u64 {
    PRIORITY.load(Ordering::SeqCst)
}

/// The priority fee in lamports of a transaction that asks for `limit` compute units at
/// [`priority_fee`]: what a v1 transaction states, and what a legacy one pays (rounded up).
#[must_use]
pub fn priority_lamports(limit: u32) -> u64 {
    lamports_at(priority_fee(), limit)
}

fn lamports_at(micro_lamports_per_cu: u64, limit: u32) -> u64 {
    (u128::from(micro_lamports_per_cu) * u128::from(limit)).div_ceil(1_000_000) as u64
}

/// Whether the user passed `--mainnet-public-and-upgradeable`.
#[must_use]
pub fn acknowledged() -> bool {
    ACKNOWLEDGED.load(Ordering::SeqCst)
}

/// Before a transaction goes to an endpoint whose genesis hash is `genesis` (base58): refused if a
/// cluster was named and this is not it, and on mainnet without the acknowledgement.
pub fn check_send(genesis: &str) -> Res<()> {
    check(genesis, NAMED.get(), acknowledged())
}

fn check(genesis: &str, named: Option<&Cluster>, acknowledged: bool) -> Res<()> {
    if let Some(c) = named {
        if c.genesis != genesis {
            return Err(format!("--cluster {}: the RPC endpoint serves another cluster (genesis {genesis})", c.name));
        }
    }
    if genesis == MAINNET.genesis && !acknowledged {
        return Err(MAINNET_NOTICE.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_sol_wire::cluster::DEVNET;

    /// A price of 10,000 micro-lamports over the 1.4 M units every transaction asks for is 14,000
    /// lamports; fractions round up; the largest price does not overflow.
    #[test]
    fn a_priority_fee_is_its_price_over_the_limit() {
        assert_eq!(lamports_at(10_000, 1_400_000), 14_000);
        assert_eq!(lamports_at(1, 1_400_000), 2);
        assert_eq!(lamports_at(0, 1_400_000), 0);
        assert_eq!(lamports_at(u64::MAX, 1_000_000), u64::MAX);
    }

    #[test]
    fn mainnet_is_refused_without_the_acknowledgement_whatever_was_named() {
        assert_eq!(check(MAINNET.genesis, None, false), Err(MAINNET_NOTICE.into()));
        assert_eq!(check(MAINNET.genesis, Some(&MAINNET), false), Err(MAINNET_NOTICE.into()));
        assert_eq!(check(MAINNET.genesis, Some(&MAINNET), true), Ok(()));
        assert_eq!(check(MAINNET.genesis, None, true), Ok(()));
        // An endpoint that serves mainnet under a devnet name is refused, acknowledged or not.
        assert!(check(MAINNET.genesis, Some(&DEVNET), true).is_err());
        assert!(check(DEVNET.genesis, Some(&MAINNET), true).is_err());
        assert_eq!(check(DEVNET.genesis, Some(&DEVNET), false), Ok(()));
        assert_eq!(check("a local validator's genesis", None, false), Ok(()));
    }
}
