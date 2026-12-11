//! The one sol-pqtlsn deployment every program built on it reads, fixed at build.
//!
//! The escrow, feeds, the registry sentry, the lockfile attestation and the example consumer read
//! seats and requests of one base program, [`BASE_PROGRAM`]. They take it from no account and no
//! instruction: a program that accepted another base program would have to check it, and a
//! caller's program can hold byte-for-byte copies of real seats and requests. A local validator
//! reset does not change it either: `pqtlsn-sol local up` deploys the base program at the fixed
//! keypair of its build directory, and the apps built for that id keep working.
//!
//! The cluster is bound by the seat account, not by these programs: a seat's address commits to
//! the genesis its owner declared, and `Commit` compares it through the session's context
//! ([`crate::context`]).

use crate::{base58_32, cluster};

/// The base program's id: `SOL_PQTLSN_BASE_PROGRAM` (base58) at build, or [`DEFAULT_BASE_PROGRAM`].
/// Host builds read the same variable; clients take the base program of their profile instead.
pub const BASE_PROGRAM: [u8; 32] = base58_32(
    match option_env!("SOL_PQTLSN_BASE_PROGRAM") {
        Some(s) => s,
        None => DEFAULT_BASE_PROGRAM,
    }
    .as_bytes(),
);

/// The program id of the first cluster of [`cluster::CLUSTERS`] it is deployed on (mainnet's once
/// it is there, devnet's until then).
pub const DEFAULT_BASE_PROGRAM: &str = {
    let mut i = 0;
    loop {
        assert!(i < cluster::CLUSTERS.len(), "no cluster names a program");
        if let Some(p) = cluster::CLUSTERS[i].program {
            break p;
        }
        i += 1;
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_the_first_deployed_cluster() {
        let first = cluster::CLUSTERS.iter().find_map(|c| c.program).unwrap();
        assert_eq!(DEFAULT_BASE_PROGRAM, first);
        if option_env!("SOL_PQTLSN_BASE_PROGRAM").is_none() {
            assert_eq!(BASE_PROGRAM, base58_32(first.as_bytes()));
        }
    }
}
