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

/// The program id of the first cluster of [`cluster::CLUSTERS`] that names one: mainnet's, fixed
/// before its deploy, so an application's default build is its mainnet build (`sol/DEPLOY.md`,
/// "Verified build"). Devnet and local builds set `SOL_PQTLSN_BASE_PROGRAM`.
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

/// The root an appraisal of the base program `program` was verified under
/// ([`crate::attest::appraisal::ROOT`]): the test PKI's at [`cluster::TEST_ROOT_PROGRAM`], the
/// one id a program built with `attest-test-root` serves, and Intel's at any other. An application
/// that takes answers by image and platform reads appraisals under this root and no other.
#[must_use]
pub const fn attest_root(program: &[u8; 32]) -> [u8; 32] {
    let test = base58_32(cluster::TEST_ROOT_PROGRAM.as_bytes());
    let mut i = 0;
    while i < 32 {
        if program[i] != test[i] {
            return crate::attest::INTEL_ROOT;
        }
        i += 1;
    }
    crate::attest::TEST_ROOT
}

/// [`attest_root`] of [`BASE_PROGRAM`].
pub const ATTEST_ROOT: [u8; 32] = attest_root(&BASE_PROGRAM);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_root_is_read_only_at_the_test_root_program() {
        assert_eq!(attest_root(&base58_32(cluster::TEST_ROOT_PROGRAM.as_bytes())), crate::attest::TEST_ROOT);
        assert_eq!(attest_root(&base58_32(cluster::DEVNET.program.unwrap().as_bytes())), crate::attest::INTEL_ROOT);
        assert_eq!(attest_root(&[0x9d; 32]), crate::attest::INTEL_ROOT);
    }

    #[test]
    fn the_default_is_the_first_deployed_cluster() {
        let first = cluster::CLUSTERS.iter().find_map(|c| c.program).unwrap();
        assert_eq!(DEFAULT_BASE_PROGRAM, first);
        if option_env!("SOL_PQTLSN_BASE_PROGRAM").is_none() {
            assert_eq!(BASE_PROGRAM, base58_32(first.as_bytes()));
        }
    }
}
