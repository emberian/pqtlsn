//! The Solana clusters the clients know by name (`pqtlsn-sol init --cluster`), and the notice a
//! client shows before it sends anything to mainnet.
//!
//! A cluster is recognised by its genesis hash, never by its RPC URL: a client that sends a
//! transaction first asks its endpoint for `getGenesisHash`, and on mainnet's it refuses unless the
//! user acknowledged [`MAINNET_NOTICE`] when they wrote the profile (`pqtlsn-sol init --cluster
//! mainnet`), whatever URL the profile names.
//!
//! The page's tables (`seat/web/chain.js`, `explorer/clusters.js`) hold the same ids.

/// A cluster the clients know by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cluster {
    /// `mainnet` or `devnet`.
    pub name: &'static str,
    /// The genesis hash (base58), which identifies the cluster.
    pub genesis: &'static str,
    /// The public RPC endpoint used when the user names none; `None` where the user must name one
    /// (mainnet: the client does not choose a provider for its user).
    pub rpc: Option<&'static str>,
    /// The sol-pqtlsn program id, or `None` where it is not deployed.
    pub program: Option<&'static str>,
    /// The DREGG mint the program on this cluster was built for (`SOL_PQTLSN_DREGG_MINT`).
    pub mint: &'static str,
    /// The builders' wallet the program on this cluster was built for (`SOL_PQTLSN_BUILDER`).
    pub builder: &'static str,
    /// The program's upgrade authority, where it is fixed.
    pub upgrade_authority: Option<&'static str>,
    /// The applications built on this cluster's sol-pqtlsn program, where they are deployed.
    pub apps: Apps,
}

/// The ids of the applications deployed beside a cluster's sol-pqtlsn program, each built for it
/// (`SOL_PQTLSN_BASE_PROGRAM`); `None` where one is not deployed. `pqtlsn-sol init` writes them
/// into a profile that takes the cluster's base program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Apps {
    pub escrow: Option<&'static str>,
    pub lockfile: Option<&'static str>,
    pub sentry: Option<&'static str>,
    pub feeds: Option<&'static str>,
    pub consumer: Option<&'static str>,
}

/// Solana mainnet-beta. The program's id is fixed before its deploy (`sol/DEPLOY.md`, "Mainnet"), so
/// the applications' default build reads it (`crate::deployment`) and a verified build of a commit is
/// its default build. Until the program is deployed its account does not exist, and a client says so
/// before it reads or sends anything there.
pub const MAINNET: Cluster = Cluster {
    name: "mainnet",
    genesis: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    rpc: None,
    program: Some("8MbybwHzHwHD1GKVx1RrnaHtGUE59E6VXcKVi3MdDhPP"),
    mint: "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump",
    builder: crate::account::request::BUILDER_OWNER_MAINNET,
    upgrade_authority: Some("9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB"),
    apps: Apps { escrow: None, lockfile: None, sentry: None, feeds: None, consumer: None },
};

/// Solana devnet: the demo deployment of `sol/DEVNET.md`, whose ids move when it is redeployed.
pub const DEVNET: Cluster = Cluster {
    name: "devnet",
    genesis: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    rpc: Some("https://api.devnet.solana.com"),
    program: Some("FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb"),
    mint: "3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca",
    builder: "4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP",
    upgrade_authority: Some("4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP"),
    apps: Apps {
        escrow: Some("33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT"),
        lockfile: Some("3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX"),
        sentry: Some("9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P"),
        feeds: Some("EcXhGRQNn24QzLj7tNti3jnps5S1x3pqB7bAeDTQY9zV"),
        consumer: Some("F2CWb17RGdiMa4DTZxk7LbbNwBh9Zjhza6fMWzXcCsib"),
    },
};

/// The one program id at which a program built with `attest-test-root` (the test PKI's root in
/// place of Intel's, whose private key is in this repository) serves attested-seat instructions:
/// the base58 of `SHA-256("pqtlsn/test-root-program/v1")`. Nobody holds a private key for it, and
/// a program is first deployed with its own account's signature, so such a build cannot be
/// deployed on any cluster: only LiteSVM and a local validator started with
/// `--bpf-program <this id> <file>` can load it. The build fails if it names another id
/// (`sol/program/src/attest.rs`; review A4).
pub const TEST_ROOT_PROGRAM: &str = "2R28yRKkPJYvzmhcDJ9QNURxy2Z4RMsMEpuZ4fRku7pL";

/// Every named cluster.
pub const CLUSTERS: [Cluster; 2] = [MAINNET, DEVNET];

/// The cluster called `name`.
#[must_use]
pub fn named(name: &str) -> Option<Cluster> {
    CLUSTERS.into_iter().find(|c| c.name == name)
}

/// What a client prints before it writes a mainnet profile, and when it refuses to send to mainnet
/// under a profile that did not acknowledge it.
pub const MAINNET_NOTICE: &str = "this RPC endpoint serves Solana mainnet. sol-pqtlsn on mainnet is experimental and \
upgradeable by its author (upgrade authority 9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB): an upgrade can change \
what the program does with the tokens a request escrows. Every response a request opens is public, on-chain, \
forever. Use it at your own risk. A profile that sends there is written by `pqtlsn-sol init --cluster mainnet`, \
which asks you to acknowledge this.";

#[cfg(test)]
mod tests {
    use super::*;

    /// The test-root program id is the hash of its label (so nobody chose a key for it), and is
    /// no named cluster's program.
    #[test]
    fn test_root_program_is_the_hash_of_its_label() {
        const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut n = pqtlsn_crypto::sha2::sha256(b"pqtlsn/test-root-program/v1");
        let (mut out, mut len) = ([0u8; 44], 0);
        while n.iter().any(|&b| b != 0) {
            let mut rem = 0u32;
            for b in &mut n {
                let v = (rem << 8) | u32::from(*b);
                *b = (v / 58) as u8;
                rem = v % 58;
            }
            out[len] = ALPHABET[rem as usize];
            len += 1;
        }
        out[..len].reverse();
        assert_eq!(core::str::from_utf8(&out[..len]).unwrap(), TEST_ROOT_PROGRAM, "no leading zero byte in this hash");
        assert!(CLUSTERS.iter().all(|c| c.program != Some(TEST_ROOT_PROGRAM)));
    }

    #[test]
    fn mainnet_is_the_pinned_mint_builders_and_program_and_the_applications_default() {
        let m = named("mainnet").unwrap();
        assert_eq!(m.mint, "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump");
        assert_eq!(m.builder, "J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G");
        assert_eq!((m.program, m.rpc), (Some("8MbybwHzHwHD1GKVx1RrnaHtGUE59E6VXcKVi3MdDhPP"), None));
        // An application built with no SOL_PQTLSN_BASE_PROGRAM reads mainnet's program.
        assert_eq!(crate::deployment::DEFAULT_BASE_PROGRAM, "8MbybwHzHwHD1GKVx1RrnaHtGUE59E6VXcKVi3MdDhPP");
        assert_eq!(m.apps, Apps { escrow: None, lockfile: None, sentry: None, feeds: None, consumer: None });
        assert!(MAINNET_NOTICE.contains("init --cluster mainnet"));
        assert_eq!(named("testnet"), None);
    }
}
