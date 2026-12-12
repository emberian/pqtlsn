// The clusters the site knows, and each program's id there: the explorer reads them, the seat page
// (seat/web/chain.js) and the demo pages (sol/apps/lib/chain.js) sign to them. `wallet` is the
// Wallet Standard chain a wallet is asked for. A program with no id here is not deployed on that
// cluster, and nothing is signed to it.

export const CLUSTERS = {
  // Mainnet: sol/wire/src/cluster.rs MAINNET (test/sources.test.mjs checks); no
  // program is deployed there yet.
  mainnet: {
    label: "Solana mainnet (not deployed yet)",
    // No default endpoint: api.mainnet-beta.solana.com (cluster.rs's, for the CLI) refuses a
    // request that carries a web page's Origin (HTTP 403 in Chromium, 415 to curl; 2026-12-10).
    rpc: "",
    rpcNote: "Solana's public mainnet endpoint refuses requests from web pages: enter one that serves browsers.",
    genesis: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    wallet: "solana:mainnet",
    // Once a program is deployed here, the seat page sends only after the visitor accepts this (the
    // CLI's --mainnet-public-and-upgradeable).
    upgradeAuthority: "9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB",
    notice: "Experimental; upgradeable by its author (9WzXc4Rn…); use at your own risk; every response is public.",
    walletNotice: "Signing with a wallet extension on this page has not been tested with a real wallet yet.",
    mint: "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump",
    decimals: 6,
    programs: { sol: null, consumer: null, sentry: null, escrow: null, lockfile: null, feeds: null },
  },
  devnet: {
    label: "Solana devnet (the demo deployment)",
    rpc: "https://api.devnet.solana.com",
    genesis: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    wallet: "solana:devnet",
    faucet: "https://faucet.solana.com",
    mint: "BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB",
    decimals: 6,
    programs: {
      sol: "4K4rD8YTtMUHm4SSk9YgRTGjw1TsYoNsAtrbHFATKjbo",
      consumer: "E167DTttZqjRtA3JoDbiEkGAJxWDY7p4Le617rsF4rb6",
      sentry: "7zpU9d9rzAL6kjNGETQzRMHEgrW9FaH6bw2n5r5dEG64",
      escrow: "BpYwJ6CLssNFn2KYkDM5A3whLV1LXYtsC6AadPWkzPX5",
      lockfile: "5vxpm1W22NVMrDiBfbtvswNUsq6H5iAqxbJiL1bnmWva",
      feeds: "4HRAKNEJkThqGALMzhMGhZ5nQVRyBYYb63F9E2MyVpU9",
    },
  },
  localnet: {
    label: "a validator on this machine",
    rpc: "http://127.0.0.1:8899",
    genesis: null,
    wallet: "solana:localnet",
    airdrop: true,
    mint: null,
    decimals: 6,
    programs: { sol: null, consumer: null, sentry: null, escrow: null, lockfile: null, feeds: null },
  },
};

/** What each program is, in a line. */
export const PROGRAMS = {
  sol: "sol-pqtlsn: requests, seats, the response opened on-chain",
  consumer: "the example consumer program (reads a request's answer)",
  sentry: "the registry sentry: what crates.io said, per version, with alarms",
  escrow: "escrow",
  lockfile: "lockfile attestations",
  feeds: "feeds",
};
