// The clusters the explorer reads, and each program's id there. Devnet's sol-pqtlsn program, mint
// and genesis are the seat page's (seat/web/chain.js CLUSTERS.devnet; test/clusters.test.mjs checks
// they agree). A program with no id here is shown as not deployed on that cluster.

export const CLUSTERS = {
  // Mainnet: crates/pqtlsn-sol-wire/src/cluster.rs MAINNET (test/sources.test.mjs checks); no
  // program is deployed there yet.
  mainnet: {
    label: "Solana mainnet (not deployed yet)",
    // No default endpoint: Solana's public mainnet endpoint refuses requests from web pages
    // (seat/web/chain.js); a reader enters one that serves browsers.
    rpc: "",
    genesis: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    mint: "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump",
    decimals: 6,
    programs: { sol: null, consumer: null, sentry: null, escrow: null, lockfile: null, feeds: null },
  },
  devnet: {
    label: "Solana devnet (the demo deployment)",
    rpc: "https://api.devnet.solana.com",
    genesis: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    mint: "BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB",
    decimals: 6,
    programs: {
      sol: "6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u",
      consumer: "3NENL8B1EwVevvpdJGESUwJYZEfZytBRSSVK2XEcxFjD",
      sentry: "6hQPZnJFR1kEtsKP57nxz5eFpiqvJ19TA1JNANKz4rit",
      escrow: "7kn99Z3T6fQPWWtHrc764MpGcQ8Frce3HHa2VMDVXmwg",
      lockfile: "APbAFZgjaBEi3phcrotKVZKiztaJUziCK1BqxGih6XtQ",
      feeds: "48JNUzSmeY94QRw5Sm8eXCjJfUiToLcXTRG1XNCwZ8gL",
    },
  },
  localnet: {
    label: "a validator on this machine",
    rpc: "http://127.0.0.1:8899",
    genesis: null,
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
