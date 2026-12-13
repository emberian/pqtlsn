// The clusters the site knows, and each program's id there: the explorer reads them, the seat page
// (seat/web/chain.js) and the demo pages (sol/apps/lib/chain.js) sign to them. `wallet` is the
// Wallet Standard chain a wallet is asked for. A program with no id here is not deployed on that
// cluster, and nothing is signed to it.

export const CLUSTERS = {
  // Mainnet: sol/wire/src/cluster.rs MAINNET (test/sources.test.mjs checks). The program's id is
  // fixed before its deploy; until its account exists the pages read and send nothing there and
  // say so (explorer.js, seat/web/chain.js).
  mainnet: {
    label: "Solana mainnet",
    // No default endpoint: api.mainnet-beta.solana.com (cluster.rs's, for the CLI) refuses every
    // request that carries a web page's Origin ({"code":403,"message":"Access forbidden"} for any
    // origin but its own explorer's, measured 2026-12-12; the same call without an Origin is
    // answered), and the site ships no provider key. The visitor's own endpoint is kept in their
    // browser (`saveRpc`).
    rpc: "",
    rpcNote: "Solana's public mainnet endpoint refuses requests from web pages: enter your own endpoint. It stays in this browser.",
    genesis: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    wallet: "solana:mainnet",
    // The seat page sends only after the visitor accepts this (the CLI's --mainnet-public-and-upgradeable).
    upgradeAuthority: "9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB",
    notice: "Experimental; upgradeable by its author (9WzXc4Rn…); use at your own risk; every response is public.",
    walletNotice: "Signing with a wallet extension on this page has not been tested with a real wallet yet.",
    mint: "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump",
    decimals: 6,
    programs: { sol: "8MbybwHzHwHD1GKVx1RrnaHtGUE59E6VXcKVi3MdDhPP", consumer: null, sentry: null, escrow: null, lockfile: null, feeds: null },
  },
  devnet: {
    label: "Solana devnet (the demo deployment)",
    rpc: "https://api.devnet.solana.com",
    genesis: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    wallet: "solana:devnet",
    faucet: "https://faucet.solana.com",
    mint: "3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca",
    decimals: 6,
    programs: {
      sol: "FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb",
      consumer: "F2CWb17RGdiMa4DTZxk7LbbNwBh9Zjhza6fMWzXcCsib",
      sentry: "9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P",
      escrow: "33xxZQhFCBv5EnBXLndKUkwqqBp2dHAtTcQK7nt3wTgT",
      lockfile: "3APsKsVfativarp96qeeGXC9GBB9A72pJfcVNQgXSnYX",
      feeds: "EcXhGRQNn24QzLj7tNti3jnps5S1x3pqB7bAeDTQY9zV",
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

// --- the endpoint a page reads through ------------------------------------------------------------
// The visitor chooses it: a link's rpc= for that visit only (never saved: a link must not change
// what this browser reads through afterwards), else the endpoint this browser saved for the cluster
// when the visitor entered it on any of the site's pages (the browser's local storage for this origin: a
// provider's URL with its key stays in the visitor's browser and out of every link the pages make),
// else the cluster's default (none on mainnet). A named cluster's genesis hash is checked against
// whatever endpoint is chosen.

/** The local-storage key of the endpoint saved for cluster `name`. */
export const rpcKey = (name) => `pqtlsn-rpc ${name}`;
const local = () => { try { return globalThis.localStorage || null; } catch { return null; } };

/** Whether `text` names endpoints a page may read through: one or more http(s) URLs, comma-separated
 *  (the seat page takes several). */
export function isEndpointList(text) {
  const parts = String(text ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  return parts.length > 0 && parts.every((u) => { try { const x = new URL(u); return (x.protocol === "https:" || x.protocol === "http:") && !!x.host; } catch { return false; } });
}

/** The first http(s) endpoint URL in `text` (a single URL, or the first of a comma-separated list
 *  saved on the seat page), or `""` when empty. Single-endpoint pages (explorer, escrow, watchtower)
 *  pass this to `Rpc` and `fetch` so a multi-endpoint seat list never breaks them. */
export function firstEndpoint(text) {
  return String(text ?? "").split(",").map((x) => x.trim()).find(Boolean) || "";
}

/** The endpoint saved in this browser for cluster `name`, or null. */
export function savedRpc(name, storage = local()) {
  try { const v = storage?.getItem(rpcKey(name)); return v && isEndpointList(v) ? v : null; } catch { return null; }
}

/** Save `text` as cluster `name`'s endpoint in this browser; an empty one, or the cluster's own
 *  default, forgets it. Throws on anything but http(s) URLs. */
export function saveRpc(name, text, storage = local()) {
  const v = String(text ?? "").trim();
  if (!v || v === CLUSTERS[name]?.rpc) { try { storage?.removeItem(rpcKey(name)); } catch { /* nothing kept */ } return null; }
  if (!isEndpointList(v)) throw new Error("an RPC endpoint is an http(s) URL");
  storage?.setItem(rpcKey(name), v);
  return v;
}

/** The endpoint a page on cluster `name` reads through, and where it came from: `{ url, from }`,
 *  `from` one of "link" (the address's rpc=), "saved" (`saveRpc`), "default", or "none" (mainnet
 *  before the visitor gives one). `q` is the page's URLSearchParams. */
export function chosenRpc(name, q, storage = local()) {
  const linked = q?.getAll ? q.getAll("rpc").filter(Boolean).join(", ") : "";
  if (linked) return { url: linked, from: "link" };
  const saved = savedRpc(name, storage);
  if (saved) return { url: saved, from: "saved" };
  const d = CLUSTERS[name]?.rpc || "";
  return { url: d, from: d ? "default" : "none" };
}

/** An endpoint as a page shows it: scheme and host, its path and query (where a provider puts its
 *  key) left out. */
export function endpointLabel(url) {
  try { const x = new URL(url); return `${x.protocol}//${x.host}${x.pathname.length > 1 || x.search ? "/…" : ""}`; } catch { return String(url || ""); }
}

/** Where the endpoint came from, in words, for the line beside a page's endpoint field. */
export function endpointWords({ url, from }, name) {
  if (from === "none") return CLUSTERS[name]?.rpcNote || "no endpoint: enter one";
  const where = { link: "from this link, for this visit only", saved: "saved in this browser", default: "the page's default" }[from];
  return `reading through ${url.split(",").map((u) => endpointLabel(u.trim())).join(", ")} (${where})`;
}
