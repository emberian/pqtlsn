// What both demo pages need of a cluster: its configuration (explorer/clusters.js, and the devnet
// services this project keeps running, sol/DEVNET.md), the explorer's gentle read-only RPC client
// for every read, the generated layouts (checked against the page's manifest), program addresses,
// and transactions signed by a Wallet Standard wallet (seat/web/solana.js), with an extra local key
// where an instruction needs one (a new account's own signature).

import { CLUSTERS } from "../explorer/clusters.js";
import { Rpc } from "../explorer/rpc.js";
import { b58encode, b58decode, b64encode, hex } from "../explorer/codec.js";
import { sha256 } from "../explorer/crypto.js";
import { findProgramAddress, legacyMessage, transaction, rpc as rawRpc, walletStandardWallets } from "../solana.js";

/** The services this project runs on devnet for the demos (sol/DEVNET.md, "Seats and a prover that
 *  stay up", and the keeper). They change when devnet is redeployed; the page is republished then. */
export const SERVICES = {
  devnet: {
    // The bb2 seat: serves api.kraken.com, api.npmjs.org, crates.io, pq.cloudflareresearch.com,
    // api.osv.dev; seat fee 0. Run by the project (ember's machine).
    seat: "Gwsa2AeV6w6dp7HCH6MahKNZAFA9UeS36VXZWwMbg9S2",
    seatTcp: "2.31.77.40:47910",
    seatServers: ["api.kraken.com", "api.npmjs.org", "crates.io", "pq.cloudflareresearch.com", "api.osv.dev"],
    // The pool prover daemon on bb2: claims pool requests naming it (or no prover) for those
    // servers, through the bb2 seat; prover fee 0.
    prover: "9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn",
    // The keeper on bb2: fills every OPEN attestation that accepts the bb2 seat and names the
    // crates.io sentry below, and flags yanks and advisories (keep-wanted and watch).
    keeper: "8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU",
    // The crates.io sentry's admin (the deployer): the sentry is ["sentry", admin].
    sentryAdmin: "4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP",
    osvSentry: "GnGDuSViAptRGtp8PMm2W6tx6utDdur1QZ85faiBHfWW",
    // The builders' wallet these devnet builds pay (SOL_PQTLSN_BUILDER).
    builder: "4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP",
    faucet: "https://faucet.solana.com",
    // The test-DREGG drip (sol/apps/drip.mjs on bb2): 0.001 SOL sent to it earns 1,000 test DREGG,
    // once per wallet. Null until it runs.
    drip: null,
    wallet: "solana:devnet",
  },
  mainnet: { wallet: "solana:mainnet" },
  localnet: { wallet: "solana:localnet" },
};

export const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const pda = (seeds, program) => findProgramAddress(seeds, typeof program === "string" ? b58decode(program) : program);
export async function ata(owner, mint) {
  return (await pda([b58decode(owner), b58decode(TOKEN_2022), b58decode(mint)], ATA_PROGRAM))[0];
}

/** The cluster the address names (`?cluster=devnet|localnet|mainnet`, `rpc=`, and a program id per
 *  name, e.g. `lockfile=`), with its services. Devnet when nothing is named. */
export function clusterFromQuery(q, onWait = () => {}) {
  const name = CLUSTERS[q.get("cluster")] ? q.get("cluster") : "devnet";
  const c = CLUSTERS[name];
  const programs = { ...c.programs };
  for (const k of Object.keys(programs)) if (q.get(k)) programs[k] = q.get(k);
  const services = { ...(SERVICES[name] || {}) };
  for (const k of ["seat", "prover", "keeper", "sentryAdmin", "osvSentry", "builder"]) if (q.get(k)) services[k] = q.get(k);
  const url = q.get("rpc") || c.rpc;
  return { name, ...c, programs, services, url, mint: q.get("mint") || c.mint, rpc: url ? new Rpc(url, { onWait }) : null };
}

/** The generated layouts, each checked against the SHA-256 the page's manifest lists for it
 *  (`<script type="application/json" id="manifest">`, filled by seat/site.mjs). */
export async function loadLayouts(manifest) {
  const out = {};
  for (const [name, path] of [["L", "../explorer/layouts.json"], ["S", "../explorer/layouts-sol.json"]]) {
    const bytes = new Uint8Array(await (await fetch(path, { cache: "no-cache" })).arrayBuffer());
    const want = manifest.files[path.replace("../", "sol/")];
    if (want && hex(sha256(bytes)) !== want) throw new Error(`${path}: its SHA-256 is not the manifest's: refusing to decode with it`);
    out[name] = JSON.parse(new TextDecoder().decode(bytes));
  }
  return out;
}

/** Accounts read fresh (no cache), by address, through the explorer's queue. */
export async function freshAccounts(rpc, addrs) {
  const r = await rpc.call("getMultipleAccounts", [addrs, { encoding: "base64", commitment: "confirmed" }], { maxAgeSlots: -1, slotOf: (v) => v?.context?.slot });
  return r.value.map((a) => (a ? { owner: a.owner, lamports: a.lamports, data: Uint8Array.from(atob(a.data[0]), (c) => c.charCodeAt(0)), executable: a.executable } : null));
}

/** The cluster's genesis hash must be the configuration's: a page pointed at another cluster with
 *  devnet's ids would otherwise read and sign against the wrong chain. */
export async function checkGenesis(cluster) {
  const g = await cluster.rpc.genesis();
  if (cluster.genesis && g !== cluster.genesis) throw new Error(`the endpoint ${cluster.url} serves genesis ${g}, not ${cluster.name}'s ${cluster.genesis}`);
  return g;
}

// --- wallets ------------------------------------------------------------------------------------

/** The Wallet Standard wallets this browser has that sign Solana transactions. */
export const wallets = () => walletStandardWallets(400);

/** Connect wallet `w` for the cluster's chain. Returns a signer: { publicKey, address, label,
 *  signTransactions([tx]) } (several at once where the wallet allows, one prompt). */
export async function connect(w, cluster) {
  const chain = cluster.services.wallet || "solana:devnet";
  const { accounts } = await w.features["standard:connect"].connect();
  const account = accounts.find((a) => !a.chains || a.chains.includes(chain)) || accounts[0];
  if (!account) throw new Error(`${w.name}: no account`);
  const publicKey = new Uint8Array(account.publicKey);
  const sign = w.features["solana:signTransaction"];
  return {
    kind: "wallet", label: `${w.name} (Wallet Standard)`, publicKey, address: b58encode(publicKey), chain,
    async signTransactions(txs) {
      const outs = await sign.signTransaction(...txs.map((transaction) => ({ account, transaction, chain })));
      return outs.map((o) => new Uint8Array(o.signedTransaction));
    },
  };
}

/** A key made here, never stored: an account's own signature (an attestation's address is a key's). */
export async function localKey() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { publicKey, address: b58encode(publicKey), sign: async (msg) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, msg)) };
}

function splitTx(tx) {
  let n = 0, shift = 0, i = 0;
  for (;;) { const b = tx[i++]; n |= (b & 0x7f) << shift; if (!(b & 0x80)) break; shift += 7; }
  return { n, sigAt: i, message: tx.subarray(i + 64 * n) };
}
const keysOf = (message) => {
  // header (3), compact count, keys
  let n = 0, shift = 0, i = 3;
  for (;;) { const b = message[i++]; n |= (b & 0x7f) << shift; if (!(b & 0x80)) break; shift += 7; }
  return Array.from({ length: n }, (_, k) => b58encode(message.subarray(i + 32 * k, i + 32 * k + 32)));
};

/**
 * Sign and send several transactions (each a list of instructions, the wallet paying), the wallet
 * asked once for all of them. `extra[i]` are local keys that also sign transaction i (they sign the
 * message the wallet returns, so a wallet that adds an instruction is still signed for). Each is
 * sent and confirmed in order; `onSent(i, signature)` reports each. Returns the signatures.
 */
export async function sendAll(cluster, signer, txIxs, { extra = [], onSent = () => {}, timeoutMs = 90000 } = {}) {
  const url = cluster.url;
  const { value } = await rawRpc(url, "getLatestBlockhash", [{ commitment: "confirmed" }]);
  const bh = b58decode(value.blockhash);
  const unsigned = txIxs.map((ixs) => {
    const { message, signers } = legacyMessage(signer.publicKey, ixs, bh);
    return transaction(message, signers.map(() => new Uint8Array(64)));
  });
  const signed = await signer.signTransactions(unsigned);
  const sigs = [];
  for (let i = 0; i < signed.length; i++) {
    let tx = signed[i];
    if (extra[i]?.length) {
      const { n, sigAt, message } = splitTx(tx);
      const keys = keysOf(message);
      tx = new Uint8Array(tx);
      for (const k of extra[i]) {
        const at = keys.indexOf(k.address);
        if (at < 0 || at >= n) throw new Error(`${k.address} is not a signer of transaction ${i}`);
        tx.set(await k.sign(message), sigAt + 64 * at);
      }
    }
    if (tx.length > 1232) throw new Error(`transaction ${i} is ${tx.length} bytes, over 1232`);
    const sig = await rawRpc(url, "sendTransaction", [b64encode(tx), { encoding: "base64", preflightCommitment: "confirmed" }]);
    await confirm(url, sig, value.lastValidBlockHeight, timeoutMs);
    sigs.push(sig);
    onSent(i, sig);
  }
  return sigs;
}

async function confirm(url, sig, lastValid, timeoutMs) {
  // Polled every 2 s (not the 0.4 s of a CLI): a public endpoint limits each address.
  for (const end = Date.now() + timeoutMs; Date.now() < end; await new Promise((r) => setTimeout(r, 2000))) {
    const st = (await rawRpc(url, "getSignatureStatuses", [[sig]])).value[0];
    if (st && st.err) throw new Error(`${sig} failed: ${JSON.stringify(st.err)}${refusalWords(st.err)}`);
    if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")) return st;
    const h = await rawRpc(url, "getBlockHeight", [{ commitment: "confirmed" }]);
    if (h > lastValid) throw new Error(`${sig} expired unconfirmed (the blockhash aged out: sign again)`);
  }
  throw new Error(`${sig} not confirmed in ${timeoutMs / 1000} s`);
}

/** A program's refusal code, when a page has words for it (set by each page). */
export const refusals = { words: {} };
function refusalWords(err) {
  const c = err?.InstructionError?.[1]?.Custom;
  return c != null && refusals.words[c] ? ` (code ${c}: ${refusals.words[c]})` : "";
}

/** A link to the explorer's view of an address on this cluster. */
export function explorerLink(cluster, route) {
  const q = cluster.name === "devnet" && !new URLSearchParams(location.search).get("rpc") ? "" : `?cluster=${encodeURIComponent(cluster.name)}${cluster.url !== (CLUSTERS[cluster.name] || {}).rpc ? "&rpc=" + encodeURIComponent(cluster.url) : ""}`;
  return `../explorer/${q}#/${route}`;
}

/** The associated token program's CreateIdempotent of `owner`'s account of `mint` (Token-2022),
 *  `payer` paying: anyone may make anyone's. */
export async function createAtaIx(payer, owner, mint) {
  const k = (a) => (typeof a === "string" ? b58decode(a) : a);
  return { program: b58decode(ATA_PROGRAM), data: Uint8Array.of(1), keys: [
    { key: k(payer), signer: true, writable: true }, { key: await ata(typeof owner === "string" ? owner : b58encode(owner), mint), signer: false, writable: true },
    { key: k(owner), signer: false, writable: false }, { key: k(mint), signer: false, writable: false },
    { key: new Uint8Array(32), signer: false, writable: false }, { key: b58decode(TOKEN_2022), signer: false, writable: false } ] };
}
