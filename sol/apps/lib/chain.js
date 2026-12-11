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
import { h, money, tokens } from "./ui.js";

/** The services this project runs on devnet for the demos (sol/DEVNET.md, "Seats and a prover that
 *  stay up", and the keeper). They change when devnet is redeployed; the page is republished then. */
export const SERVICES = {
  devnet: {
    // The bb2 seat: serves api.kraken.com, api.npmjs.org, crates.io, pq.cloudflareresearch.com,
    // api.osv.dev; seat fee 0. Run by the project (ember's machine).
    seat: "DKvRkbZz5sXGv9ofkndQGs6NyywznuBZnATbmzesA7NT",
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

/** The link parameters that once replaced a named cluster's program ids, mint and services. A
 *  named cluster takes none of them now (the page names the ones a link tried, so the attempt is
 *  visible); a custom deployment is entered on the page, never from a link. */
export const LINK_IDS = ["program", "sol", "consumer", "sentry", "escrow", "lockfile", "feeds", "mint", "seat", "seatTcp", "prover", "keeper", "sentryAdmin", "osvSentry", "builder", "drip"];

/** Where this tab keeps a custom deployment the visitor entered and confirmed (sessionStorage: this
 *  tab only, and no link can write it). */
export const CUSTOM_KEY = "pqtlsn-custom-deployment";
const customStore = () => { try { return globalThis.sessionStorage || null; } catch { return null; } };

/**
 * The cluster a page works on. `?cluster=devnet` (or nothing) and `?cluster=mainnet` are the
 * project's clusters: their program ids, mint and services are the constants above
 * (explorer/clusters.js and SERVICES), and nothing in the address changes them; `rpc=` only picks
 * the endpoint (whose genesis must be the cluster's). Any other `cluster=` (localnet, custom) is a
 * custom deployment: its endpoint, ids and mint are the ones the visitor typed into this page and
 * confirmed (customSetup), kept in this tab, with no services and none of the project's labels.
 * `ignored` lists the parameters of the address that tried to set ids or services.
 */
export function clusterFromQuery(q, onWait = () => {}) {
  const ignored = LINK_IDS.filter((k) => q.has(k));
  const asked = q.get("cluster");
  if (!asked || asked === "devnet" || asked === "mainnet") {
    const name = asked || "devnet";
    const c = CLUSTERS[name];
    const url = q.get("rpc") || c.rpc;
    return Object.freeze({ name, custom: false, ...c, programs: Object.freeze({ ...c.programs }), services: Object.freeze({ ...SERVICES[name] }), url, mint: c.mint,
      rpc: url ? new Rpc(url, { onWait }) : null, ignored });
  }
  let d = null;
  try { d = JSON.parse(customStore()?.getItem(CUSTOM_KEY) || "null"); } catch { d = null; }
  const programs = Object.fromEntries(Object.keys(CLUSTERS.devnet.programs).map((k) => [k, d?.programs?.[k] || null]));
  const url = d?.rpc || null;
  return Object.freeze({ name: "custom", custom: true, label: "a custom deployment entered in this tab", genesis: null, programs: Object.freeze(programs),
    services: Object.freeze({ wallet: d?.wallet || "solana:localnet" }), url, mint: d?.mint || null, rpc: url ? new Rpc(url, { onWait }) : null, ignored, entered: !!d });
}

const isKey = (s) => { try { return b58decode(s).length === 32; } catch { return false; } };

/**
 * The custom deployment's form, in `box`: the visitor types or pastes an endpoint, the program ids
 * `need` names and a mint, and confirms that these are not the project's programs. Nothing here is
 * filled from the address. Confirming keeps them in this tab and reloads the page.
 */
export function customSetup(box, cluster, need, h) {
  const fields = { rpc: h("input", { class: "wide", spellcheck: "false", autocomplete: "off", value: cluster.url || "", placeholder: "http://127.0.0.1:8899" }) };
  for (const k of need) fields[k] = h("input", { class: "wide", spellcheck: "false", autocomplete: "off", value: cluster.programs[k] || "" });
  fields.mint = h("input", { class: "wide", spellcheck: "false", autocomplete: "off", value: cluster.mint || "" });
  const ack = h("input", { type: "checkbox", id: "custom-ack" });
  const err = h("p", { class: "bad" });
  const use = () => {
    const d = { rpc: fields.rpc.value.trim(), programs: {}, mint: fields.mint.value.trim() };
    if (!/^https?:\/\/\S+$/.test(d.rpc)) throw new Error("the endpoint: an http(s) URL");
    for (const k of need) { const v = fields[k].value.trim(); if (!isKey(v)) throw new Error(`${k}: not an address`); d.programs[k] = v; }
    if (!isKey(d.mint)) throw new Error("the mint: an address (every amount is read at its decimals)");
    for (const [n, c] of Object.entries(CLUSTERS)) for (const [k, v] of Object.entries(d.programs)) if (v && c.programs[k] === v) throw new Error(`${k} ${v} is ${n}'s own program: open the page on ${n} instead (?cluster=${n})`);
    if (!ack.checked) throw new Error("confirm that these are not the project's programs");
    customStore()?.setItem(CUSTOM_KEY, JSON.stringify(d));
    location.reload();
  };
  box.replaceChildren(h("div", { class: "custom" },
    h("h2", {}, "A custom deployment: NOT the project's programs"),
    h("p", {}, "This page is on a cluster it does not know. Type or paste the endpoint and the program ids yourself, from someone you trust: the page signs nothing to a program until you confirm here, and a link can neither fill these fields nor confirm them. The project's labels (its seat, its prover, its sentry) never appear in this mode."),
    h("div", { class: "form" }, h("label", {}, "RPC endpoint", fields.rpc), need.map((k) => h("label", {}, `${k} program id`, fields[k])), h("label", {}, "token mint (DREGG's counterpart here)", fields.mint)),
    h("p", {}, h("label", {}, ack, " These are not the project's programs. I entered them myself and I trust whoever deployed them with what my wallet signs to them.")),
    h("button", { onclick: () => { try { use(); } catch (e) { err.textContent = e.message; } } }, "Use this deployment"), " ",
    h("button", { onclick: () => { customStore()?.removeItem(CUSTOM_KEY); location.search = ""; } }, "Leave: back to devnet"), err));
}

/** The words a page shows above everything about its cluster: the project's (devnet or mainnet,
 *  with any link parameter it ignored named), or a custom deployment, in a visibly different box. */
export function clusterBanner(cluster, devnetWords, h) {
  const ignored = cluster.ignored.length ? h("div", { class: "bad" }, `This link tried to set ${cluster.ignored.map((k) => k + "=").join(", ")}: ignored. On ${cluster.name === "custom" ? "a custom deployment" : cluster.name} the program ids, the mint and the project's services are built into this page; no link changes them.`) : null;
  if (cluster.custom) {
    const known = Object.entries(cluster.programs).filter(([, v]) => v);
    return h("div", { class: "custom" }, h("b", {}, "CUSTOM DEPLOYMENT: not the project's programs. "),
      cluster.entered ? [`Entered in this tab: endpoint ${cluster.url}; `, known.map(([k, v]) => `${k} ${v}`).join("; "), cluster.mint ? `; mint ${cluster.mint}` : "", ". No label on this page vouches for anyone here."] : "Nothing entered yet (below).", ignored);
  }
  const rpcNote = cluster.url && cluster.url !== CLUSTERS[cluster.name].rpc ? ` Reading through ${cluster.url} (from the address), not the page's default endpoint; its genesis hash is checked, the program ids are the page's own.` : "";
  return h("div", {}, cluster.name === "devnet" ? devnetWords : cluster.name === "mainnet" ? "Mainnet: no program of sol-pqtlsn is deployed there yet; this page reads and signs nothing until it is." : "", rpcNote, ignored);
}

// --- what a page asks a wallet to sign ----------------------------------------------------------

export const SYSTEM = "11111111111111111111111111111111";
/** Token-2022's associated account (the ImmutableOwner extension): 170 bytes. */
const ATA_LEN = 170;

/** Every program a transaction may name on this cluster, with its words: the cluster's own (from
 *  the page's constants, or the visitor's entry on a custom deployment) and the three system ones. */
export function knownPrograms(cluster) {
  const own = cluster.custom ? "entered in this tab, NOT the project's" : `the project's, ${cluster.name}`;
  const m = { [SYSTEM]: "the System program", [ATA_PROGRAM]: "the associated token account program", [TOKEN_2022]: "Token-2022" };
  for (const [k, v] of Object.entries(cluster.programs)) if (v) m[v] = `${PROGRAM_WORDS[k] || k} (${own})`;
  return m;
}
const PROGRAM_WORDS = { sol: "sol-pqtlsn", consumer: "the example consumer", sentry: "the registry sentry", escrow: "the escrow", lockfile: "lockfile attestations", feeds: "feeds" };
const le64 = (d, at) => new DataView(d.buffer, d.byteOffset + at, 8).getBigUint64(0, true);

/**
 * What `txIxs` (each a list of instructions, `payer` paying) can take from the payer, in figures:
 * every program by full id (and refused when it is not one this cluster knows), the payer's own
 * accounts each transaction makes writable, and the most that can leave the payer. `spend` is what
 * the page knows its program instructions take: `tokens` (base units), `lamports`, `rentBytes`
 * (accounts the program creates with the payer's lamports) and `words`. System transfers and
 * account creations from the payer, associated-account creations and fees are counted here from
 * the instructions themselves. `rent(len)` is the rent of `len` bytes.
 */
export async function summarize(cluster, payer, txIxs, spend, rent) {
  const known = knownPrograms(cluster);
  const me = b58encode(payer);
  const mine = new Map([[me, "your wallet (fee payer)"]]);
  if (cluster.mint) mine.set(b58encode(await ata(me, cluster.mint)), "your token account");
  let lamports = BigInt(spend.lamports || 0), atas = 0;
  for (const n of spend.rentBytes || []) lamports += BigInt(await rent(n));
  const txs = txIxs.map((ixs, i) => {
    const programs = [], writable = new Set(), signers = new Set([me]);
    for (const ix of ixs) {
      const p = b58encode(ix.program);
      if (!known[p]) throw new Error(`transaction ${i + 1} names program ${p}, which is not ${cluster.custom ? "one entered for this deployment" : `one of ${cluster.name}'s built into this page`}: refusing to ask your wallet to sign it`);
      if (!programs.includes(p)) programs.push(p);
      for (const k of ix.keys) {
        const a = b58encode(k.key);
        if (k.signer) signers.add(a);
        if (k.writable && mine.has(a)) writable.add(a);
      }
      if (p === SYSTEM && b58encode(ix.keys[0]?.key || new Uint8Array(32)) === me && (ix.data[0] === 0 || ix.data[0] === 2) && ix.data.length >= 12) lamports += le64(ix.data, 4);
      if (p === ATA_PROGRAM && b58encode(ix.keys[0].key) === me) atas++;
    }
    writable.add(me);
    lamports += 5000n * BigInt(signers.size);
    return { programs: programs.map((p) => ({ id: p, words: known[p] })), writable: [...writable].map((a) => ({ address: a, words: mine.get(a) })) };
  });
  if (atas) lamports += BigInt(atas) * BigInt(await rent(ATA_LEN));
  return { txs, lamports, tokens: BigInt(spend.tokens || 0), words: spend.words || "", custom: cluster.custom };
}

/** The cluster's token mint, read: a Token-2022 mint account, and its decimals (byte 44), which
 *  every amount a page parses, shows or summarises is read at (`ui.js` `money`). The programs read
 *  the same byte and transfer with it (`TransferChecked`), so a page that assumed six would show a
 *  zero-decimal stake of a million tokens as one. */
export async function loadMint(cluster) {
  if (!cluster.mint) throw new Error("no token mint on this cluster");
  const [m] = await freshAccounts(cluster.rpc, [cluster.mint]);
  if (!m || m.owner !== TOKEN_2022 || m.data.length < 82 || m.data[45] !== 1) throw new Error(`${cluster.mint} is not an initialized Token-2022 mint on this endpoint`);
  money.decimals = m.data[44];
  return m.data[44];
}

/** The summary in words, in a dialog; resolves when the visitor confirms, rejects when they do not
 *  (Cancel, Escape, or the dialog closed any other way). */
export function confirmSigning(summary, h) {
  const sol = (l) => `${(Number(l) / 1e9).toFixed(6)} SOL`;
  return new Promise((resolve, reject) => {
    let done = false;
    const end = (ok) => { if (done) return; done = true; if (d.open) d.close(); d.remove(); if (ok) resolve(); else reject(new Error("you declined: nothing was signed")); };
    const d = h("dialog", { id: "sign-summary", class: summary.custom ? "custom" : "" },
      h("h3", {}, `Your wallet will be asked to sign ${summary.txs.length} transaction${summary.txs.length > 1 ? "s" : ""}`),
      summary.custom ? h("p", { class: "bad" }, "CUSTOM DEPLOYMENT: these programs were entered in this tab and are not the project's. Whatever they do with your signature is theirs to decide.") : null,
      summary.words ? h("p", {}, summary.words) : null,
      summary.txs.map((t, i) => h("div", { class: "card" }, h("b", {}, `Transaction ${i + 1}`),
        h("div", {}, "programs: ", t.programs.map((p) => h("div", {}, h("span", { class: "addr" }, p.id), ` (${p.words})`))),
        h("div", {}, "your accounts it may change: ", t.writable.map((w) => h("div", {}, h("span", { class: "addr" }, w.address), ` (${w.words})`))))),
      h("p", {}, h("b", {}, `The most that can leave you: ${summary.tokens ? `${tokens(summary.tokens)} and ` : ""}${sol(summary.lamports)}`), summary.custom ? " (as far as this page can tell: a program it does not know may take more)" : " (fees, rent and transfers counted from the instructions and the programs this page knows)"),
      h("button", { id: "sign-ok", class: "go", onclick: () => end(true) }, "Ask my wallet to sign"), " ",
      h("button", { id: "sign-cancel", onclick: () => end(false) }, "Cancel"));
    // Escape fires `cancel` and then closes the dialog: both are a refusal, never a pending action.
    d.addEventListener("cancel", (e) => { e.preventDefault(); end(false); });
    d.addEventListener("close", () => end(false));
    document.body.append(d);
    d.showModal();
  });
}

/** The generated layouts, each checked against the SHA-256 the page's manifest lists for it
 *  (`<script type="application/json" id="manifest">`, filled by seat/site.mjs). */
export async function loadLayouts(manifest) {
  const out = {};
  for (const [name, path] of [["L", "../explorer/layouts.json"], ["S", "../explorer/layouts-sol.json"]]) {
    const bytes = new Uint8Array(await (await fetch(path, { cache: "no-cache" })).arrayBuffer());
    const want = manifest.files?.[path.replace("../", "sol/")];
    if (!want) throw new Error(`${path}: the page's manifest lists no SHA-256 for it: refusing to decode with it`);
    if (hex(sha256(bytes)) !== want) throw new Error(`${path}: its SHA-256 is not the manifest's: refusing to decode with it`);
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

/** A send whose outcome is known or not: `outcome` is "failed" (refused in preflight or on-chain:
 *  nothing of it took effect), "expired" (its blockhash aged out with no status: it never will
 *  land), or "unknown" (the endpoint could not say: it may have landed). `sig` is its signature,
 *  known from the signed bytes before it was sent; `index` its place in the group. */
export class SendError extends Error {
  constructor(message, { sig, index, outcome }) {
    super(message);
    Object.assign(this, { sig, index, outcome });
  }
}

/** The fee payer's signature of a signed transaction, base58: the transaction's id on-chain. */
export const signatureOf = (tx) => { const { sigAt } = splitTx(tx); return b58encode(tx.subarray(sigAt, sigAt + 64)); };

/**
 * Sign and send several transactions (each a list of instructions, the wallet paying), the wallet
 * asked once for all of them. First the visitor reads what they are (summarize: every program by
 * full id, their writable accounts, the most that can leave them, `spend` being what the page's
 * program instructions take) and confirms; a program this cluster does not know is refused before
 * that. `extra[i]` are local keys that also sign transaction i (they sign the message the wallet
 * returns, so a wallet that adds an instruction is still signed for).
 *
 * Every signature is known from the signed bytes before anything is sent: `onSigned(sigs,
 * lastValidBlockHeight)` gets them first, so a page can keep them and reconcile later. Each is then
 * sent and followed in order until it is confirmed, refused, or its blockhash ages out; a lost
 * response or a slow endpoint is not taken for a failure (it is resent and asked again until the
 * blockhash expires), and what cannot be settled is a SendError of outcome "unknown", never
 * "stopped". `onConfirmed(i, signature)` reports each confirmation. Returns the signatures.
 */
export async function sendAll(cluster, signer, txIxs, { spend, extra = [], onSigned = () => {}, onConfirmed = () => {}, pollMs = 2000 } = {}) {
  const url = cluster.url;
  if (!spend) throw new Error("a page states what its instructions take before it asks a wallet to sign (spend)");
  const summary = await summarize(cluster, signer.publicKey, txIxs, spend, (n) => rawRpc(url, "getMinimumBalanceForRentExemption", [n]));
  await confirmSigning(summary, h);
  const { value } = await rawRpc(url, "getLatestBlockhash", [{ commitment: "confirmed" }]);
  const bh = b58decode(value.blockhash);
  const unsigned = txIxs.map((ixs) => {
    const { message, signers } = legacyMessage(signer.publicKey, ixs, bh);
    return transaction(message, signers.map(() => new Uint8Array(64)));
  });
  const fromWallet = await signer.signTransactions(unsigned);
  if (!Array.isArray(fromWallet) || fromWallet.length !== unsigned.length) throw new Error(`the wallet returned ${fromWallet?.length} transactions for ${unsigned.length}: nothing was sent`);
  const signed = [];
  for (let i = 0; i < fromWallet.length; i++) {
    let tx = fromWallet[i];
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
    if (tx.length > 1232) throw new Error(`transaction ${i} is ${tx.length} bytes, over 1232: nothing was sent`);
    signed.push(tx);
  }
  const sigs = signed.map(signatureOf);
  onSigned(sigs, value.lastValidBlockHeight);
  for (let i = 0; i < signed.length; i++) {
    await land(url, signed[i], sigs[i], i, value.lastValidBlockHeight, pollMs);
    onConfirmed(i, sigs[i]);
  }
  return sigs;
}

/** Send `tx` (signature `sig`) and follow it until confirmed; a SendError otherwise. A refusal in
 *  preflight (a simulation that failed, an unknown blockhash) is "failed": nothing landed. Any other
 *  error of the send is a lost answer, not a failure: the status decides. */
async function land(url, tx, sig, index, lastValid, pollMs, giveUpMs = 180000) {
  const b64 = b64encode(tx);
  const sendOnce = async () => {
    try { await rawRpc(url, "sendTransaction", [b64, { encoding: "base64", preflightCommitment: "confirmed" }]); return null; } catch (e) { return e; }
  };
  const first = await sendOnce();
  if (first && /simulation failed|blockhash not found/i.test(first.message)) {
    throw new SendError(`${sig} was refused before it could land: ${first.message}${refusalWords(simulatedErr(first))}`, { sig, index, outcome: "failed" });
  }
  // Polled every 2 s (not the 0.4 s of a CLI): a public endpoint limits each address.
  for (let t0 = Date.now(), k = 0; ; k++) {
    await new Promise((r) => setTimeout(r, pollMs));
    let st, height;
    try {
      st = (await rawRpc(url, "getSignatureStatuses", [[sig], { searchTransactionHistory: true }])).value[0];
      if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized" || st.err)) {
        if (st.err) throw new SendError(`${sig} failed: ${JSON.stringify(st.err)}${refusalWords(st.err)}`, { sig, index, outcome: "failed" });
        return st;
      }
      height = await rawRpc(url, "getBlockHeight", [{ commitment: "confirmed" }]);
    } catch (e) {
      if (e instanceof SendError) throw e;
      if (Date.now() - t0 > giveUpMs) throw new SendError(`${sig}: the endpoint did not say whether it landed (${e.message}). Its outcome is unknown: this page reads it from the chain when you come back`, { sig, index, outcome: "unknown" });
      continue;
    }
    if (height > lastValid) {
      // One last look: a status can trail the height that expired it.
      const late = (await rawRpc(url, "getSignatureStatuses", [[sig], { searchTransactionHistory: true }]).catch(() => null))?.value?.[0];
      if (late && !late.err) return late;
      throw new SendError(`${sig} expired unconfirmed (its blockhash aged out: it never landed)`, { sig, index, outcome: "expired" });
    }
    if (!st && k % 5 === 4) await sendOnce();
    if (Date.now() - t0 > giveUpMs) throw new SendError(`${sig} is not confirmed yet and its blockhash is still valid: its outcome is unknown; this page reads it from the chain when you come back`, { sig, index, outcome: "unknown" });
  }
}

/** The program error a preflight refusal names, when it names one (`custom program error: 0x..`). */
function simulatedErr(e) {
  const m = /custom program error: 0x([0-9a-f]+)/i.exec(String(e?.message || ""));
  return m ? { InstructionError: [0, { Custom: parseInt(m[1], 16) }] } : null;
}

/** Where a page's multi-step flow stands, kept in this browser (localStorage) so a refresh or a
 *  lost answer resumes it from the chain instead of starting it again. `key` names the flow. */
export const pending = {
  get(key) { try { return JSON.parse(globalThis.localStorage?.getItem(`pqtlsn-pending ${key}`) || "null"); } catch { return null; } },
  set(key, v) { try { globalThis.localStorage?.setItem(`pqtlsn-pending ${key}`, JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x))); } catch {} },
  drop(key) { try { globalThis.localStorage?.removeItem(`pqtlsn-pending ${key}`); } catch {} },
};

/** What the chain says of a signature: "landed", "failed", "expired" (its blockhash aged out with no
 *  status: it never will land) or "unknown" (it still may). */
export async function signatureFate(url, sig, lastValid) {
  const st = (await rawRpc(url, "getSignatureStatuses", [[sig], { searchTransactionHistory: true }])).value[0];
  if (st) return st.err ? "failed" : "landed";
  const height = await rawRpc(url, "getBlockHeight", [{ commitment: "confirmed" }]);
  return height > lastValid ? "expired" : "unknown";
}

/** A program's refusal code, when a page has words for it (set by each page). */
export const refusals = { words: {} };
function refusalWords(err) {
  const c = err?.InstructionError?.[1]?.Custom;
  return c != null && refusals.words[c] ? ` (code ${c}: ${refusals.words[c]})` : "";
}

/** A link to the explorer's view of an address on this cluster. */
export function explorerLink(cluster, route) {
  if (cluster.custom) {
    // The explorer reads a custom deployment from its address (it signs nothing) and says so.
    const p = new URLSearchParams({ cluster: "custom", rpc: cluster.url || "" });
    for (const [k, v] of Object.entries(cluster.programs)) if (v) p.set(k, v);
    return `../explorer/?${p}#/${route}`;
  }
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
