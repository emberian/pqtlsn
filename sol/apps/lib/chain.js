// What both demo pages need of a cluster: its configuration (explorer/clusters.js, and the devnet
// services this project keeps running, sol/DEVNET.md), the explorer's gentle read-only RPC client
// for every read, the generated layouts (checked against the page's manifest), and what a
// transaction signed on it may name (sent by ../solana.js, the seat page's too).

import { CLUSTERS, chosenRpc, saveRpc, endpointWords } from "../explorer/clusters.js";
import { Rpc } from "../explorer/rpc.js";
import { b58encode, b64decode, hex, isAddress } from "../explorer/codec.js";
import { sha256 } from "../explorer/crypto.js";
import { ata, sendAll as send, walletStandardWallets, walletSigner, rpcWaiting, SYSTEM, ATA_PROGRAM, TOKEN_2022 } from "../solana.js";
import { money, tokens, clock, h } from "./ui.js";

/** The services this project runs on devnet for the demos (sol/DEVNET.md, "Seats and a prover that
 *  stay up", and the keeper). They change when devnet is redeployed; the page is republished then. */
export const SERVICES = {
  devnet: {
    // The bb2 seat: serves any host (its `serve.servers` unset), at the stock seat fees (67 DREGG,
    // 91 under the check). Run by the project (ember's machine).
    seat: "ALaZpGNzPMrX2veKQutKpouriJhd3btEAVD8zjS3fLUL",
    seatTcp: "2.31.77.40:47910",
    // null: any host.
    seatServers: null,
    // The pool prover daemon on bb2: answers and commits pool requests naming it (or no prover) for
    // api.kraken.com, api.npmjs.org, crates.io, api.osv.dev and pq.cloudflareresearch.com through the
    // bb2 seat, at the stock prover fees (69 DREGG, 93 under the check), with a session prepared ahead.
    prover: "9jCYhUZSQg3PJha4Bh5r9QgfcdNiLquG2s3R5oFuYZcn",
    // That prover's endpoint for seats in browser tabs (`[prover.direct]`, docs/RUNNING_A_PROVER.md):
    // { registrations: { <epoch>: "<link>", ... } }, the links `pqtlsn-sol prover registration
    // --epochs 15 --json` prints (one a certificate epoch of six days: the registration's hex, or with
    // a wss listener `direct=<hex>&wss=<its URL>`; the page takes the current epoch's). UDP 2.31.77.40:47930.
    proverDirect: { registrations: {
      3466: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a6312976320cf63970193e0eaba58fa83ec3e8d5361ac7206e5f872423bbdb79abdb9f2b47eb55623849da9729964343ba8a399baed2f6790d3970956eafc2eec6f2f",
      3467: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a6312f2b47eb55623849da9729964343ba8a399baed2f6790d3970956eafc2eec6f2f8d570b795b976a2e67ca8b3172d4801160856d69815df7352dea0ac3b398e9c9",
      3468: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a63128d570b795b976a2e67ca8b3172d4801160856d69815df7352dea0ac3b398e9c946e3c3e81931efa22f2ba5f28f94092a17fcbd1a32a047804d4c9897fba3316d",
      3469: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a631246e3c3e81931efa22f2ba5f28f94092a17fcbd1a32a047804d4c9897fba3316db16187d6215232a9d3504c4b87b15fac97a0b70d1fb519178470ec2e108f284a",
      3470: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a6312b16187d6215232a9d3504c4b87b15fac97a0b70d1fb519178470ec2e108f284a9d4a43b9f103e05fd78a394086f91f00b102d6538e9e1cd81b3424bde8f4740b",
      3471: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a63129d4a43b9f103e05fd78a394086f91f00b102d6538e9e1cd81b3424bde8f4740b3ebdd00ced3b0287be1c21d44691cd16eb8c6493637bcb190b0b17b5913432cd",
      3472: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a63123ebdd00ced3b0287be1c21d44691cd16eb8c6493637bcb190b0b17b5913432cd24c260b34d9d6a60e61c50816b14c0ab44a3346e4c7a73f39688a919fa821389",
      3473: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a631224c260b34d9d6a60e61c50816b14c0ab44a3346e4c7a73f39688a919fa821389bd915628b49e5bcdc1974611147ec1b225cb56f8ae693c263756f7e341311c12",
      3474: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a6312bd915628b49e5bcdc1974611147ec1b225cb56f8ae693c263756f7e341311c12bae9c42b1f49cf0781983dc4b0e258fb35efbf6a1d1be38f31f584c8a7be2a4c",
      3475: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a6312bae9c42b1f49cf0781983dc4b0e258fb35efbf6a1d1be38f31f584c8a7be2a4c423794d94ac757fc654a4e3e59dfbdc071a4afc03356d1f2d12aa1253dff6f60",
      3476: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a6312423794d94ac757fc654a4e3e59dfbdc071a4afc03356d1f2d12aa1253dff6f606afe4d342e28e00aef77ec70d6f3cefd4b7f4d238eada023f832d11362c30e92",
      3477: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a63126afe4d342e28e00aef77ec70d6f3cefd4b7f4d238eada023f832d11362c30e9238c3a4f658ad92cefd39a74615d51adcdfd74596832365d09c1b0801adaba277",
      3478: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a631238c3a4f658ad92cefd39a74615d51adcdfd74596832365d09c1b0801adaba2770dffc9d81708b5955181767bf16d4fa68bbb2f768799fa2a538623dc2c8caea9",
      3479: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a63120dffc9d81708b5955181767bf16d4fa68bbb2f768799fa2a538623dc2c8caea92661266d89d5bb960e8a7abaa0d37fdb62c5886946b46721e2208d2bb506ef00",
      3480: "021f4d28bb3ab3ed5bbf2cc38963445d0df90d5a63122661266d89d5bb960e8a7abaa0d37fdb62c5886946b46721e2208d2bb506ef006523a7a0c7917ae32c88b1a3d8434ffe602b676751b5ee4136baf3e8e95134af",
    } },
    // The keeper on bb2: fills every OPEN attestation that accepts the bb2 seat and names the
    // crates.io sentry below, and flags yanks and advisories (`pqtlsn-sol lockfile keep` and `lockfile watch`).
    keeper: "8quHEZ44AvCGT3dHB1uYHt9reFyEBbnM5z9xsKpxxuxU",
    // The crates.io sentry's admin (the deployer): the sentry is ["sentry", admin].
    sentryAdmin: "4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP",
    osvSentry: "3CBkpgD2NKXEob7Yd5GGQZ7gJPhRKUmY2kNUsV9XQnMU",
    // The builders' wallet these devnet builds pay (SOL_PQTLSN_BUILDER).
    builder: "4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP",
    // The test-DREGG drip (sol/apps/drip.mjs on bb2): 0.001 SOL sent to it earns 1,000 test DREGG,
    // once per wallet. Null until it runs.
    drip: null,
  },
  mainnet: {},
};

/** The link parameters that once replaced a named cluster's program ids, mint and services. A
 *  named cluster takes none of them now (the page names the ones a link tried, so the attempt is
 *  visible); a custom deployment is entered on the page, never from a link. */
export const LINK_IDS = ["program", "sol", "consumer", "sentry", "escrow", "lockfile", "feeds", "mint", "seat", "seatTcp", "prover", "proverDirect", "keeper", "sentryAdmin", "osvSentry", "builder", "drip"];

/** Seconds in one certificate epoch of a prover's WebTransport endpoint
 *  (crates/pqtlsn-transport/src/wt.rs `EPOCH_SECS`). */
export const EPOCH_SECS = 6 * 86400;

/** Whether `text` is a prover's link as `pqtlsn-sol prover registration` prints it: a
 *  registration's hex, or fragment parameters direct=<hex> and wss=<wss URL>, each at most once
 *  (the seat page checks the rest: seat/web/wss.js `fragmentLink`). */
export function isProverLink(text) {
  if (typeof text !== "string") return false;
  if (/^(?:[0-9a-f]{2})+$/.test(text)) return true;
  const parts = text.split("&");
  const ok = (p) => /^direct=(?:[0-9a-f]{2})+$/.test(p) || /^wss=wss:\/\/[A-Za-z0-9.\-[\]:]+(?:\/[A-Za-z0-9._~-]+)*\/pqtlsn\/[0-9a-f]{32}$/.test(p);
  return parts.length >= 1 && parts.length <= 2 && parts.every(ok) && new Set(parts.map((p) => p.split("=")[0])).size === parts.length;
}

/** The link (`isProverLink`) a tab dials to reach a prover whose `proverDirect` service entry is
 *  `d` ({ registrations: { epoch: link } }), for the epoch of `unixSecs`; null when it lists none
 *  for that epoch. */
export function proverLink(d, unixSecs = Date.now() / 1000) {
  const link = d?.registrations?.[Math.floor(unixSecs / EPOCH_SECS)];
  return isProverLink(link) ? link : null;
}

/** A prover's link (`isProverLink`) as the seat page's fragment parameters. */
export function linkFragment(link) {
  return /^(?:[0-9a-f]{2})+$/.test(link) ? `direct=${link}` : link;
}

/** Where this tab keeps a custom deployment the visitor entered and confirmed (sessionStorage: this
 *  tab only, and no link can write it). */
export const CUSTOM_KEY = "pqtlsn-custom-deployment";
const customStore = () => { try { return globalThis.sessionStorage || null; } catch { return null; } };

/**
 * The cluster a page works on. `?cluster=devnet` (or nothing) and `?cluster=mainnet` are the
 * project's clusters: their program ids, mint and services are the constants above
 * (explorer/clusters.js and SERVICES), and nothing in the address changes them; the endpoint is the
 * visitor's choice (clusters.js `chosenRpc`: a link's `rpc=` for that visit, else the one this
 * browser saved, else the default; its genesis must be the cluster's). Any other `cluster=` (localnet, custom) is a
 * custom deployment: its endpoint, ids and mint are the ones the visitor typed into this page and
 * confirmed (customSetup), kept in this tab, with no services and none of the project's labels.
 * `ignored` lists the parameters of the address that tried to set ids or services.
 */
export function clusterFromQuery(q, onWait = () => {}) {
  // A send's waits for a limiting endpoint (../solana.js) are shown where the reads' are.
  rpcWaiting.say = onWait;
  const ignored = LINK_IDS.filter((k) => q.has(k));
  const asked = q.get("cluster");
  if (!asked || asked === "devnet" || asked === "mainnet") {
    const name = asked || "devnet";
    const c = CLUSTERS[name];
    const endpoint = chosenRpc(name, q);
    const url = endpoint.url;
    return Object.freeze({ name, custom: false, ...c, programs: Object.freeze({ ...c.programs }), services: Object.freeze({ ...SERVICES[name] }), url, endpoint, mint: c.mint,
      rpc: url ? new Rpc(url, { onWait }) : null, ignored });
  }
  let d = null;
  try { d = JSON.parse(customStore()?.getItem(CUSTOM_KEY) || "null"); } catch { d = null; }
  const programs = Object.fromEntries(Object.keys(CLUSTERS.devnet.programs).map((k) => [k, d?.programs?.[k] || null]));
  const url = d?.rpc || null;
  return Object.freeze({ name: "custom", custom: true, label: "a custom deployment entered in this tab", genesis: null, programs: Object.freeze(programs),
    wallet: d?.wallet || "solana:localnet", services: Object.freeze({}), url, endpoint: { url, from: url ? "custom" : "none" }, mint: d?.mint || null, rpc: url ? new Rpc(url, { onWait }) : null, ignored, entered: !!d });
}

/**
 * The page's endpoint field `input`: the endpoint the page reads through, where it came from (a line
 * after the field), and on a change the visitor's own endpoint saved in this browser (clusters.js
 * `saveRpc`) and the page reloaded without any `rpc=` (so no link the page makes or shows carries a
 * provider's URL or its key); "forget my endpoint" goes back to the default. A custom deployment's
 * endpoint is the one entered in its form.
 */
export function bindEndpoint(input, cluster) {
  input.value = cluster.url || "";
  const note = h("span", { class: "dim" }), forget = h("button", { type: "button", hidden: "" }, "forget my endpoint");
  input.after(" ", forget, " ", note);
  if (cluster.custom) { input.readOnly = true; note.textContent = "the endpoint entered for this custom deployment"; return; }
  if (!CLUSTERS[cluster.name].rpc) input.placeholder = "your endpoint's URL (kept in this browser only)";
  note.textContent = endpointWords(cluster.endpoint, cluster.name);
  forget.hidden = cluster.endpoint.from !== "saved";
  const reload = () => { const p = new URLSearchParams(location.search); p.delete("rpc"); location.search = p.toString(); };
  input.onchange = () => { try { saveRpc(cluster.name, input.value); reload(); } catch (e) { note.textContent = e.message; note.className = "bad"; } };
  forget.onclick = () => { saveRpc(cluster.name, ""); reload(); };
}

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
    for (const k of need) { const v = fields[k].value.trim(); if (!isAddress(v)) throw new Error(`${k}: not an address`); d.programs[k] = v; }
    if (!isAddress(d.mint)) throw new Error("the mint: an address (every amount is read at its decimals)");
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
  const words = cluster.url && cluster.endpoint.from !== "default" ? endpointWords(cluster.endpoint, cluster.name) : "";
  const rpcNote = words ? ` ${words[0].toUpperCase()}${words.slice(1)}, not the page's default endpoint; its genesis hash is checked, the program ids are the page's own.` : "";
  return h("div", {}, cluster.name === "devnet" ? devnetWords : cluster.name === "mainnet" ? "Mainnet: no program of sol-pqtlsn is deployed there yet; this page reads and signs nothing until it is." : "", rpcNote, ignored);
}

// --- what a page asks a wallet to sign ----------------------------------------------------------

/** What a transaction on this cluster may name: every program with its words (the cluster's own,
 *  from the page's constants or the visitor's entry on a custom deployment, and the three system
 *  ones; any other is refused before a wallet is asked), for ../solana.js `summarize`. */
export function scope(cluster) {
  const own = cluster.custom ? "entered in this tab, NOT the project's" : `the project's, ${cluster.name}`;
  const known = { [SYSTEM]: "the System program", [ATA_PROGRAM]: "the associated token program", [TOKEN_2022]: "Token-2022" };
  for (const [k, v] of Object.entries(cluster.programs)) if (v) known[v] = `${PROGRAM_WORDS[k] || k} (${own})`;
  return { known, custom: cluster.custom, where: cluster.custom ? "those entered for this deployment" : `${cluster.name}'s built into this page` };
}
const PROGRAM_WORDS = { sol: "sol-pqtlsn", consumer: "the example consumer", sentry: "the registry sentry", escrow: "the escrow", lockfile: "lockfile attestations", feeds: "feeds" };

/** The payer's accounts on this cluster a summary names: the wallet, and its token account. */
export async function mine(cluster, payer) {
  return new Map(cluster.mint ? [[b58encode(await ata(payer, cluster.mint)), "your token account"]] : []);
}

/** Sign and send `txIxs` on this cluster (../solana.js `sendAll`: the visitor reads every program
 *  by full id, their writable accounts and the most that can leave them, and confirms first). */
export async function sendAll(cluster, signer, txIxs, opts = {}) {
  return send(cluster.url, signer, txIxs, { ...opts, scope: scope(cluster), mine: await mine(cluster, signer.publicKey), tokens });
}

/** The cluster's token mint, read: a Token-2022 mint account, and its decimals (byte 44), which
 *  every amount a page parses, shows or summarises is read at (`ui.js` `money`). The programs read
 *  the same byte and transfer with it (`TransferChecked`), so a page that assumed six would show a
 *  zero-decimal payment of a million tokens as one. */
export async function loadMint(cluster) {
  if (!cluster.mint) throw new Error("no token mint on this cluster");
  const [m] = await freshAccounts(cluster.rpc, [cluster.mint]);
  if (!m || m.owner !== TOKEN_2022 || m.data.length < 82 || m.data[45] !== 1) throw new Error(`${cluster.mint} is not an initialized Token-2022 mint on this endpoint`);
  money.decimals = m.data[44];
  return m.data[44];
}

/** The cluster's slot time, for the times the page shows beside slots (`ui.js` `slotWhen`): read
 *  from its recent performance samples, else layouts.json's generated typical slot time. */
export async function loadSlotTime(cluster, L) {
  cluster.rpc.useTiming(L.timing);
  clock.slotMs = await cluster.rpc.slotTime();
  return clock.slotMs;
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
  return r.value.map((a) => (a ? { owner: a.owner, lamports: a.lamports, data: b64decode(a.data[0]), executable: a.executable } : null));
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

/** Wallet `w` connected for the cluster's chain: a ../solana.js signer. */
export const connect = (w, cluster) => walletSigner(w, cluster.wallet || "solana:devnet");

/** A link to the explorer's view of an address on this cluster. */
export function explorerLink(cluster, route) {
  if (cluster.custom) {
    // The explorer reads a custom deployment from its address (it signs nothing) and says so.
    const p = new URLSearchParams({ cluster: "custom", rpc: cluster.url || "" });
    for (const [k, v] of Object.entries(cluster.programs)) if (v) p.set(k, v);
    return `../explorer/?${p}#/${route}`;
  }
  // The explorer reads the endpoint this browser saved itself; only a link's own rpc= is passed on.
  const p = new URLSearchParams();
  if (cluster.name !== "devnet") p.set("cluster", cluster.name);
  if (cluster.endpoint?.from === "link") p.set("rpc", cluster.url);
  const q = p.size ? `?${p}` : "";
  return `../explorer/${q}#/${route}`;
}
