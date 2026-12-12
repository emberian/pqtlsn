// Solana for every page that signs (the seat page, sol/; the demo pages, sol/lib/; the devnet drip,
// sol/apps/drip.mjs): program addresses, legacy transactions, JSON-RPC to an endpoint the page
// names, the signers (a Wallet Standard wallet, a throwaway key or a local key made in this tab;
// the page never asks for a seed phrase and keeps no key), and the one path every transaction takes:
// build, summarise for the visitor, sign, send, and follow until its fate is known. Bytes, base58
// and base64 are the explorer's (explorer/codec.js), which signs nothing and imports none of this.

import { b58encode, b58decode, b64encode, b64decode, cat, eq, key, le, uint } from "./explorer/codec.js";

export const SYSTEM = "11111111111111111111111111111111";
export const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
export const COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111";
/** Token-2022's associated account (the ImmutableOwner extension): 170 bytes. */
const ATA_LEN = 170;
/** The most bytes a transaction may have on the wire. */
export const TX_MAX = 1232;
/** The most compute units a transaction may ask for (`soltx::CU_MAX`). */
export const CU_MAX = 1400000;

/** An instruction's account: `k` an address (base58 or bytes). */
export const meta = (k, signer, writable) => ({ key: key(k), signer, writable });

// --- program addresses -----------------------------------------------------------------------------
// A program address must not be an Ed25519 point: y (255 bits, little-endian) decompresses iff
// (y^2 - 1) / (d y^2 + 1) is a square mod p (curve25519-dalek's `decompress`, which the runtime uses).
const P = (1n << 255n) - 19n;
const D = (((-121665n * modpow(121666n, P - 2n)) % P) + P) % P;
function modpow(b, e) {
  let r = 1n;
  b %= P;
  while (e > 0n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; e >>= 1n; }
  return r;
}
function onCurve(bytes) {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? bytes[i] & 0x7f : bytes[i]);
  y %= P;
  const y2 = (y * y) % P;
  const u = (y2 - 1n + P) % P, v = (D * y2 + 1n) % P;
  const x2 = (u * modpow(v, P - 2n)) % P;
  return x2 === 0n || modpow(x2, (P - 1n) / 2n) === 1n;
}
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

/** [address, bump] of the program address of `seeds` under `program` (base58 or bytes), as
 *  `find_program_address`. */
export async function pda(seeds, program) {
  const tag = new TextEncoder().encode("ProgramDerivedAddress");
  for (let bump = 255; bump >= 0; bump--) {
    const h = await sha256(cat(...seeds, Uint8Array.of(bump), key(program), tag));
    if (!onCurve(h)) return [h, bump];
  }
  throw new Error("no program address");
}

/** `owner`'s associated Token-2022 account of `mint`. */
export async function ata(owner, mint) {
  return (await pda([key(owner), key(TOKEN_2022), key(mint)], ATA_PROGRAM))[0];
}

/** The associated token program's CreateIdempotent of `owner`'s account of `mint` (Token-2022),
 *  `payer` paying: anyone may make anyone's. */
export async function createAtaIx(payer, owner, mint) {
  return { program: key(ATA_PROGRAM), data: Uint8Array.of(1), keys: [meta(payer, true, true), meta(await ata(owner, mint), false, true),
    meta(owner, false, false), meta(mint, false, false), meta(SYSTEM, false, false), meta(TOKEN_2022, false, false)] };
}

/** Token-2022's TransferChecked of `amount` base units from `from` (a token account) to `to`, by
 *  its owner `authority`, at the mint's `decimals`. */
export const transferCheckedIx = (from, mint, to, authority, amount, decimals) =>
  ({ program: key(TOKEN_2022), data: cat(Uint8Array.of(12), le(amount, 8), Uint8Array.of(decimals)), keys: [meta(from, false, true), meta(mint, false, false), meta(to, false, true), meta(authority, true, false)] });

/** The System program's Transfer of `lamports` from `from` to `to`. */
export const transferIx = (from, to, lamports) =>
  ({ program: key(SYSTEM), data: cat(le(2, 4), le(lamports, 8)), keys: [meta(from, true, true), meta(to, false, true)] });

// --- transactions ----------------------------------------------------------------------------------
function compact(n) {
  const out = [];
  for (;;) {
    const b = n & 0x7f;
    n >>= 7;
    if (n === 0) { out.push(b); return out; }
    out.push(b | 0x80);
  }
}
/** A compact-u16 at `at` in `b`: [value, the offset after it]. */
function readCompact(b, at) {
  let n = 0, shift = 0;
  for (;;) { const x = b[at++]; n |= (x & 0x7f) << shift; if (!(x & 0x80)) return [n, at]; shift += 7; }
}

/**
 * A legacy message: `ixs` are {program, keys: [{key, signer, writable}], data}; the fee payer
 * signs first. Returns {message, signers} (the signer keys in signature order).
 */
export function legacyMessage(feePayer, ixs, blockhash) {
  const metas = [{ key: key(feePayer), signer: true, writable: true }];
  const add = (m) => {
    const have = metas.find((x) => eq(x.key, m.key));
    if (have) { have.signer ||= m.signer; have.writable ||= m.writable; } else metas.push({ ...m });
  };
  for (const ix of ixs) {
    for (const k of ix.keys) add(k);
    add({ key: ix.program, signer: false, writable: false });
  }
  const rank = (m) => (m.signer ? (m.writable ? 0 : 1) : m.writable ? 2 : 3);
  const payer = metas.shift();
  metas.sort((a, b) => rank(a) - rank(b)); // stable: insertion order within a class
  metas.unshift(payer);
  const index = (k) => metas.findIndex((m) => eq(m.key, k));
  const nSigners = metas.filter((m) => m.signer).length;
  const header = [nSigners, metas.filter((m) => m.signer && !m.writable).length, metas.filter((m) => !m.signer && !m.writable).length];
  const body = [];
  for (const ix of ixs) {
    body.push(index(ix.program), ...compact(ix.keys.length), ...ix.keys.map((k) => index(k.key)), ...compact(ix.data.length));
    body.push(...ix.data);
  }
  const message = cat(Uint8Array.from(header), Uint8Array.from(compact(metas.length)), ...metas.map((m) => m.key), key(blockhash), Uint8Array.from(compact(ixs.length)), Uint8Array.from(body));
  return { message, signers: metas.slice(0, nSigners).map((m) => m.key) };
}

/** Whether `ixs`, `feePayer` paying, fit one legacy transaction (`TX_MAX` bytes with its signatures). */
export function fitsLegacy(feePayer, ixs) {
  const { message, signers } = legacyMessage(feePayer, ixs, new Uint8Array(32));
  return transaction(message, signers.map(() => new Uint8Array(64))).length <= TX_MAX;
}

/** A transaction of `message` with `sigs` (64 bytes each, zero where not yet signed). */
export function transaction(message, sigs) {
  return cat(Uint8Array.from(compact(sigs.length)), ...sigs, message);
}

/** A serialized transaction's parts: `n` signatures from `sigAt`, its `message`, and the message's
 *  account keys (base58), signers first. */
export function parseTx(tx) {
  const [n, sigAt] = readCompact(tx, 0);
  const message = tx.subarray(sigAt + 64 * n);
  const [nKeys, keysAt] = readCompact(message, 3);
  const keys = Array.from({ length: nKeys }, (_, k) => b58encode(message.subarray(keysAt + 32 * k, keysAt + 32 * k + 32)));
  return { n, sigAt, message, keys };
}

/** The fee payer's signature of a signed transaction, base58: the transaction's id on-chain. */
export const signatureOf = (tx) => { const { sigAt } = parseTx(tx); return b58encode(tx.subarray(sigAt, sigAt + 64)); };

// --- JSON-RPC ----------------------------------------------------------------------------------------
let rpcId = 0;
// A public endpoint that answers 429 (api.devnet.solana.com does, under a confirmation poll) is
// asked again after its Retry-After, else after 0.5 s doubling to 8 s, for up to about 40 s. Every
// call here is safe to repeat (a sendTransaction of the same signed transaction lands at most once).
export async function rpc(url, method, params = []) {
  const body = JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params });
  let res;
  for (let backoff = 500, waited = 0; ; backoff = Math.min(backoff * 2, 8000)) {
    res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body });
    if (res.status !== 429 || waited >= 40000) break;
    const after = Number.parseInt(res.headers.get("retry-after") || "", 10);
    const wait = Number.isFinite(after) ? Math.min(after, 10) * 1000 : backoff;
    await new Promise((r) => setTimeout(r, wait));
    waited += wait;
  }
  if (!res.ok) throw new Error(`${url} ${method}: HTTP ${res.status}`);
  const j = await res.json();
  if (j.error) throw new RpcError(url, method, j.error);
  return j.result;
}

/** A JSON-RPC error answer, whole: who answered what (`url`, `method`), its `code` and `rpcMessage`,
 *  and, for a failed preflight, the simulated transaction's `err` and program `logs` from its
 *  `data`; its message says all of it (`refusalText`), so a refused send is explained by the
 *  program's own error and the line it logged, never by the RPC's summary alone. */
export class RpcError extends Error {
  constructor(url, method, error) {
    const data = error && typeof error.data === "object" && error.data !== null ? error.data : {};
    const err = data.err ?? null;
    const logs = Array.isArray(data.logs) ? data.logs : [];
    super(`${url} ${method}: JSON-RPC ${error?.code} ${error?.message}${err !== null ? `: ${refusalText(err, logs)}` : ""}`);
    Object.assign(this, { url, method, code: error?.code, rpcMessage: String(error?.message ?? ""), err, logs });
  }
}

export async function accountData(url, address, commitment = "confirmed") {
  const r = await rpc(url, "getAccountInfo", [b58encode(key(address)), { encoding: "base64", commitment }]);
  return r.value ? { owner: r.value.owner, lamports: r.value.lamports, data: b64decode(r.value.data[0]) } : null;
}
export const slot = (url, commitment = "confirmed") => rpc(url, "getSlot", [{ commitment }]);
export const genesisHash = async (url) => key(await rpc(url, "getGenesisHash"));
export const balance = async (url, k) => (await rpc(url, "getBalance", [b58encode(key(k)), { commitment: "confirmed" }])).value;
export const rentFor = (url) => (n) => rpc(url, "getMinimumBalanceForRentExemption", [n]);

// --- signers ---------------------------------------------------------------------------------------
// A signer is { kind, label, publicKey, address, signTransactions([tx]) -> [signed tx] }: the fee
// payer, asked once for a group. A local key ({ publicKey, address, sign(message) }) signs beside it
// where an instruction needs a new account's own signature.

/** A key made in this tab (WebCrypto, not extractable), never stored. */
export async function localKey() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { publicKey, address: b58encode(publicKey), sign: async (msg) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, msg)) };
}

/** A fee payer that signs with `k` (a local key) alone: the seat page's throwaway key for local
 *  testing, or a service's own key. */
export function keySigner(k, { kind = "throwaway", label = "throwaway key made in this tab (testing only; lost when the tab closes)" } = {}) {
  return {
    kind, label, publicKey: k.publicKey, address: k.address,
    signTransactions: (txs) => Promise.all(txs.map(async (tx) => {
      const { n, message } = parseTx(tx);
      if (n !== 1) throw new Error(`${label}: one signature expected, the transaction has ${n}`);
      return transaction(message, [await k.sign(message)]);
    })),
  };
}
export const throwawaySigner = async () => keySigner(await localKey());

/** Wallets that announced themselves by the Wallet Standard and can sign Solana transactions. */
export function walletStandardWallets(timeoutMs = 300) {
  const found = [];
  const register = (...ws) => { found.push(...ws); return () => {}; };
  const onRegister = (e) => e.detail({ register });
  window.addEventListener("wallet-standard:register-wallet", onRegister);
  try {
    window.dispatchEvent(new CustomEvent("wallet-standard:app-ready", { detail: { register } }));
  } catch (_) {}
  return new Promise((res) => setTimeout(() => {
    window.removeEventListener("wallet-standard:register-wallet", onRegister);
    res(found.filter((w) => w.features && w.features["standard:connect"] && w.features["solana:signTransaction"]));
  }, timeoutMs));
}

/** A signer through wallet `w` (Wallet Standard), for `chain` (e.g. "solana:devnet"): several
 *  transactions in one request where the wallet allows, one prompt. */
export async function walletSigner(w, chain) {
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

// --- what a signer is asked to sign ------------------------------------------------------------------

/**
 * What `txIxs` (each a list of instructions, `payer` paying) can take from the payer, in figures:
 * every program by full id (refused when `known`, a map of program id to words, does not name it),
 * the payer's own accounts each transaction makes writable (`mine`: address to words, the payer's
 * included), and the most that can leave the payer. `spend` is what the page knows its program
 * instructions take: `tokens` (base units), `lamports`, `rentBytes` (accounts the program creates
 * with the payer's lamports) and `words`. System transfers and account creations from the payer,
 * associated-account creations and fees are counted here from the instructions themselves.
 * `rent(len)` is the rent of `len` bytes; `custom` marks programs the visitor entered.
 */
/** `SetComputeUnitLimit(units)`. */
export const unitLimitIx = (units) => ({ program: key(COMPUTE_BUDGET), keys: [], data: cat(Uint8Array.of(2), le(units, 4)) });
/** Whether `ix` is a `SetComputeUnitLimit`. */
const isUnitLimit = (ix) => b58encode(ix.program) === COMPUTE_BUDGET && ix.data[0] === 2;
/** The micro-lamports per compute unit `ixs` offer: their `SetComputeUnitPrice`, else 0. */
function unitPrice(ixs) {
  const ix = ixs.find((x) => b58encode(x.program) === COMPUTE_BUDGET && x.data[0] === 3 && x.data.length === 9);
  return ix ? uint(ix.data, 1, 8) : 0n;
}
/** The compute units a transaction asks when its simulation used `units` (`soltx::cu_limit`): a
 *  tenth more and 1,000 besides, at most `CU_MAX`. */
export const cuLimit = (units) => Math.min(CU_MAX, units + Math.floor(units / 10) + 1000);
/** `ixs` with their `SetComputeUnitLimit` (first, replacing any) asking `units`. */
export const withUnitLimit = (ixs, units) => [unitLimitIx(units), ...ixs.filter((x) => !isUnitLimit(x))];

/**
 * `ixs`, `payer` paying, asking the compute units their simulation uses and a margin (`cuLimit`):
 * simulated at the endpoint's confirmed state under `CU_MAX`, signatures not checked. A
 * simulation that refuses them is a SendError of outcome "failed" for transaction `index`, before
 * anything is signed.
 */
/** What simulating `ixs` (`payer` paying) under `CU_MAX` says, as `opening::Sim`: `{ units }`,
 *  `{ outOfUnits: true }` (the runtime's `exceeded CUs meter`, `ComputationalBudgetExceeded`), or
 *  `{ refused }` with the reason (`net::Chain::simulate_units`). Nothing is signed. */
export async function simulateUnits(url, payer, ixs) {
  const { message, signers } = legacyMessage(payer, withUnitLimit(ixs, CU_MAX), new Uint8Array(32));
  const tx = transaction(message, signers.map(() => new Uint8Array(64)));
  const { value } = await rpc(url, "simulateTransaction", [b64encode(tx), { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed" }]);
  if (!value.err) return { units: Number(value.unitsConsumed) };
  const why = `${JSON.stringify(value.err)} ${(value.logs || []).join(" ")}`;
  if (/exceeded CUs meter|ComputationalBudgetExceeded/.test(why)) return { outOfUnits: true };
  return { refused: refusalText(value.err, value.logs) };
}

export async function rightSized(url, payer, ixs, index = 0) {
  const { message, signers } = legacyMessage(payer, withUnitLimit(ixs, CU_MAX), new Uint8Array(32));
  const tx = transaction(message, signers.map(() => new Uint8Array(64)));
  const { value } = await rpc(url, "simulateTransaction", [b64encode(tx), { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed" }]);
  if (value.err) {
    throw new SendError(`transaction ${index + 1} was refused in simulation: ${refusalText(value.err, value.logs)}`, { sig: null, index, outcome: "failed" });
  }
  return withUnitLimit(ixs, cuLimit(Number(value.unitsConsumed)));
}

/** The priority fee, in lamports, of a transaction of `ixs`: its `SetComputeUnitPrice`
 *  (micro-lamports per compute unit) times its `SetComputeUnitLimit`, rounded up; without a limit,
 *  the runtime's default of 200,000 compute units per other instruction, at most 1,400,000. */
export function priorityFee(ixs) {
  let price = 0n, limit = null, others = 0n;
  for (const ix of ixs) {
    if (b58encode(ix.program) !== COMPUTE_BUDGET) { others++; continue; }
    if (ix.data[0] === 2 && ix.data.length === 5) limit = BigInt(uint(ix.data, 1, 4));
    if (ix.data[0] === 3 && ix.data.length === 9) price = uint(ix.data, 1, 8);
  }
  const cu = limit ?? (others * 200000n < 1400000n ? others * 200000n : 1400000n);
  return (price * cu + 999999n) / 1000000n;
}

export async function summarize({ known, custom = false, where = "this page's" }, payer, txIxs, spend, rent, mine = new Map()) {
  const me = b58encode(key(payer));
  mine = new Map([[me, "your wallet (fee payer)"], ...mine]);
  let lamports = BigInt(spend.lamports || 0), atas = 0;
  for (const n of spend.rentBytes || []) lamports += BigInt(await rent(n));
  const txs = txIxs.map((ixs, i) => {
    const programs = [], writable = new Set(), signers = new Set([me]);
    for (const ix of ixs) {
      const p = b58encode(ix.program);
      if (!known[p]) throw new Error(`transaction ${i + 1} names program ${p}, which is not one of ${where}: refusing to ask your wallet to sign it`);
      if (!programs.includes(p)) programs.push(p);
      for (const k of ix.keys) {
        const a = b58encode(k.key);
        if (k.signer) signers.add(a);
        if (k.writable && mine.has(a)) writable.add(a);
      }
      if (p === SYSTEM && b58encode(ix.keys[0]?.key || new Uint8Array(32)) === me && (ix.data[0] === 0 || ix.data[0] === 2) && ix.data.length >= 12) lamports += uint(ix.data, 4, 8);
      if (p === ATA_PROGRAM && b58encode(ix.keys[0].key) === me) atas++;
    }
    writable.add(me);
    lamports += 5000n * BigInt(signers.size) + priorityFee(ixs);
    return { programs: programs.map((p) => ({ id: p, words: known[p] })), writable: [...writable].map((a) => ({ address: a, words: mine.get(a) })) };
  });
  if (atas) lamports += BigInt(atas) * BigInt(await rent(ATA_LEN));
  return { txs, lamports, tokens: BigInt(spend.tokens || 0), words: spend.words || "", custom };
}

const sol = (l) => `${(Number(l) / 1e9).toFixed(6)} SOL`;

/** The summary in words, in a dialog; resolves when the visitor confirms, rejects when they do not
 *  (Cancel, Escape, or the dialog closed any other way). `tokens(n)` words a token amount; `most`,
 *  when given, says the most that can leave the visitor instead of the summary's figures. */
export function confirmSigning(summary, { tokens = (n) => `${n} base units`, title = null, most = null } = {}) {
  const el = (tag, attrs = {}, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
    for (const c of kids.flat(2)) if (c != null && c !== false) e.append(c);
    return e;
  };
  const n = summary.txs.length;
  return new Promise((resolve, reject) => {
    let done = false;
    const end = (ok) => { if (done) return; done = true; if (d.open) d.close(); d.remove(); if (ok) resolve(); else reject(new Error("you declined: nothing was signed")); };
    const d = el("dialog", { id: "sign-summary", class: summary.custom ? "custom" : "" },
      el("h3", {}, title || `Your wallet will be asked to sign ${n} transaction${n > 1 ? "s" : ""}`),
      summary.custom ? el("p", { class: "bad" }, "CUSTOM DEPLOYMENT: these programs were entered in this tab and are not the project's. Whatever they do with your signature is theirs to decide.") : null,
      summary.words ? el("p", {}, summary.words) : null,
      summary.txs.map((t, i) => el("div", { class: "card" }, el("b", {}, n > 1 ? `Transaction ${i + 1}` : "The transaction"),
        el("div", {}, "programs: ", t.programs.map((p) => el("div", {}, el("span", { class: "addr" }, p.id), ` (${p.words})`))),
        el("div", {}, "your accounts it may change: ", t.writable.map((w) => el("div", {}, el("span", { class: "addr" }, w.address), ` (${w.words})`))))),
      el("p", {}, el("b", {}, `The most that can leave you: ${most || `${summary.tokens ? `${tokens(summary.tokens)} and ` : ""}${sol(summary.lamports)}`}`),
        most ? "" : summary.custom ? " (as far as this page can tell: a program it does not know may take more)" : " (fees, rent and transfers counted from the instructions and the programs this page knows)"),
      el("button", { id: "sign-ok", class: "go", onclick: () => end(true) }, "Ask my wallet to sign"), " ",
      el("button", { id: "sign-cancel", onclick: () => end(false) }, "Cancel"));
    // Escape fires `cancel` and then closes the dialog: both are a refusal, never a pending action.
    d.addEventListener("cancel", (e) => { e.preventDefault(); end(false); });
    d.addEventListener("close", () => end(false));
    document.body.append(d);
    d.showModal();
  });
}

// --- sending -----------------------------------------------------------------------------------------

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

/** A program's refusal code, when a page has words for it (set by each page). */
export const refusals = { words: {} };
function refusalWords(err) {
  const c = err?.InstructionError?.[1]?.Custom;
  return c != null && refusals.words[c] ? ` (code ${c}: ${refusals.words[c]})` : "";
}
/** A transaction error as the chain gave it (`{"InstructionError":[0,{"Custom":6}]}`), the page's
 *  words for its code, and the last line a program logged. */
function refusalText(err, logs = []) {
  const said = (logs || []).filter((l) => typeof l === "string" && l.startsWith("Program log: ")).pop();
  return `${JSON.stringify(err)}${refusalWords(err)}${said ? ` (its log: ${said.slice(13)})` : ""}`;
}

/**
 * Sign and send several transactions (each a list of instructions, `signer` paying), the signer
 * asked once for all of them. A transaction that offers a priority fee (a `SetComputeUnitPrice`,
 * paid on the compute units asked) asks the units its simulation uses and a margin (`rightSized`),
 * simulated before anything is signed, so it does not depend on an earlier transaction of its
 * group; one without a fee keeps the runtime's default limit, which costs nothing. `review(summary)`
 * sees what they are first (`summarize` with
 * `scope`, which refuses a program it does not know) and resolves to go on; by default a wallet's
 * visitor reads it in a dialog (`confirmSigning`) and a key of the page's own signs without asking.
 * `extra[i]` are local keys that also sign transaction i, after the signer, and only the message
 * that was built and summarised: a signer that returns another message is refused before any local
 * key signs it. Every transaction must fit `TX_MAX` bytes; nothing is sent otherwise.
 *
 * Every signature is known from the signed bytes before anything is sent: `onSigned(sigs,
 * lastValidBlockHeight)` gets them first, so a page can keep them and reconcile later. Each is then
 * sent and followed in order until it is confirmed, refused, or its blockhash ages out; a lost
 * response or a slow endpoint is not taken for a failure (it is resent and asked again until the
 * blockhash expires), and what cannot be settled is a SendError of outcome "unknown", never
 * "stopped". `onConfirmed(i, signature, status)` reports each confirmation. Returns the signatures.
 */
export async function sendAll(url, signer, txIxs, { scope, spend, review = null, tokens, extra = [], onSigned = () => {}, onConfirmed = () => {}, pollMs = 2000, mine } = {}) {
  if (!spend) throw new Error("a page states what its instructions take before it asks a wallet to sign (spend)");
  txIxs = await Promise.all(txIxs.map((ixs, i) => (unitPrice(ixs) > 0n ? rightSized(url, signer.publicKey, ixs, i) : ixs)));
  const summary = await summarize(scope, signer.publicKey, txIxs, spend, rentFor(url), mine);
  await (review ? review(summary) : signer.kind === "wallet" ? confirmSigning(summary, { tokens }) : null);
  const { value } = await rpc(url, "getLatestBlockhash", [{ commitment: "confirmed" }]);
  const unsigned = txIxs.map((ixs) => {
    const { message, signers } = legacyMessage(signer.publicKey, ixs, b58decode(value.blockhash));
    return { message, tx: transaction(message, signers.map(() => new Uint8Array(64))) };
  });
  const fromSigner = await signer.signTransactions(unsigned.map((u) => u.tx));
  if (!Array.isArray(fromSigner) || fromSigner.length !== unsigned.length) throw new Error(`the wallet returned ${fromSigner?.length} transactions for ${unsigned.length}: nothing was sent`);
  const signed = [];
  for (let i = 0; i < fromSigner.length; i++) {
    let tx = fromSigner[i];
    if (extra[i]?.length) {
      const { n, sigAt, message, keys } = parseTx(tx);
      if (!eq(message, unsigned[i].message)) throw new Error(`the wallet changed transaction ${i + 1} before signing it: this page's own key signs only what it built and showed you, so nothing was sent`);
      tx = new Uint8Array(tx);
      for (const k of extra[i]) {
        const at = keys.indexOf(k.address);
        if (at < 0 || at >= n) throw new Error(`${k.address} is not a signer of transaction ${i + 1}`);
        tx.set(await k.sign(message), sigAt + 64 * at);
      }
    }
    if (tx.length > TX_MAX) throw new Error(`transaction ${i + 1} is ${tx.length} bytes, over ${TX_MAX}: nothing was sent`);
    signed.push(tx);
  }
  const sigs = signed.map(signatureOf);
  onSigned(sigs, value.lastValidBlockHeight);
  for (let i = 0; i < signed.length; i++) {
    const st = await land(url, signed[i], sigs[i], i, value.lastValidBlockHeight, pollMs);
    onConfirmed(i, sigs[i], { ...st, bytes: signed[i].length });
  }
  return sigs;
}

/** Send `tx` (signature `sig`) and follow it until confirmed; a SendError otherwise. A refusal in
 *  preflight (a simulation that failed, an unknown blockhash) is "failed": nothing landed. Any other
 *  error of the send is a lost answer, not a failure: the status decides, by one rule (`settled`)
 *  while the blockhash is valid and at the last look after it expired. */
export async function land(url, tx, sig, index, lastValid, pollMs, giveUpMs = 180000) {
  const b64 = b64encode(tx);
  const sendOnce = async () => {
    try { await rpc(url, "sendTransaction", [b64, { encoding: "base64", preflightCommitment: "confirmed" }]); return null; } catch (e) { return e; }
  };
  const first = await sendOnce();
  // A refusal carries the simulated transaction's error (a failed preflight, an unknown blockhash);
  // its message has the code, the program's error and its log line (`RpcError`).
  if (first instanceof RpcError && (first.err !== null || /simulation failed|blockhash not found/i.test(first.rpcMessage))) {
    throw new SendError(`${sig} was refused before it could land: ${first.message}`, { sig, index, outcome: "failed" });
  }
  // Polled every `pollMs` (2 s by default, not the 0.4 s of a CLI): a public endpoint limits each address.
  for (let t0 = Date.now(), k = 0; ; k++) {
    await new Promise((r) => setTimeout(r, pollMs));
    let st, height;
    try {
      st = (await rpc(url, "getSignatureStatuses", [[sig], { searchTransactionHistory: true }])).value[0];
      if (settled(st, sig, index)) return st;
      height = await rpc(url, "getBlockHeight", [{ commitment: "confirmed" }]);
    } catch (e) {
      if (e instanceof SendError) throw e;
      if (Date.now() - t0 > giveUpMs) throw new SendError(`${sig}: the endpoint did not say whether it landed (${e.message}). Its outcome is unknown: this page reads it from the chain when you come back`, { sig, index, outcome: "unknown" });
      continue;
    }
    if (height > lastValid) {
      // One last look: a status can trail the height that expired it. Once the confirmed height is past
      // the blockhash, a block that could hold the transaction is confirmed or abandoned, so a status
      // short of confirmed is one on an abandoned fork.
      let late;
      try { late = (await rpc(url, "getSignatureStatuses", [[sig], { searchTransactionHistory: true }])).value[0]; } catch (e) {
        throw new SendError(`${sig}: its blockhash aged out, and the endpoint did not say whether it landed first (${e.message}). Its outcome is unknown: this page reads it from the chain when you come back`, { sig, index, outcome: "unknown" });
      }
      if (settled(late, sig, index)) return late;
      throw new SendError(`${sig} expired unconfirmed (its blockhash aged out: it never landed)`, { sig, index, outcome: "expired" });
    }
    if (!st && k % 5 === 4) await sendOnce();
    if (Date.now() - t0 > giveUpMs) throw new SendError(`${sig} is not confirmed yet and its blockhash is still valid: its outcome is unknown; this page reads it from the chain when you come back`, { sig, index, outcome: "unknown" });
  }
}

/** The status rule: "failed" for a status with an error, "landed" for one confirmed or finalized,
 *  null for none or one only processed. */
function fateOf(st) {
  return st?.err ? "failed" : st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized" ? "landed" : null;
}
/** `fateOf` for `land`: true when landed, a SendError of outcome "failed" when failed. */
function settled(st, sig, index) {
  const f = fateOf(st);
  if (f === "failed") throw new SendError(`${sig} failed: ${refusalText(st.err)}`, { sig, index, outcome: "failed" });
  return f === "landed";
}

/** What the chain says of a signature, by `fateOf`'s rule: "landed" (confirmed or finalized),
 *  "failed", "expired" (its blockhash aged out unconfirmed: it never will land) or "unknown" (it
 *  still may). The height is read before the status, so a confirmation between the two is seen. */
export async function signatureFate(url, sig, lastValid) {
  const height = await rpc(url, "getBlockHeight", [{ commitment: "confirmed" }]);
  const st = (await rpc(url, "getSignatureStatuses", [[sig], { searchTransactionHistory: true }])).value[0];
  return fateOf(st) ?? (height > lastValid ? "expired" : "unknown");
}

/** Where a page's multi-step flow stands, kept in this browser (localStorage) so a refresh or a
 *  lost answer resumes it from the chain instead of starting it again. `key` names the flow. */
export const pending = {
  get(k) { try { return JSON.parse(globalThis.localStorage?.getItem(`pqtlsn-pending ${k}`) || "null"); } catch { return null; } },
  set(k, v) { try { globalThis.localStorage?.setItem(`pqtlsn-pending ${k}`, JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x))); } catch {} },
  drop(k) { try { globalThis.localStorage?.removeItem(`pqtlsn-pending ${k}`); } catch {} },
};
