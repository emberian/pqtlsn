// What the seat page needs of Solana, with no dependencies: base58, program addresses, legacy
// transactions, JSON-RPC to endpoints the user names, and two signers: a wallet the browser has
// (Wallet Standard: `standard:connect` and `solana:signTransaction`) or a throwaway Ed25519 key
// made here (WebCrypto) for local testing. The page never asks for a seed phrase and keeps no key.

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function b58encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; s = "1" + s; }
  return s;
}

export function b58decode(s) {
  let n = 0n;
  for (const c of s) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error(`not base58: ${s}`);
    n = n * 58n + BigInt(i);
  }
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; }
  for (const c of s) { if (c !== "1") break; out.unshift(0); }
  return Uint8Array.from(out);
}

export function key32(s) {
  const k = b58decode(s);
  if (k.length !== 32) throw new Error(`not a 32-byte key: ${s}`);
  return k;
}

export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

export const SYSTEM_PROGRAM = new Uint8Array(32);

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

/** [address, bump] of the program address of `seeds` under `program`, as `find_program_address`. */
export async function findProgramAddress(seeds, program) {
  const tag = new TextEncoder().encode("ProgramDerivedAddress");
  for (let bump = 255; bump >= 0; bump--) {
    const h = await sha256(concat(...seeds, Uint8Array.of(bump), program, tag));
    if (!onCurve(h)) return [h, bump];
  }
  throw new Error("no program address");
}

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

/**
 * A legacy message: `ixs` are {program, keys: [{key, signer, writable}], data}; the fee payer
 * signs first. Returns {message, signers} (the signer keys in signature order).
 */
export function legacyMessage(feePayer, ixs, blockhash) {
  const metas = [{ key: feePayer, signer: true, writable: true }];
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
  const message = concat(Uint8Array.from(header), Uint8Array.from(compact(metas.length)), ...metas.map((m) => m.key), blockhash, Uint8Array.from(compact(ixs.length)), Uint8Array.from(body));
  return { message, signers: metas.slice(0, nSigners).map((m) => m.key) };
}

/** A transaction of `message` with `sigs` (64 bytes each, zero where not yet signed). */
export function transaction(message, sigs) {
  return concat(Uint8Array.from(compact(sigs.length)), ...sigs, message);
}

/** The message of a serialized transaction (after its signatures). */
function messageOf(tx) {
  let n = 0, shift = 0, i = 0;
  for (;;) { const b = tx[i++]; n |= (b & 0x7f) << shift; if (!(b & 0x80)) break; shift += 7; }
  return { sigCount: n, message: tx.subarray(i + 64 * n) };
}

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
  if (j.error) throw new Error(`${url} ${method}: ${j.error.message}`);
  return j.result;
}

const b64 = (b) => btoa(String.fromCharCode(...b));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function accountData(url, address, commitment = "confirmed") {
  const r = await rpc(url, "getAccountInfo", [b58encode(address), { encoding: "base64", commitment }]);
  return r.value ? { owner: key32(r.value.owner), lamports: r.value.lamports, data: unb64(r.value.data[0]) } : null;
}
export const slot = (url, commitment = "confirmed") => rpc(url, "getSlot", [{ commitment }]);
export const genesisHash = async (url) => key32(await rpc(url, "getGenesisHash"));
export const balance = async (url, key) => (await rpc(url, "getBalance", [b58encode(key), { commitment: "confirmed" }])).value;

/**
 * Sign `ixs` with `signer` (fee payer and only signer), send through `url`, and wait for the
 * signature to be confirmed or the blockhash to expire. Resolves to {signature, slot} or throws.
 */
export async function send(url, signer, ixs, { timeoutMs = 60000 } = {}) {
  const { value } = await rpc(url, "getLatestBlockhash", [{ commitment: "confirmed" }]);
  const { message, signers } = legacyMessage(signer.publicKey, ixs, key32(value.blockhash));
  if (signers.length !== 1) throw new Error("only the fee payer signs these transactions");
  const tx = await signer.signTransaction(transaction(message, [new Uint8Array(64)]));
  if (tx.length > 1232) throw new Error(`transaction is ${tx.length} bytes, over 1232`);
  const signature = await rpc(url, "sendTransaction", [b64(tx), { encoding: "base64", preflightCommitment: "confirmed" }]);
  for (const end = Date.now() + timeoutMs; Date.now() < end; await new Promise((r) => setTimeout(r, 500))) {
    const st = (await rpc(url, "getSignatureStatuses", [[signature]])).value[0];
    if (st && st.err) throw new Error(`${signature} failed: ${JSON.stringify(st.err)}`);
    if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")) return { signature, slot: st.slot, bytes: tx.length };
    const h = await rpc(url, "getBlockHeight", [{ commitment: "confirmed" }]);
    if (h > value.lastValidBlockHeight) throw new Error(`${signature} expired unconfirmed`);
  }
  throw new Error(`${signature} not confirmed in ${timeoutMs} ms`);
}

// --- signers ---------------------------------------------------------------------------------------
/** A throwaway Ed25519 key made in this tab (WebCrypto, not extractable): for local testing. */
export async function throwawaySigner() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return {
    kind: "throwaway",
    label: "throwaway key made in this tab (testing only; lost when the tab closes)",
    publicKey,
    async signTransaction(tx) {
      const { sigCount, message } = messageOf(tx);
      if (sigCount !== 1) throw new Error("one signature expected");
      const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, message));
      return transaction(message, [sig]);
    },
  };
}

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

/** A signer through wallet `w` (Wallet Standard), for `chain` (e.g. "solana:localnet"). */
export async function walletSigner(w, chain) {
  const { accounts } = await w.features["standard:connect"].connect();
  const account = accounts.find((a) => !a.chains || a.chains.includes(chain)) || accounts[0];
  if (!account) throw new Error(`${w.name}: no account`);
  return {
    kind: "wallet",
    label: `${w.name} (Wallet Standard)`,
    publicKey: new Uint8Array(account.publicKey),
    async signTransaction(tx) {
      const [out] = await w.features["solana:signTransaction"].signTransaction({ account, transaction: tx, chain });
      return new Uint8Array(out.signedTransaction);
    },
  };
}
