// A Solana key held by Node, for the scripts that sign (sol/apps/drip.mjs) and the browser runs that
// stand in for a visitor (sol/apps/test/pages.test.mjs, seat/run-chain.mjs, seat/run-escrow.mjs): a
// keypair file read (the Solana CLI's JSON, 64 bytes: secret seed then public key), or a fresh key;
// the same key as a Wallet Standard wallet injected into a page, which signs there what the page
// asks at the key's own place among a transaction's signers; and the visitor who reads every
// signing summary a page shows (seat/web/solana.js `confirmSigning`) and confirms it.

import { createPrivateKey, generateKeyPairSync, sign as edSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { b58encode } from "../explorer/codec.js";

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");

/** A key of `seed` (32 bytes): `{ seed, publicKey, address, sign(message) }`, the shape of
 *  seat/web/solana.js's local keys. */
function fromSeed(seed, publicKey) {
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(seed)]), format: "der", type: "pkcs8" });
  const derived = new Uint8Array(Buffer.from(priv.export({ format: "jwk" }).x, "base64url"));
  if (publicKey && Buffer.compare(Buffer.from(derived), Buffer.from(publicKey))) throw new Error("the keypair's public half is not its secret's");
  return { seed: Uint8Array.from(seed), publicKey: derived, address: b58encode(derived), sign: async (m) => new Uint8Array(edSign(null, m, priv)) };
}

/** The key in a Solana CLI keypair file: exactly 64 bytes, the public half the secret's. */
export function readKeypair(file) {
  const kp = Uint8Array.from(JSON.parse(readFileSync(file, "utf8")));
  if (kp.length !== 64) throw new Error(`${file}: a keypair file holds 64 bytes, this one ${kp.length}`);
  return fromSeed(kp.subarray(0, 32), kp.subarray(32));
}

/** A key made now. */
export function freshKeypair() {
  const { privateKey } = generateKeyPairSync("ed25519");
  return fromSeed(Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url"));
}

/** `key` as a Wallet Standard wallet in `page` (before it loads), for `chain`: it signs each
 *  transaction the page asks for at its own signer place, counting them in `window.__walletSigned`.
 *  Returns the wallet's address. */
export async function injectWallet(page, key, { name = "pqtlsn test wallet", chain = "solana:localnet" } = {}) {
  await page.exposeFunction("__walletSign", async (b64) => Buffer.from(await key.sign(Buffer.from(b64, "base64"))).toString("base64"));
  await page.addInitScript(({ pub, address, name, chain }) => {
    const pk = Uint8Array.from(pub);
    const account = { address, publicKey: pk, chains: [chain], features: ["solana:signTransaction"] };
    window.__walletSigned = 0;
    const wallet = {
      version: "1.0.0", name, icon: "data:image/svg+xml;base64,PHN2Zy8+", chains: [chain], accounts: [account],
      features: {
        "standard:connect": { version: "1.0.0", connect: async () => ({ accounts: [account] }) },
        "solana:signTransaction": { version: "1.0.0", supportedTransactionVersions: ["legacy"], signTransaction: async (...inputs) => Promise.all(inputs.map(async ({ transaction }) => {
          const tx = new Uint8Array(transaction);
          const n = tx[0], msg = tx.subarray(1 + 64 * n);
          const at = Array.from({ length: n }, (_, i) => msg.subarray(4 + 32 * i, 36 + 32 * i)).findIndex((k) => k.every((x, j) => x === pk[j]));
          if (at < 0) throw new Error("not a signer of this transaction");
          const sig = Uint8Array.from(atob(await window.__walletSign(btoa(String.fromCharCode(...msg)))), (c) => c.charCodeAt(0));
          const out = new Uint8Array(tx);
          out.set(sig, 1 + 64 * at);
          window.__walletSigned++;
          return { signedTransaction: out };
        })) },
      },
    };
    const register = (api) => api.register(wallet);
    window.addEventListener("wallet-standard:app-ready", (e) => register(e.detail));
    window.dispatchEvent(new CustomEvent("wallet-standard:register-wallet", { detail: register }));
  }, { pub: [...key.publicKey], address: key.address, name, chain });
  return key.address;
}

/** In `page` (before it loads), a visitor who confirms every signing summary, keeping what each
 *  said in `window.__signSummaries`. */
export const confirmSummaries = (page) => page.addInitScript(() => {
  window.__signSummaries = [];
  new MutationObserver(() => {
    const ok = document.getElementById("sign-ok");
    if (ok && !ok.dataset.seen) { ok.dataset.seen = "1"; window.__signSummaries.push(ok.closest("dialog").innerText); ok.click(); }
  }).observe(document, { childList: true, subtree: true });
});
