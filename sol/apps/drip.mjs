// A devnet drip of test DREGG for the demo pages (sol/apps/escrow, sol/apps/watchtower): the devnet
// test mint's mint authority is held by this drip so it mints on demand and can never run dry
// (with --float, it transfers from its own associated Token-2022 account instead).
//
// It watches its own address. Each transaction that moved at least --min-lamports of SOL to it from
// a signer it has not paid earns that signer --amount of test DREGG, minted (or transferred) to the
// signer's associated Token-2022 account (created if missing). Once per signer, ever, and only once
// it is paid: the journal (one JSON line per change, the last line of a signer its state) says where
// each stands:
//   owed     a deposit was seen; no payment signed (or the last one never landed): pay it;
//   signed   a payment was signed, its signature and blockhash journaled before it was sent; until
//            the chain says it landed, failed or expired, nothing more is sent to that signer;
//   paid     the payment is confirmed;
//   failed / expired   the payment took no effect: it is owed again.
// At start and on every pass, each signed payment is settled against the chain first.
// The SOL it receives stays with it (it pays the fees and the new accounts' rent).
//
//   node sol/apps/drip.mjs --rpc https://api.devnet.solana.com --keypair drip.json \
//     --mint 3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca --journal drip.journal --pid-file drip.pid \
//     [--mint-authority | --float] [--amount 1000000000] [--min-lamports 1000000] [--poll-s 20]
//
// Stop it with the PID it writes: kill "$(cat drip.pid)". It refuses to start on a genesis other
// than devnet's (this mint is a devnet look-alike; nothing here may run against mainnet).

import { readFileSync, writeFileSync, appendFileSync, existsSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { readKeypair } from "../../seat/node-key.mjs";
import { ata, createAtaIx, mintToCheckedIx, transferCheckedIx, keySigner, sendAll, signatureFate, SendError, rpc, ATA_PROGRAM, TOKEN_2022 } from "../../seat/web/solana.js";

const DEVNET = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
const STATES = ["owed", "signed", "paid", "failed", "expired"];
const PAYABLE = ["owed", "failed", "expired"];

/** The drip of `key` on `url`, its state read from `journal`. `pass()` settles signed payments
 *  against the chain, reads new deposits, and pays what is owed (minting directly as `mint`'s mint
 *  authority by default, or transferring from `key`'s associated token account when `float` is
 *  true); `state` maps each signer to its journal entry. */
export function drip({ url, key, mint, amount, min, journal, mintAuthority = true, float = false, pollMs = 2000, log = () => {} }) {
  if (float) mintAuthority = false;
  const me = key.publicKey, ME = key.address;
  const signer = keySigner(key, { kind: "service", label: "the drip's key" });
  const state = new Map();
  const seen = new Set();
  const record = (e) => {
    const line = { ...e, at: new Date().toISOString() };
    appendFileSync(journal, JSON.stringify(line) + "\n");
    state.set(line.to, line);
    return line;
  };
  if (existsSync(journal)) {
    readFileSync(journal, "utf8").split("\n").forEach((l, i) => {
      if (!l) return;
      const j = JSON.parse(l);
      if (!STATES.includes(j.state)) throw new Error(`${journal} line ${i + 1}: state ${JSON.stringify(j.state)} is none of ${STATES.join(", ")}: settle it by hand`);
      if (j.state === "signed" && !(j.signature && Number.isFinite(j.lastValid))) throw new Error(`${journal} line ${i + 1}: a signed payment without its signature and lastValid`);
      state.set(j.to, j);
      seen.add(j.request);
    });
  }

  /** Who sent at least `min` lamports to this address in transaction `sig` (the transfer's signer). */
  async function senderOf(sig) {
    const tx = await rpc(url, "getTransaction", [sig, { encoding: "jsonParsed", maxSupportedTransactionVersion: 1, commitment: "confirmed" }]);
    if (!tx || tx.meta?.err) return null;
    const ixs = [...tx.transaction.message.instructions, ...(tx.meta?.innerInstructions || []).flatMap((x) => x.instructions)];
    for (const ix of ixs) {
      const p = ix.parsed;
      if (ix.program === "system" && p?.type === "transfer" && p.info.destination === ME && p.info.lamports >= min && p.info.source !== ME) return p.info.source;
    }
    return null;
  }

  /** Pay `e.to`, journaling the payment as signed before it is sent; it is paid only once confirmed. */
  async function pay(e) {
    let signed = null;
    try {
      const to = await ata(e.to, mint);
      const tokenIx = mintAuthority
        ? mintToCheckedIx(mint, to, me, amount, 6)
        : transferCheckedIx(await ata(ME, mint), mint, to, me, amount, 6);
      const ixs = [await createAtaIx(me, e.to, mint), tokenIx];
      const scope = { known: { [ATA_PROGRAM]: "the associated token program", [TOKEN_2022]: "Token-2022" }, where: "the drip's" };
      const [sig] = await sendAll(url, signer, [ixs], {
        scope, spend: { words: `${amount} test DREGG to ${e.to}` }, pollMs,
        onSigned: ([s], lastValid) => { signed = record({ to: e.to, request: e.request, amount: String(amount), state: "signed", signature: s, lastValid }); },
      });
      record({ ...signed, state: "paid" });
      log({ paid: e.to, signature: sig, for: e.request });
    } catch (err) {
      const why = String(err.message || err);
      if (!signed) return log({ owed: e.to, error: `nothing was signed (${why}); asked again next pass` });
      if (err instanceof SendError && (err.outcome === "failed" || err.outcome === "expired")) {
        record({ ...signed, state: err.outcome, error: why });
        return log({ owed: e.to, signature: signed.signature, [err.outcome]: why });
      }
      log({ unsettled: e.to, signature: signed.signature, error: why });
    }
  }

  async function pass() {
    for (const e of [...state.values()].filter((x) => x.state === "signed")) {
      const fate = await signatureFate(url, e.signature, e.lastValid);
      if (fate === "landed") { record({ ...e, state: "paid" }); log({ paid: e.to, signature: e.signature, for: e.request, settled: "from the chain" }); }
      else if (fate === "failed" || fate === "expired") { record({ ...e, state: fate }); log({ owed: e.to, signature: e.signature, [fate]: "from the chain" }); }
    }
    const sigs = (await rpc(url, "getSignaturesForAddress", [ME, { limit: 100, commitment: "confirmed" }])).filter((s) => !s.err && !seen.has(s.signature)).reverse();
    for (const s of sigs) {
      const from = await senderOf(s.signature);
      seen.add(s.signature);
      if (from && !state.has(from)) record({ to: from, request: s.signature, amount: String(amount), state: "owed" });
    }
    for (const e of [...state.values()].filter((x) => PAYABLE.includes(x.state))) await pay(e);
  }

  return { pass, state };
}

async function main() {
  const argv = process.argv.slice(2);
  const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
  const has = (n) => argv.includes(n);
  const need = (n) => { const v = opt(n); if (!v) throw new Error(`${n} is required`); return v; };
  if (has("--mint-authority") && has("--float")) throw new Error("--mint-authority and --float are mutually exclusive");
  const float = has("--float");
  const mintAuthority = !float;
  const url = need("--rpc");
  const log = (o) => console.log(JSON.stringify({ t: new Date().toISOString(), ...o }));
  if ((await rpc(url, "getGenesisHash")) !== DEVNET) throw new Error(`${url} is not devnet: refusing`);
  const key = readKeypair(need("--keypair"));
  const amount = BigInt(opt("--amount", "1000000000"));
  const d = drip({ url, key, mint: need("--mint"), amount, min: Number(opt("--min-lamports", "1000000")), journal: need("--journal"), mintAuthority, float, log });
  if (opt("--pid-file")) writeFileSync(opt("--pid-file"), `${process.pid}\n`);
  const count = (s) => [...d.state.values()].filter((e) => e.state === s).length;
  log({ start: key.address, mint: need("--mint"), mode: mintAuthority ? "mint-authority" : "float", amount: String(amount), paid_before: count("paid"), signed_unsettled: count("signed") });
  const poll = Number(opt("--poll-s", "20")) * 1000;
  for (;;) {
    try { await d.pass(); } catch (e) { log({ error: String(e.message || e) }); }
    await new Promise((r) => setTimeout(r, poll));
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) main().catch((e) => { console.log(JSON.stringify({ t: new Date().toISOString(), fatal: String(e.message || e) })); process.exit(1); });
