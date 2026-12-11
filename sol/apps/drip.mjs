// A devnet drip of test DREGG for the demo pages (sol/apps/escrow, sol/apps/watchtower): the devnet
// DREGG mint has no mint authority, so a visitor's wallet has no other way to get any.
//
// It watches its own address. Each transaction that moved at least --min-lamports of SOL to it from
// a signer it has not paid before earns that signer --amount of test DREGG, sent to the signer's
// associated Token-2022 account (created if missing). Once per signer, ever: the journal (one JSON
// line per payment) is read at start, and a payment is journaled before the next one is sent.
// The SOL it receives stays with it (it pays the fees and the new accounts' rent).
//
//   node sol/apps/drip.mjs --rpc https://api.devnet.solana.com --keypair drip.json \
//     --mint BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB --journal drip.journal --pid-file drip.pid \
//     [--amount 1000000000] [--min-lamports 1000000] [--poll-s 20]
//
// Stop it with the PID it writes: kill "$(cat drip.pid)". It refuses to start on a genesis other
// than devnet's (this mint is a devnet look-alike; nothing here may run against mainnet).

import { createPrivateKey, sign as edSign } from "node:crypto";
import { readFileSync, writeFileSync, appendFileSync, existsSync } from "node:fs";
import { b58encode, b58decode, findProgramAddress, legacyMessage, transaction, rpc } from "../../seat/web/solana.js";

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const need = (n) => { const v = opt(n); if (!v) throw new Error(`${n} is required`); return v; };
const RPC = need("--rpc"), MINT = need("--mint"), JOURNAL = need("--journal");
const AMOUNT = BigInt(opt("--amount", "1000000000")), MIN = Number(opt("--min-lamports", "1000000")), POLL = Number(opt("--poll-s", "20")) * 1000;
const DEVNET = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
const TOKEN = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", ATA = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", SYSTEM = "11111111111111111111111111111111";

const kp = Uint8Array.from(JSON.parse(readFileSync(need("--keypair"), "utf8")));
const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(kp.subarray(0, 32))]), format: "der", type: "pkcs8" });
const me = kp.subarray(32, 64), ME = b58encode(me);
const log = (o) => console.log(JSON.stringify({ t: new Date().toISOString(), ...o }));

const ata = async (owner) => (await findProgramAddress([b58decode(owner), b58decode(TOKEN), b58decode(MINT)], b58decode(ATA)))[0];
const m = (k, signer, writable) => ({ key: typeof k === "string" ? b58decode(k) : k, signer, writable });

async function pay(to) {
  const dest = await ata(to);
  const createIdem = { program: b58decode(ATA), keys: [m(me, true, true), m(dest, false, true), m(to, false, false), m(MINT, false, false), m(SYSTEM, false, false), m(TOKEN, false, false)], data: Uint8Array.of(1) };
  const amt = new Uint8Array(8); new DataView(amt.buffer).setBigUint64(0, AMOUNT, true);
  const transfer = { program: b58decode(TOKEN), keys: [m(await ata(ME), false, true), m(MINT, false, false), m(dest, false, true), m(me, true, false)], data: Uint8Array.of(12, ...amt, 6) };
  const { value } = await rpc(RPC, "getLatestBlockhash", [{ commitment: "confirmed" }]);
  const { message } = legacyMessage(me, [createIdem, transfer], b58decode(value.blockhash));
  const tx = transaction(message, [new Uint8Array(edSign(null, message, priv))]);
  const sig = await rpc(RPC, "sendTransaction", [Buffer.from(tx).toString("base64"), { encoding: "base64", preflightCommitment: "confirmed" }]);
  for (let i = 0; i < 45; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    const st = (await rpc(RPC, "getSignatureStatuses", [[sig]])).value[0];
    if (st?.err) throw new Error(`${sig} failed: ${JSON.stringify(st.err)}`);
    if (st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized") return sig;
  }
  throw new Error(`${sig} not confirmed in 90 s`);
}

/** Who sent at least MIN lamports to this address in transaction `sig` (the signer of the transfer). */
async function senderOf(sig) {
  const tx = await rpc(RPC, "getTransaction", [sig, { encoding: "jsonParsed", maxSupportedTransactionVersion: 1, commitment: "confirmed" }]);
  if (!tx || tx.meta?.err) return null;
  const ixs = [...tx.transaction.message.instructions, ...(tx.meta?.innerInstructions || []).flatMap((x) => x.instructions)];
  for (const ix of ixs) {
    const p = ix.parsed;
    if (ix.program === "system" && p?.type === "transfer" && p.info.destination === ME && p.info.lamports >= MIN && p.info.source !== ME) return p.info.source;
  }
  return null;
}

async function main() {
  if ((await rpc(RPC, "getGenesisHash")) !== DEVNET) throw new Error(`${RPC} is not devnet: refusing`);
  const paid = new Map();
  if (existsSync(JOURNAL)) for (const l of readFileSync(JOURNAL, "utf8").split("\n").filter(Boolean)) { const j = JSON.parse(l); paid.set(j.to, j); }
  const seen = new Set([...paid.values()].map((j) => j.request));
  if (opt("--pid-file")) writeFileSync(opt("--pid-file"), `${process.pid}\n`);
  log({ start: ME, mint: MINT, amount: String(AMOUNT), paid_before: paid.size });
  for (;;) {
    try {
      const sigs = (await rpc(RPC, "getSignaturesForAddress", [ME, { limit: 100, commitment: "confirmed" }])).filter((s) => !s.err && !seen.has(s.signature)).reverse();
      for (const s of sigs) {
        seen.add(s.signature);
        const from = await senderOf(s.signature);
        if (!from || paid.has(from)) continue;
        const entry = { to: from, request: s.signature, amount: String(AMOUNT), at: new Date().toISOString() };
        appendFileSync(JOURNAL, JSON.stringify({ ...entry, state: "sending" }) + "\n");
        paid.set(from, entry);
        const sig = await pay(from);
        appendFileSync(JOURNAL, JSON.stringify({ ...entry, state: "paid", signature: sig }) + "\n");
        log({ paid: from, signature: sig, for: s.signature });
      }
    } catch (e) { log({ error: String(e.message || e) }); }
    await new Promise((r) => setTimeout(r, POLL));
  }
}

main().catch((e) => { log({ fatal: String(e.message || e) }); process.exit(1); });
