// The escrow page: conditional payments (docs/ESCROW.md). The payer proposes a payment released to
// a payee if a public JSON value meets a condition in a reading dated by a deadline, refunded
// otherwise; the payee accepts; the value is notarized (as a pool request served by a pool prover
// with a public address, through a seat in a browser tab that dials it or the project's devnet seat,
// or through your own prover driven over `pqtlsn-sol prover bridge`), the reading submitted, and
// the payment settled. A payment's address and its URL travel in the link (#payment=…&url=…);
// everything else is read from the chain and checked here.

import { $, h, kv, table, yes, addr, short, tokens, units, when, trust, statusLine, busy, endpointRow, fold, gate } from "../lib/ui.js";
import { clusterFromQuery, bindEndpoint, clusterBanner, customSetup, loadLayouts, loadMint, loadSlotTime, freshAccounts, checkGenesis, wallets, connect, sendAll, explorerLink, proverLink, isProverLink, linkFragment } from "../lib/chain.js";
import { EscrowIx, paymentLen, decodePayment, encodeQuery, getTemplate, parseUrl, readQuery, segWords, nativeQuery, acceptRefusal, bridgeRefusal, topicId, poolRequestIx, poolRequestTxs, closeTemplateIx, DEADLINE_SLOTS, defaultFees, settleIx, reopenIx, closeSettledIxs, liveSeatOwner, seatAt, releasedRow, meets, CONDITIONS, CONDITION_WORDS, ROW_WORDS, TYPES, decimalOk } from "../lib/escrow.js";
import { Layouts, uint, isAddress, b58encode, b58decode, b64decode, hex, unhex, eq, ascii, utf8 } from "../explorer/codec.js";
import { SendError, pending, signatureFate, refusals, pda, ata, createAtaIx, transferIx, balance, rentFor, fitsLegacy, slot as slotNow, TOKEN_2022 } from "../solana.js";
import { sentryOf } from "../explorer/sentry.js";

const q = new URLSearchParams(location.search);
const manifest = JSON.parse($("manifest").textContent);
let st, C, L, S, LL, eix, signer = null;
/** The route a render belongs to: a render or a watcher of an older one commits nothing. */
let generation = 0;

refusals.words = {
  1: "TERMS: terms out of bounds (two parties, an amount, 1 ≤ q ≤ neutral seats ≤ 8 or an image, keys or any key, a target the condition reads, a query of the payment's type, not-before and accept-by by the deadline)", 2: "ACCOUNT: an account is not the one the instruction names",
  3: "STATE: the payment's state or time does not allow this", 4: "SEAT: not a live seat of this page's sol-pqtlsn, or the wrong owner (your seat: yours; a neutral seat: neither party's)",
  5: "TERMS_HASH: the signed terms are not the payment's", 6: "PARTY: the signer is not the party this needs",
  10: "NOT_REQUEST: not a request of the sol-pqtlsn deployment the payments program reads", 11: "NOT_FULFILLED: the request has no answer yet",
  13: "SERVER: another server, or a key the payment does not pin", 14: "TEMPLATE: another request than the payment's", 15: "QUERY: another query, or query index, than the payment's", 16: "NOT_PINNED: the request's seat is none of the payment's",
  17: "DATE: the server's Date is missing, older than the payment's skew, or ahead of the chain", 18: "PREMATURE: the server's Date is before the payment's not-before", 19: "VALUE: not a value of the payment's kind (a null reports nothing)", 20: "NOT_MET: the value does not meet the condition",
  21: "DUPLICATE: this seat's reading is already counted", 22: "LATE: the server's Date is after the payment's deadline",
  23: "IMAGE: an attested seat of an image the payment does not list", 24: "FLOOR: an attested seat appraised below the payment's floors",
  25: "PROVER: a neutral reading by a prover the payment does not list", 26: "FULL: the payment already counts as many attested seats as it holds",
  27: "PLATFORM: an attested seat of a listed image, on a platform the payment does not list",
};

/** `Submit` of `request`'s reading to `payment`, once it is read from the chain as a request of
 *  sol-pqtlsn (an attested neutral seat is taken by the appraisal `Commit` copied into it). */
async function submitIx(payment, request) {
  const [acc] = await C.rpc.accounts([request]);
  if (!acc || acc.owner !== C.programs.sol || acc.data.length < L.request_consts.HEAD_LEN) throw new Error(`request ${request}: not a request of sol-pqtlsn ${C.programs.sol}`);
  return eix.submit(signer.address, b58decode(payment), b58decode(request));
}

const seatWords = (b) => {
  if (!b) return {};
  const w = b.seat ? { [b.seat]: "the payer's seat: one reading releases the payment" } : {};
  for (const n of b.neutral) w[n] = !C.custom && C.name === "devnet" && n === C.services.seat ? "neutral: the project's devnet seat, on ember's machine bb2" : "neutral";
  return w;
};

async function main() {
  C = clusterFromQuery(q, (w) => st?.wait(w));
  st = statusLine($("status"), C.rpc, { quiet: true });
  bindEndpoint($("rpc"), C);
  if (C.url && !C.custom) endpointRow($("rpc-field"), C.url);
  $("cluster-notice").replaceChildren(clusterBanner(C, "Devnet. Accounts change without notice. Nothing here is worth money. Research code, not audited. Every response a payment reads becomes public on-chain.", h));
  if (C.custom) $("cluster-notice").classList.add("custom");
  if (C.custom && !C.entered) { customSetup($("view"), C, ["sol", "escrow", "sentry"], h); $("steps").classList.add("hidden"); st.set("a custom deployment: enter it below"); return; }
  if (!C.programs.escrow || !C.url) { st.set("No payments program or endpoint on this cluster."); return; }
  ({ L, S } = await loadLayouts(manifest));
  LL = new Layouts(L);
  eix = new EscrowIx({ program: C.programs.escrow, mint: C.mint, pda });
  await checkGenesis(C);
  await loadMint(C);
  await loadSlotTime(C, L);
  setupWallet();
  setupPropose();
  window.addEventListener("hashchange", route);
  st.detail(`payments program ${C.programs.escrow}`);
  st.set(`${C.name} · ready`);
  await route();
}

function setupWallet() {
  wallets().then((ws) => {
    $("wallet-list").replaceChildren(...(ws.length ? ws.map((w, i) => h("option", { value: String(i) }, w.name)) : [h("option", { value: "" }, "no Wallet Standard wallet found in this browser")]));
    $("connect").disabled = !ws.length;
    $("connect").onclick = async () => {
      try {
        signer = await connect(ws[Number($("wallet-list").value)], C);
        const [lamports, tok] = await Promise.all([balance(C.url, signer.address), tokenBalance(signer.address)]);
        $("wallet").replaceChildren(addr(signer.address), ` · ${(lamports / 1e9).toFixed(4)} SOL · ${tok == null ? "no DREGG account" : tokens(tok)}`, lamports < 20_000_000 && C.faucet ? [" · ", h("a", { href: C.faucet }, "get devnet SOL")] : "");
        if (C.services.drip && (tok == null || tok === 0n)) $("wallet").append(" · ", h("button", { onclick: () => drip().catch((e) => $("wallet").append(h("span", { class: "bad" }, ` ${e.message}`))) }, "get 1,000 test DREGG"));
        check();
        await resumeProposal();
        route();
      } catch (e) { $("wallet").textContent = `not connected: ${e.message}`; }
    };
  });
}

async function tokenBalance(owner) {
  const a = b58encode(await ata(owner, C.mint));
  const [acc] = await freshAccounts(C.rpc, [a]);
  return acc?.owner === TOKEN_2022 && acc.data.length >= 72 ? uint(acc.data, 64, 8) : null;
}

const send = (txs, opts = {}) => sendAll(C, signer, txs, opts);

/** Ask the devnet drip for test DREGG: send it 0.001 SOL (sol/apps/drip.mjs pays each wallet once). */
async function drip() {
  if (!C.services.drip) throw new Error("no drip on this cluster");
  const transfer = transferIx(signer.publicKey, C.services.drip, 1_000_000n);
  const [sig] = await send([[await createAtaIx(signer.address, signer.address, C.mint), transfer]], { spend: { words: `Send 0.001 SOL to the test-DREGG drip (${C.services.drip}). It pays this wallet 1,000 test DREGG, once.` } });
  $("wallet").append(h("span", {}, " · asked the drip (", txLink(sig), "). It pays within a minute."));
}
const txLink = (sig) => h("a", { href: `https://explorer.solana.com/tx/${sig}?cluster=${C.name === "devnet" ? "devnet" : "custom"}` }, sig.slice(0, 16) + "…");

// --- proposing ----------------------------------------------------------------------------------

const DAY = 86_400;
/** The seconds after its server Date a reading may be submitted (the payment's max_skew_s): the
 *  refund comes this long after the deadline. */
const SKEW = 600;
/** A Unix time as a datetime-local input's value (this browser's local time), and back. */
const toLocal = (t) => new Date(t * 1000 - new Date(t * 1000).getTimezoneOffset() * 60000).toISOString().slice(0, 16);
const fromLocal = (v) => Math.floor(new Date(v).getTime() / 1000);
/** An observation time typed as UTC (`2026-12-10T23:53`), as Unix seconds; NaN for other text. */
const utcMinute = (v) => (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(v) ? Date.parse(`${v}:00Z`) / 1000 : NaN);
/** The last 23:53 UTC at least an hour past (KSEA's 23:53Z METAR carries the 6-hour precipitation). */
function lastObservation() {
  const t = new Date(Date.now() - 3600 * 1000);
  const d = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), t.getUTCDate(), 23, 53));
  if (d.getTime() > t.getTime()) d.setUTCDate(d.getUTCDate() - 1);
  return d.toISOString().slice(0, 16);
}

const PRESETS = {
  weather: {
    url: () => `https://api.weather.gov/stations/${$("station").value.trim().toUpperCase()}/observations/${$("obs-time").value.trim()}:00Z`,
    pointer: "/properties/precipitationLast6Hours/value", type: "number", contentType: "application/geo+json", condition: "gt", target: "2.5",
    keys: ["2813ef6c0475e42c87418f56d46d4e34d3172c4596a5ecc4f6588353fa0acdbb"],
    times: () => { const o = utcMinute($("obs-time").value.trim()); return Number.isFinite(o) ? { notBefore: o, deadline: o + 3 * DAY } : null; },
    note: "NWS reports null when no rain was recorded, and a null releases nothing. It keeps observations about a week.",
    keyNote: "Server key: api.weather.gov's, from pqtlsn probe --json on 2026-12-12.",
    says: () => `api.weather.gov reports > ${$("target").value.trim()} mm at ${$("station").value.trim().toUpperCase()} for ${$("obs-time").value.trim().replace("T", " ")} UTC`,
  },
  bounty: {
    url: () => `https://crates.io/api/v1/crates/${$("crate").value.trim()}/${$("version").value.trim()}`,
    pointer: "/version/yanked", type: "bool", contentType: "application/json", condition: "eq", target: "false",
    times: () => { const now = Math.floor(Date.now() / 1000); return { notBefore: now, deadline: now + 30 * DAY }; },
    says: () => `crates.io shows ${$("crate").value.trim()} ${$("version").value.trim()} published and not yanked`,
  },
  custom: null,
};

let sentryKeys = null;
async function cratesIoKeys() {
  if (sentryKeys) return sentryKeys;
  const sentry = b58encode((await pda([utf8("sentry"), b58decode(C.services.sentryAdmin)], C.programs.sentry))[0]);
  const [acc] = await C.rpc.accounts([sentry]);
  const s = acc?.owner === C.programs.sentry && acc.data ? sentryOf(acc.data, S.sentry) : null;
  return (sentryKeys = s ? s.spkis : []);
}

/** The blanks an example's sentence holds: each of `MOVABLE` sits in the sentence's slot when the
 *  example has one, and otherwise under Details, read-only for the two examples. Only the
 *  example's own sentence is shown. */
const MOVABLE = ["url", "pointer", "condition", "target"];
function place(name) {
  for (const s of document.querySelectorAll("#steps [data-ex]")) s.hidden = s.dataset.ex !== name;
  const sentence = document.querySelector(`#steps [data-ex="${name}"]`);
  for (const id of MOVABLE) {
    const slot = sentence?.querySelector(`[data-slot="${id}"]`), home = document.querySelector(`#details [data-home="${id}"]`);
    if (slot) { slot.append($(id)); home.hidden = true; } else { home.append($(id)); home.hidden = false; }
  }
  const fixed = name !== "custom";
  for (const id of ["url", "pointer", "ctype", "target"]) $(id).readOnly = fixed && !(id === "target" && name === "weather");
  for (const id of ["type", "condition"]) $(id).disabled = fixed;
}

/** The payment the form describes, in one or two plain sentences, from the blanks as they stand. */
function summary() {
  const name = $("preset").value, p = PRESETS[name];
  const at = (t) => new Date(t * 1000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  const day = (t) => new Date(t * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  let host = "";
  try { host = parseUrl($("url").value.trim()).host; } catch (_) {}
  const sign = { ge: "≥", gt: ">", le: "≤", lt: "<", eq: "=" }[$("condition").value];
  const says = p ? p.says() : `${host || "the URL"} reports ${$("pointer").value.trim() || "the value"} ${sign} ${$("target").value.trim() || "the target"}`;
  const n = $("neutral").value.split(",").filter((s) => s.trim()).length, q = Number($("q").value) || 1, img = $("images").value.trim();
  const seats = `${q < n ? `${q} of ` : ""}${n} neutral seat${n === 1 ? "" : "s"}${img ? " or attested machines" : ""}`;
  const who = `${$("seat-a").value.trim() ? "your seat or " : ""}${seats}`;
  const payee = $("payee").value.trim(), deadline = fromLocal($("deadline").value), acceptBy = fromLocal($("accept-by").value), dep = $("deposit").value.trim();
  const times = Number.isFinite(deadline) ? `; refunded to you after ${at(deadline + SKEW)}` : "";
  return `${$("amount").value.trim() || "?"} DREGG to ${payee ? short(payee) : "the payee"}; released if ${says}, read through ${who}${times}.`
    + `${Number.isFinite(acceptBy) ? ` The payee must accept by ${day(acceptBy)}.` : ""}${dep && Number(dep) > 0 ? ` The payee deposits ${dep} DREGG.` : ""}`;
}

function setupPropose() {
  $("obs-time").value = lastObservation();
  $("neutral").value = C.services.seat || "";
  // `chosen`: the example was chosen now, so its defaults fill every field; otherwise (a blank
  // of the sentence changed) only what the blanks derive: the URL and the times.
  const apply = async (chosen) => {
    const name = $("preset").value, p = PRESETS[name];
    place(name);
    if (p) {
      $("url").value = p.url();
      if (chosen) for (const [id, v] of [["pointer", p.pointer], ["type", p.type], ["ctype", p.contentType], ["condition", p.condition], ["target", p.target]]) $(id).value = v;
      const t = p.times();
      if (t) {
        $("not-before").value = toLocal(t.notBefore);
        $("deadline").value = toLocal(t.deadline);
        $("accept-by").value = toLocal(Math.min(Math.floor(Date.now() / 1000) + DAY, t.deadline));
      }
      if (chosen && p.keys) { $("keys").value = p.keys.join(","); $("name-only").checked = false; }
    }
    let host = "";
    try { host = parseUrl($("url").value).host; } catch (_) {}
    const served = C.services.seatServers && host && !C.services.seatServers.includes(host) ? `The project's devnet seat serves only ${C.services.seatServers.join(", ")}. For ${host}, name a seat that serves it under Details.` : "";
    $("question-info").textContent = [p?.note, served].filter(Boolean).join(" ");
    if (host === "crates.io" && C.services.sentryAdmin) {
      const k = await cratesIoKeys().catch(() => []);
      if (chosen || !$("keys").value) $("keys").value = k.slice(0, 4).join(",");
      $("read-help").textContent = k.length ? `Server keys: the ${k.length} the registry sentry pins on this chain. Its admin rotates them when crates.io changes certificate.` : "The registry sentry pins no crates.io key on this chain: paste one, or tick \"Any key\".";
    } else {
      $("read-help").textContent = p?.keyNote || `Server key: run \`pqtlsn probe --json ${host || "<host>"}\` and paste its server_key_spki_sha256. Or tick "Any key": the seat checks the certificate, and the payment trusts the WebPKI for the server's identity.`;
    }
    check();
  };
  $("preset").onchange = () => apply(true);
  for (const id of ["crate", "version", "station", "obs-time"]) $(id).oninput = () => apply(false);
  $("url").oninput = () => apply(false);
  for (const id of ["pointer", "type", "ctype", "condition", "target", "not-before", "deadline", "accept-by", "keys", "name-only", "payee", "seat-a", "neutral", "images", "platforms", "q", "amount", "deposit"]) $(id).oninput = check;
  $("propose").onclick = busy(propose, (e) => { plog(`${e instanceof SendError && e.outcome === "unknown" ? "unknown" : "stopped"}: ${e.message}`, "bad"); console.error(e); check(); });
  apply(true);
}

function plog(s, cls) { $("propose-log").append(h("div", { class: cls }, s)); }

const hashes = (id, what) => $(id).value.split(",").map((s) => s.trim()).filter(Boolean).map((k) => { if (!/^[0-9a-fA-F]{64}$/.test(k)) throw new Error(`${what} ${k}: 64 hex digits`); return unhex(k.toLowerCase()); });

function terms() {
  const url = $("url").value.trim();
  const { host } = parseUrl(url);
  const tpl = getTemplate(url);
  const type = $("type").value, condition = CONDITIONS[$("condition").value], target = $("target").value.trim();
  if (condition !== CONDITIONS.eq && !decimalOk(target)) throw new Error("the target: a decimal (at most 18 places) for ≥ > ≤ <");
  if (condition !== CONDITIONS.eq && type === "bool") throw new Error("a bool value is compared with =");
  const nameOnly = $("name-only").checked;
  const keys = nameOnly ? [] : hashes("keys", "a key");
  if (!nameOnly && !keys.length) throw new Error("pin the server's key, or accept any key");
  if (keys.length > 4) throw new Error("at most 4 keys");
  const payee = $("payee").value.trim(), seat = $("seat-a").value.trim() || null;
  const neutral = $("neutral").value.split(",").map((s) => s.trim()).filter(Boolean);
  const images = hashes("images", "an image"), platforms = hashes("platforms", "a platform");
  for (const [n, a] of [["the payee's wallet", payee], ...(seat ? [["your own seat", seat]] : []), ...neutral.map((x) => ["a neutral seat", x])]) if (!isAddress(a)) throw new Error(`${n}: not an address`);
  if (new Set([seat, ...neutral].filter(Boolean)).size !== (seat ? 1 : 0) + neutral.length) throw new Error("each seat once");
  if (!images.length !== !platforms.length) throw new Error("attested seats: images and platforms both, or neither");
  const qv = Number($("q").value), reach = images.length ? 8 : neutral.length;
  if (neutral.length > 8 || (!neutral.length && !images.length)) throw new Error("name 1 to 8 neutral seats, or an image: the payee's way to be paid if your seat is offline");
  if (!Number.isInteger(qv) || !(qv >= 1 && qv <= reach)) throw new Error(`neutral readings needed: a whole number from 1 to ${reach}`);
  const notBefore = fromLocal($("not-before").value), deadline = fromLocal($("deadline").value), acceptBy = fromLocal($("accept-by").value);
  for (const [n, v] of [["readings count from", notBefore], ["deadline", deadline], ["payee accepts by", acceptBy]]) if (!Number.isFinite(v) || v < 0) throw new Error(`${n}: a time`);
  if (notBefore > deadline) throw new Error("readings count from: no later than the deadline");
  if (acceptBy > deadline) throw new Error("payee accepts by: no later than the deadline");
  if (acceptBy <= Math.floor(Date.now() / 1000)) throw new Error("payee accepts by: a time to come");
  const query = encodeQuery(L, { pointer: $("pointer").value.trim(), type, contentType: $("ctype").value.trim() });
  const amount = units($("amount").value), payeeDeposit = units($("deposit").value || "0");
  if (amount <= 0n) throw new Error("you pay: more than 0 DREGG");
  return { url, host, tpl, type, condition, target, nameOnly, keys, payee, seat, neutral, images, platforms, q: qv, notBefore, deadline, acceptBy, query, amount, payeeDeposit };
}

function check() {
  $("summary").textContent = summary();
  let why = !signer ? "connect a wallet" : !$("payee").value.trim() ? "enter the payee's wallet" : null;
  if (!why) try { const t = terms(); if (t.payee === signer.address) why = "the payee's wallet is yours: name another"; } catch (e) { why = e.message; }
  gate($("propose"), $("propose-why"), why);
}

const proposalKey = () => `escrow-propose ${C.name} ${C.programs.escrow} ${signer.address}`;

async function propose() {
  $("propose").disabled = true;
  $("propose-log").replaceChildren();
  if (await resumeProposal()) return;
  const t = terms();
  // Each seat as the base program holds it: your own must be yours, the neutral ones neither party's.
  const seats = [...(t.seat ? [t.seat] : []), ...t.neutral];
  const accs = await freshAccounts(C.rpc, seats);
  accs.forEach((a, j) => {
    const o = liveSeatOwner(L, a, C.programs.sol);
    if (!o) throw new Error(`seat ${seats[j]}: not a live seat of sol-pqtlsn ${C.programs.sol}`);
    const ok = j === 0 && t.seat ? o === signer.address : o !== signer.address && o !== t.payee;
    if (!ok) throw new Error(`seat ${seats[j]} is owned by ${o}. Your seat must be yours; a neutral seat, neither party's.`);
  });
  const id = BigInt(Math.floor(Date.now() / 1000));
  const p = { payee: t.payee, id, amount: t.amount, payeeDeposit: t.payeeDeposit, notBefore: t.notBefore, deadline: t.deadline, acceptBy: t.acceptBy,
    maxSkewS: SKEW, condition: t.condition, q: t.q, nNeutral: t.neutral.length, ownSeat: !!t.seat, nameOnly: t.nameOnly, keys: t.keys, valueKind: TYPES[t.type], target: t.target, queryIndex: 0,
    template: t.tpl.digest, name: t.host, query: t.query, images: t.images, platforms: t.platforms, floors: { maxStatus: 1, minTcbEval: 0, minTcbDate: 0 } };
  const payerToken = await ata(signer.address, C.mint);
  const ix = await eix.propose(signer.address, payerToken, seats, p);
  const payment = b58encode(await eix.payment(signer.address, t.payee, id));
  plog(`Proposing payment ${payment}: you pay ${tokens(t.amount)}${t.payeeDeposit ? `; the payee deposits ${tokens(t.payeeDeposit)}` : ""}. Its rent returns to you when it closes.`);
  try {
    await send([[await createAtaIx(signer.address, signer.address, C.mint), ix]], {
      spend: { tokens: t.amount, rentBytes: [paymentLen(S, p), 165], words: `Propose payment ${payment}. Your ${tokens(t.amount)} is locked in its vault: paid to ${t.payee} if a reading meets the condition by ${when(t.deadline)}, refunded to you otherwise. The rent of the payment and its vault returns to you when it closes.` },
      onSigned: ([sig], lastValid) => { pending.set(proposalKey(), { payment, url: t.url, sig, lastValid }); plog(h("span", {}, "signed: transaction ", txLink(sig))); },
    });
  } catch (e) {
    if (e instanceof SendError && e.outcome === "unknown") { plog(`${e.message}. Press Propose again, or reload, to read where it stands. Nothing is proposed twice.`, "warn"); return; }
    pending.drop(proposalKey());
    throw e;
  }
  await resumeProposal();
}

/** A proposal this wallet signed and whose outcome was not seen: read from the chain. Its link is
 *  printed once the payment exists; it is forgotten once its transaction cannot land. True when a
 *  proposal was pending (and the caller must not start another). */
async function resumeProposal() {
  if (!signer) return false;
  const p = pending.get(proposalKey());
  if (!p) return false;
  const [acc] = await freshAccounts(C.rpc, [p.payment]);
  if (decodePayment(acc, C.programs.escrow, S)) {
    pending.drop(proposalKey());
    const link = paymentLink(p.payment, p.url);
    if (parseUrl(p.url).port !== 443) plog(`Port ${parseUrl(p.url).port} is in the terms (the Host header), but nothing binds the port a prover connects to. See docs/ESCROW.md.`, "warn");
    plog(h("span", {}, "✓ proposed (", txLink(p.sig), "). Send the payee this link to read the terms and accept: ", h("a", { href: link }, link)), "ok");
    location.hash = new URL(link).hash;
    return true;
  }
  const fate = await signatureFate(C.url, p.sig, p.lastValid);
  if (fate === "expired" || fate === "failed") { pending.drop(proposalKey()); plog(`Your last proposal (payment ${short(p.payment)}) ${fate === "failed" ? "failed" : "never landed"}. Nothing was proposed.`, "warn"); return false; }
  plog(`Your last proposal (payment ${short(p.payment)}, transaction ${short(p.sig)}) may still land. Its outcome is known in about a minute, when its blockhash expires. Press Propose again then.`, "warn");
  return true;
}

function paymentLink(payment, url) {
  const p = new URLSearchParams();
  if (C.name !== "devnet") p.set("cluster", C.name);
  if (q.get("rpc")) p.set("rpc", q.get("rpc"));
  const f = new URLSearchParams({ payment });
  if (url) f.set("url", url);
  return `${location.origin}${location.pathname}${p.toString() ? "?" + p : ""}#${f}`;
}

// --- a payment ------------------------------------------------------------------------------------

async function route() {
  const g = ++generation;
  const f = new URLSearchParams(location.hash.slice(1));
  const payment = f.get("payment");
  // A payment shown is the page: the proposal form waits behind "Propose another payment".
  $("steps").hidden = !!payment;
  $("propose-another").hidden = !payment;
  if (!payment) { $("view").replaceChildren(); return; }
  try { await renderPayment(payment, f.get("url"), g); } catch (e) { if (g === generation) st.set(`error: ${e.message}`); console.error(e); }
}

/** Every term of the query, as the chain reads it: its place among a request's queries, its typed
 *  segments, the value's type, the content type, the body limit and the Date requirement. */
function queryWords(b) {
  const r = readQuery(L, b.query);
  if (!r) return h("span", { class: "bad" }, "a query this page cannot read");
  const path = r.range ? `bytes ${r.range.offset}..${r.range.offset + r.range.len} of the body` : r.segs.length ? r.segs.map(segWords).join(" → ") : "the whole body (a scalar)";
  return h("span", {}, `query ${b.queryIndex} of the request: ${path}, a ${r.type}; content type ${JSON.stringify(r.contentType)}, body at most ${r.maxBody} bytes, ${r.requireDate ? "Date required" : "no Date required"}`);
}

/** The payment's terms as one sentence: who pays whom, what the server must say, when. */
function termsSentence(b, url) {
  const r = readQuery(L, b.query);
  const path = !r ? "a value" : r.range ? `bytes ${r.range.offset}..${r.range.offset + r.range.len}` : r.segs.length ? "/" + r.segs.map((s) => ("index" in s ? s.index : s.text ?? `0x${hex(s.key)}`)).join("/") : "the whole body";
  const sign = { 1: "≥", 2: ">", 3: "≤", 4: "<", 5: "=" }[b.condition] || "?";
  const you = (a) => (a === signer?.address ? " (you)" : "");
  return [h("b", {}, tokens(b.amount)), ` from ${short(b.payer)}${you(b.payer)} to ${short(b.payee)}${you(b.payee)} if `, h("b", { class: "wrap" }, url || `https://${b.name}/…`),
    ` says ${path} ${sign} ${JSON.stringify(b.target)}, in a reading dated ${when(b.notBefore)} to ${when(b.deadline)}. Otherwise refunded to the payer after ${when(b.refundAfter)}.`,
    b.payeeDeposit ? ` The payee deposits ${tokens(b.payeeDeposit)}.` : ""];
}

/** What settles the payment now, in words (docs/ESCROW.md, "Settlement"). */
function standing(b, now) {
  if (b.stateCode >= 2) return h("b", {}, `${b.state} ${when(b.settledAt)} (row ${b.row}: ${ROW_WORDS[b.row] || ""}): ${tokens(b.amount + b.payeeDeposit)} to the ${b.stateCode === 2 ? "payee" : "payer"}`);
  const r = releasedRow(b);
  if (b.stateCode === 1 && r) return h("b", { class: "ok" }, `released now if settled (row ${r}: ${ROW_WORDS[r]}): anyone may settle it`);
  const how = `Released when ${b.seat ? "one reading through the payer's seat or " : ""}readings from ${b.q} neutral seat${b.q > 1 ? "s" : ""} meet the condition`;
  if (b.stateCode === 1 && now > b.refundAfter) return h("b", {}, `refunded if settled now (row 3: ${ROW_WORDS[3]}): anyone may settle it`);
  return `${how} (submitted within ${b.maxSkewS} s of their server Date).`;
}

async function renderPayment(address, url, g = generation) {
  st.set(`reading payment ${address}`);
  const [acc] = await freshAccounts(C.rpc, [address]);
  if (g !== generation) return;
  const b = decodePayment(acc, C.programs.escrow, S);
  if (!b && acc?.owner === C.programs.escrow) { $("view").replaceChildren(h("p", { class: "warn" }, "A payment in a layout this page does not know.")); return; }
  if (!b) { $("view").replaceChildren(h("h2", {}, "No such payment"), h("p", {}, `${address} is not a payment of program ${C.programs.escrow} on ${C.name === "custom" ? "this custom deployment" : C.name}.`)); return; }
  let urlOk = null;
  if (url) { try { urlOk = eq(getTemplate(url).digest, b.template) && parseUrl(url).host === b.name; } catch { urlOk = false; } }
  const seats = [...(b.seat ? [b.seat] : []), ...b.neutral];
  const seatAccs = await C.rpc.accounts(seats);
  const owners = Object.fromEntries(seatAccs.map((a, j) => [seats[j], liveSeatOwner(L, a, C.programs.sol)]));
  const words = seatWords(b);
  const seatRow = (s) => h("div", {}, addr(s, explorerLink(C, `seat/${s}`)), ` ${words[s] || ""}`, owners[s] ? h("span", { class: "dim" }, `, owner ${short(owners[s])}`) : h("span", { class: "dim" }, " (closed; its earlier readings still count)"));
  const termsOk = eq(b.termsHash, b.termsHashComputed);
  // The escrow that wrote the payment computed its topic id under the base program it reads: equal
  // to the one recomputed here under this page's sol-pqtlsn exactly when it reads that one.
  const baseOk = eq(topicId(S, b, C.programs.sol), b.topicId);
  const refusal = acceptRefusal(L, b);
  const me = signer?.address;
  const role = me === b.payer ? "payer" : me === b.payee ? "payee" : null;
  const now = Math.floor(Date.now() / 1000);
  const evidence = await submittedEvidence(address, b);
  if (g !== generation) return;
  const problems = [url && urlOk === false && "The link's URL is not the payment's.", refusal && `This page cannot accept it: ${refusal}.`,
    !baseOk && "Its readings come from another sol-pqtlsn deployment than this page's.", !termsOk && "Its terms hash does not match its bytes."].filter(Boolean);
  const parts = [
    h("h2", {}, `Payment ${short(address)}: ${b.state}`),
    h("p", { class: "sentence-view" }, termsSentence(b, url && urlOk ? url : null)),
    h("p", {}, standing(b, now)),
    problems.length ? h("p", { class: "bad" }, problems.join(" ")) : null,
    h("div", { id: "actions" }),
    fold("All terms", kv([
      ["the question", [h("b", {}, url && urlOk ? url : `https://${b.name}/…`), url && urlOk === false ? h("span", { class: "bad" }, " (not the payment's URL: its request differs)") : !url ? h("span", { class: "dim" }, " (the link has no URL; the payment stores only its request's digest)") : [" ", yes(true, "the payment pins exactly this request")]]],
      ["the query", [queryWords(b), refusal ? h("div", { class: "bad" }, `This page cannot accept it: ${refusal}.`) : null]],
      url && urlOk && parseUrl(url).port !== 443 ? ["port", h("span", { class: "warn" }, `${parseUrl(url).port}, not 443. It is in the terms (the Host header), but nothing binds the port a prover connects to: two services sharing ${b.name}'s key on two ports are one to the seat. See docs/ESCROW.md.`)] : null,
      ["released if", `${CONDITION_WORDS[b.condition]}, target ${JSON.stringify(b.target)}, in a reading; refunded otherwise`],
      ["readings", `server Date from ${when(b.notBefore)} to ${when(b.deadline)} (the deadline); each submitted within ${b.maxSkewS} s of its Date`],
      ["server keys", b.nameOnly ? "any key the server's WebPKI certificate names" : b.keys.map((k) => h("div", { class: "hash" }, hex(k)))],
      ["readings from", yes(baseOk, baseOk ? `requests of sol-pqtlsn ${C.programs.sol}, this page's (the payment's topic id says so)` : `not this page's sol-pqtlsn ${C.programs.sol}: this payment reads another deployment`)],
      ["payer", [addr(b.payer), ` pays ${tokens(b.amount)}`, role === "payer" ? h("b", {}, " (you)") : ""]],
      ["payee", [addr(b.payee), b.payeeDeposit ? ` deposits ${tokens(b.payeeDeposit)}: returned on release, the payer's on refund` : " deposits nothing", role === "payee" ? h("b", {}, " (you)") : ""]],
      ["seats", [b.seat ? seatRow(b.seat) : h("div", { class: "dim" }, "the payer names no seat of its own: only neutral seats release it"), ...b.neutral.map((s) => seatRow(s)),
        b.images.length ? h("div", {}, `neutral: any attested seat of image ${b.images.map((m) => `${m.slice(0, 16)}…`).join(" or ")} on platform ${b.platforms.map((m) => `${m.slice(0, 16)}…`).join(" or ")} (TCB status ≤ ${b.floors.maxStatus}, evaluation ≥ ${b.floors.minTcbEval}). Each machine counts once, whoever runs it, the payee too.`) : null,
        h("div", { class: "dim" }, b.provers.length ? `neutral readings count only from provers ${b.provers.map(short).join(", ")}; a reading through the payer's seat needs none of them` : "neutral readings from any prover: as good as their seat"),
        h("div", { class: "dim" }, `q = ${b.q}: neutral seats whose readings release it`)]],
      ["times", `accept by ${when(b.acceptBy)}; refunds after ${when(b.refundAfter)} with no release`],
      ["terms hash", [h("span", { class: "hash" }, hex(b.termsHash)), " ", yes(termsOk, termsOk ? "recomputed here: equal. Accepting signs this." : "differs from the payment's bytes")]],
      ["counted", b.evidence.length || b.attested.length ? [...b.evidence.map((j) => (j === 0 ? "the payer's own seat" : `neutral ${j - 1}`)), ...b.attested.map((s) => "attested machine " + s.slice(0, 12))].join(", ") : "no reading yet"],
    ])),
    evidence.list.length ? [h("h3", {}, "Readings counted"),
      table(["request", "seat", "submitted"], evidence.list.map((e) => h("tr", {}, h("td", {}, h("a", { href: explorerLink(C, `request/${e.request}`), title: "the request as the explorer reads it now (its address may since hold a later request)" }, short(e.request))),
        h("td", {}, `${e.seat === "an attested seat" ? e.seat : short(e.seat)} ${words[e.seat] || ""}`), h("td", {}, txLink(e.sig))))),
      evidence.more ? h("p", { class: "dim" }, `Only the newest ${evidence.read} transactions that touched the payment were read.`) : null,
      trust(evidence.list.map((e) => e.seat).filter((s) => s !== "an attested seat"), words)] : null,
  ];
  // The log of this payment's flows outlives a render of the same payment (a wallet connecting
  // renders it again while a reading is followed).
  const old = $("pay-log");
  const log = old && old.dataset.payment === address ? old : h("div", { id: "pay-log", class: "log" });
  log.dataset.payment = address;
  $("view").replaceChildren(...parts.flat().filter((x) => x != null), log);
  actions(address, b, role, now, url && urlOk ? url : null, { refusal, baseOk, termsOk });
  st.set(`payment ${b.state}`);
}

/** The readings the payment took, from the escrow's own `EV_EVIDENCE` events (`[pqtlsn-escrow, 3,
 *  payment, request, seat index]`, logged by Submit, a CPI's included), each attributed to the
 *  program that logged it and kept only when it names this payment: the seat is the one the payment
 *  recorded then, whatever the request's address holds now. Signatures are read page by page. */
async function submittedEvidence(payment, b) {
  const list = [];
  let before = null, read = 0, more = false;
  const tag = btoa("pqtlsn-escrow");
  for (let page = 0; ; page++) {
    const sigs = await C.rpc.signaturePage(payment, { limit: 100, before });
    read += sigs.length;
    for (const s of sigs.filter((x) => !x.err)) {
      const tx = await C.rpc.tx(s.signature);
      const logs = tx?.meta?.logMessages || [];
      const stack = [];
      for (const line of logs) {
        const inv = /^Program (\w+) invoke \[\d+\]$/.exec(line);
        if (inv) { stack.push(inv[1]); continue; }
        if (/^Program \w+ (success|failed)/.test(line)) { stack.pop(); continue; }
        const d = /^Program data: (.*)$/.exec(line);
        if (!d || stack[stack.length - 1] !== C.programs.escrow) continue;
        const p = d[1].split(" ");
        if (p[0] !== tag || p.length < 5) continue;
        const kind = b64decode(p[1]), at = b58encode(b64decode(p[2]));
        if (kind[0] !== 3 || at !== payment) continue;
        // 0xff: an attested neutral seat nobody listed; its address is the request's seat.
        const seat = seatAt(b, b64decode(p[4])[0]);
        if (seat) list.push({ sig: s.signature, request: b58encode(b64decode(p[3])), seat });
      }
    }
    if (sigs.length < 100) break;
    if (page >= 9) { more = true; break; }
    before = sigs[sigs.length - 1].signature;
  }
  return { list, read, more };
}

function blog(s, cls) { $("pay-log").append(h("div", { class: cls }, s)); }
const guard = (f) => busy(f, (e) => { blog(`${e instanceof SendError && e.outcome === "unknown" ? "unknown" : "stopped"}: ${e.message}`, "bad"); console.error(e); });

function actions(payment, b, role, now, url, { refusal, baseOk, termsOk }) {
  const box = $("actions");
  const btn = (label, f, title) => h("button", { onclick: guard(f), title }, label);
  const payerTok = () => ata(b.payer, C.mint), payeeTok = () => ata(b.payee, C.mint);
  const P = b58decode(payment);
  const done = async (label, txs, spend) => { const sigs = await send(txs, { spend }); blog(h("span", {}, `✓ ${label} `, txLink(sigs[sigs.length - 1])), "ok"); await renderPayment(payment, url); };
  const all = tokens(b.amount + b.payeeDeposit);
  const items = [];
  const resumable = signer && pending.get(flowKey(payment));
  if (!signer) items.push(h("p", { class: "dim" }, "Connect a wallet to act. Anyone may submit a reading, settle, cancel a payment not accepted in time, or close a settled one."));
  else if (b.stateCode === 0) {
    const open = now <= b.acceptBy;
    if (role === "payee" && open && !url) {
      items.push(h("p", { class: "warn" }, "Open the link the payer sent. It carries the URL; without it this page shows only the request's digest, not the question you would accept."));
    } else if (role === "payee" && open && (refusal || !baseOk || !termsOk)) {
      items.push(h("p", { class: "bad" }, `No Accept here: ${refusal || (!baseOk ? "its readings come from another sol-pqtlsn deployment" : "its terms hash does not match its bytes")}. Read it with pqtlsn-sol escrow show; accept only with a tool that can answer it.`));
    } else if (role === "payee" && open) {
      items.push(h("p", {}, `Check all terms below, the neutral seats first: does someone who gains nothing from either side run them, and can you reach one if the payer's seat is offline? ${b.payeeDeposit ? `Your deposit of ${tokens(b.payeeDeposit)} returns on release and goes to the payer on refund. Accept only terms you can get a reading for.` : "You deposit nothing."} Accepting signs the terms hash above, nothing else.`),
        btn(b.payeeDeposit ? `Accept, depositing ${tokens(b.payeeDeposit)}` : "Accept (you deposit nothing)", async () => done("accepted", [[...(b.payeeDeposit ? [await createAtaIx(signer.address, signer.address, C.mint)] : []), await eix.accept(signer.address, P, await payeeTok(), b.termsHashComputed)]],
          { tokens: b.payeeDeposit, words: `Accept payment ${payment}, bound to the terms hash shown on the page. ${b.payeeDeposit ? `Your deposit of ${tokens(b.payeeDeposit)} is locked in its vault.` : "You deposit nothing."}` })));
    } else if (!open) items.push(btn(`Cancel (not accepted in time): ${tokens(b.amount)} back to the payer`, async () => done("cancelled", [[await createAtaIx(signer.address, b.payer, C.mint), await eix.cancel(signer.address, P, await payerTok(), b.payer)]], { words: `Cancel payment ${payment}. The amount and the payment's rent go back to the payer. You pay the fee, and the payer's token account rent if it has none.` })));
    else items.push(h("p", { class: "dim" }, `Waiting for the payee (${short(b.payee)}) to accept, until ${when(b.acceptBy)}. Send them this page's link.`));
  } else if (b.stateCode === 1) {
    // One next action in view: a reading to resume, a Settle once it is due, or the first route to
    // a reading; the other routes, Submit and conceding are folded under it.
    const ready = now + 60 >= b.notBefore && now <= b.deadline;
    const more = [];
    if (resumable) items.push(h("p", { class: "warn" }, `A reading you asked for (request ${short(resumable.request || "being created")}) is unfinished: `, btn("resume it from the chain", () => carryOn(payment, b, resumable))));
    // Settling or conceding closes the payment in the same transaction: its rent back to the payer.
    const release = releasedRow(b) != null, refund = !release && now > b.refundAfter;
    if (!release) {
      items.push(h("h3", {}, "Get a reading"));
      if (now + 60 < b.notBefore) items.push(h("p", { class: "warn" }, `Not yet: readings count from ${when(b.notBefore)}.`));
      if (now > b.deadline) items.push(h("p", { class: "dim" }, `The deadline (${when(b.deadline)}) has passed: no new reading counts.`));
      if (refusal) items.push(h("p", { class: "bad" }, `This page's provers cannot answer this payment: ${refusal}.`));
      else { const panel = provePanel(payment, b, url, ready && !resumable); items.push(panel.primary); more.push(...panel.more); }
    }
    more.push(h("div", { class: "row" }, h("label", {}, "Submit an answered request", h("input", { id: "submit-req", class: "wide", spellcheck: "false", placeholder: "request address" })),
      btn("Submit it", async () => done("submitted", [[await submitIx(payment, $("submit-req").value.trim())]], { words: `Submit request ${$("submit-req").value.trim()}'s reading to payment ${payment}. You pay only the fee.` }))));
    if (release || refund) {
      const to = release ? b.payee : b.payer;
      items.push(btn(`Settle (anyone): ${all} to the ${release ? "payee" : "payer"}`, async () => done("settled and closed", [[await createAtaIx(signer.address, to, C.mint), ...(release ? [await createAtaIx(signer.address, b.payer, C.mint)] : []), ...await eix.settleAndClose(signer.address, P, await ata(to, C.mint), await payerTok(), b.payer)]],
        { words: `Settle payment ${payment}: ${release ? "its readings release it" : "no reading released it by the deadline"}. ${all} to the ${release ? "payee" : "payer"}; the payment closes, its rent to the payer. You pay the fee, and a party's token account rent if it has none.` })));
    }
    if (role === "payer") more.push(btn(`Release now: ${all} to the payee`, async () => done("released and closed", [[await createAtaIx(signer.address, b.payee, C.mint), await createAtaIx(signer.address, b.payer, C.mint), await eix.concede(signer.address, P, await payeeTok()), await eix.close(signer.address, P, await payerTok(), b.payer)]],
      { words: `Release payment ${payment} now: ${all} to the payee${b.payeeDeposit ? " (your amount and their deposit)" : ""}. The payment closes; its rent returns to you.` })));
    if (role === "payee") more.push(btn(`Refund now: ${all} to the payer`, async () => done("refunded and closed", [[await createAtaIx(signer.address, b.payer, C.mint), await eix.concede(signer.address, P, await payerTok()), await eix.close(signer.address, P, await payerTok(), b.payer)]],
      { words: `Refund payment ${payment} now: ${all} to the payer${b.payeeDeposit ? " (their amount and your deposit)" : ""}. The payment closes; its rent returns to the payer.` })));
    items.push(fold(`More: ${[!release && !refusal ? "other routes" : null, "submit a request", role === "payer" ? "release now" : role === "payee" ? "refund now" : null].filter(Boolean).join(", ")}`, ...more));
  } else {
    if (resumable) items.push(h("p", { class: "warn" }, `A request you asked for (${short(resumable.request || "")}) is still open: `, btn("finish it (its rent back)", () => carryOn(payment, b, resumable))));
    items.push(btn("Close (anyone): the payment's rent back to the payer", async () => done("closed", [[await createAtaIx(signer.address, b.payer, C.mint), await eix.close(signer.address, P, await payerTok(), b.payer)]], { words: `Close payment ${payment}: its rent returns to the payer. You pay the fee, and the payer's token account rent if it has none.` })));
  }
  box.replaceChildren(...items);
}

// --- proving, submitting, finishing --------------------------------------------------------------

/** Where this wallet's reading for this payment stands (`pending`): the route, the request, the
 *  transaction that creates it, the bridge job; and whether it was submitted and closed. */
const flowKey = (payment) => `escrow-proof ${C.name} ${C.programs.escrow} ${payment} ${signer.address}`;

/** The bridge this tab talks to (its token lives in this tab only, never in storage). */
let bridge = null;

/** The seats a reading of `b` may come through: the payer's own (if the terms name one, first),
 *  the listed neutral seats, and, when the terms list an image, an attested seat by address.
 *  `seatOf()` is the chosen one. */
function seatPicker(b) {
  const listed = [...(b.seat ? [b.seat] : []), ...b.neutral];
  const seatSel = h("select", {}, [...listed.map((s) => h("option", { value: s }, `${short(s)} ${seatWords(b)[s] || ""}`)), ...(b.images.length ? [h("option", { value: "" }, "an attested seat: type its address")] : [])]);
  const other = b.images.length ? h("input", { class: "wide", spellcheck: "false", placeholder: "attested seat address (a listed image)" }) : null;
  if (other) { other.hidden = !!listed.length; seatSel.onchange = () => { other.hidden = seatSel.value !== ""; }; }
  const seatOf = () => {
    const s = seatSel.value || other?.value.trim() || "";
    if (!isAddress(s)) throw new Error("the seat: an attested seat's address");
    return s;
  };
  return { seatSel: other ? h("span", {}, seatSel, " ", other) : seatSel, seatOf };
}

/** The ways to a reading: a pool request served by a pool prover with a public address through a
 *  seat in a browser tab (the tab dials the prover; nothing in the middle), the project's devnet
 *  prover through its own seat, or your own prover over `pqtlsn-sol prover bridge`. Each follows the
 *  request to its end: submitted to the payment, then settled and closed. A payee whose payer's seat
 *  is silent proves through a neutral or attested seat by the same routes. No relay is offered
 *  here: a payment's reading is public, so a pool prover can serve it. */
function provePanel(payment, b, url, ready) {
  const box = { append: (x) => cards.push(x) }, cards = [];
  const svc = C.services;
  const urlIn = h("input", { class: "wide", value: url || "", spellcheck: "false", placeholder: `https://${b.name}/…` });
  const checkUrl = () => { const u = urlIn.value.trim(); if (!eq(getTemplate(u).digest, b.template) || parseUrl(u).host !== b.name) throw new Error("that URL's request is not the payment's (its template digest differs)"); return u; };
  const urlRow = h("label", {}, "The payment's URL ", urlIn);
  const notice = (h("p", { class: "notice" }, `A reading releases the payment only if its value meets the condition. ${b.seat ? "One reading through the payer's seat is enough; otherwise " : ""}${b.q} neutral seat${b.q > 1 ? "s" : ""}${b.images.length ? " (listed, or attested on a listed image: anyone may run one, the payee too)" : ""} release it, by any of these routes.`));
  const tab = tabPoolCard(payment, b, checkUrl, ready);
  let primary = tab;
  // (b) The project's devnet prover through the project's seat.
  const poolSeat = svc.seat && b.neutral.includes(svc.seat) && svc.seatServers?.includes(b.name);
  const devAccepted = !b.provers.length || b.provers.includes(svc.prover);
  if (C.name === "devnet" && !C.custom && svc.prover) box.append(h("div", { class: "card", "data-route": poolSeat && devAccepted ? "first" : "" }, h("b", {}, "On devnet: ask the project's prover"),
    h("p", { class: "notice" }, `A pool request listing the devnet prover (${short(svc.prover)})${b.provers.length > 1 ? " first, then the payment's other listed provers," : ""} and the project's seat (${short(svc.seat)}). Both run on one machine of the project's author, whose operator could forge a reading alone. Fine for a trial; for a payment that matters, use a neutral seat neither party runs. Free on devnet: you pay transaction fees, and the request's rent returns when the page closes it.`),
    poolSeat && devAccepted ? h("button", { onclick: guard(() => poolProve(payment, b, checkUrl(), { seat: svc.seat, prover: svc.prover, proverFee: 0n, seatFee: 0n, devnet: true })), disabled: !ready }, "Ask the devnet prover")
      : h("p", { class: "dim" }, poolSeat ? `Not for this payment: it takes neutral readings only from ${b.provers.map(short).join(", ")}.` : `Not for this payment: it needs the project's seat as a neutral seat, and a server that seat serves (${(svc.seatServers || []).join(", ")}).`)));
  // (c) Your own prover through the bridge, for the queries it asks.
  const why = bridgeRefusal(L, b);
  if (why) {
    box.append(h("div", { class: "card" }, h("b", {}, "Your own prover, through pqtlsn-sol prover bridge"), h("p", { class: "dim" }, `Not for this payment: ${why}. The pool route asks any query exactly, as does pqtlsn-sol escrow ask.`)));
    return routes();
  }
  const link = h("input", { class: "wide", spellcheck: "false", placeholder: "the bridge's link: …#bridge=127.0.0.1:PORT&token=…" });
  const seatSel = h("select", {}, [...(b.seat ? [b.seat] : []), ...b.neutral].map((s) => h("option", { value: s }, `${short(s)} ${seatWords(b)[s] || ""}`)));
  const reach = h("select", {}, h("option", { value: "tcp" }, "TCP (a seat daemon)"), h("option", { value: "direct" }, "WebTransport (a seat tab dials your prover)"));
  const tcp = h("input", { name: "tcp", value: svc.seatTcp || "", spellcheck: "false" });
  const tcpRow = h("label", {}, "TCP address ", tcp);
  const cmd = h("pre", {});
  const showCmd = () => {
    const init = !C.custom && ["devnet", "mainnet"].includes(C.name) ? `pqtlsn-sol init --cluster ${C.name}` : "pqtlsn-sol init --help   # a profile naming this deployment's endpoint and programs";
    cmd.textContent = `${init}      # once: the profile (endpoint, programs, your keypair and its DREGG account)\npqtlsn-sol prover bridge --max-seat-fee 0${reach.value === "direct" ? " --direct-bind <ip:port the seat's browser tab can reach>" : ""}`;
    tcpRow.hidden = reach.value !== "tcp";
  };
  reach.onchange = showCmd;
  showCmd();
  box.append(h("div", { class: "card" }, h("b", {}, "Your own prover, through pqtlsn-sol prover bridge"),
    h("p", { class: "notice" }, "A browser cannot be the prover. Build pqtlsn-sol (docs/BUILDING.md), run the lines below (docs/RUNNING_A_PROVER.md), and paste the link it prints. The bridge asks exactly this question through the seat you choose. The page submits the reading, then has the bridge settle and close the request; its rent returns to the bridge's keypair. A seat tab dials your prover over WebTransport, so your prover needs an address the tab can reach. If it has none, use a pool prover (above)."),
    cmd,
    h("div", { class: "row" }, link), h("div", { class: "row" }, h("label", {}, "seat ", seatSel), h("label", {}, "reached by ", reach), tcpRow),
    h("button", { onclick: guard(() => bridgeProve(payment, b, checkUrl(), link.value.trim(), seatSel.value, reach.value, { tcp: tcp.value.trim() })), disabled: !ready }, "Prove through my bridge")));
  return routes();
  /** The first route in view (the devnet prover when it serves this payment, else a seat tab and a
   *  pool prover); the URL field in view only when the link carried none. */
  function routes() {
    primary = cards.find((c) => c.dataset?.route === "first") || tab;
    const rest = [tab, ...cards].filter((c) => c !== primary);
    return { primary: h("div", {}, url ? null : urlRow, primary), more: [notice, url ? urlRow : null, ...rest].filter(Boolean) };
  }
}

/** The seat page a tab seat's holder serves from, dialing the prover whose link is `link` (its
 *  registration's hex, or with its wss listener `direct=<hex>&wss=<URL>`): the seat page of this
 *  site, its fragment carrying the link (a fragment is never sent to a server). */
function seatPageLink(link) {
  const p = new URLSearchParams({ chain: "1" });
  if (C.name !== "devnet") p.set("cluster", C.name);
  return `${new URL("../", location.href).href}?${p}#${linkFragment(link)}`;
}

/** The default route for a seat in a browser tab: a pool request naming that one seat and a pool
 *  prover with a public address (on devnet, the project's, whose registration this page carries;
 *  any other by its address and registration), paid the prover fee. The tab dials the prover: its
 *  holder pastes the registration into the seat tab (or opens the seat page with it) and presses
 *  Serve, which serves whenever an open request lists the seat. */
function tabPoolCard(payment, b, checkUrl, ready) {
  const svc = C.services;
  const dev = !C.custom && C.name === "devnet" ? proverLink(svc.proverDirect) : null;
  const { seatSel, seatOf } = seatPicker(b);
  const proverIn = h("input", { class: "wide", value: dev ? svc.prover : "", spellcheck: "false", placeholder: "the pool prover's Solana address" });
  const regIn = h("input", { class: "wide", value: dev || "", spellcheck: "false", placeholder: "registration hex, or direct=…&wss=… (pqtlsn-sol prover registration)" });
  // Blank: the fees a stock prover and seat take for this request (its template, checked, the default response limits), as the CLI offers them.
  const feeIn = h("input", { value: "", spellcheck: "false", placeholder: "stock" }), seatFeeIn = h("input", { value: "", spellcheck: "false", placeholder: "stock" });
  const give = h("pre", {});
  const terms = () => {
    const prover = proverIn.value.trim(), link = regIn.value.trim();
    if (!isAddress(prover)) throw new Error("the pool prover: its Solana address");
    if (!isProverLink(link)) throw new Error("the pool prover's registration: hex, or direct=…&wss=… (pqtlsn-sol prover registration prints it)");
    const fee = (i) => (i.value.trim() ? units(i.value) : null);
    return { seat: seatOf(), prover, link, proverFee: fee(feeIn), seatFee: fee(seatFeeIn) };
  };
  const showGive = () => { try { const t = terms(); give.textContent = `${t.link}\n\n${seatPageLink(t.link)}`; } catch (e) { give.textContent = e.message; } };
  for (const i of [proverIn, regIn]) i.oninput = showGive;
  showGive();
  return h("div", { class: "card" }, h("b", {}, "A seat in a browser tab, served by a pool prover"),
    h("p", { class: "notice" }, `A pool request naming the seat you choose and a pool prover with a public address${dev ? " (on devnet, the project's prover on bb2; its registration is built in)" : ""}. The seat's tab dials the prover, which runs the session, commits the reading and earns the prover fee. You need no prover of your own. The prover cannot forge a reading the seat helped open: the seat is what you trust. The prover alone may commit for ${L.request_consts.PROVER_WINDOW_SLOTS} slots; then the payment's other listed provers may.${b.images.length ? " An attested seat on a listed image counts as neutral: name its address." : ""}`),
    h("div", { class: "row" }, h("label", {}, "seat ", seatSel), h("label", {}, "prover fee (DREGG) ", feeIn), h("label", {}, "seat fee (DREGG) ", seatFeeIn)),
    h("div", { class: "row" }, h("label", {}, "pool prover ", proverIn)), h("div", { class: "row" }, h("label", {}, "its registration ", regIn)),
    h("p", {}, "Give the seat's holder this registration. They paste it into their seat tab (the one holding the seat's keys) and press Serve; the tab then serves every open request that lists the seat. For a seat not yet made, the link opens the seat page with it filled in:"), give,
    h("button", { onclick: guard(() => {
      const t = terms(), url = checkUrl(), stock = defaultFees(L, getTemplate(url).encoded.length, true);
      return poolProve(payment, b, url, { seat: t.seat, prover: t.prover, proverFee: t.proverFee ?? stock.prover, seatFee: t.seatFee ?? stock.seat, tab: t });
    }), disabled: !ready }, "Ask the pool prover through this seat"));
}

/** The provers a pool request for payment `b` through `seat` lists, `chosen` first. A payment takes
 *  neutral readings (any seat but the payer's own: listed or attested) only from the provers it
 *  lists (none listed: from anyone), so the request lists only provers the payment accepts: the
 *  chosen one (refused when the seat is neutral and the payment does not list it), then up to
 *  MAX_PROVERS − 1 of the payment's other listed provers, which may commit once the first one's
 *  window (PROVER_WINDOW_SLOTS) has passed. A payment listing none gets the chosen prover alone: the
 *  request is that prover's to its deadline. */
function requestProvers(b, seat, chosen) {
  if (b.provers.length && seat !== b.seat && !b.provers.includes(chosen)) throw new Error(`prover ${chosen}: the payment takes neutral readings only from ${b.provers.join(", ")}, so its reading would not count`);
  return [chosen, ...b.provers.filter((p) => p !== chosen)].slice(0, L.request_consts.MAX_PROVERS);
}

/** The provers `list` (from `requestProvers`) of a request made at about `slot`, in words. */
function proversWords(list, slot) {
  if (list.length === 1) return `prover ${list[0]} alone, to the deadline`;
  return `prover ${list[0]} first, then ${list.slice(1).join(", ")} from about slot ${slot + BigInt(L.request_consts.PROVER_WINDOW_SLOTS)} (${L.request_consts.PROVER_WINDOW_SLOTS} slots after it lands) if the first has not answered`;
}

/** A pool request for the payment's question naming the one seat `o.seat` and the provers
 *  `requestProvers` lists, `o.prover` first, with fees `o.proverFee` and `o.seatFee` (DREGG base
 *  units), declaring the default response limits (layouts.json's: an api.weather.gov observation
 *  fits them); `o.tab` (the prover's registration) when
 *  the seat is a tab that dials that prover. */
async function poolProve(payment, b, url, o) {
  const svc = C.services, key = flowKey(payment);
  if (pending.get(key)) throw new Error("a reading you asked for is not finished: resume it");
  if (!svc.builder) throw new Error("no builders' wallet known on this cluster (a request pays one): use pqtlsn-sol request create --pool");
  const spki = b.nameOnly ? (b.name === "crates.io" ? unhex((await cratesIoKeys())[0] || "") : null) : b.keys[0];
  if (!spki || spki.length !== 32) throw new Error("a pool request pins the server's key, and this payment names none this page knows");
  const provers = requestProvers(b, o.seat, o.prover);
  const slot = BigInt(await slotNow(C.url));
  const tpl = getTemplate(url);
  const builderToken = await ata(svc.builder, C.mint);
  const reqTok = await ata(signer.address, C.mint);
  // A pool request is checked by default. The CLI decides between tags+close and tags by whether its
  // probe of the server saw close_notify; this page cannot open a TLS connection, so it asks for
  // tags, which a server that never sends close_notify can still answer (its bond: the seat fee
  // and its builders' share, 0 here).
  const sol = { L, pda, program: C.programs.sol, mint: b58decode(C.mint), builderToken };
  const { ix, request } = await poolRequestIx(sol, signer.publicKey, reqTok, [b58decode(o.seat)],
    { nonce: slot, proverFee: o.proverFee, seatFee: o.seatFee, deadlineSlot: slot + DEADLINE_SLOTS, check: L.check.TAGS, provers, spki, name: b.name, templateBytes: tpl.encoded, url, query: b.query });
  const bps = BigInt(L.request_consts.BUILDER_BPS), fees = o.proverFee + o.seatFee + (o.proverFee * bps) / 10000n + (o.seatFee * bps) / 10000n;
  const r = b58encode(request);
  // The template goes on-chain first, in the requester's template buffer, which CreateRequest
  // checks against the template digest and takes; for a GET it all fits one transaction.
  const before = [await createAtaIx(signer.address, signer.address, C.mint), await createAtaIx(signer.address, svc.builder, C.mint)];
  const up = poolRequestTxs(sol, signer.publicKey, request, tpl.encoded, await rentFor(C.url)(L.request_consts.BUFFER_HEAD + tpl.encoded.length), before, ix, (ixs) => fitsLegacy(signer.publicKey, ixs));
  let p = null;
  try {
    await send(up.txs, {
      spend: { tokens: fees, rentBytes: [10240, 165], words: `Create pool request ${r} to sol-pqtlsn: seat ${o.seat}, ${proversWords(provers, slot)}. Fees: prover ${tokens(o.proverFee)}, seat ${tokens(o.seatFee)}; ${tokens(fees)} with the builders' shares, held in the request's escrow and returned if it expires. Its template (${tpl.encoded.length} bytes) goes first, in a buffer of yours. The rent of three accounts (the request's counted at the 10 KiB maximum) returns when the page closes the request.` },
      onSigned: (sigs, lastValid) => { p = { route: "pool", request: r, sig: sigs[sigs.length - 1], lastValid }; pending.set(key, p); blog(h("span", {}, "signed: the request's transaction ", txLink(p.sig))); },
    });
  } catch (e) {
    if (!(e instanceof SendError && e.outcome === "unknown")) { pending.drop(key); await dropTemplate(request, up.buffer); throw e; }
    blog(`${e.message}: this page follows the request from the chain`, "warn");
  }
  blog(h("span", {}, "pool request ", addr(r, explorerLink(C, `request/${r}`)), o.tab
    ? [". The seat's tab serves it once finalized (about 13 s), with the registration pasted and Serve pressed: ", h("pre", {}, seatPageLink(o.tab.link)), "Then the prover runs the session and commits, and the tab releases: a few minutes."]
    : ". The daemon polls every 20 s, runs the session with its seat, commits, and opens the response once the seat releases: one to two minutes."));
  await carryOn(payment, b, p);
}

/** Close a template buffer this wallet wrote for `request` that no CreateRequest took (its head
 *  still zero: the request's transaction failed or never landed), so its rent comes back. */
async function dropTemplate(request, buffer) {
  const [a] = await freshAccounts(C.rpc, [b58encode(buffer)]).catch(() => [null]);
  if (!a || a.owner !== C.programs.sol || a.data.length < L.request_consts.BUFFER_HEAD || a.data.subarray(0, L.request_consts.BUFFER_HEAD).some((x) => x)) return;
  await send([[closeTemplateIx({ L, program: C.programs.sol }, signer.publicKey, request, buffer)]], { spend: { words: `Close the template buffer ${b58encode(buffer)} the request never took: its rent comes back to you.` } })
    .then(() => blog("the template buffer the request never took is closed: its rent is back"), (e) => blog(`the template buffer ${b58encode(buffer)} is still yours to close (${e.message})`, "warn"));
}

/** The bridge at `at` with `token`: `call(method, path, body)`. */
function bridgeAt(at, token) {
  return async (method, path, body) => {
    const res = await fetch(`http://${at}${path}`, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined, cache: "no-store" });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`bridge ${path}: HTTP ${res.status}${j.error ? ": " + j.error : ""}`);
    return j;
  };
}

/** The bridge protocol this page speaks (`GET /v1/hello`'s `bridge`). */
const BRIDGE_PROTOCOL = 2;

async function bridgeProve(payment, b, url, link, seat, reach, { tcp }) {
  const key = flowKey(payment);
  const asked = nativeQuery(L, b.query);
  if (!asked || b.queryIndex !== 0) throw new Error("the bridge cannot ask exactly this payment's question");
  const f = new URLSearchParams((link.split("#")[1] || ""));
  const at = f.get("bridge"), token = f.get("token");
  if (!at || !/^(127\.0\.0\.1|localhost):\d{1,5}$/.test(at)) throw new Error("the bridge's link must name this machine: …#bridge=127.0.0.1:PORT&token=…");
  if (!/^[0-9a-f]{64}$/i.test(token || "")) throw new Error("the link's token is 64 hex digits");
  const call = bridgeAt(at, token);
  const hello = await call("GET", "/v1/hello");
  if (hello.bridge !== BRIDGE_PROTOCOL) throw new Error(`the bridge speaks protocol ${hello.bridge}, this page ${BRIDGE_PROTOCOL}: run pqtlsn-sol prover bridge from the same commit as this page`);
  if (hello.program !== C.programs.sol) throw new Error(`the bridge serves program ${hello.program}, not this cluster's ${C.programs.sol}`);
  bridge = { at, token };
  const prior = pending.get(key);
  if (prior) {
    if (prior.route === "bridge" && prior.at === at) return carryOn(payment, b, prior);
    throw new Error("a reading you asked for is not finished: resume it");
  }
  // The request stays open once answered (`no_settle`): the payment reads it first.
  const body = { url, headers: [], redact_headers: [], seat, pointer: asked.pointer, type: asked.type, seat_fee: 0, response_is_public: true, no_settle: true };
  if (reach === "tcp") body.seat_tcp = tcp;
  else body.seat_direct = true;
  const { job } = await call("POST", "/v1/prove", body);
  pending.set(key, { route: "bridge", at, job });
  blog(`the bridge (requester ${short(hello.requester)}) is proving, job ${job}`);
  await carryOn(payment, b, pending.get(key));
}

/** Follow this wallet's reading for the payment from wherever the chain says it stands, to its end:
 *  the request created (or known never to be), answered, submitted to the payment, then settled and
 *  closed (its rent back). Each step is read before it is sent, so resuming repeats nothing. */
async function carryOn(payment, b, p) {
  const key = flowKey(payment);
  p = p || pending.get(key);
  if (!p) throw new Error("nothing to resume");
  const save = () => pending.set(key, p);
  // The bridge's job: until it names the request.
  if (p.route === "bridge" && !p.request) {
    if (!bridge || bridge.at !== p.at) throw new Error(`paste the link of the bridge at ${p.at} (job ${p.job}) and press Prove again: its token is never stored`);
    const call = bridgeAt(bridge.at, bridge.token);
    let shownReg = false;
    for (;;) {
      const j = await call("GET", `/v1/jobs/${p.job}`);
      if (j.registration && !shownReg) { shownReg = true; blog(h("span", {}, "Give the seat's holder this registration to paste into their seat tab and Serve. The tab dials your prover once the request is open: ", h("pre", {}, j.registration))); }
      if (j.state === "running") { await new Promise((r) => setTimeout(r, 3000)); continue; }
      if (j.state !== "done" || !j.result?.request) { pending.drop(key); throw new Error(`the bridge's prover stopped: ${(j.log || []).slice(-3).join(" | ")}`); }
      p.request = j.result.request;
      save();
      blog(`the bridge answered request ${p.request}, and left it open for the payment`);
      break;
    }
  }
  const states = LL.stateName;
  let last = null;
  for (let i = 0; i < 400; i++) {
    const [a] = await freshAccounts(C.rpc, [p.request]);
    if (!a) {
      if (p.closed || p.submitted) { pending.drop(key); blog("✓ the request is closed: its rent is back", "ok"); return; }
      const fate = p.sig ? await signatureFate(C.url, p.sig, p.lastValid) : "landed";
      if (fate === "expired" || fate === "failed") {
        pending.drop(key);
        if (p.route === "pool") await dropTemplate(b58decode(p.request), LL.templateBuffer(C.programs.sol, signer.publicKey, b58decode(p.request)));
        throw new Error(`no request was created (its transaction ${fate === "failed" ? "failed" : "expired"}). Ask again.`);
      }
      if (fate === "landed") { pending.drop(key); throw new Error(`request ${p.request} was created and is gone: closed before the payment took it`); }
      await new Promise((r) => setTimeout(r, 5000));
      continue;
    }
    if (a.owner !== C.programs.sol || !LL.isRequest(a.data)) throw new Error(`${p.request} is not a request of sol-pqtlsn ${C.programs.sol}: this page follows no other`);
    const r = LL.request(a.data);
    const name = states[r.head.STATE] || `state ${r.head.STATE}`;
    const res = r.results[b.queryIndex];
    const seen = `${name} ${r.head.ATTEMPT}`;
    if (seen !== last) { blog(`request ${short(p.request)}: ${name}${r.head.ATTEMPT ? ` (attempt ${r.head.ATTEMPT + 1})` : ""}${res?.value?.length ? `, value ${ascii(res.value)}, server Date ${when(Number(r.head.RESULT_DATE))}` : ""}`); last = seen; }
    if (name === "FULFILLED" && !p.submitted) {
      const date = Number(r.head.RESULT_DATE), age = Math.floor(Date.now() / 1000) - date;
      const unfit = age > b.maxSkewS ? `its server Date is ${age} s old, more than the payment's ${b.maxSkewS} s`
        : date < b.notBefore ? `its server Date, ${when(date)}, is before the payment's ${when(b.notBefore)}`
        : date > b.deadline ? `its server Date, ${when(date)}, is after the payment's deadline, ${when(b.deadline)}`
        : !meets(b, res) ? `its value, ${res?.value ? ascii(res.value) : "none"}, does not meet the condition (${CONDITION_WORDS[b.condition]}, target ${JSON.stringify(b.target)})` : null;
      if (unfit) blog(`this reading cannot release the payment: ${unfit}. The request is only settled and closed.`, "warn");
      else if (p.route !== "bridge" && !p.merged) {
        // The reading rides in the transaction that settles and closes the request (this page is
        // its requester). A refused Submit refuses that whole transaction: then it is submitted
        // alone on the next round, and the request finished after it.
        p.merged = true;
        save();
        try {
          await finish(p, r, [await submitIx(payment, p.request)]);
          p.submitted = p.closed = true;
          save();
        } catch (e) {
          if (!(e instanceof SendError && e.outcome === "failed")) throw e;
          blog(`the reading with the request's close was refused (${e.message}): submitting it alone`, "warn");
        }
        continue;
      } else await submitOnce(payment, p.request);
      p.submitted = true;
      save();
    }
    // A committed request its seat did not release by the release end (its COMMIT_BY plus
    // RELEASE_WINDOW_SLOTS) is not an end: before its deadline anyone reopens it (the program
    // returns the prover's bond and, under the authenticated engine, strikes the seat that did not release), and
    // the daemon may answer it again. An uncommitted request past its deadline stays OPEN, and a
    // committed one past both its release end and its deadline stays COMMITTED, until a Settle
    // expires it (its fees back); so does an open one whose listed seats are all struck.
    // The cluster's slot read now, not the read-only client's estimate: a Reopen or Settle sent on a
    // slot the chain has not reached is refused (TOO_EARLY) and costs its fee.
    const now = name === "OPEN" || name === "COMMITTED" ? BigInt(await slotNow(C.url)) : 0n;
    const deadline = BigInt(r.head.DEADLINE_SLOT);
    const released = name === "COMMITTED" ? BigInt(r.head.COMMIT_BY) + BigInt(L.request_consts.RELEASE_WINDOW_SLOTS) : 0n;
    if (name === "COMMITTED" && now > released && now < deadline) {
      await reopenOnce(p.request, r);
      await new Promise((res2) => setTimeout(res2, 5000));
      continue;
    }
    const lapsed = (name === "OPEN" && (now >= deadline || (r.seats.length && r.struck.length === r.seats.length)))
      || (name === "COMMITTED" && now > released && now >= deadline);
    const concluded = lapsed || !["OPEN", "COMMITTED", "RELEASED"].includes(name);
    if (concluded && (p.submitted || name !== "FULFILLED")) {
      await finish(p, r);
      p.closed = true;
      save();
      continue;
    }
    await new Promise((res2) => setTimeout(res2, 10000));
  }
  throw new Error("the request has not concluded after an hour: resume it later");
}

/** Reopen `request` (decoded `r`, COMMITTED, unreleased past its release end): its prover's bond
 *  back to the submitter's DREGG account, the request open for another attempt. A Reopen someone
 *  else landed first leaves the request open all the same, so a refusal is read from the chain on
 *  the next round, not failed here. */
async function reopenOnce(request, r) {
  const submitter = b58encode(r.head.SUBMITTER);
  const ixs = [await createAtaIx(signer.address, submitter, C.mint), await reopenIx({ L, pda, program: C.programs.sol, mint: b58decode(C.mint) }, b58decode(request), await ata(submitter, C.mint))];
  try {
    const [sig] = await send([ixs], { spend: { words: `Reopen request ${request}: its seat did not release by its release end. It opens for another attempt, and the prover's bond returns to it. You pay the fee, and the prover's token account rent if it has none.` } });
    blog(h("span", {}, "the seat did not release; reopened (", txLink(sig), ") for another attempt"), "warn");
  } catch (e) {
    if (e instanceof SendError && e.outcome === "failed") { blog(`reopen refused (${e.message}); reading again`, "warn"); return; }
    throw e;
  }
}

/** Submit `request` to the payment; a reading the payment already took (DUPLICATE) is taken, not failed. */
async function submitOnce(payment, request) {
  try {
    const [sig] = await send([[await submitIx(payment, request)]], { spend: { words: `Submit request ${request}'s reading to payment ${payment}. You pay only the fee.` } });
    blog(h("span", {}, "✓ submitted (", txLink(sig), ")"), "ok");
  } catch (e) {
    if (e instanceof SendError && e.outcome === "failed" && /\b(0x15|Custom":21|Custom":3)\b|code (21|3):/.test(e.message)) { blog("the payment has this reading already (or no longer takes one)"); return; }
    throw e;
  }
}

/** Settle and close the request: the page's own (it is the requester) by its own transaction, `lead`
 *  first in it (the payment's Submit); the bridge's by the bridge, as its requester. Nothing is sent that
 *  the request's state has done. */
async function finish(p, r, lead = []) {
  if (p.route === "bridge") {
    if (!bridge || bridge.at !== p.at) throw new Error(`paste the link of the bridge at ${p.at} and press Prove, so it closes request ${p.request}. After CLOSE_GRACE anyone may.`);
    const call = bridgeAt(bridge.at, bridge.token);
    const { job } = await call("POST", `/v1/jobs/${p.job}/finish`).catch(async (e) => (/no request open/.test(e.message) ? { job: null } : Promise.reject(e)));
    for (let j = job != null ? await call("GET", `/v1/jobs/${job}`) : { state: "done" }; j.state === "running"; j = await call("GET", `/v1/jobs/${job}`)) await new Promise((res) => setTimeout(res, 2000));
    blog("the bridge settled and closed the request");
    return;
  }
  const hd = r.head;
  const me = signer.address;
  const reqTok = await ata(me, C.mint);
  const ixs = [...lead];
  if (!hd.SETTLED) {
    // The serving seat's owner, which the request recorded at Commit (SEAT_OWNER), is paid from a
    // committed request, whether or not the seat has closed since; an uncommitted one has no
    // serving seat (SEAT zero), and Settle reads neither the seat nor its owner's account: the
    // first listed seat and the requester's own account fill those places.
    const committed = hd.SEAT.some((x) => x);
    let seat = hd.SEAT, ownerTok = reqTok;
    const prover = b58encode(hd.SUBMITTER).replace(/^1{32}$/, me);
    const wallet = hd.BUILDER_WALLET && hd.BUILDER_WALLET.some((x) => x) ? b58encode(hd.BUILDER_WALLET) : C.services.builder;
    const atas = new Set([prover, me]);
    if (committed) {
      const owner = b58encode(hd.SEAT_OWNER);
      atas.add(owner);
      ownerTok = await ata(owner, C.mint);
    } else seat = r.seats[0];
    for (const o of atas) ixs.push(await createAtaIx(me, o, C.mint));
    ixs.push(await settleIx({ L, pda, program: C.programs.sol, mint: b58decode(C.mint) }, b58decode(p.request), seat, await ata(prover, C.mint), reqTok, ownerTok, await ata(wallet, C.mint)));
  }
  ixs.push(...await closeSettledIxs({ L, pda, program: C.programs.sol, mint: b58decode(C.mint) }, b58decode(me), b58decode(p.request), hd, reqTok));
  const [sig] = await send([ixs], { spend: { words: `${lead.length ? `Submit its reading to the payment, then ${hd.SETTLED ? "" : "settle and "}close` : `${hd.SETTLED ? "C" : "Settle and c"}lose`} request ${p.request}. Its fee escrow pays out by the base program's rules; its rent returns to whoever paid it. You pay the fee, and the rent of any missing token account the settlement needs.` } });
  blog(h("span", {}, `✓ ${lead.length ? "submitted, " : ""}settled and closed (`, txLink(sig), ")"), "ok");
}

main().catch((e) => { (st ? st.set : console.error)(`error: ${e.message}`); console.error(e); });
