// The escrow page: propose a bet on a public JSON value, accept it, have the value notarized
// (as a pool request served by a pool prover with a public address, through a seat in a browser
// tab that dials it or the project's devnet seat, or through your own prover driven over
// `pqtlsn-sol prover bridge`), submit the reading, settle (docs/ESCROW.md). A bet's address and its URL travel
// in the link (#bet=…&url=…); everything else is read from the chain and checked here.

import { $, h, kv, table, yes, addr, short, tokens, units, slotWhen, when, trust, statusLine, busy } from "../lib/ui.js";
import { clusterFromQuery, clusterBanner, customSetup, loadLayouts, loadMint, loadSlotTime, freshAccounts, checkGenesis, wallets, connect, sendAll, explorerLink, proverLink, isProverLink, linkFragment } from "../lib/chain.js";
import { EscrowIx, betLen, decodeBet, encodeQuery, getTemplate, parseUrl, readQuery, segWords, nativeQuery, acceptRefusal, topicId, poolRequestIx, poolRequestTxs, closeTemplateIx, DEADLINE_SLOTS, defaultFees, settleIx, reopenIx, closeSettledIxs, createSeatIx, liveSeatOwner, RULES, RULE_WORDS, ROW_WORDS, TYPES, decimalOk } from "../lib/escrow.js";
import { Layouts, owned, uint, isAddress, b58encode, b58decode, b64decode, hex, unhex, eq, ascii, utf8, decode, seatLen } from "../explorer/codec.js";
import { SendError, pending, signatureFate, refusals, pda, ata, createAtaIx, transferIx, balance, rentFor, fitsLegacy, slot as slotNow, TOKEN_2022 } from "../solana.js";
import { sentryOf } from "../explorer/sentry.js";

const q = new URLSearchParams(location.search);
const manifest = JSON.parse($("manifest").textContent);
let st, C, L, S, LL, eix, signer = null, genesisSeen = null;
/** The route a render belongs to: a render or a watcher of an older one commits nothing. */
let generation = 0;

refusals.words = {
  1: "TERMS: malformed, or refused (two parties, 1 ≤ q ≤ neutral seats ≤ 8, a key or name-only, a strike the rule reads, a query the base program takes whose type is the strike's, a full window before the expiry)", 2: "ACCOUNT: an account is not what the instruction names",
  3: "STATE: the bet is not in a state that takes this, or its time has not come or has passed", 4: "SEAT: a seat is not a live seat of this page's sol-pqtlsn, or not owned as its place requires (yours, theirs, or neither's)",
  5: "TERMS_HASH: the terms are not the ones accepted", 6: "PARTY: the signer is not the party this needs",
  10: "NOT_REQUEST: not a request of the sol-pqtlsn deployment the escrow reads", 11: "NOT_FULFILLED: the request has no answer yet", 12: "POLICY: not a joint request",
  13: "SERVER: another server or an unpinned key", 14: "TEMPLATE: another request than the bet's", 15: "QUERY: another query than the bet's", 16: "NOT_PINNED: the request's seat is none of the bet's",
  17: "DATE: the server's Date is too old (more than the bet's skew) or ahead of the chain", 18: "PREMATURE: read before the bet's time", 19: "VALUE: not a value of the strike's kind", 20: "OWN_SEAT: a party's own seat never counts for that party",
  21: "DUPLICATE: this seat already said this side", 22: "LATE: no full window left before the expiry",
  23: "IMAGE: an attested seat whose image the bet does not list for its neutral seats", 24: "FLOOR: an attested seat appraised below the bet's floors",
  25: "PROVER: neutral evidence proved by a key the bet does not list", 26: "FULL: that side counts as many attested neutral seats as it holds",
  27: "PLATFORM: an attested seat of a listed image, on a platform the bet does not list",
};

/** `Submit` of `request`'s reading to `bet`, once it is read from the chain as a request of
 *  sol-pqtlsn (an attested neutral seat is taken by the appraisal `Commit` copied into it). */
async function submitIx(bet, request) {
  const [acc] = await C.rpc.accounts([request]);
  if (!acc || acc.owner !== C.programs.sol || acc.data.length < L.request_consts.HEAD_LEN) throw new Error(`request ${request}: not a request of sol-pqtlsn ${C.programs.sol}`);
  return eix.submit(signer.address, b58decode(bet), b58decode(request));
}

const seatWords = (b) => {
  if (!b) return {};
  const w = { [b.seatA]: "A's own seat: counts only if it says B wins", [b.seatB]: "B's own seat: counts only if it says A wins" };
  for (const n of b.neutral) w[n] = !C.custom && C.name === "devnet" && n === C.services.seat ? "neutral: the project's devnet seat, on ember's machine bb2" : "neutral";
  return w;
};

async function main() {
  C = clusterFromQuery(q, (w) => st?.wait(w));
  st = statusLine($("status"), C.rpc);
  $("rpc").value = C.url || "";
  $("rpc").onchange = () => { const p = new URLSearchParams(location.search); p.set("rpc", $("rpc").value.trim()); location.search = p.toString(); };
  $("cluster-notice").replaceChildren(clusterBanner(C, "Solana devnet, the demo deployment. Its program ids, its test DREGG and every account here change without notice when the code moves (sol/DEVNET.md); nothing on devnet is worth money. Research code, not audited. Every response a bet reads becomes public on-chain.", h));
  if (C.custom) $("cluster-notice").classList.add("custom");
  if (C.custom && !C.entered) { customSetup($("view"), C, ["sol", "escrow", "sentry"], h); $("steps").classList.add("hidden"); st.set("a custom deployment: enter it below"); return; }
  if (!C.programs.escrow || !C.url) { st.set("No escrow program on this cluster (or no endpoint)."); return; }
  ({ L, S } = await loadLayouts(manifest));
  LL = new Layouts(L);
  eix = new EscrowIx({ program: C.programs.escrow, mint: C.mint, pda });
  genesisSeen = await checkGenesis(C);
  await loadMint(C);
  await loadSlotTime(C, L);
  setupWallet();
  setupPropose();
  window.addEventListener("hashchange", route);
  st.set(`escrow program ${C.programs.escrow} on ${C.name}: open a bet by its link, or propose one below`);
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
        if (!$("seat-a").value && localStorage.getItem(`pqtlsn-escrow-seat ${C.name} ${signer.address}`)) $("seat-a").value = localStorage.getItem(`pqtlsn-escrow-seat ${C.name} ${signer.address}`);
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
  const [sig] = await send([[await createAtaIx(signer.address, signer.address, C.mint), transfer]], { spend: { words: `0.001 SOL to the test-DREGG drip (${C.services.drip}), which pays 1,000 test DREGG back to this wallet once.` } });
  $("wallet").append(h("span", {}, " · asked the drip (", txLink(sig), "); it pays within a minute"));
}
const txLink = (sig) => h("a", { href: `https://explorer.solana.com/tx/${sig}?cluster=${C.name === "devnet" ? "devnet" : "custom"}` }, sig.slice(0, 16) + "…");

// --- 1. a placeholder own seat ----------------------------------------------------------------------

async function makeSeat() {
  if (!signer) throw new Error("connect a wallet first");
  const pk = crypto.getRandomValues(new Uint8Array(40)), link = crypto.getRandomValues(new Uint8Array(32));
  const slot = await slotNow(C.url);
  // Height 1: a key that never signs needs no leaves, and the seat's leaf bitmap (its rent) is the smallest.
  const { seat, ix } = await createSeatIx({ L, pda, program: C.programs.sol }, signer.address, b58decode(C.genesis || genesisSeen), pk, 1, BigInt(slot) + 2_000_000n, link);
  const [sig] = await send([[ix]], { spend: { rentBytes: [seatLen(L, 1), L.seat_consts.KEY_LEN], words: "A placeholder seat: its account's rent and its key record's, from your wallet (the seat's rent comes back when you close it)." } });
  const s = b58encode(seat);
  localStorage.setItem(`pqtlsn-escrow-seat ${C.name} ${signer.address}`, s);
  $("seat-a").value = s;
  $("my-seat").replaceChildren("your own seat ", addr(s, explorerLink(C, `seat/${s}`)), " (", txLink(sig), "): its keys were random bytes, never kept, so it can sign nothing. Send it, with your wallet address, to your opponent.");
  check();
}

// --- 2. proposing ----------------------------------------------------------------------------------

const PRESETS = {
  crate: { url: () => `https://crates.io/api/v1/crates/${$("crate").value.trim()}/${$("version").value.trim()}`, pointer: "/version/downloads", type: "number", strike: "1000000" },
  kraken: { url: () => "https://api.kraken.com/0/public/Time", pointer: "/result/unixtime", type: "number", strike: String(Math.floor(Date.now() / 1000) + 3600) },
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

function setupPropose() {
  const nb = new Date(Date.now() + 15 * 60 * 1000);
  $("not-before").value = new Date(nb.getTime() - nb.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  $("neutral").value = C.services.seat || "";
  const apply = async () => {
    const p = PRESETS[$("preset").value];
    for (const id of ["crate", "version"]) $(id).parentElement.classList.toggle("hidden", $("preset").value !== "crate");
    if (p) { $("url").value = p.url(); $("pointer").value = p.pointer; $("type").value = p.type; if (!$("strike").dataset.touched) $("strike").value = p.strike; }
    let host = "";
    try { host = parseUrl($("url").value).host; } catch (_) {}
    if (host === "crates.io" && C.services.sentryAdmin) {
      const k = await cratesIoKeys().catch(() => []);
      $("keys").value = k.slice(0, 4).join(",");
      $("question-info").textContent = `crates.io's keys are the ones the registry sentry pins on this chain (${k.length}); its admin rotates them when crates.io changes certificate. A download count keeps growing: two honest readings minutes apart can straddle your strike, and then the bet is contested and refunds.`;
    } else {
      $("question-info").textContent = `${host || "The server"}'s key: run \`pqtlsn probe ${host || "<host>"}:443\` and paste its SPKI SHA-256, or tick "any key" to accept any key its WebPKI certificate names (the seat checks the certificate; the bet then trusts the WebPKI for the server's identity).${C.services.seatServers && host && !C.services.seatServers.includes(host) ? ` The project's devnet seat serves only ${C.services.seatServers.join(", ")}: for ${host} you need a seat that serves it.` : ""}`;
    }
    check();
  };
  $("preset").onchange = apply;
  for (const id of ["crate", "version"]) $(id).oninput = apply;
  $("url").oninput = () => { $("preset").value = "custom"; apply(); };
  $("strike").oninput = () => { $("strike").dataset.touched = "1"; check(); };
  for (const id of ["pointer", "type", "rule", "not-before", "keys", "name-only", "party-b", "seat-a", "seat-b", "neutral", "q", "stake-a", "stake-b", "accept-slots"]) $(id).oninput = check;
  $("make-seat").onclick = () => makeSeat().catch((e) => $("my-seat").replaceChildren(h("span", { class: "bad" }, e.message)));
  $("propose").onclick = busy(propose, (e) => { plog(`${e instanceof SendError && e.outcome === "unknown" ? "unknown" : "stopped"}: ${e.message}`, "bad"); console.error(e); check(); });
  apply();
}

function plog(s, cls) { $("propose-log").append(h("div", { class: cls }, s)); }

function terms() {
  const url = $("url").value.trim();
  const { host } = parseUrl(url);
  const tpl = getTemplate(url);
  const type = $("type").value, rule = RULES[$("rule").value], strike = $("strike").value.trim();
  if (rule !== RULES.eq && !decimalOk(strike)) throw new Error("the strike: a decimal (at most 18 places) for ≥ > ≤ <");
  if (rule !== RULES.eq && type === "bool") throw new Error("a bool value is compared with 'exactly'");
  const nameOnly = $("name-only").checked;
  const keys = nameOnly ? [] : $("keys").value.split(",").map((s) => s.trim()).filter(Boolean).map((k) => { if (!/^[0-9a-fA-F]{64}$/.test(k)) throw new Error(`${k}: a key is 64 hex digits`); return unhex(k.toLowerCase()); });
  if (!nameOnly && !keys.length) throw new Error("pin the server's key, or accept any key");
  if (keys.length > 4) throw new Error("at most 4 keys");
  const partyB = $("party-b").value.trim(), seatA = $("seat-a").value.trim(), seatB = $("seat-b").value.trim();
  const neutral = $("neutral").value.split(",").map((s) => s.trim()).filter(Boolean);
  for (const [n, a] of [["opponent's wallet", partyB], ["your own seat", seatA], ["their own seat", seatB], ...neutral.map((x) => ["a neutral seat", x])]) if (!isAddress(a)) throw new Error(`${n}: not an address`);
  if (new Set([seatA, seatB, ...neutral]).size !== 2 + neutral.length) throw new Error("each seat once");
  const qv = Number($("q").value);
  if (!neutral.length || neutral.length > 8 || !Number.isInteger(qv) || !(qv >= 1 && qv <= neutral.length)) throw new Error("one to eight neutral seats, and q a whole number, 1 ≤ q ≤ their number");
  const notBefore = Math.floor(new Date($("not-before").value).getTime() / 1000);
  if (!Number.isFinite(notBefore) || notBefore < 0) throw new Error("the time to read");
  if (!/^[0-9]+$/.test($("accept-slots").value.trim())) throw new Error("the accept deadline: a whole number of slots");
  const query = encodeQuery(L, { pointer: $("pointer").value.trim(), type });
  // What a bet signs, this page must be able to prove: the same check as Accept's.
  if (!nativeQuery(L, query)) throw new Error("the query: this page's provers cannot ask it exactly (a number, string or bool at a JSON pointer)");
  return { url, host, tpl, type, rule, strike, nameOnly, keys, partyB, seatA, seatB, neutral, q: qv, notBefore, query,
    stakeA: units($("stake-a").value), stakeB: units($("stake-b").value), acceptSlots: BigInt($("accept-slots").value.trim()) };
}

function check() {
  let why = !signer ? "connect a wallet" : null;
  if (!why) try { const t = terms(); if (t.partyB === signer.address) why = "your opponent is another wallet"; } catch (e) { why = e.message; }
  $("propose").disabled = !!why;
  $("propose").title = why || "";
}

const proposalKey = () => `escrow-propose ${C.name} ${C.programs.escrow} ${signer.address}`;

async function propose() {
  $("propose").disabled = true;
  $("propose-log").replaceChildren();
  if (await resumeProposal()) return;
  const t = terms();
  // Each seat as the base program holds it: A's own must be A's, B's B's, the neutral ones neither's.
  const seats = [t.seatA, t.seatB, ...t.neutral];
  const accs = await freshAccounts(C.rpc, seats);
  accs.forEach((a, j) => {
    const o = liveSeatOwner(L, a, C.programs.sol);
    if (!o) throw new Error(`seat ${seats[j]}: not a live seat of sol-pqtlsn ${C.programs.sol}`);
    const ok = j === 0 ? o === signer.address : j === 1 ? o === t.partyB : o !== signer.address && o !== t.partyB;
    if (!ok) throw new Error(`seat ${seats[j]} is owned by ${o}: your own seat must be yours, theirs theirs, and a neutral seat neither's`);
  });
  const slot = BigInt(await slotNow(C.url));
  // Times in slots, each that must last a time counted at the fastest plausible slot
  // (`pqtlsn_sol_wire::timing::FASTEST_SLOT_MS`): the accept deadline, a window of at least a minute
  // after each reading, and an expiry at least a day past the time to read (so a reading has a day
  // to come, `timing::DAY_SLOTS`).
  const lasting = (ms) => (BigInt(ms) + BigInt(L.timing.FASTEST_SLOT_MS) - 1n) / BigInt(L.timing.FASTEST_SLOT_MS);
  const toRead = lasting(1000 * Math.max(0, t.notBefore - Math.floor(Date.now() / 1000)));
  const accept = slot + t.acceptSlots, window = lasting(60_000);
  const expiry = (accept > slot + toRead ? accept : slot + toRead) + window + BigInt(L.timing.DAY_SLOTS);
  const p = { partyB: t.partyB, id: slot, stakeA: t.stakeA, stakeB: t.stakeB, notBefore: t.notBefore, acceptDeadlineSlot: accept, windowSlots: window, expirySlot: expiry,
    maxSkewS: 600, rule: t.rule, q: t.q, nNeutral: t.neutral.length, nameOnly: t.nameOnly, keys: t.keys, strikeKind: TYPES[t.type], strike: t.strike, queryIndex: 0,
    template: t.tpl.digest, name: t.host, query: t.query };
  const aToken = await ata(signer.address, C.mint);
  const ix = await eix.propose(signer.address, aToken, seats, p);
  const bet = b58encode(await eix.bet(signer.address, t.partyB, slot));
  plog(`proposing bet ${bet}: you stake ${tokens(t.stakeA)}, they stake ${tokens(t.stakeB)}; the bet's rent comes back to you when it is settled and closed.`);
  try {
    await send([[await createAtaIx(signer.address, signer.address, C.mint), ix]], {
      spend: { tokens: t.stakeA, rentBytes: [betLen(S, p), 165], words: `Propose bet ${bet}: your stake of ${tokens(t.stakeA)} goes into its vault; the bet's rent and its vault's, from your wallet, come back to you when it is closed.` },
      onSigned: ([sig], lastValid) => { pending.set(proposalKey(), { bet, url: t.url, sig, lastValid }); plog(h("span", {}, "signed: transaction ", txLink(sig))); },
    });
  } catch (e) {
    if (e instanceof SendError && e.outcome === "unknown") { plog(`${e.message}. Press Propose again (or reload) to read where it stands: nothing is proposed twice.`, "warn"); return; }
    pending.drop(proposalKey());
    throw e;
  }
  await resumeProposal();
}

/** A proposal this wallet signed and whose outcome was not seen: read from the chain. Its link is
 *  printed once the bet exists; it is forgotten once its transaction cannot land. True when a
 *  proposal was pending (and the caller must not start another). */
async function resumeProposal() {
  if (!signer) return false;
  const p = pending.get(proposalKey());
  if (!p) return false;
  const [acc] = await freshAccounts(C.rpc, [p.bet]);
  if (decodeBet(acc, C.programs.escrow, S)) {
    pending.drop(proposalKey());
    const link = betLink(p.bet, p.url);
    if (parseUrl(p.url).port !== 443) plog(`The URL's port, ${parseUrl(p.url).port}, is in the request's Host header and so in the terms; nothing binds the port a prover connects to (docs/ESCROW.md).`, "warn");
    plog(h("span", {}, "✓ proposed (", txLink(p.sig), "). Send your opponent this link; they read every term there and accept: ", h("a", { href: link }, link)), "ok");
    location.hash = new URL(link).hash;
    return true;
  }
  const fate = await signatureFate(C.url, p.sig, p.lastValid);
  if (fate === "expired" || fate === "failed") { pending.drop(proposalKey()); plog(`your last proposal (bet ${short(p.bet)}) ${fate === "failed" ? "failed" : "never landed (its blockhash aged out)"}: nothing was proposed.`, "warn"); return false; }
  plog(`your last proposal (bet ${short(p.bet)}, transaction ${short(p.sig)}) may still land: its outcome is unknown until its blockhash ages out (about a minute). Press Propose again then.`, "warn");
  return true;
}

function betLink(bet, url) {
  const p = new URLSearchParams();
  if (C.name !== "devnet") p.set("cluster", C.name);
  if (q.get("rpc")) p.set("rpc", q.get("rpc"));
  const f = new URLSearchParams({ bet });
  if (url) f.set("url", url);
  return `${location.origin}${location.pathname}${p.toString() ? "?" + p : ""}#${f}`;
}

// --- a bet ---------------------------------------------------------------------------------------

async function route() {
  const g = ++generation;
  const f = new URLSearchParams(location.hash.slice(1));
  const bet = f.get("bet");
  if (!bet) { $("view").replaceChildren(); return; }
  try { await renderBet(bet, f.get("url"), g); } catch (e) { if (g === generation) st.set(`error: ${e.message}`); console.error(e); }
}

/** The outcome the settlement table gives these bits now (docs/ESCROW.md, "Settlement"). */
function outcome(b) {
  const oA = b.forA.includes(1), oB = b.forB.includes(0);
  // Neutral seats for each side: listed ones by their bit, attested ones by address, each once.
  const nA = b.forA.filter((j) => j >= 2).length + b.attestedA.length, nB = b.forB.filter((j) => j >= 2).length + b.attestedB.length;
  if (oA && !oB) return { row: 1, who: "A" };
  if (oB && !oA) return { row: 1, who: "B" };
  if (oA && oB) return { row: 2, who: "refund" };
  if (nA && nB) return { row: 4, who: "refund" };
  if (nA >= b.q) return { row: 3, who: "A" };
  if (nB >= b.q) return { row: 3, who: "B" };
  if (nA || nB) return { row: 5, who: "refund" };
  return { row: 6, who: "refund" };
}

/** Every term of the query, as the chain reads it: its place among a request's queries, its typed
 *  segments, the value's type, the content type, the body limit and the Date requirement. */
function queryWords(b) {
  const r = readQuery(L, b.query);
  if (!r) return h("span", { class: "bad" }, "a query this page cannot read");
  const path = r.range ? `bytes ${r.range.offset}..${r.range.offset + r.range.len} of the body` : r.segs.length ? r.segs.map(segWords).join(" → ") : "the whole body (a scalar)";
  return h("span", {}, `query ${b.queryIndex} of the request: ${path}, a ${r.type}; the response's content type must be ${JSON.stringify(r.contentType)}, its body at most ${r.maxBody} bytes, ${r.requireDate ? "and it must carry a Date" : "a Date not required"}`);
}

async function renderBet(address, url, g = generation) {
  st.set(`reading bet ${address}`);
  const [acc] = await freshAccounts(C.rpc, [address]);
  if (g !== generation) return;
  const b = decodeBet(acc, C.programs.escrow, S);
  if (!b && acc?.owner === C.programs.escrow) { $("view").replaceChildren(h("p", { class: "warn" }, "A bet in a layout this page does not know.")); return; }
  if (!b) { $("view").replaceChildren(h("h2", {}, "No such bet"), h("p", {}, `${address} is not a bet of the escrow program ${C.programs.escrow} on ${C.name === "custom" ? "this custom deployment" : C.name}.`)); return; }
  const slot = await C.rpc.slot();
  let urlOk = null;
  if (url) { try { urlOk = eq(getTemplate(url).digest, b.template) && parseUrl(url).host === b.name; } catch { urlOk = false; } }
  const seatAccs = await C.rpc.accounts([b.seatA, b.seatB, ...b.neutral]);
  const owners = seatAccs.map((a) => liveSeatOwner(L, a, C.programs.sol));
  const words = seatWords(b);
  const seatRow = (s, j) => h("div", {}, addr(s, explorerLink(C, `seat/${s}`)), ` ${words[s] || ""}`, owners[j] ? h("span", { class: "dim" }, `, owner ${short(owners[j])}`) : h("span", { class: "dim" }, " (not a live seat now: closed since, its readings made before still count)"));
  const termsOk = eq(b.termsHash, b.termsHashComputed);
  // The escrow that wrote the bet computed its topic id under the base program it reads: equal to
  // the one recomputed here under this page's sol-pqtlsn exactly when it reads that one.
  const baseOk = eq(topicId(S, b, C.programs.sol), b.topicId);
  const refusal = acceptRefusal(L, b);
  const me = signer?.address;
  const role = me === b.partyA ? "A" : me === b.partyB ? "B" : null;
  const out = outcome(b);
  const evidence = await submittedEvidence(address, b);
  if (g !== generation) return;
  const parts = [
    h("h2", {}, `Bet ${short(address)}: ${b.state}`),
    kv([
      ["the question", [h("b", {}, url && urlOk ? url : `https://${b.name}/…`), url && urlOk === false ? h("span", { class: "bad" }, " (the link's URL is not the bet's: its request template differs)") : !url ? h("span", { class: "dim" }, " (the link carries no URL: the bet stores its request's digest, not its path)") : [" ", yes(true, "the URL's request is exactly the one the bet pins")]]],
      ["the query", [queryWords(b), refusal ? h("div", { class: "bad" }, `This page will not accept it: ${refusal}.`) : null]],
      url && urlOk && parseUrl(url).port !== 443 ? ["port", h("span", { class: "warn" }, `${parseUrl(url).port}, not 443: named in the request's Host header, so in the terms both parties sign. Nothing binds the port a prover connects to: a reading proves that a server holding a key for ${b.name} answered this request, and two services sharing that key on two ports are one to the seat (docs/ESCROW.md).`)] : null,
      ["A wins if", `${RULE_WORDS[b.rule]}, strike ${JSON.stringify(b.strike)}; otherwise B`],
      ["read no earlier than", `${when(b.notBefore)} (the server's own Date), and submitted within ${b.maxSkewS} s of it`],
      ["server keys", b.nameOnly ? "any key the server's WebPKI certificate names" : b.keys.map((k) => h("div", { class: "hash" }, hex(k)))],
      ["evidence from", yes(baseOk, baseOk ? `requests of sol-pqtlsn ${C.programs.sol}, this page's (the escrow reads that one deployment, fixed in its build; the bet's topic id says so)` : `not this page's sol-pqtlsn ${C.programs.sol}: the escrow that wrote this bet reads another deployment`)],
      ["A", [addr(b.partyA), ` stakes ${tokens(b.stakeA)}`, role === "A" ? h("b", {}, " (you)") : ""]],
      ["B", [addr(b.partyB), ` stakes ${tokens(b.stakeB)}`, role === "B" ? h("b", {}, " (you)") : ""]],
      ["seats", [seatRow(b.seatA, 0), seatRow(b.seatB, 1), ...b.neutral.map((s, k) => seatRow(s, k + 2)),
        b.images.length ? h("div", {}, `neutral: any attested seat whose image is ${b.images.map((m) => `${m.slice(0, 16)}…`).join(" or ")}, on the platform ${b.platforms.map((m) => `${m.slice(0, 16)}…`).join(" or ")} (TCB status at most ${b.floors.maxStatus}, evaluation at least ${b.floors.minTcbEval}), each counted as its machine: any number of machines, whoever runs them`) : null,
        h("div", { class: "dim" }, b.provers.length ? `neutral evidence counts only from the provers ${b.provers.map(short).join(", ")}; evidence from a party's own seat needs no listed prover` : "neutral evidence from either party's own proving: as good as the neutral seat"),
        h("div", { class: "dim" }, `q = ${b.q}: neutral seats a side needs when no own seat speaks`)]],
      ["times", `accept by ${slotWhen(b.acceptDeadlineSlot, slot)}; a window of ${b.windowSlots} slots after each reading; expiry ${slotWhen(b.expirySlot, slot)}`],
      ["terms hash", [h("span", { class: "hash" }, hex(b.termsHash)), " ", yes(termsOk, termsOk ? "recomputed here from the bet's bytes: equal (this is what accepting signs)" : "differs from the bet's bytes")]],
      ["evidence", b.forA.length || b.forB.length || b.attestedA.length || b.attestedB.length ? [`for A from ${[...b.forA.map((j) => j === 0 ? "A's own" : j === 1 ? "B's own" : "neutral " + (j - 2)), ...b.attestedA.map((s) => "attested machine " + s.slice(0, 12))].join(", ") || "none"}; for B from ${[...b.forB.map((j) => j === 0 ? "A's own" : j === 1 ? "B's own" : "neutral " + (j - 2)), ...b.attestedB.map((s) => "attested machine " + s.slice(0, 12))].join(", ") || "none"}`, b.stateCode === 2 ? `; the window ends ${slotWhen(b.windowEndSlot, slot)}` : ""] : "none yet"],
      ["outcome", b.stateCode >= 3 ? h("b", {}, `row ${b.row}: ${ROW_WORDS[b.row] || ""} → ${b.winner === "refund" ? "each party its stake" : b.winner + " has both stakes"}`) : `if settled now: row ${out.row}, ${ROW_WORDS[out.row]}`],
    ]),
    evidence.list.length ? [h("h3", {}, "The readings this bet took"),
      table(["request", "seat", "said", "submitted"], evidence.list.map((e) => h("tr", {}, h("td", {}, h("a", { href: explorerLink(C, `request/${e.request}`), title: "the request as the explorer reads it now (its address may since hold a later request)" }, short(e.request))),
        h("td", {}, `${short(e.seat)} ${words[e.seat] || ""}`), h("td", {}, `${e.side} wins`), h("td", {}, txLink(e.sig))))),
      evidence.more ? h("p", { class: "dim" }, `Only the newest ${evidence.read} transactions that touched the bet were read.`) : null,
      trust(evidence.list.map((e) => e.seat), words)] : null,
    h("div", { id: "actions" }),
    h("div", { id: "bet-log", class: "log" }),
  ];
  $("view").replaceChildren(...parts);
  actions(address, b, role, slot, url && urlOk ? url : null, { refusal, baseOk, termsOk });
  st.set(`bet ${b.state}`);
}

/** The readings the bet took, from the escrow's own `EV_EVIDENCE` events (`[pqtlsn-escrow, 3, bet,
 *  request, seat index, side]`, logged by Submit, a CPI's included), each attributed to the program
 *  that logged it and kept only when it names this bet: the seat and side are the ones the bet
 *  recorded then, whatever the request's address holds now. Signatures are read page by page. */
async function submittedEvidence(bet, b) {
  const list = [];
  let before = null, read = 0, more = false;
  const tag = b64encodeAscii("pqtlsn-escrow");
  for (let page = 0; ; page++) {
    const sigs = await C.rpc.signaturePage(bet, { limit: 100, before });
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
        if (p[0] !== tag || p.length < 6) continue;
        const kind = b64decode(p[1]), at = b58encode(b64decode(p[2]));
        if (kind[0] !== 3 || at !== bet) continue;
        const j = b64decode(p[4])[0], side = b64decode(p[5])[0];
        // 0xff: an attested neutral seat nobody listed; its address is the request's seat.
        const seat = j === 0xff ? "an attested seat" : [b.seatA, b.seatB, ...b.neutral][j];
        if (seat) list.push({ sig: s.signature, request: b58encode(b64decode(p[3])), seat, side: side === 1 ? "A" : "B" });
      }
    }
    if (sigs.length < 100) break;
    if (page >= 9) { more = true; break; }
    before = sigs[sigs.length - 1].signature;
  }
  return { list, read, more };
}
const b64encodeAscii = (s) => btoa(s);

function blog(s, cls) { $("bet-log").append(h("div", { class: cls }, s)); }
const guard = (f) => busy(f, (e) => { blog(`${e instanceof SendError && e.outcome === "unknown" ? "unknown" : "stopped"}: ${e.message}`, "bad"); console.error(e); });

function actions(bet, b, role, slot, url, { refusal, baseOk, termsOk }) {
  const box = $("actions");
  const btn = (label, f, title) => h("button", { onclick: guard(f), title }, label);
  const aTok = () => ata(b.partyA, C.mint), bTok = () => ata(b.partyB, C.mint);
  const done = async (label, txs, spend) => { const sigs = await send(txs, { spend }); blog(h("span", {}, `✓ ${label} `, txLink(sigs[sigs.length - 1])), "ok"); await renderBet(bet, url); };
  const items = [];
  const resumable = signer && pending.get(flowKey(bet));
  if (!signer) items.push(h("p", { class: "dim" }, "Connect a wallet to act on this bet (anyone may submit a reading, settle, cancel an unaccepted bet after its deadline, and close a settled one)."));
  else if (b.stateCode === 0) {
    if (role === "B" && slot <= Number(b.acceptDeadlineSlot) && !url) {
      items.push(h("p", { class: "warn" }, "Open this bet with the link your opponent sent, which carries its URL: without it this page cannot show you the question you would accept (its path and port), only its digest."));
    } else if (role === "B" && slot <= Number(b.acceptDeadlineSlot) && (refusal || !baseOk || !termsOk)) {
      items.push(h("p", { class: "bad" }, `This page offers no Accept for this bet: ${refusal || (!baseOk ? "its evidence would come from another sol-pqtlsn deployment than this page's" : "its terms hash is not its bytes'")}. Read it with pqtlsn-sol escrow show, and accept only with a tool that can answer it.`));
    } else if (role === "B" && slot <= Number(b.acceptDeadlineSlot)) {
      items.push(h("p", {}, "Read every term above: the question, the query and the server, the rule and strike, your own seat (is it yours?), the neutral seats (run by someone who gains nothing from either side?), q, the stakes and the times. Accepting signs the terms hash this page recomputed from the bet's bytes, and nothing else."),
        btn(`Accept and stake ${tokens(b.stakeB)}`, async () => done("accepted", [[await createAtaIx(signer.address, signer.address, C.mint), await eix.accept(signer.address, b58decode(bet), await bTok(), b.termsHashComputed)]],
          { tokens: b.stakeB, words: `Accept bet ${bet}: your stake of ${tokens(b.stakeB)} goes into its vault, bound to the terms hash recomputed above.` })));
    } else if (slot > Number(b.acceptDeadlineSlot)) items.push(btn("Cancel (unaccepted past its deadline): A's stake back", async () => done("cancelled", [[await createAtaIx(signer.address, b.partyA, C.mint), await eix.cancel(signer.address, b58decode(bet), await aTok(), b.partyA)]], { words: `Cancel bet ${bet}: A's stake and the bet's rent go back to A (your wallet pays the rent of A's token account if A has none). Only the fee is yours.` })));
    else items.push(h("p", { class: "dim" }, `Waiting for B (${short(b.partyB)}) to accept, until ${slotWhen(b.acceptDeadlineSlot, slot)}. Send them this page's link.`));
  } else if (b.stateCode === 1 || b.stateCode === 2) {
    const ready = Math.floor(Date.now() / 1000) >= b.notBefore;
    items.push(h("h3", {}, "Have the value notarized"));
    if (resumable) items.push(h("p", { class: "warn" }, `A reading you asked for (request ${short(resumable.request || "being created")}) is not finished: `, btn("resume it from the chain", () => carryOn(bet, b, resumable))));
    if (!ready) items.push(h("p", { class: "warn" }, `Not yet: a reading counts only if the server's Date is at least ${when(b.notBefore)}.`));
    if (refusal) items.push(h("p", { class: "bad" }, `This page's provers cannot answer this bet: ${refusal}.`));
    else items.push(provePanel(bet, b, url, ready && !resumable));
    items.push(h("div", { class: "row" }, h("label", {}, "or submit a request already answered", h("input", { id: "submit-req", class: "wide", spellcheck: "false" })),
      btn("Submit it", async () => done("submitted", [[await submitIx(bet, $("submit-req").value.trim())]], { words: `Submit a request's reading to bet ${bet}. Only the fee is yours.` }))));
    const settleable = (b.stateCode === 2 && slot > Number(b.windowEndSlot)) || (b.stateCode === 1 && slot > Number(b.expirySlot));
    // Settling or conceding closes the bet in the same transaction: its rent back to A at once.
    if (settleable) items.push(btn("Settle (anyone)", async () => done("settled and closed", [[await createAtaIx(signer.address, b.partyA, C.mint), await createAtaIx(signer.address, b.partyB, C.mint), ...await eix.settleAndClose(signer.address, b58decode(bet), await aTok(), await bTok(), b.partyA)]],
      { words: `Settle bet ${bet}: the vault pays as the table says, and the bet closes, its rent to A. Your wallet pays the fee and the rent of either party's token account if it has none.` })));
    if (role) items.push(btn("Concede: both stakes to my opponent now", async () => done("conceded and closed", [[await createAtaIx(signer.address, role === "A" ? b.partyB : b.partyA, C.mint), ...(role === "A" ? [await createAtaIx(signer.address, b.partyA, C.mint)] : []), await eix.concede(signer.address, b58decode(bet), await (role === "A" ? bTok() : aTok())), await eix.close(signer.address, b58decode(bet), await aTok(), b.partyA)]],
      { words: `Concede bet ${bet}: both stakes, yours included (${tokens(role === "A" ? b.stakeA : b.stakeB)}, already in its vault), go to your opponent now, and the bet closes, its rent to A. Nothing more leaves your token account.` })));
  } else {
    if (resumable) items.push(h("p", { class: "warn" }, `A request you asked for (${short(resumable.request || "")}) is still open: `, btn("finish it (its rent back)", () => carryOn(bet, b, resumable))));
    items.push(btn("Close (anyone): the bet's rent back to A", async () => done("closed", [[await createAtaIx(signer.address, b.partyA, C.mint), await eix.close(signer.address, b58decode(bet), await aTok(), b.partyA)]], { words: `Close bet ${bet}: its rent goes back to A (your wallet pays the rent of A's token account if A has none). Only the fee is yours.` })));
  }
  box.replaceChildren(...items);
}

// --- proving, submitting, finishing --------------------------------------------------------------

/** Where this wallet's reading for this bet stands (`pending`): the route, the request, the
 *  transaction that creates it, the bridge job; and whether it was submitted and closed. */
const flowKey = (bet) => `escrow-proof ${C.name} ${C.programs.escrow} ${bet} ${signer.address}`;

/** The bridge this tab talks to (its token lives in this tab only, never in storage). */
let bridge = null;

/** The ways to a reading: a pool request served by a pool prover with a public address through a
 *  seat in a browser tab (the tab dials the prover; nothing in the middle), the project's devnet
 *  prover through its own seat, or your own prover over `pqtlsn-sol prover bridge`. Each follows the
 *  request to its end: submitted to the bet, then settled and closed. No relay is offered here: a
 *  bet's reading is public, so a pool prover can serve it, and the relay is for a prover proving a
 *  private credential with no public address. */
function provePanel(bet, b, url, ready) {
  const box = h("div", {});
  const svc = C.services;
  const urlIn = h("input", { class: "wide", value: url || "", spellcheck: "false", placeholder: `https://${b.name}/…` });
  const checkUrl = () => { const u = urlIn.value.trim(); if (!eq(getTemplate(u).digest, b.template) || parseUrl(u).host !== b.name) throw new Error("that URL's request is not the bet's (its template digest differs)"); return u; };
  box.append(h("label", {}, "The bet's URL ", urlIn));
  box.append(tabPoolCard(bet, b, checkUrl, ready));
  // (b) The project's devnet prover through the project's seat.
  const poolSeat = svc.seat && b.neutral.includes(svc.seat) && svc.seatServers?.includes(b.name);
  const devAccepted = !b.provers.length || b.provers.includes(svc.prover);
  if (C.name === "devnet" && !C.custom && svc.prover) box.append(h("div", { class: "card" }, h("b", {}, "On devnet: ask the project's prover"),
    h("p", { class: "notice" }, `A pool request listing the devnet prover daemon (${short(svc.prover)}) first${b.provers.length > 1 ? ", the bet's other listed provers after it" : b.provers.length ? "" : ", alone (the bet takes neutral evidence from any prover)"}, and the project's seat (${short(svc.seat)}). Both run on one machine of this project's author, so this reading is exactly as trustworthy as that machine: its operator could forge it alone. That is fine for trying the escrow on devnet; on a bet that matters, the prover is you (below) and the seat is your opponent's own or a neutral one neither of you runs. It costs you only transaction fees and the request's rent, which this page returns by closing the request once the bet has its reading: the daemon and the seat charge nothing on devnet.`),
    poolSeat && devAccepted ? h("button", { onclick: guard(() => poolProve(bet, b, checkUrl(), { seat: svc.seat, prover: svc.prover, proverFee: 0n, seatFee: 0n, devnet: true })), disabled: !ready }, "Ask the devnet prover")
      : h("p", { class: "dim" }, poolSeat ? `Not for this bet: its neutral evidence counts only from the provers it lists (${b.provers.map(short).join(", ")}), and the devnet prover is not one.` : `Not for this bet: it needs the project's seat among its neutral seats and a server that seat serves (${(svc.seatServers || []).join(", ")}).`)));
  // (c) Your own prover through the bridge.
  const link = h("input", { class: "wide", spellcheck: "false", placeholder: "the link pqtlsn-sol prover bridge printed (…#bridge=127.0.0.1:PORT&token=…)" });
  const seatSel = h("select", {}, [b.seatB, b.seatA, ...b.neutral].map((s) => h("option", { value: s }, `${short(s)} ${seatWords(b)[s] || ""}`)));
  const reach = h("select", {}, h("option", { value: "tcp" }, "TCP (a seat daemon)"), h("option", { value: "direct" }, "WebTransport (a seat in a browser tab dials your prover)"));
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
    h("p", { class: "notice" }, "A browser cannot be the prover: it needs the native prover, pqtlsn-sol, on your machine. No release is cut yet: build it from source (docs/BUILDING.md), then run this (docs/RUNNING_A_PROVER.md) and paste the link it prints. The bridge creates a request asking exactly this question, proves it with the seat you choose, and leaves it open; this page submits it to the bet and then asks the bridge to settle and close it, which returns its rent to the bridge's keypair. Name your opponent's own seat when it serves (their reading against themselves decides at once), or a neutral one. A seat in a browser tab is reached by dialing your prover (WebTransport: your prover needs an address the tab can reach; the page shows what to give the seat's holder). If yours has none, a pool prover serves the tab (above)."),
    cmd,
    h("div", { class: "row" }, link), h("div", { class: "row" }, h("label", {}, "seat ", seatSel), h("label", {}, "reached by ", reach), tcpRow),
    h("button", { onclick: guard(() => bridgeProve(bet, b, checkUrl(), link.value.trim(), seatSel.value, reach.value, { tcp: tcp.value.trim() })), disabled: !ready }, "Prove through my bridge")));
  return box;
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
function tabPoolCard(bet, b, checkUrl, ready) {
  const svc = C.services;
  const dev = !C.custom && C.name === "devnet" ? proverLink(svc.proverDirect) : null;
  const seatSel = h("select", {}, [b.seatB, b.seatA, ...b.neutral].map((s) => h("option", { value: s }, `${short(s)} ${seatWords(b)[s] || ""}`)));
  const proverIn = h("input", { class: "wide", value: dev ? svc.prover : "", spellcheck: "false", placeholder: "the pool prover's Solana address" });
  const regIn = h("input", { class: "wide", value: dev || "", spellcheck: "false", placeholder: "its registration (hex), or direct=…&wss=…, as pqtlsn-sol prover registration prints it" });
  // Blank: the fees a stock prover and seat take for this request (its template, checked, the largest response limits), as the CLI offers them.
  const feeIn = h("input", { value: "", spellcheck: "false", placeholder: "stock" }), seatFeeIn = h("input", { value: "", spellcheck: "false", placeholder: "stock" });
  const give = h("pre", {});
  const terms = () => {
    const prover = proverIn.value.trim(), link = regIn.value.trim();
    if (!isAddress(prover)) throw new Error("the pool prover: its Solana address");
    if (!isProverLink(link)) throw new Error("the pool prover's registration: hex, or direct=…&wss=…, as pqtlsn-sol prover registration prints it");
    const fee = (i) => (i.value.trim() ? units(i.value) : null);
    return { seat: seatSel.value, prover, link, proverFee: fee(feeIn), seatFee: fee(seatFeeIn) };
  };
  const showGive = () => { try { const t = terms(); give.textContent = `${t.link}\n\n${seatPageLink(t.link)}`; } catch (e) { give.textContent = e.message; } };
  for (const i of [proverIn, regIn]) i.oninput = showGive;
  showGive();
  return h("div", { class: "card" }, h("b", {}, "A seat in a browser tab, served by a pool prover"),
    h("p", { class: "notice" }, `A pool request naming the seat you choose and a pool prover with a public address${dev ? " (on devnet, the project's prover daemon on bb2, its registration built into this page)" : ""}: the seat's tab dials the prover, which runs the session, commits the reading and is paid the prover fee. Nothing runs in the middle, and you need no prover of your own. Name your opponent's own seat when it serves (their reading against themselves decides at once), or a neutral one. The prover cannot forge a reading the seat helped open; the seat is what you trust. The request lists that prover first, alone able to commit for ${L.request_consts.PROVER_WINDOW_SLOTS} slots; then the bet's other listed provers, the ones whose neutral evidence it takes, may (a bet listing none gets your prover alone, the request its to the deadline).`),
    h("div", { class: "row" }, h("label", {}, "seat ", seatSel), h("label", {}, "prover fee (DREGG) ", feeIn), h("label", {}, "seat fee (DREGG) ", seatFeeIn)),
    h("div", { class: "row" }, h("label", {}, "pool prover ", proverIn)), h("div", { class: "row" }, h("label", {}, "its registration ", regIn)),
    h("p", {}, "Give the seat's holder this registration, to paste into their seat tab (the page that made the seat, which holds its keys) and press Serve; that tab then serves whenever an open request lists the seat. Before the seat exists, the link below opens the seat page with it filled in:"), give,
    h("button", { onclick: guard(() => {
      const t = terms(), url = checkUrl(), stock = defaultFees(L, getTemplate(url).encoded.length, true, { queries: b.query.length / L.request_consts.QUERY_SIZE });
      return poolProve(bet, b, url, { seat: t.seat, prover: t.prover, proverFee: t.proverFee ?? stock.prover, seatFee: t.seatFee ?? stock.seat, tab: t });
    }), disabled: !ready }, "Ask the pool prover through this seat"));
}

/** The provers a pool request for bet `b` through `seat` lists, `chosen` first. A bet takes
 *  neutral evidence only from the provers it lists (none listed: from anyone), and an application
 *  that accepts answers only from provers it lists checks the submitter against its list, so the
 *  request lists only provers the bet accepts: the chosen one (refused when the seat is neutral and
 *  the bet does not list it), then up to MAX_PROVERS − 1 of the bet's other listed provers, which
 *  may commit once the first one's window (PROVER_WINDOW_SLOTS) has passed. A bet listing none
 *  gets the chosen prover alone: the request is that prover's to its deadline. */
function requestProvers(b, seat, chosen) {
  if (b.provers.length && b.neutral.includes(seat) && !b.provers.includes(chosen)) throw new Error(`the prover ${chosen} is not one the bet takes neutral evidence from (${b.provers.join(", ")}): its reading through a neutral seat would not count`);
  return [chosen, ...b.provers.filter((p) => p !== chosen)].slice(0, L.request_consts.MAX_PROVERS);
}

/** The provers `list` (from `requestProvers`) of a request made at about `slot`, in words. */
function proversWords(list, slot) {
  if (list.length === 1) return `listing the prover ${list[0]} alone (the request is its to the deadline)`;
  return `listing the prover ${list[0]} (first) and ${list.slice(1).join(", ")} (from slot ${slot + BigInt(L.request_consts.PROVER_WINDOW_SLOTS)} or a little later: ${L.request_consts.PROVER_WINDOW_SLOTS} slots after the request lands, should the first not have answered)`;
}

/** A pool request for the bet's question naming the one seat `o.seat` and the provers
 *  `requestProvers` lists, `o.prover` first, with fees `o.proverFee` and `o.seatFee` (DREGG base
 *  units); `o.tab` (the prover's registration) when the seat is a tab that dials that prover. */
async function poolProve(bet, b, url, o) {
  const svc = C.services, key = flowKey(bet);
  if (pending.get(key)) throw new Error("a reading you asked for is not finished: resume it");
  if (!svc.builder) throw new Error("this page knows no builders' wallet on this cluster, which a request pays: make the request with pqtlsn-sol request create --pool");
  const spki = b.nameOnly ? (b.name === "crates.io" ? unhex((await cratesIoKeys())[0] || "") : null) : b.keys[0];
  if (!spki || spki.length !== 32) throw new Error("a pool request pins the server's key, and this bet names none this page knows");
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
      spend: { tokens: fees, rentBytes: [10240, 165], words: `A pool request ${r} to sol-pqtlsn, ${proversWords(provers, slot)}${o.devnet ? " (the devnet prover daemon first)" : ""} and naming the seat ${o.seat}, prover fee ${tokens(o.proverFee)} and seat fee ${tokens(o.seatFee)} (with the builders' shares, ${tokens(fees)} from your DREGG account into the request's escrow, paid out as the request ends; an expired request returns them): first its template, ${tpl.encoded.length} bytes in a template buffer of yours, then the request. The rent of the three accounts (the request's counted here at the most a program may create in one call, 10 KiB) comes back when this page closes the request, once the bet has its reading.` },
      onSigned: (sigs, lastValid) => { p = { route: "pool", request: r, sig: sigs[sigs.length - 1], lastValid }; pending.set(key, p); blog(h("span", {}, "signed: the request's transaction ", txLink(p.sig))); },
    });
  } catch (e) {
    if (!(e instanceof SendError && e.outcome === "unknown")) { pending.drop(key); await dropTemplate(request, up.buffer); throw e; }
    blog(`${e.message}: this page follows the request from the chain`, "warn");
  }
  blog(h("span", {}, "pool request ", addr(r, explorerLink(C, `request/${r}`)), o.tab
    ? [". The seat's tab serves once it sees the request (finalized, about 13 s) with the prover's registration pasted and Serve pressed: ", h("pre", {}, seatPageLink(o.tab.link)), "The prover finds the request when it next looks, waits for the tab to dial it, runs the session, commits, and the tab releases: a few minutes."]
    : ". The daemon polls every 20 s, runs the session with its seat, commits the response with the seat's endorsement, and opens it on-chain once the seat released: about one to two minutes."));
  await carryOn(bet, b, p);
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

async function bridgeProve(bet, b, url, link, seat, reach, { tcp }) {
  const key = flowKey(bet);
  const asked = nativeQuery(L, b.query);
  if (!asked || b.queryIndex !== 0) throw new Error("the bridge cannot ask exactly this bet's question");
  const f = new URLSearchParams((link.split("#")[1] || ""));
  const at = f.get("bridge"), token = f.get("token");
  if (!at || !/^(127\.0\.0\.1|localhost):\d{1,5}$/.test(at)) throw new Error("the bridge link names a bridge on this machine: …#bridge=127.0.0.1:PORT&token=…");
  if (!/^[0-9a-f]{64}$/i.test(token || "")) throw new Error("the link's token is 64 hex digits");
  const call = bridgeAt(at, token);
  const hello = await call("GET", "/v1/hello");
  if (hello.bridge !== BRIDGE_PROTOCOL) throw new Error(`the bridge speaks protocol ${hello.bridge}, this page ${BRIDGE_PROTOCOL}: run pqtlsn-sol prover bridge from the same commit as this page`);
  if (hello.program !== C.programs.sol) throw new Error(`the bridge serves program ${hello.program}, not this cluster's ${C.programs.sol}`);
  bridge = { at, token };
  const prior = pending.get(key);
  if (prior) {
    if (prior.route === "bridge" && prior.at === at) return carryOn(bet, b, prior);
    throw new Error("a reading you asked for is not finished: resume it");
  }
  // The request stays open once answered (`no_settle`): the bet reads it first.
  const body = { url, headers: [], redact_headers: [], seat, pointer: asked.pointer, type: asked.type, seat_fee: 0, response_is_public: true, no_settle: true };
  if (reach === "tcp") body.seat_tcp = tcp;
  else body.seat_direct = true;
  const { job } = await call("POST", "/v1/prove", body);
  pending.set(key, { route: "bridge", at, job });
  blog(`the bridge (requester ${short(hello.requester)}) is proving, job ${job}`);
  await carryOn(bet, b, pending.get(key));
}

/** Follow this wallet's reading for the bet from wherever the chain says it stands, to its end:
 *  the request created (or known never to be), answered, submitted to the bet, then settled and
 *  closed (its rent back). Each step is read before it is sent, so resuming repeats nothing. */
async function carryOn(bet, b, p) {
  const key = flowKey(bet);
  p = p || pending.get(key);
  if (!p) throw new Error("nothing to resume");
  const save = () => pending.set(key, p);
  // The bridge's job: until it names the request.
  if (p.route === "bridge" && !p.request) {
    if (!bridge || bridge.at !== p.at) throw new Error(`paste the link of the bridge at ${p.at} (job ${p.job}) above and press Prove: its token is kept in no storage`);
    const call = bridgeAt(bridge.at, bridge.token);
    let shownReg = false;
    for (;;) {
      const j = await call("GET", `/v1/jobs/${p.job}`);
      if (j.registration && !shownReg) { shownReg = true; blog(h("span", {}, "Give this registration to the seat's holder, to paste into their seat tab and Serve (the tab dials your prover once the request is open): ", h("pre", {}, j.registration))); }
      if (j.state === "running") { await new Promise((r) => setTimeout(r, 3000)); continue; }
      if (j.state !== "done" || !j.result?.request) { pending.drop(key); throw new Error(`the bridge's prover stopped: ${(j.log || []).slice(-3).join(" | ")}`); }
      p.request = j.result.request;
      save();
      blog(`the bridge answered request ${p.request}, and left it open for the bet`);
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
        throw new Error(`the request's creation ${fate === "failed" ? "failed" : "never landed (its blockhash aged out)"}: no request was created; ask again`);
      }
      if (fate === "landed") { pending.drop(key); throw new Error(`request ${p.request} was created and is gone: closed before the bet took it`); }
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
      const age = Math.floor(Date.now() / 1000) - Number(r.head.RESULT_DATE);
      if (age > b.maxSkewS) blog(`the reading's server Date is ${age} s old, more than the bet's ${b.maxSkewS} s: it cannot be submitted; the request is only finished`, "warn");
      else if (p.route !== "bridge" && !p.merged) {
        // The reading rides in the transaction that settles and closes the request (this page is
        // its requester). A refused Submit refuses that whole transaction: then it is submitted
        // alone on the next round, and the request finished after it.
        p.merged = true;
        save();
        try {
          await finish(p, r, [await submitIx(bet, p.request)]);
          p.submitted = p.closed = true;
          save();
        } catch (e) {
          if (!(e instanceof SendError && e.outcome === "failed")) throw e;
          blog(`the reading with the request's close was refused (${e.message}): submitting it alone`, "warn");
        }
        continue;
      } else await submitOnce(bet, p.request);
      p.submitted = true;
      save();
    }
    // A committed request its seat did not release by the release end (its COMMIT_BY plus
    // RELEASE_WINDOW_SLOTS) is not an end: before its deadline anyone reopens it (the program
    // returns the prover's bond and, under the authenticated engine, strikes the silent seat), and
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
  throw new Error("the request is still not concluded after an hour: resume it later");
}

/** Reopen `request` (decoded `r`, COMMITTED, unreleased past its release end): its prover's bond
 *  back to the submitter's DREGG account, the request open for another attempt. A Reopen someone
 *  else landed first leaves the request open all the same, so a refusal is read from the chain on
 *  the next round, not failed here. */
async function reopenOnce(request, r) {
  const submitter = b58encode(r.head.SUBMITTER);
  const ixs = [await createAtaIx(signer.address, submitter, C.mint), await reopenIx({ L, pda, program: C.programs.sol, mint: b58decode(C.mint) }, b58decode(request), await ata(submitter, C.mint))];
  try {
    const [sig] = await send([ixs], { spend: { words: `Reopen request ${request}: its seat did not release by its release end, so it opens for another attempt; the prover's bond goes back to it. Your wallet pays the fee, and the rent of the prover's token account if it has none.` } });
    blog(h("span", {}, "the seat did not release: reopened (", txLink(sig), "); the request is open for another attempt"), "warn");
  } catch (e) {
    if (e instanceof SendError && e.outcome === "failed") { blog(`reopen refused (${e.message}): read again`, "warn"); return; }
    throw e;
  }
}

/** Submit `request` to the bet; a reading the bet already took (DUPLICATE) is taken, not failed. */
async function submitOnce(bet, request) {
  try {
    const [sig] = await send([[await submitIx(bet, request)]], { spend: { words: `Submit request ${request}'s reading to bet ${bet}. Only the fee is yours.` } });
    blog(h("span", {}, "✓ submitted (", txLink(sig), ")"), "ok");
  } catch (e) {
    if (e instanceof SendError && e.outcome === "failed" && /\b(0x15|Custom":21|Custom":3)\b|code (21|3):/.test(e.message)) { blog("the bet has this reading already (or no longer takes one)"); return; }
    throw e;
  }
}

/** Settle and close the request: the page's own (it is the requester) by its own transaction, `lead`
 *  first in it (the bet's Submit); the bridge's by the bridge, as its requester. Nothing is sent that
 *  the request's state has done. */
async function finish(p, r, lead = []) {
  if (p.route === "bridge") {
    if (!bridge || bridge.at !== p.at) throw new Error(`paste the link of the bridge at ${p.at} above and press Prove to let it close request ${p.request} (or wait out CLOSE_GRACE: anyone may then)`);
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
  const [sig] = await send([ixs], { spend: { words: `${lead.length ? `Submit its reading to the bet, then ${hd.SETTLED ? "" : "settle and "}close` : `${hd.SETTLED ? "C" : "Settle and c"}lose`} request ${p.request}: its fee escrow pays as the base program says, then its rent comes back to whoever paid it. Your wallet pays the fee and the rent of any token account the settlement needs that does not exist.` } });
  blog(h("span", {}, `✓ ${lead.length ? "submitted, " : ""}settled and closed (`, txLink(sig), ")"), "ok");
}

main().catch((e) => { (st ? st.set : console.error)(`error: ${e.message}`); console.error(e); });
