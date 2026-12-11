// The escrow page: propose a bet on a public JSON value, accept it, have the value notarized
// (through the project's devnet prover as a pool request, or through your own prover driven over
// `pqtlsn bridge`), submit the reading, settle (docs/ESCROW.md). A bet's address and its URL travel
// in the link (#bet=…&url=…); everything else is read from the chain and checked here.

import { $, h, kv, table, yes, addr, short, tokens, units, slotWhen, when, trust, statusLine } from "../lib/ui.js";
import { clusterFromQuery, clusterBanner, customSetup, loadLayouts, freshAccounts, checkGenesis, wallets, connect, sendAll, refusals, explorerLink, pda, ata, createAtaIx } from "../lib/chain.js";
import { EscrowIx, decodeBet, encodeQuery, getTemplate, parseUrl, readQuery, poolRequestIx, createSeatIx, RULES, RULE_WORDS, ROW_WORDS, TYPES, decimalOk, isSeat } from "../lib/escrow.js";
import { Layouts, decode, b58encode, b58decode, b64decode, hex, unhex, eq, ascii, utf8 } from "../explorer/codec.js";
import { rpc as rawRpc } from "../solana.js";

const q = new URLSearchParams(location.search);
const manifest = JSON.parse($("manifest").textContent);
let st, C, L, S, LL, eix, signer = null, genesisSeen = null;

refusals.words = {
  1: "TERMS: malformed, or refused (two parties, 1 ≤ q ≤ neutral seats ≤ 8, a key or name-only, a strike the rule reads, a full window before the expiry)", 2: "ACCOUNT: an account is not what the instruction names",
  3: "STATE: the bet is not in a state that takes this, or its time has not come or has passed", 4: "SEAT: a seat is not a live seat, or not owned as its place requires (yours, theirs, or neither's)",
  5: "TERMS_HASH: the terms are not the ones accepted", 6: "PARTY: the signer is not the party this needs",
  10: "NOT_REQUEST", 11: "NOT_FULFILLED: the request has no answer yet", 12: "POLICY: not a joint request with the response disclosed",
  13: "SERVER: another server or an unpinned key", 14: "TEMPLATE: another request than the bet's", 15: "QUERY: another query than the bet's", 16: "NOT_PINNED: the request's seat is none of the bet's",
  17: "DATE: the server's Date is too old (more than the bet's skew) or ahead of the chain", 18: "PREMATURE: read before the bet's time", 19: "VALUE: not a value of the strike's kind", 20: "OWN_SEAT: a party's own seat never counts for that party",
  21: "DUPLICATE: this seat already said this side", 22: "LATE: no full window left before the expiry",
};

const seatWords = (b, s) => {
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
        const [lamports, tok] = await Promise.all([rawRpc(C.url, "getBalance", [signer.address, { commitment: "confirmed" }]), tokenBalance(signer.address)]);
        $("wallet").replaceChildren(addr(signer.address), ` · ${(lamports.value / 1e9).toFixed(4)} SOL · ${tok == null ? "no DREGG account" : tokens(tok)}`, lamports.value < 20_000_000 && C.services.faucet ? [" · ", h("a", { href: C.services.faucet }, "get devnet SOL")] : "");
        if (C.services.drip && (tok == null || tok === 0n)) $("wallet").append(" · ", h("button", { onclick: () => drip().catch((e) => $("wallet").append(h("span", { class: "bad" }, ` ${e.message}`))) }, "get 1,000 test DREGG"));
        if (!$("seat-a").value && localStorage.getItem(`pqtlsn-escrow-seat ${C.name} ${signer.address}`)) $("seat-a").value = localStorage.getItem(`pqtlsn-escrow-seat ${C.name} ${signer.address}`);
        check();
        route();
      } catch (e) { $("wallet").textContent = `not connected: ${e.message}`; }
    };
  });
}

async function tokenBalance(owner) {
  const a = b58encode(await ata(owner, C.mint));
  const [acc] = await freshAccounts(C.rpc, [a]);
  return acc && acc.data.length >= 72 ? new DataView(acc.data.buffer, acc.data.byteOffset + 64, 8).getBigUint64(0, true) : null;
}

const send = (txs, opts = {}) => sendAll(C, signer, txs, opts);

/** Ask the devnet drip for test DREGG: send it 0.001 SOL (sol/apps/drip.mjs pays each wallet once). */
async function drip() {
  if (!C.services.drip) throw new Error("no drip on this cluster");
  const amt = new Uint8Array(8); new DataView(amt.buffer).setBigUint64(0, 1_000_000n, true);
  const transfer = { program: new Uint8Array(32), keys: [{ key: signer.publicKey, signer: true, writable: true }, { key: b58decode(C.services.drip), signer: false, writable: true }], data: Uint8Array.of(2, 0, 0, 0, ...amt) };
  const [sig] = await send([[await createAtaIx(signer.address, signer.address, C.mint), transfer]], { spend: { words: `0.001 SOL to the test-DREGG drip (${C.services.drip}), which pays 1,000 test DREGG back to this wallet once.` } });
  $("wallet").append(h("span", {}, " · asked the drip (", txLink(sig), "); it pays within a minute"));
}
const txLink = (sig) => h("a", { href: `https://explorer.solana.com/tx/${sig}?cluster=${C.name === "devnet" ? "devnet" : "custom"}` }, sig.slice(0, 16) + "…");

// --- 1. a placeholder own seat ----------------------------------------------------------------------

async function makeSeat() {
  if (!signer) throw new Error("connect a wallet first");
  const pk = crypto.getRandomValues(new Uint8Array(40)), link = crypto.getRandomValues(new Uint8Array(32));
  const slot = await rawRpc(C.url, "getSlot", [{ commitment: "confirmed" }]);
  const { seat, ix } = await createSeatIx({ L, pda, program: C.programs.sol }, signer.address, b58decode(C.genesis || genesisSeen), pk, BigInt(slot) + 2_000_000n, link);
  const [sig] = await send([[ix]], { spend: { rentBytes: [L.seat.len, L.seat_consts.KEY_LEN], words: "A placeholder seat: its account's rent and its key record's, from your wallet (the seat's rent comes back when you close it)." } });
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
  if (!acc) return (sentryKeys = []);
  const s = decode(S.sentry.sentry, acc.data);
  sentryKeys = Array.from({ length: s.N_KEYS }, (_, i) => hex(s.SPKIS.subarray(32 * i, 32 * i + 32)));
  return sentryKeys;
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
    if (host === "crates.io") {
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
  $("propose").onclick = () => propose().catch((e) => { plog(`stopped: ${e.message}`, "bad"); console.error(e); });
  apply();
}

function plog(s, cls) { $("propose-log").append(h("div", { class: cls }, s)); }
const isAddr = (s) => { try { return b58decode(s).length === 32; } catch { return false; } };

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
  for (const [n, a] of [["opponent's wallet", partyB], ["your own seat", seatA], ["their own seat", seatB], ...neutral.map((x) => ["a neutral seat", x])]) if (!isAddr(a)) throw new Error(`${n}: not an address`);
  const qv = Number($("q").value);
  if (!neutral.length || neutral.length > 8 || !(qv >= 1 && qv <= neutral.length)) throw new Error("one to eight neutral seats, and 1 ≤ q ≤ their number");
  const notBefore = Math.floor(new Date($("not-before").value).getTime() / 1000);
  if (!Number.isFinite(notBefore)) throw new Error("the time to read");
  return { url, host, tpl, type, rule, strike, nameOnly, keys, partyB, seatA, seatB, neutral, q: qv, notBefore,
    query: encodeQuery(L, { pointer: $("pointer").value.trim(), type }), stakeA: units($("stake-a").value), stakeB: units($("stake-b").value), acceptSlots: BigInt($("accept-slots").value.trim()) };
}

function check() {
  let why = !signer ? "connect a wallet" : null;
  if (!why) try { const t = terms(); if (t.partyB === signer.address) why = "your opponent is another wallet"; } catch (e) { why = e.message; }
  $("propose").disabled = !!why;
  $("propose").title = why || "";
}

async function propose() {
  $("propose").disabled = true;
  $("propose-log").replaceChildren();
  const t = terms();
  // Each seat as the base program holds it: A's own must be A's, B's B's, the neutral ones neither's.
  const seats = [t.seatA, t.seatB, ...t.neutral];
  const accs = await freshAccounts(C.rpc, seats);
  accs.forEach((a, j) => {
    if (!a || a.owner !== C.programs.sol || !isSeat(L, a.data)) throw new Error(`seat ${seats[j]}: not a live seat of sol-pqtlsn ${C.programs.sol}`);
    const o = b58encode(LL.seat(a.data).OWNER);
    const ok = j === 0 ? o === signer.address : j === 1 ? o === t.partyB : o !== signer.address && o !== t.partyB;
    if (!ok) throw new Error(`seat ${seats[j]} is owned by ${o}: your own seat must be yours, theirs theirs, and a neutral seat neither's`);
  });
  const slot = BigInt(await rawRpc(C.url, "getSlot", [{ commitment: "confirmed" }]));
  // Times in slots (0.4 s each): the accept deadline, a window of 150 slots (≈ 1 min) after each
  // reading, and an expiry one day past the time to read (so a reading has a day to come).
  const toRead = BigInt(Math.max(0, t.notBefore - Math.floor(Date.now() / 1000))) * 5n / 2n;
  const accept = slot + t.acceptSlots, window = 150n;
  const expiry = (accept > slot + toRead ? accept : slot + toRead) + window + 216_000n;
  const p = { partyB: t.partyB, id: slot, stakeA: t.stakeA, stakeB: t.stakeB, notBefore: t.notBefore, acceptDeadlineSlot: accept, windowSlots: window, expirySlot: expiry,
    maxSkewS: 600, rule: t.rule, q: t.q, nNeutral: t.neutral.length, nameOnly: t.nameOnly, keys: t.keys, strikeKind: TYPES[t.type], strike: t.strike, queryIndex: 0,
    baseProgram: C.programs.sol, template: t.tpl.digest, name: t.host, query: t.query };
  const aToken = await ata(signer.address, C.mint);
  const ix = await eix.propose(signer.address, aToken, seats, p);
  const bet = b58encode(await eix.bet(signer.address, t.partyB, slot));
  plog(`proposing bet ${bet}: you stake ${tokens(t.stakeA)}, they stake ${tokens(t.stakeB)}; the bet's rent (about 0.0045 SOL) comes back to you when it is closed.`);
  const [sig] = await send([[await createAtaIx(signer.address, signer.address, C.mint), ix]], { spend: { tokens: t.stakeA, rentBytes: [S.escrow.bet.len, 165], words: `Propose bet ${bet}: your stake of ${tokens(t.stakeA)} goes into its vault; the bet's rent and its vault's, from your wallet, come back to you when it is closed.` } });
  const link = betLink(bet, t.url);
  if (parseUrl(t.url).port !== 443) plog(`The URL's port, ${parseUrl(t.url).port}, is in the request's Host header and so in the terms; nothing binds the port a prover connects to (docs/ESCROW.md).`, "warn");
  plog(h("span", {}, "✓ proposed (", txLink(sig), "). Send your opponent this link; they read every term there and accept: ", h("a", { href: link }, link)), "ok");
  location.hash = new URL(link).hash;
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
  const f = new URLSearchParams(location.hash.slice(1));
  const bet = f.get("bet");
  if (!bet) { $("view").replaceChildren(); return; }
  try { await renderBet(bet, f.get("url")); } catch (e) { st.set(`error: ${e.message}`); console.error(e); }
}

/** The outcome the settlement table gives these bits now (docs/ESCROW.md, "Settlement"). */
function outcome(b) {
  const oA = b.forA.includes(1), oB = b.forB.includes(0);
  const nA = b.forA.filter((j) => j >= 2).length, nB = b.forB.filter((j) => j >= 2).length;
  if (oA && !oB) return { row: 1, who: "A" };
  if (oB && !oA) return { row: 1, who: "B" };
  if (oA && oB) return { row: 2, who: "refund" };
  if (nA && nB) return { row: 4, who: "refund" };
  if (nA >= b.q) return { row: 3, who: "A" };
  if (nB >= b.q) return { row: 3, who: "B" };
  if (nA || nB) return { row: 5, who: "refund" };
  return { row: 6, who: "refund" };
}

async function renderBet(address, url) {
  st.set(`reading bet ${address}`);
  const [acc] = await freshAccounts(C.rpc, [address]);
  if (!acc || acc.owner !== C.programs.escrow) { $("view").replaceChildren(h("h2", {}, "No such bet"), h("p", {}, `${address} is not a bet of the escrow program ${C.programs.escrow} on ${C.name === "custom" ? "this custom deployment" : C.name}.`)); return; }
  const b = decodeBet(acc.data, S);
  if (!b) { $("view").replaceChildren(h("p", { class: "warn" }, "A bet in a layout this page does not know.")); return; }
  const slot = await C.rpc.slot();
  const qd = readQuery(L, b.query);
  let urlOk = null;
  if (url) { try { urlOk = eq(getTemplate(url).digest, b.template) && parseUrl(url).host === b.name; } catch { urlOk = false; } }
  const seatAccs = await C.rpc.accounts([b.seatA, b.seatB, ...b.neutral]);
  const owners = seatAccs.map((a) => (a && isSeat(L, a.data) ? b58encode(LL.seat(a.data).OWNER) : null));
  const words = seatWords(b);
  const seatRow = (s, j) => h("div", {}, addr(s, explorerLink(C, `seat/${s}`)), ` ${words[s] || ""}`, owners[j] ? h("span", { class: "dim" }, `, owner ${short(owners[j])}`) : h("span", { class: "dim" }, " (closed: its readings made before still count)"));
  const termsOk = eq(b.termsHash, b.termsHashComputed);
  const me = signer?.address;
  const role = me === b.partyA ? "A" : me === b.partyB ? "B" : null;
  const out = outcome(b);
  const evidence = await submittedEvidence(address);
  const parts = [
    h("h2", {}, `Bet ${short(address)}: ${b.state}`),
    kv([
      ["the question", [h("b", {}, url && urlOk ? url : `https://${b.name}/…`), qd ? ` → ${qd.pointer} (${qd.type})` : " (a byte range)", url && urlOk === false ? h("span", { class: "bad" }, " (the link's URL is not the bet's: its request template differs)") : !url ? h("span", { class: "dim" }, " (the link carries no URL: the bet stores its request's digest, not its path)") : yes(true, "the URL's request is exactly the one the bet pins")]],
      url && urlOk && parseUrl(url).port !== 443 ? ["port", h("span", { class: "warn" }, `${parseUrl(url).port}, not 443: named in the request's Host header, so in the terms both parties sign. Nothing binds the port a prover connects to: a reading proves that a server holding a key for ${b.name} answered this request, and two services sharing that key on two ports are one to the seat (docs/ESCROW.md).`)] : null,
      ["A wins if", `${RULE_WORDS[b.rule]}, strike ${JSON.stringify(b.strike)}; otherwise B`],
      ["read no earlier than", `${when(b.notBefore)} (the server's own Date), and submitted within ${b.maxSkewS} s of it`],
      ["server keys", b.nameOnly ? "any key the server's WebPKI certificate names" : b.keys.map((k) => h("div", { class: "hash" }, hex(k)))],
      ["A", [addr(b.partyA), ` stakes ${tokens(b.stakeA)}`, role === "A" ? h("b", {}, " (you)") : ""]],
      ["B", [addr(b.partyB), ` stakes ${tokens(b.stakeB)}`, role === "B" ? h("b", {}, " (you)") : ""]],
      ["seats", [seatRow(b.seatA, 0), seatRow(b.seatB, 1), ...b.neutral.map((s, k) => seatRow(s, k + 2)), h("div", { class: "dim" }, `q = ${b.q}: neutral seats a side needs when no own seat speaks`)]],
      ["times", `accept by ${slotWhen(b.acceptDeadlineSlot, slot)}; a window of ${b.windowSlots} slots after each reading; expiry ${slotWhen(b.expirySlot, slot)}`],
      ["terms hash", [h("span", { class: "hash" }, hex(b.termsHash)), " ", yes(termsOk, termsOk ? "recomputed here from the bet's bytes: equal (this is what accepting signs)" : "differs from the bet's bytes")]],
      ["evidence", b.forA.length || b.forB.length ? [`for A from ${b.forA.map((j) => j === 0 ? "A's own" : j === 1 ? "B's own" : "neutral " + (j - 2)).join(", ") || "none"}; for B from ${b.forB.map((j) => j === 0 ? "A's own" : j === 1 ? "B's own" : "neutral " + (j - 2)).join(", ") || "none"}`, b.stateCode === 2 ? `; the window ends ${slotWhen(b.windowEndSlot, slot)}` : ""] : "none yet"],
      ["outcome", b.stateCode >= 3 ? h("b", {}, `row ${b.row}: ${ROW_WORDS[b.row] || ""} → ${b.winner === "refund" ? "each party its stake" : b.winner + " has both stakes"}`) : `if settled now: row ${out.row}, ${ROW_WORDS[out.row]}`],
    ]),
    evidence.length ? [h("h3", {}, "The readings submitted"), table(["request", "seat", "its answer", "submitted"], evidence.map((e) => h("tr", {}, h("td", {}, h("a", { href: explorerLink(C, `request/${e.request}`), title: "open the response from the ledger in the explorer" }, short(e.request))), h("td", {}, e.seat ? `${short(e.seat)} ${words[e.seat] || ""}` : "—"), h("td", {}, e.value ?? h("span", { class: "dim" }, "(open it in the explorer)")), h("td", {}, txLink(e.sig))))),
      trust(evidence.map((e) => e.seat), words)] : null,
    h("div", { id: "actions" }),
    h("div", { id: "bet-log", class: "log" }),
  ];
  $("view").replaceChildren(...parts);
  actions(address, b, role, slot, url && urlOk ? url : null, qd);
  st.set(`bet ${b.state}`);
}

/** The requests submitted to the bet, from its Submit transactions (one listing, one read each). */
async function submittedEvidence(bet) {
  const sigs = await C.rpc.signaturePage(bet, { limit: 20 });
  const out = [];
  for (const s of sigs.filter((x) => !x.err)) {
    const tx = await C.rpc.tx(s.signature);
    const m = tx?.transaction?.message;
    if (!m) continue;
    for (const ins of m.instructions) {
      if (m.accountKeys[ins.programIdIndex] !== C.programs.escrow) continue;
      const d = b58decode(ins.data);
      if (d[0] === 3) out.push({ sig: s.signature, request: m.accountKeys[ins.accounts[2]] });
    }
  }
  if (!out.length) return out;
  const reqs = await C.rpc.accounts(out.map((e) => e.request));
  reqs.forEach((a, i) => {
    if (!a || !LL.requestLayout(a.data)) return;
    const r = LL.request(a.data);
    out[i].seat = b58encode(r.SEAT);
    if (r.RESULT_LEN) out[i].value = ascii(r.RESULT_VALUE.subarray(0, r.RESULT_LEN));
  });
  return out;
}

function blog(s, cls) { $("bet-log").append(h("div", { class: cls }, s)); }
const guard = (f) => () => f().catch((e) => { blog(`stopped: ${e.message}`, "bad"); console.error(e); });

function actions(bet, b, role, slot, url, qd) {
  const box = $("actions");
  const btn = (label, f, title) => h("button", { onclick: guard(f), title }, label);
  const aTok = () => ata(b.partyA, C.mint), bTok = () => ata(b.partyB, C.mint);
  const done = async (label, txs, spend) => { const sigs = await send(txs, { spend }); blog(h("span", {}, `✓ ${label} `, txLink(sigs[sigs.length - 1])), "ok"); await renderBet(bet, url); };
  const items = [];
  if (!signer) items.push(h("p", { class: "dim" }, "Connect a wallet to act on this bet (anyone may submit a reading, settle, cancel an unaccepted bet after its deadline, and close a settled one)."));
  else if (b.stateCode === 0) {
    if (role === "B" && slot <= Number(b.acceptDeadlineSlot) && !url) {
      items.push(h("p", { class: "warn" }, "Open this bet with the link your opponent sent, which carries its URL: without it this page cannot show you the question you would accept (its path and port), only its digest."));
    } else if (role === "B" && slot <= Number(b.acceptDeadlineSlot)) {
      items.push(h("p", {}, "Read every term above: the question and the server, the rule and strike, your own seat (is it yours?), the neutral seats (run by someone who gains nothing from either side?), q, the stakes and the times. Accepting signs the terms hash this page recomputed from the bet's bytes, and nothing else."),
        btn(`Accept and stake ${tokens(b.stakeB)}`, async () => done("accepted", [[await createAtaIx(signer.address, signer.address, C.mint), await eix.accept(signer.address, b58decode(bet), await bTok(), b.termsHashComputed)]],
          { tokens: b.stakeB, words: `Accept bet ${bet}: your stake of ${tokens(b.stakeB)} goes into its vault, bound to the terms hash recomputed above.` })));
    } else if (slot > Number(b.acceptDeadlineSlot)) items.push(btn("Cancel (unaccepted past its deadline): A's stake back", async () => done("cancelled", [[await eix.cancel(signer.address, b58decode(bet), await aTok(), b.partyA)]], { words: `Cancel bet ${bet}: A's stake and the bet's rent go back to A. Only the fee is yours.` })));
    else items.push(h("p", { class: "dim" }, `Waiting for B (${short(b.partyB)}) to accept, until ${slotWhen(b.acceptDeadlineSlot, slot)}. Send them this page's link.`));
  } else if (b.stateCode === 1 || b.stateCode === 2) {
    const ready = Math.floor(Date.now() / 1000) >= b.notBefore;
    items.push(h("h3", {}, "Have the value notarized"));
    if (!ready) items.push(h("p", { class: "warn" }, `Not yet: a reading counts only if the server's Date is at least ${when(b.notBefore)}.`));
    items.push(provePanel(bet, b, url, qd, ready));
    items.push(h("div", { class: "row" }, h("label", {}, "or submit a request already answered", h("input", { id: "submit-req", class: "wide", spellcheck: "false" })),
      btn("Submit it", async () => done("submitted", [[eix.submit(signer.address, b58decode(bet), b58decode($("submit-req").value.trim()))]], { words: `Submit a request's reading to bet ${bet}. Only the fee is yours.` }))));
    const settleable = (b.stateCode === 2 && slot > Number(b.windowEndSlot)) || (b.stateCode === 1 && slot > Number(b.expirySlot));
    if (settleable) items.push(btn("Settle (anyone)", async () => done("settled", [[await createAtaIx(signer.address, b.partyA, C.mint), await createAtaIx(signer.address, b.partyB, C.mint), await eix.settle(signer.address, b58decode(bet), await aTok(), await bTok())]],
      { words: `Settle bet ${bet}: the vault pays as the table says. Your wallet pays the fee and the rent of either party's token account if it has none.` })));
    if (role) items.push(btn("Concede: both stakes to my opponent now", async () => done("conceded", [[await createAtaIx(signer.address, role === "A" ? b.partyB : b.partyA, C.mint), await eix.concede(signer.address, b58decode(bet), await (role === "A" ? bTok() : aTok()))]],
      { words: `Concede bet ${bet}: both stakes, yours included (${tokens(role === "A" ? b.stakeA : b.stakeB)}, already in its vault), go to your opponent now. Nothing more leaves your token account.` })));
  } else {
    items.push(btn("Close (anyone): the bet's rent back to A", async () => done("closed", [[await eix.close(signer.address, b58decode(bet), await aTok(), b.partyA)]], { words: `Close bet ${bet}: its rent goes back to A. Only the fee is yours.` })));
  }
  box.replaceChildren(...items);
}

/** The two ways to a reading: the project's devnet prover (a pool request through its seat), or
 *  your own prover over `pqtlsn bridge`. */
function provePanel(bet, b, url, qd, ready) {
  const box = h("div", {});
  const svc = C.services;
  const urlIn = h("input", { class: "wide", value: url || "", spellcheck: "false", placeholder: `https://${b.name}/…` });
  const checkUrl = () => { const u = urlIn.value.trim(); if (!eq(getTemplate(u).digest, b.template) || parseUrl(u).host !== b.name) throw new Error("that URL's request is not the bet's (its template digest differs)"); return u; };
  box.append(h("label", {}, "The bet's URL ", urlIn));
  // (a) The pool prover.
  const poolSeat = svc.seat && b.neutral.includes(svc.seat) && svc.seatServers?.includes(b.name);
  if (C.name === "devnet" && svc.prover) box.append(h("div", { class: "card" }, h("b", {}, "On devnet: ask the project's prover"),
    h("p", { class: "notice" }, `A pool request naming the devnet prover daemon (${short(svc.prover)}) and the project's seat (${short(svc.seat)}). Both run on one machine of this project's author, so this reading is exactly as trustworthy as that machine: its operator could forge it alone. That is fine for trying the escrow on devnet; on a bet that matters, the prover is you (below) and the seat is your opponent's own or a neutral one neither of you runs. It costs you only transaction fees and the request's rent (returned at its close): the daemon and the seat charge nothing on devnet.`),
    poolSeat ? h("button", { onclick: guard(() => poolProve(bet, b, checkUrl())), disabled: !ready }, "Ask the devnet prover") : h("p", { class: "dim" }, `Not for this bet: it needs the project's seat among its neutral seats and a server that seat serves (${(svc.seatServers || []).join(", ")}).`)));
  // (b) Your own prover through the bridge.
  const link = h("input", { class: "wide", spellcheck: "false", placeholder: "the link pqtlsn bridge printed (…#bridge=127.0.0.1:PORT&token=…)" });
  const seatSel = h("select", {}, [b.seatB, b.seatA, ...b.neutral].map((s) => h("option", { value: s }, `${short(s)} ${seatWords(b)[s] || ""}`)));
  const reach = h("select", {}, h("option", { value: "direct" }, "WebRTC Direct (a seat in a browser tab)"), h("option", { value: "tcp" }, "TCP (a seat daemon)"));
  const tcp = h("input", { value: svc.seatTcp || "", spellcheck: "false" });
  box.append(h("div", { class: "card" }, h("b", {}, "Your own prover, through pqtlsn bridge"),
    h("p", { class: "notice" }, "A browser cannot be the prover: it needs the native prover, pqtlsn, on your machine. No release is cut yet: build it from source (docs/BUILDING.md), then run `pqtlsn bridge --rpc <endpoint> --program <sol-pqtlsn id> --keypair <your key> --token <your DREGG account>` (docs/RUNNING_A_PROVER.md) and paste the link it prints. The bridge creates a request asking exactly this question, proves it with the seat you choose, opens it on-chain, and this page submits it. Name your opponent's own seat when it serves (their reading against themselves decides at once), or a neutral one."),
    h("div", { class: "row" }, link), h("div", { class: "row" }, h("label", {}, "seat ", seatSel), h("label", {}, "reached by ", reach), h("label", {}, "TCP address ", tcp)),
    h("button", { onclick: guard(() => bridgeProve(bet, b, checkUrl(), qd, link.value.trim(), seatSel.value, reach.value, tcp.value.trim())), disabled: !ready }, "Prove through my bridge")));
  return box;
}

async function poolProve(bet, b, url) {
  const svc = C.services;
  const spki = b.nameOnly ? (b.name === "crates.io" ? unhex((await cratesIoKeys())[0] || "") : null) : b.keys[0];
  if (!spki || spki.length !== 32) throw new Error("a pool request pins the server's key, and this bet names none this page knows");
  const slot = BigInt(await rawRpc(C.url, "getSlot", [{ commitment: "confirmed" }]));
  const tpl = getTemplate(url);
  const builderToken = await ata(svc.builder, C.mint);
  const reqTok = await ata(signer.address, C.mint);
  const { ix, request } = await poolRequestIx({ L, pda, program: C.programs.sol, mint: b58decode(C.mint), builderToken }, signer.publicKey, reqTok, b58decode(svc.seat),
    { nonce: slot, proverFee: 0, seatFee: 0, deadlineSlot: slot + 3000n, claimWindow: 300, prover: svc.prover, spki, name: b.name, templateBytes: tpl.encoded, url, query: b.query });
  const r = b58encode(request);
  const [sig] = await send([[await createAtaIx(signer.address, signer.address, C.mint), await createAtaIx(signer.address, svc.builder, C.mint), ix]],
    { spend: { rentBytes: [10240, 165], words: `A pool request ${r} to sol-pqtlsn, naming the devnet prover and seat with fees of 0. Its rent (counted here at the most a program may create in one call, 10 KiB) and its fee escrow's come back when it is closed.` } });
  blog(h("span", {}, `✓ pool request `, addr(r, explorerLink(C, `request/${r}`)), " created (", txLink(sig), "). The daemon polls every 20 s, claims it, runs the session with its seat, and opens the response on-chain: about one to two minutes."));
  await waitAndSubmit(bet, r, b);
}

/** Follow a request until it concludes; if FULFILLED, submit it to the bet. */
async function waitAndSubmit(bet, r, b) {
  const states = LL.stateName;
  let last = null;
  for (let i = 0; i < 120; i++) {
    const [a] = await freshAccounts(C.rpc, [r]);
    if (!a) throw new Error(`${r} is gone`);
    const f = LL.request(a.data);
    const name = states[f.STATE] || `state ${f.STATE}`;
    if (name !== last) { blog(`request ${short(r)}: ${name}${f.RESULT_LEN ? `, value ${ascii(f.RESULT_VALUE.subarray(0, f.RESULT_LEN))}, server Date ${when(Number(f.RESULT_DATE))}` : ""}`); last = name; }
    if (name === "FULFILLED") {
      const age = Math.floor(Date.now() / 1000) - Number(f.RESULT_DATE);
      if (age > b.maxSkewS) throw new Error(`the reading's server Date is ${age} s old, more than the bet's ${b.maxSkewS} s: it cannot be submitted (ask again)`);
      const [sig] = await send([[eix.submit(signer.address, b58decode(bet), b58decode(r))]], { spend: { words: `Submit request ${r}'s reading to bet ${bet}. Only the fee is yours.` } });
      blog(h("span", {}, "✓ submitted (", txLink(sig), ")"), "ok");
      await renderBet(bet, new URLSearchParams(location.hash.slice(1)).get("url"));
      return;
    }
    if (["EXPIRED", "UNANSWERED", "FAULTED", "CLOSED"].includes(name)) throw new Error(`the request concluded ${name}: nothing to submit`);
    await new Promise((res) => setTimeout(res, 10000));
  }
  throw new Error("the request is still not answered after 20 minutes");
}

async function bridgeProve(bet, b, url, qd, link, seat, reach, tcp) {
  if (!qd) throw new Error("this bet's question is a byte range, which the bridge does not ask");
  const f = new URLSearchParams((link.split("#")[1] || ""));
  const at = f.get("bridge"), token = f.get("token");
  if (!at || !/^(127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$/.test(at)) throw new Error("the bridge link names a bridge on this machine: …#bridge=127.0.0.1:PORT&token=…");
  if (!/^[0-9a-f]{64}$/i.test(token || "")) throw new Error("the link's token is 64 hex digits");
  const call = async (method, path, body) => {
    const res = await fetch(`http://${at}${path}`, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined, cache: "no-store" });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`bridge ${path}: HTTP ${res.status}${j.error ? ": " + j.error : ""}`);
    return j;
  };
  const hello = await call("GET", "/v1/hello");
  if (hello.program !== C.programs.sol) throw new Error(`the bridge serves program ${hello.program}, not this cluster's ${C.programs.sol}`);
  const body = { url, headers: [], redact_headers: [], seat, pointer: qd.pointer, type: qd.type, seat_fee: 0, response_is_public: true };
  if (reach === "tcp") body.seat_tcp = tcp; else body.seat_direct = true;
  const { job } = await call("POST", "/v1/prove", body);
  blog(`the bridge (requester ${short(hello.requester)}) is proving, job ${job}`);
  let shownReg = false;
  for (;;) {
    await new Promise((r) => setTimeout(r, 3000));
    const j = await call("GET", `/v1/jobs/${job}`);
    if (j.registration && !shownReg) { shownReg = true; blog(h("span", {}, "Give this registration to the seat's holder, to paste into their seat tab and Serve: ", h("pre", {}, j.registration))); }
    if (j.state === "running") continue;
    if (j.state !== "done" || !j.result?.request) throw new Error(`the bridge's prover stopped: ${(j.log || []).slice(-3).join(" | ")}`);
    blog(`the bridge answered request ${j.result.request}`);
    await waitAndSubmit(bet, j.result.request, b);
    return;
  }
}

main().catch((e) => { (st ? st.set : console.error)(`error: ${e.message}`); console.error(e); });
