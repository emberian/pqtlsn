// The explorer page: reads sol-pqtlsn's accounts and transactions from a cluster and shows them in
// words. Every DOM node is built with textContent (a server's bytes, a name in a request, a URL are
// all someone else's), and nothing is fetched from another origin but the RPC endpoint.

import { Layouts, STATEMENT_TABLES, hex, b58decode, b58encode, ascii, eq, isZero, decodeTemplate, combination, addressOrNone as key, isAddress, requestAddress } from "./codec.js";
import { keccak256 } from "./crypto.js";
import { extractor } from "./extract.js";
import { Rpc, programInstructions, slotWords } from "./rpc.js";
import { history, wholeHistory, gather, openFromLedger, reopenedAttempts, templateFromLedger, unreleasedEvents, requestEvents } from "./history.js";
import { findAll, chainOutcome, SUITES } from "./tls.js";
import { CLUSTERS, PROGRAMS, chosenRpc, saveRpc, firstEndpoint, endpointWords, endpointLabel } from "./clusters.js";
import { codeWords, stateWords, releaseEnd, programErrorWords, TYPE_WORDS } from "./words.js";
import { readSentry, readSentryAt, fromNs } from "./sentry.js";

const $ = (id) => document.getElementById(id);

/** An element: `attrs` may hold class, href, title, id; children are strings, nodes, arrays or null. */
function h(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k === "class") e.className = v;
    else if (k === "href" || k === "title" || k === "id" || k === "colSpan") e[k] = v;
    else e.setAttribute(k, v);
  }
  const add = (k) => { if (k == null || k === false) return; if (Array.isArray(k)) k.forEach(add); else e.append(k instanceof Node ? k : String(k)); };
  kids.forEach(add);
  return e;
}

// ---------------------------------------------------------------------------------------------
// Configuration from the address bar: ?cluster=devnet|localnet|custom&rpc=…&program=…; the
// endpoint of a named cluster also from what this browser saved (clusters.js `chosenRpc`).

const q = new URLSearchParams(location.search);
const ctx = { L: null, rpc: null, cluster: null, programs: {}, gen: 0, slot: null, slotAt: 0 };

function configure() {
  const sel = $("cluster");
  sel.replaceChildren(...Object.entries(CLUSTERS).map(([k, c]) => h("option", { value: k }, `${k}: ${c.label}`)), h("option", { value: "custom" }, "custom: another cluster"));
  const name = q.get("cluster") || (q.has("rpc") ? "custom" : "devnet");
  sel.value = CLUSTERS[name] || name === "custom" ? name : "devnet";
  const c = CLUSTERS[sel.value] || { label: "custom", rpc: "", genesis: null, decimals: 6, programs: {} };
  ctx.cluster = { name: sel.value, ...c, programs: { ...c.programs } };
  // Devnet's and mainnet's program ids are the page's own (clusters.js): an address names no other.
  // Any other cluster reads the ids its address names, and says that they are not the project's.
  const named = sel.value === "devnet" || sel.value === "mainnet";
  const tried = ["program", ...Object.keys(PROGRAMS)].filter((k) => q.get(k));
  if (!named) {
    if (q.get("program")) ctx.cluster.programs.sol = q.get("program");
    for (const k of Object.keys(PROGRAMS)) if (q.get(k)) ctx.cluster.programs[k] = q.get(k);
  }
  const note = named
    ? tried.length ? h("p", { class: "bad", id: "cluster-note" }, `This link tried to set ${tried.map((k) => k + "=").join(", ")}: ignored. On ${sel.value} the program ids are built into this page.`) : null
    : h("p", { class: "custom", id: "cluster-note" }, `Cluster ${sel.value}: program ids from the address (${Object.entries(ctx.cluster.programs).filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join("; ") || "none"}), NOT the project's deployment. Nothing here is vouched for by the project.`);
  if (note) $("nav").before(note);
  // A named cluster's endpoint: the link's rpc= (this visit), else the one this browser saved, else
  // the default (none on mainnet). A custom cluster's comes from its link alone, as its ids do.
  const known = !!CLUSTERS[sel.value];
  const chosen = known ? chosenRpc(sel.value, q) : { url: q.get("rpc") || "", from: q.get("rpc") ? "link" : "none" };
  ctx.endpoint = chosen;
  const primaryUrl = firstEndpoint(chosen.url);
  $("rpc").value = chosen.url || "";
  $("rpc").placeholder = known && !CLUSTERS[sel.value].rpc ? "your endpoint's URL (kept in this browser only)" : "";
  $("rpc-from").textContent = known ? endpointWords(chosen, sel.value) : chosen.url ? "from this link" : "enter the cluster's endpoint";
  $("rpc-default").hidden = !(known && chosen.from === "saved");
  $("program").value = ctx.cluster.programs.sol || "";
  $("program").readOnly = named;
  ctx.rpc = new Rpc(primaryUrl, { onWait: (w) => setWait(w) });
  sel.onchange = () => { const p = new URLSearchParams(); p.set("cluster", sel.value); location.search = p.toString(); };
  // Read: a named cluster's endpoint is saved in this browser (so the links this page makes never
  // carry it, nor the key a provider's URL holds); a custom cluster's stays in the address.
  const apply = () => {
    const p = new URLSearchParams();
    p.set("cluster", sel.value);
    const v = $("rpc").value.trim();
    if (known) {
      try { saveRpc(sel.value, v); } catch (e) { status(e.message); return; }
    } else if (v) p.set("rpc", v);
    if (!named && $("program").value) p.set("program", $("program").value);
    location.search = p.toString();
  };
  $("read").onclick = apply;
  $("rpc").onkeydown = (e) => { if (e.key === "Enter") apply(); };
  $("program").onkeydown = (e) => { if (e.key === "Enter") apply(); };
  $("rpc-default").onclick = () => { saveRpc(sel.value, ""); const p = new URLSearchParams(); p.set("cluster", sel.value); location.search = p.toString(); };
}

let waitMsg = null, statusMsg = "";
function setWait(w) { waitMsg = w; paintStatus(); }
function status(s) { statusMsg = s; paintStatus(); }
function paintStatus() { $("status").textContent = [statusMsg, waitMsg].filter(Boolean).join(" · ") + (ctx.rpc ? ` · ${ctx.rpc.calls} RPC calls` : ""); }

const P = () => ctx.cluster.programs.sol;
const link = (route, text, cls) => h("a", { href: `#/${route}`, class: cls }, text);
const addrLink = (kind, a) => (a ? link(`${kind}/${a}`, a, "addr") : h("span", { class: "dim" }, "—"));
const keyLink = (kind, b) => { const a = key(b); return a ? addrLink(kind, a) : h("span", { class: "dim" }, "none"); };
const plainKey = (b) => { const a = key(b); return a ? h("span", { class: "addr" }, a) : h("span", { class: "dim" }, "none"); };

function kv(rows) {
  return h("table", { class: "kv" }, rows.filter(Boolean).map(([k, ...v]) => h("tr", {}, h("td", {}, k), h("td", { class: "wrap" }, v))));
}
function table(head, rows) {
  return h("table", {}, h("tr", {}, head.map((x) => h("th", {}, x))), rows);
}
function tokens(n) {
  if (n == null) return "—";
  const d = BigInt(10) ** BigInt(ctx.cluster.decimals || 6);
  const big = BigInt(n);
  const frac = (big % d).toString().padStart(Number(ctx.cluster.decimals || 6), "0").replace(/0+$/, "");
  return `${big / d}${frac ? "." + frac : ""} DREGG`;
}
/** A slot, and how far from now at the cluster's slot time (rpc.js `slotTime`). */
function slotWhen(slot) {
  if (!Number(slot)) return h("span", { class: "dim" }, "—");
  return slotWords(slot, { now: ctx.slot, at: ctx.slotAt, slotMs: ctx.rpc.slotMs });
}
const when = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC") : "—");
const yes = (ok, what) => h("span", { class: ok ? "ok" : ok === false ? "bad" : "dim" }, ok ? `✓ ${what}` : ok === false ? `✗ ${what}` : `· ${what}`);

function trustLine(seat, listed = []) {
  const others = listed.filter((a) => a !== seat);
  return h("div", { class: "trust" }, "Served by seat ", seat ? addrLink("seat", seat) : "(none)",
    others.length ? [", one of the ", listed.length, " seats its request listed (", others.map((a, i) => [i ? ", " : "", addrLink("seat", a)]), ")"] : "",
    ". An answer is as good as its seat: the chain checks the seat's endorsement and the server's bytes, not the seat's honesty",
    others.length ? ", and the weakest listed seat counts." : ".");
}

/** The serving seat of a decoded request, or its listed seats while none served. */
function seatCell(r) {
  if (!isZero(r.head.SEAT)) return keyLink("seat", r.head.SEAT);
  return r.seats.length ? h("span", {}, r.seats.map((b, i) => [i ? ", " : "", keyLink("seat", b)]), h("span", { class: "dim" }, r.seats.length > 1 ? " (listed; none served yet)" : " (listed)")) : h("span", { class: "dim" }, "none");
}


/** The program's accounts without their bodies: one getProgramAccounts returning each account's
 *  8-byte magic only. Every list on the page starts from it. */
async function listing() {
  const all = await ctx.rpc.programAccounts(P(), null, { slice: { offset: 0, length: 8 } });
  return all.map((a) => ({ address: a.address, magic: ascii(a.data) }));
}
const requestMagics = () => new Set([ctx.L.L.magic.request]);

/** Request accounts (all, or the addresses given) in a layout the decoders know, decoded: their
 *  bodies by getMultipleAccounts, 100 to a call. */
async function requestAccounts(addrs = null) {
  const L = ctx.L;
  if (!addrs) { const m = requestMagics(); addrs = (await listing()).filter((a) => m.has(a.magic)).map((a) => a.address); }
  const bodies = await ctx.rpc.accounts(addrs);
  const out = [];
  bodies.forEach((a, i) => { if (a && a.owner === P() && L.isRequest(a.data)) out.push({ address: addrs[i], ...a, r: L.request(a.data) }); });
  return out;
}
const PAGE = 25;
/** A link to the next page of a list, when there is one. */
const nextPage = (route, at, total) => (at + PAGE < total ? h("p", {}, link(route, `next ${Math.min(PAGE, total - at - PAGE)} of ${total} →`)) : "");

async function slotNow() {
  await ctx.rpc.slotTime();
  try { ctx.slot = await ctx.rpc.slot(); ctx.slotAt = Date.now(); } catch { /* shown as slots */ }
}

// ---------------------------------------------------------------------------------------------
// Routes.

const ROUTES = [
  ["", "overview"], ["activity", "activity"], ["contradictions", "contradictions"], ["sentry", "sentry"], ["programs", "other programs"], ["layouts", "layouts"],
];

async function route() {
  const gen = ++ctx.gen;
  const alive = () => gen === ctx.gen;
  // For a reader (and the tests): which view is drawn, and whether it is done reading.
  document.body.dataset.route = location.hash;
  document.body.dataset.done = "";
  const [, kind, arg, more] = location.hash.match(/^#\/?([a-z]*)\/?([^/]*)\/?([^/]*)/) || [];
  const main = $("main");
  main.replaceChildren(h("p", { class: "dim" }, "reading…"));
  const out = h("div");
  const show = () => { if (alive()) main.replaceChildren(out); };
  try {
    if (!P()) { out.append(h("p", { class: "warn" }, ctx.cluster.name === "mainnet" ? "Not on Solana mainnet yet: nothing to read." : "No program id for this cluster. Enter one above.")); show(); return; }
    if (!ctx.rpc.url) { out.append(h("p", { class: "warn" }, ctx.cluster.rpcNote || "No RPC endpoint: enter one above.")); show(); return; }
    // Mainnet's program id is in clusters.js before its deploy: check genesis first so a custom
    // endpoint serving another cluster is flagged clearly, then check whether the program exists.
    if (ctx.cluster.name === "mainnet") {
      const g = await ctx.rpc.genesis();
      if (ctx.cluster.genesis && g !== ctx.cluster.genesis) {
        out.append(h("p", { class: "bad" }, `This endpoint serves genesis ${g}, not mainnet's ${ctx.cluster.genesis}.`));
        show();
        return;
      }
      if (!(await ctx.rpc.account(P()))) {
        out.append(h("p", { class: "warn" }, `Not on Solana mainnet yet: its program ${P()} has no account there. Nothing to read.`));
        show();
        return;
      }
    }
    if (kind === "address" && arg) await viewAddress(arg);
    else if (kind === "request" && arg) await viewRequest(out, arg, show, alive);
    else if (kind === "seat" && arg) await viewSeat(out, arg, show, alive, more || null);
    else if (kind === "tx" && arg) await viewTx(out, arg, show, alive);
    else if (kind === "activity") await viewActivity(out, show, alive, arg || null);
    else if (kind === "requests" || kind === "seats") await viewOverview(out, show, alive, kind, Number(arg) || 0);
    else if (kind === "contradictions") await viewContradictions(out, show, alive);
    else if (kind === "sentry") await viewSentry(out, show, alive);
    else if (kind === "programs") await viewPrograms(out, show, alive);
    else if (kind === "layouts") viewLayouts(out);
    else await viewOverview(out, show, alive);
    show();
  } catch (e) {
    out.append(h("p", { class: "bad" }, `Could not read: ${e.message}`));
    show();
  }
  if (alive()) { status(""); document.body.dataset.done = "1"; window.explorerCalls = { total: ctx.rpc.calls, byMethod: { ...ctx.rpc.byMethod } }; }
}

// -- finding one thing without a listing ------------------------------------------------------------

/** What a view that needed a listing says when the endpoint refuses it or keeps limiting: what it
 *  cannot draw, and that everything reached from an address still opens (the lookup above). */
function cannotList(e, what) {
  return h("div", { class: "card" }, h("p", { class: "warn" }, e.refused
    ? `This endpoint does not list a program's accounts (${e.message}), so ${what} cannot be drawn here.`
    : `This endpoint still rate-limits after retries (${e.message}), so ${what} cannot be drawn now.`),
  h("p", {}, "A request, seat or transaction still opens by its address or signature. Recent transactions are under ", link("activity", "activity"), ". With your own endpoint the lists come back."));
}

/** A form that opens one request, seat or transaction: by address or signature, or a request by
 *  its requester and nonce (its address derived: ["request", requester, nonce]). No listing. */
function lookup() {
  const any = h("input", { class: "wide", placeholder: "an address or a transaction signature", spellcheck: "false", autocomplete: "off" });
  const requester = h("input", { class: "wide", placeholder: "requester's address", spellcheck: "false", autocomplete: "off" });
  const nonce = h("input", { placeholder: "nonce", inputmode: "numeric", size: "8" });
  const err = h("span", { class: "bad" });
  const go = (f) => { try { location.hash = f(); err.textContent = ""; } catch (e) { err.textContent = e.message; } };
  const open = h("button", { type: "button" }, "open");
  open.onclick = () => go(() => { const v = any.value.trim(); if (!/^[1-9A-HJ-NP-Za-km-z]{32,90}$/.test(v)) throw new Error("not an address or a signature"); return `#/address/${v}`; });
  const derive = h("button", { type: "button" }, "open the request");
  derive.onclick = () => go(() => {
    const r = requester.value.trim();
    if (!isAddress(r)) throw new Error("the requester: an address");
    if (!/^\d+$/.test(nonce.value.trim())) throw new Error("the nonce: a number");
    return `#/request/${requestAddress(P(), r, nonce.value.trim())}`;
  });
  return h("div", { class: "bar", id: "lookup" }, h("label", {}, "find ", any), open, h("label", {}, " or a request by ", requester), nonce, derive, err);
}

/** An address or a signature, sent to its view: a signature to the transaction, an address to the
 *  view of what the program holds there (a seat, else a request, open or closed: one read). */
async function viewAddress(arg) {
  if (arg.length > 50) { location.replace(`#/tx/${arg}`); return; }
  const acct = await ctx.rpc.account(arg);
  const k = acct && acct.owner === P() ? ctx.L.kind(acct.data).kind : null;
  location.replace(`#/${k === "seat" ? "seat" : "request"}/${arg}`);
}

// -- overview ------------------------------------------------------------------------------------

async function viewOverview(out, show, alive, only = null, at = 0) {
  const L = ctx.L;
  status("reading the cluster");
  await slotNow();
  const c = ctx.cluster;
  const genesis = await ctx.rpc.genesis().catch((e) => `(${e.message})`);
  out.append(h("h2", {}, "Cluster"), kv([
    ["RPC", endpointLabel(ctx.rpc.url), h("span", { class: "dim" }, ` (${ctx.endpoint.from === "saved" ? "saved in this browser" : ctx.endpoint.from === "link" ? "from this link" : "the page's default"})`)],
    ["genesis", h("span", { class: "addr" }, genesis), c.genesis ? [" ", yes(genesis === c.genesis, genesis === c.genesis ? `is ${c.name}'s` : `is not ${c.name}'s (${c.genesis})`)] : ""],
    ["slot", ctx.slot ?? "—"],
    ["slot time", `${Math.round(ctx.rpc.slotMs)} ms `, h("span", { class: "dim" }, ctx.rpc.slotMeasured ? "(the cluster's recent performance samples)" : "(not read from the cluster: the typical slot time pqtlsn-sol-wire's timing gives)")],
    ["sol-pqtlsn", h("span", { class: "addr" }, P())],
  ]));
  out.append(lookup());
  show();
  status("listing the program's accounts");
  let all;
  try { all = await listing(); } catch (e) {
    if (!e.refused && !e.limited) throw e;
    out.append(cannotList(e, "the lists of open requests and seats"));
    return;
  }
  const counts = new Map();
  for (const a of all) counts.set(a.magic, (counts.get(a.magic) || 0) + 1);
  const M = L.L.magic;
  const what = (m) => {
    const named = Object.entries(M).find(([, v]) => v === m);
    if (named) return [named[0].replace("_", " "), ""];
    const attest = Object.entries(L.L.attest_magic ?? {}).find(([, v]) => v === m);
    if (attest) return [`attest::${attest[0]}: the program's TDX attestation account, not decoded by this page`, "dim"];
    return [`unknown layout${m.slice(0, 7) === M.request.slice(0, 7) || m.slice(0, 7) === M.seat.slice(0, 7) ? " v" + m[7] : ""}: not decoded (a build these layouts do not describe wrote it)`, "warn"];
  };
  out.append(h("h2", {}, "Accounts by layout"), table(["magic", "accounts", "what"], [...counts].sort().map(([m, n]) => { const [w, cls] = what(m); return h("tr", {}, h("td", {}, m), h("td", {}, n), h("td", { class: cls }, w)); })));
  show();
  const rm = requestMagics();
  const reqAddrs = all.filter((a) => rm.has(a.magic)).map((a) => a.address).sort();
  const seatAddrs = all.filter((a) => a.magic === M.seat).map((a) => a.address).sort();
  if (only !== "seats") {
  status("reading requests");
  const ra = only === "requests" ? at : 0;
  const reqs = await requestAccounts(reqAddrs.slice(ra, ra + PAGE));
  reqs.sort((a, b) => Number(b.r.head.CREATED_SLOT - a.r.head.CREATED_SLOT));
  out.append(h("h2", {}, `Requests (${reqAddrs.length} open accounts${reqAddrs.length > PAGE ? `; ${ra + 1} to ${Math.min(ra + PAGE, reqAddrs.length)} here` : ""})`),
    reqs.length ? table(["request", "state", "url", "seat", "fees", "created"], reqs.map(({ address, r }) => h("tr", {},
      h("td", {}, addrLink("request", address)), h("td", {}, stateWords(r.head, L.L)), h("td", { class: "wrap" }, ascii(r.url) || h("span", { class: "dim" }, "—")),
      h("td", {}, seatCell(r)), h("td", {}, `${tokens(r.head.PROVER_FEE)} + ${tokens(r.head.SEAT_FEE)}`), h("td", {}, slotWhen(r.head.CREATED_SLOT)))))
      : h("p", { class: "dim" }, "None open now. Settled requests are closed; their transactions remain under ", link("activity", "activity"), "."),
    nextPage(`requests/${ra + PAGE}`, ra, reqAddrs.length));
  show();
  }
  if (only !== "requests") {
  status("reading seats");
  const sa = only === "seats" ? at : 0;
  const page = seatAddrs.slice(sa, sa + PAGE);
  const seats = (await ctx.rpc.accounts(page)).map((a, i) => (a && a.owner === P() && L.kind(a.data).kind === "seat" ? { address: page[i], s: L.seat(a.data) } : null)).filter(Boolean);
  out.append(h("h2", {}, `Seats (${seatAddrs.length}${seatAddrs.length > PAGE ? `; ${sa + 1} to ${Math.min(sa + PAGE, seatAddrs.length)} here` : ""})`), table(["seat", "owner", "expiry", "endorsements committed", "epoch"], seats.map(({ address, s }) => h("tr", {},
    h("td", {}, addrLink("seat", address)), h("td", {}, plainKey(s.OWNER)), h("td", {}, expiryWords(s.EXPIRY)), h("td", {}, popcount(s.LEAVES)), h("td", {}, s.EPOCH)))),
    nextPage(`seats/${sa + PAGE}`, sa, seatAddrs.length));
  }
  out.append(h("p", { class: "notice" }, "Settled requests are closed; their transactions remain under ", link("activity", "activity"), "."));
}

function popcount(b) { let n = 0; for (const x of b) { let y = x; while (y) { n += y & 1; y >>= 1; } } return n; }
function expiryWords(slot) {
  const live = ctx.slot ? BigInt(ctx.slot) < slot : null;
  return [slotWhen(slot), " ", live === null ? "" : h("span", { class: live ? "ok" : "dim" }, live ? "live" : "expired")];
}

// -- activity ------------------------------------------------------------------------------------

async function viewActivity(out, show, alive, before = null) {
  const L = ctx.L;
  const n = 10;
  status("reading the program's recent transactions");
  let sigs;
  try { sigs = await ctx.rpc.signaturePage(P(), { limit: n, before }); } catch (e) {
    if (!e.refused && !e.limited) throw e;
    out.append(h("h2", {}, "Recent transactions"), cannotList(e, "recent transactions of the program"));
    return;
  }
  out.append(h("h2", {}, `${before ? "Earlier" : "Recent"} transactions of the program (${sigs.length}, newest first)`),
    h("p", { class: "notice" }, "Decoded by layouts.json's instruction tags. A closed request's response still opens from its transactions."));
  const rows = sigs.map((s) => {
    const cell = h("td", { class: "dim" }, "…");
    const tr = h("tr", {}, h("td", {}, link(`tx/${s.signature}`, s.signature.slice(0, 16) + "…", "hash")), h("td", {}, when(s.blockTime)), h("td", {}, s.err ? h("span", { class: "bad" }, "failed") : "ok"), cell);
    return { s, tr, cell };
  });
  out.append(table(["transaction", "time", "", "instructions"], rows.map((r) => r.tr)));
  if (sigs.length === n) out.append(h("p", {}, link(`activity/${sigs[n - 1].signature}`, `the ${n} before these →`)));
  show();
  for (const [i, r] of rows.entries()) {
    if (!alive()) return;
    status(`decoding ${i + 1}/${rows.length}`);
    const tx = await ctx.rpc.tx(r.s.signature).catch(() => null);
    if (!tx) { r.cell.textContent = "(not available)"; continue; }
    const ixs = programInstructions(tx, P(), b58decode);
    r.cell.className = "";
    r.cell.replaceChildren(...ixs.map((ix) => {
      const d = L.ixData(ix.data);
      const roles = L.roles(d.name, ix.accounts, d);
      const seats = d.name === "CREATE_REQUEST" ? L.listedSeats(ix.accounts, d) : roles.seat ? [roles.seat] : [];
      return h("div", {}, d.name, ix.inner ? h("span", { class: "dim" }, " (by another program)") : "",
        roles.request ? [" ", link(`request/${roles.request}`, roles.request.slice(0, 8) + "…", "addr")] : "",
        seats.map((a) => [" seat ", link(`seat/${a}`, a.slice(0, 8) + "…", "addr")]));
    }), ...requestEvents(tx.meta?.logMessages, L).map((e) => h("div", { class: "dim" }, eventLine(e))));
  }
}

/** A request event (history.js `requestEvents`) in a line: which instruction, the request, its
 *  outcome and its first value. */
function eventLine(e) {
  const L = ctx.L;
  const state = Object.keys(L.L.states).find((k) => L.L.states[k] === e.state) || `state ${e.state}`;
  const value = e.value.length ? ` ${JSON.stringify(printable(e.value))}` : "";
  return [e.kind === "CONCLUDED" ? "concluded " : "settled ", link(`request/${e.request}`, e.request.slice(0, 8) + "…", "addr"), ` ${state}${e.code ? ` (code ${e.code})` : ""}${value}`];
}

/** The program's own record of a request's outcome, from its request events: what the explorer
 *  shows of a request whose account is gone without reopening its response. */
function eventsView(evs) {
  const L = ctx.L;
  const state = (s) => Object.keys(L.L.states).find((k) => L.L.states[k] === s) || `state ${s}`;
  return h("div", {}, h("h2", {}, "Outcome, as the program logged it"),
    h("p", { class: "notice" }, "The program logs an event when Open concludes a request and when Settle pays it out (pqtlsn/request). The outcome outlives the account."),
    table(["event", "slot", "state", "code", "responses", "seat", "submitter", "value"], evs.map((e) => h("tr", {},
      h("td", {}, e.kind.toLowerCase()), h("td", {}, String(e.slot)), h("td", {}, state(e.state)),
      h("td", {}, e.code ? [String(e.code), ": ", e.state === L.L.states.EXPIRED ? (Object.keys(L.L.expired).find((k) => L.L.expired[k] === e.code) || "") : codeWords(e.code, L.L)] : "0"),
      h("td", {}, String(e.responses)), h("td", {}, e.seat ? addrLink("seat", e.seat) : h("span", { class: "dim" }, "none")),
      h("td", {}, e.submitter ? h("span", { class: "addr" }, e.submitter) : h("span", { class: "dim" }, "none")),
      h("td", { class: "wrap" }, e.value.length ? printable(e.value) : h("span", { class: "dim" }, "—"))))));
}

// -- one transaction -----------------------------------------------------------------------------

async function viewTx(out, sig) {
  const L = ctx.L;
  const tx = await ctx.rpc.tx(sig);
  if (!tx) { out.append(h("p", {}, "No such transaction here, or the endpoint no longer keeps it.")); return; }
  const m = tx.transaction.message;
  const refused = programErrorWords(tx.meta?.err, P(), (i) => m.accountKeys[m.instructions[i]?.programIdIndex]);
  out.append(h("h2", {}, "Transaction"), kv([
    ["signature", h("span", { class: "hash" }, sig)], ["slot", tx.slot], ["time", when(tx.blockTime)], ["version", String(tx.version ?? "legacy")],
    ["result", tx.meta?.err ? h("span", { class: "bad" }, JSON.stringify(tx.meta.err), refused ? [": sol-pqtlsn refused it, ", refused] : "") : h("span", { class: "ok" }, "ok")],
    ["fee payer", h("span", { class: "addr" }, tx.transaction.message.accountKeys[0])],
  ]));
  for (const ix of programInstructions(tx, P(), b58decode)) {
    const d = L.ixData(ix.data);
    const roles = L.roles(d.name, ix.accounts, d);
    const listed = d.name === "CREATE_REQUEST" ? L.listedSeats(ix.accounts, d) : [];
    out.append(h("h3", {}, d.name, ix.inner ? " (called by another program)" : ""), kv([
      ...Object.entries(roles).filter(([k]) => !k.startsWith("seat.")).map(([k, a]) => [k, k === "request" ? addrLink("request", a) : k === "seat" ? addrLink("seat", a) : h("span", { class: "addr" }, a)]),
      ...(listed.length ? [["seats listed", listed.map((a, i) => [i ? ", " : "", addrLink("seat", a)])]] : []),
      ...ixFields(d),
    ]));
  }
  const evs = requestEvents(tx.meta?.logMessages, L);
  if (evs.length) out.append(h("h3", {}, "request events"), ...evs.map((e) => h("p", {}, eventLine(e))));
  out.append(h("h3", {}, "log"), h("pre", {}, (tx.meta?.logMessages || []).join("\n")));
}

function ixFields(d) {
  switch (d.name) {
    case "COMMIT": return [["statement digest", h("span", { class: "hash" }, hex(keccak256(d.statementBytes)), ` (Keccak-256 of its ${d.statementBytes.length} bytes)`)],
      ...(d.sealed ? [["sealed pad", h("span", { class: "hash" }, hex(d.sealed_pad)), h("span", { class: "dim" }, " (the prover's pad sealed to the request's recipient: only its key opens it; the program stores it unread)")]]
        : [["pad", h("span", { class: "hash" }, hex(d.pad))], ["salt", h("span", { class: "hash" }, hex(d.salt))]]),
      ...statementRows(d.statement)];
    case "WRITE": return [["offset", d.offset], ["bytes", d.bytes.length]];
    case "RELEASE": return [["masked secret", h("span", { class: "hash" }, hex(d.masked))], ["release token", h("span", { class: "hash" }, hex(d.token))]];
    case "OPEN": return [["budget", d.budget]];
    case "CREATE_REQUEST": return [["server", ascii(d.server_name)], ["url", ascii(d.url)], ["suite", SUITES[d.suite]?.name ?? `0x13${d.suite.toString(16).padStart(2, "0")}`], ["prover fee", tokens(d.prover_fee)], ["seat fee", tokens(d.seat_fee)], ["queries", d.queries.length]];
    default: return d.error ? [["error", d.error]] : [];
  }
}

const KIND_WORDS = { 1: "shared handshake, relayed release", 2: "shared handshake, deferred release", 3: "partitioned resumption", 4: "shared handshake, sealed release" };
const ENGINE_WORDS = { 1: "authenticated", 2: "asymmetric (garble-then-prove)" };

/** The rows of a `pqtlsn/statement` (codec.js `statement`): the head every kind has, then the kind's part. */
function statementRows(s) {
  const k = ctx.L.L.statement_consts.KINDS;
  return [
    ["kind", `${s.kind}: ${KIND_WORDS[s.kind]}`], ["session id", h("span", { class: "hash" }, hex(s.sid))],
    ["context", h("span", { class: "hash" }, hex(s.context)), h("span", { class: "dim" }, " (Keccak-256 of the program, the seat's genesis, the request, its submitter and the serving seat; the program checked it at Commit)")],
    ["suite", `0x${s.suite.toString(16)}${s.suite >> 8 === 0x13 && SUITES[s.suite & 0xff] ? " " + SUITES[s.suite & 0xff].name : ""}`], ["group", `0x${s.group.toString(16)}`],
    ["time", when(Number(s.time_unix))], ["server id", h("span", { class: "hash" }, hex(s.server_id))], ["template", h("span", { class: "hash" }, hex(s.template))],
    ["secret commitment", h("span", { class: "hash" }, hex(s.sats_commit))],
    ...(s.kind === k.SHARED_DEFERRED ? [["pad commitment", h("span", { class: "hash" }, hex(s.pad_commit))]]
      : s.kind === k.SHARED_SEALED ? [["masked-secret commitment", h("span", { class: "hash" }, hex(s.masked_commit)), h("span", { class: "dim" }, " (Keccak-256(\"pqtlsn/masked\" ‖ SATS_0 ⊕ pad), computed in the session: the seat's release is checked against it)")]]
        : [["response commitment", h("span", { class: "hash" }, hex(s.resp_commit))]]),
    ...(s.kind === k.RESUMED ? [["notary position", s.position === ctx.L.L.statement_consts.POSITIONS.OFF_PATH ? "off the connection's path" : `${s.position}`]]
      : [["seats / threshold", `${s.seats} / ${s.threshold}`], ["engine", ENGINE_WORDS[s.engine] || `${s.engine}`], ["connection held by", s.binding === 0 ? "the prover" : `seat ${s.binding}`]]),
  ];
}

// -- one request ---------------------------------------------------------------------------------

async function viewRequest(out, addr, show, alive) {
  const L = ctx.L;
  await slotNow();
  status("reading the request");
  const acct = await ctx.rpc.account(addr);
  let r = null;
  out.append(h("h2", {}, "Request ", h("span", { class: "addr" }, addr)));
  if (!acct) out.append(h("p", { class: "notice" }, "There is no account at this address now: settled and closed, or never made. Everything below is read from its transactions."));
  else if (acct.owner !== P()) out.append(h("p", { class: "warn" }, `This account belongs to ${acct.owner}, not to the sol-pqtlsn program read here.`));
  else {
    const k = L.kind(acct.data);
    if (k.kind === "request") r = L.request(acct.data);
    else out.append(h("p", { class: "warn" }, `This account's layout is ${k.magic}: ${k.kind === "unknown" ? `unknown layout${k.version ? " v" + k.version : ""} (these decoders are for ${L.L.magic.request}), so its fields are not shown rather than mis-read` : `a ${k.kind}, not a request`}. Its transactions follow.`));
  }
  // A list's responses 1.. keep their rows in the request's results account, at its seeded address.
  let resultsData = null;
  if (r && r.head.N_REQUESTS > 1) {
    const at = L.resultsAccount(P(), key(r.head.REQUESTER), addr);
    const ra = await ctx.rpc.account(at).catch(() => null);
    resultsData = ra && ra.owner === P() ? { address: at, data: ra.data } : null;
  }
  if (r) out.append(requestFields(r, addr, resultsData));
  show();

  status("reading the request's transactions");
  // All of a request's transactions are needed to open it (its Create is the oldest).
  const events = await wholeHistory(ctx.rpc, L, P(), addr, { alive, onTx: (i) => status(`reading the request's transactions: ${i}`) });
  if (!events) return;
  const g = gather(events, addr);
  if (!r && g.create?.d?.queries) out.append(createFields(g.create, g));
  // A pool request's template, from the Writes into its template buffer before its CreateRequest
  // (the buffer is frozen from then on, so these are its bytes while the account lives, and after).
  const tl = templateFromLedger(g, L);
  if (tl) out.append(...templateView(tl.bytes, r ? r.head.TEMPLATE : g.create.d.template, `${tl.writes} Write${tl.writes === 1 ? "" : "s"} into the template buffer ${tl.buffer} before its CreateRequest`));
  const seatAddr = g.commit ? L.roles("COMMIT", g.commit.accounts).seat : r ? key(r.head.SEAT) : null;
  const listed = r ? r.seats.map((b) => key(b)) : g.create ? L.listedSeats(g.create.accounts, g.create.d) : [];
  // The serving seat's key checks its endorsement; so do the keys of the seats of earlier attempts.
  const earlierSeats = [...new Set(g.reopened.filter((a) => a.commit).map((a) => L.roles("COMMIT", a.commit.accounts).seat))];
  const seatAddrs = [...new Set([seatAddr, ...earlierSeats].filter(Boolean))];
  const seatAccts = seatAddrs.length === 1 ? [await ctx.rpc.account(seatAddrs[0]).catch(() => null)] : seatAddrs.length ? await ctx.rpc.accounts(seatAddrs).catch(() => []) : [];
  const seats = {};
  seatAddrs.forEach((a, i) => {
    const sa = seatAccts[i];
    if (sa && sa.owner === P() && L.kind(sa.data).kind === "seat") { const s = L.seat(sa.data); seats[a] = { pk: new Uint8Array([...s.PK_SEED, ...s.PK_ROOT]), height: s.HEIGHT, epoch: s.EPOCH, genesis: key(s.GENESIS) }; }
  });
  const seat = seatAddr ? seats[seatAddr] || null : null;
  if (g.reopened.length) out.append(attemptsView(reopenedAttempts(g, L, { account: r, program: P(), request: addr, seats })));
  out.append(h("h2", {}, g.reopened.length ? `The response of attempt ${g.attempt + 1}, opened from the chain` : "The response, opened from the chain"));
  const opened = openFromLedger(g, L, { account: r, program: P(), request: addr, seat });
  // What the registry sentry kept from this response, if it recorded it: the chain's copy of the
  // values after the request's own account is closed.
  let kept = [];
  if (ctx.cluster.programs.sentry && ctx.S?.sentry) {
    const x = await artifactsNamedBy(events, ctx.cluster.programs.sentry).catch(() => null);
    for (const a of x?.artifacts || []) {
      for (const [label, rd] of [["first", a.first], ["latest", a.latest], ["first yanked", a.firstYanked], ["alarm A", a.alarmA], ["alarm B", a.alarmB]]) {
        if (rd?.request === addr) kept.push({ where: `${a.crate} ${a.version} (${label} reading of artifact ${a.address.slice(0, 8)}…)`, rd });
      }
    }
    const seen = new Set();
    kept = kept.filter((k) => !seen.has(k.where.split(" (")[0] + k.rd.checksum) && seen.add(k.where.split(" (")[0] + k.rd.checksum));
  }
  out.append(responseView(opened, r, g, seatAddr, kept, listed, resultsData));
  if (g.settles.length) out.append(settlementView(g));
  const evs = events.flatMap((e) => requestEvents(e.logs, L)).filter((e) => e.request === addr);
  if (evs.length) out.append(eventsView(evs));
  out.append(h("h2", {}, `Every transaction that named it (${events.length})`), table(["slot", "time", "transaction", "instructions"], events.map((e) => h("tr", {},
    h("td", {}, e.slot), h("td", {}, when(e.time)), h("td", {}, link(`tx/${e.sig}`, e.sig.slice(0, 16) + "…", "hash"), e.err ? h("span", { class: "bad" }, " failed") : ""),
    h("td", { class: "wrap" }, e.ixs.map((i) => i.d.name).join(", ") || h("span", { class: e.missing ? "warn" : "dim" }, e.missing ? "(the RPC did not return this transaction)" : "(none of this program's)"))))));
}

/** The registry sentry's artifacts a request's own transactions name, decoded: a sentry stores a
 *  reading of a request only in an instruction that takes the request account (Record, Alarm), so
 *  those transactions are among the request's, and they name every artifact that can hold one of
 *  its readings. The transactions are already read (cached); the artifacts are one
 *  getMultipleAccounts, no listing of the sentry's accounts. */
async function artifactsNamedBy(events, sentry) {
  const at = new Set();
  for (const e of events) {
    if (e.err || e.missing) continue;
    const tx = await ctx.rpc.tx(e.sig).catch(() => null);
    for (const ix of tx ? programInstructions(tx, sentry, b58decode) : []) for (const a of ix.accounts) at.add(a);
  }
  return readSentryAt(ctx.rpc, sentry, ctx.S.sentry, [...at]);
}

/** Who was paid what at settlement, from the Settle transaction's token balance changes (the
 *  RPC's pre and post balances), each token account named by its place in SETTLE's account list. */
function settlementView(g) {
  const L = ctx.L;
  const rows = [];
  for (const s of g.settles) {
    const roles = L.roles("SETTLE", s.accounts);
    const byAccount = Object.fromEntries(Object.entries(roles).map(([role, a]) => [a, role]));
    const words = { escrow: "the request's escrow", prover_token: "the prover", requester_token: "the requester", seat_owner_token: "the seat's owner", builder_token: "the builders" };
    for (const [acct, m] of Object.entries(s.tokens || {})) {
      if (ctx.cluster.mint && m.mint !== ctx.cluster.mint) continue;
      rows.push(h("tr", {}, h("td", {}, words[byAccount[acct]] || "another account"), h("td", { class: "addr" }, m.owner || acct),
        h("td", { class: m.delta > 0n ? "ok" : "" }, `${m.delta > 0n ? "+" : "−"}${tokens(m.delta > 0n ? m.delta : -m.delta)}`), h("td", {}, link(`tx/${s.sig}`, s.sig.slice(0, 10) + "…", "hash"))));
    }
  }
  return h("div", {}, h("h2", {}, "Settlement: who was paid"), h("p", { class: "notice" }, "From the Settle transaction's token balances. The builders' share goes with each fee paid."),
    rows.length ? table(["to", "owner", "amount", "in"], rows) : h("p", { class: "dim" }, "No token moved at settlement: fees of zero, or all returned to the escrow for CloseRequest."));
}

// The request's policy in the table of combinations (`combination`, codec.js): what serves it, or
// the rule that refuses it with the rule's message.
function combinationWords(H) {
  const row = combination(ctx.C, H);
  if (!row) return h("span", { class: "warn" }, "a policy the table of combinations does not have: no session serves it");
  if (row.refused) return h("span", { class: "warn" }, `refused by the table (${row.refused}): ${row.why}`);
  return `${row.mode} request, check ${row.check}, engines ${row.allows}${row.default ? ` (the ${row.mode} default)` : ""}, answer ${row.answer}: served under the ${row.engines.join(" or ")} engine by a ${row.seats.join(", ")} seat`;
}

/** The provers a pool request lists (32-byte keys) in words, as `request::commit_from` lets them
 *  commit: the first at any slot before the deadline, the others from `from` (OPENED_SLOT +
 *  PROVER_WINDOW_SLOTS); one listed, that prover's to the deadline; none, any prover's. */
function proversWords(provers, from, opened) {
  const why = h("span", { class: "dim" }, " (an application that accepts answers only from provers it lists checks the submitter against its list, so a request made for it lists provers it accepts)");
  if (!provers.length) return [h("span", {}, "none listed: any prover may commit it, at any slot before the deadline")];
  if (provers.length === 1) return [plainKey(provers[0]), " alone, at any slot before the deadline", why];
  return [plainKey(provers[0]), " (first) at any slot; then ", provers.slice(1).map((b, i) => [i ? ", " : "", plainKey(b)]), " from ", slotWhen(from),
    h("span", { class: "dim" }, ` (${opened} plus PROVER_WINDOW_SLOTS, ${ctx.L.L.request_consts.PROVER_WINDOW_SLOTS}: the first prover's window)`), why];
}

function requestFields(r, addr, resultsData) {
  const L = ctx.L, H = r.head, M = L.L.modes, TW = TYPE_WORDS(L.L);
  const C = L.L.request_consts, S = L.L.states;
  const concluded = H.STATE >= S.FULFILLED && H.STATE !== S.EXPIRED;
  const queryRows = r.queries.map((qq, k) => h("tr", {}, h("td", {}, k), h("td", { class: "wrap" }, queryWords(qq))));
  // Each response's entry and values: response 0's in this account, the others' in its results
  // account (read at its seeded address), as account::response reads them.
  const responses = L.responses(r, addr, P(), resultsData);
  const responseRows = responses.map((x) => h("tr", {}, h("td", {}, x.i),
    h("td", {}, !concluded ? h("span", { class: "dim" }, "not concluded") : x.read ? [`read whole · ${codeWords(x.entry.code, L.L)}`, x.entry.code ? `, query ${x.entry.query}` : "", x.entry.firstMatch ? " · first match (the body after the value not parsed)" : ""] : h("span", { class: "dim" }, "not read to its end")),
    h("td", {}, x.read && x.entry.date ? when(Number(x.entry.date)) : "—"),
    ...r.queries.map((_, k) => {
      const v = x.values?.[k];
      if (!concluded || !x.read) return h("td", { class: "dim" }, "—");
      if (!v) return h("td", { class: "warn" }, "the results account is not readable here");
      return h("td", { class: "wrap" }, v.code ? h("span", { class: "warn" }, codeWords(v.code, L.L)) : [h("b", {}, ascii(v.value)), ` (${TW[v.kind] || "kind " + v.kind})`]);
    }),
    h("td", {}, x.usable ? yes(true, "stands") : h("span", { class: "dim" }, "—"))));
  const owed = (H.PROVER_FEE + H.SEAT_FEE + H.BUILDER_ON_PROVER + H.BUILDER_ON_SEAT);
  return h("div", {}, kv([
    ["state", h("b", {}, stateWords(H, L.L)), H.SETTLED ? h("span", { class: "dim" }, " · settled") : ""],
    ["mode", H.MODE === M.SELF ? "self: the requester is its own prover" : r.provers.length ? "pool: the provers it lists may commit it" : "pool: any prover may commit it"],
    H.MODE === M.POOL ? ["provers", ...proversWords(r.provers, r.fallbacksFrom, H.ATTEMPT ? `the slot of its last Reopen (${H.OPENED_SLOT})` : `its creation's slot (${H.OPENED_SLOT})`)] : null,
    ["url", ascii(r.url) || "—"], ["server key pin", h("span", { class: "hash" }, "SHA-256(SPKI) ", hex(H.SPKI_SHA256))], ["server id", h("span", { class: "hash" }, hex(H.SERVER_ID))],
    ["template", h("span", { class: "hash" }, hex(H.TEMPLATE)), H.MODE === M.POOL ? ` (${H.TEMPLATE_LEN} bytes in its template buffer, below)` : " (bytes not on-chain: a self request keeps its template)"],
    ["requester", plainKey(H.REQUESTER)], ["paid rent", plainKey(H.PAYER)], ["prover", plainKey(H.SUBMITTER)], ["serving seat", keyLink("seat", H.SEAT)],
    ["seats listed", r.seats.map((b, i) => [i ? ", " : "", keyLink("seat", b), r.struck.includes(b) ? h("span", { class: "bad" }, " (struck)") : ""]), r.seats.length > 1 ? h("span", { class: "dim" }, " (any one serves; an answer is as good as the weakest)") : "",
      r.struck.length ? h("span", { class: "dim" }, ` · a struck seat did not release an earlier attempt it endorsed by its release end, under the authenticated engine; no commitment naming it is taken here again${r.struck.length === r.seats.length ? ", and with every listed seat struck the request can only be settled, its amounts back" : ""}`) : ""],
    ["engines", H.ENGINES === L.L.engines.AUTHENTICATED_ONLY ? "the authenticated engine only: an asymmetric session is refused at the seat's hello and at Commit" : "any: the authenticated or the asymmetric engine"],
    ["answer", H.ANSWER === L.L.answer.SEALED ? ["sealed to ", plainKey(H.RECIPIENT), h("span", { class: "dim" }, ": the prover seals its pad to this key's Curve25519 form at Commit, the seat's release is checked against the masked-secret commitment, and only this key reads the response")] : "public: the prover posts its pad and the program opens the response"],
    H.ATTEMPT ? ["attempt", `${H.ATTEMPT + 1}: ${H.ATTEMPT} earlier attempt${H.ATTEMPT === 1 ? " was" : "s were"} committed and reopened (below)`] : null,
    ["fees", `prover ${tokens(H.PROVER_FEE)}, seat ${tokens(H.SEAT_FEE)}`],
    ["builders' share", `${tokens(H.BUILDER_ON_PROVER)} with the prover's fee, ${tokens(H.BUILDER_ON_SEAT)} with the seat's (${L.L.request_consts.BUILDER_BPS / 100}% of each fee paid); escrowed in all ${tokens(owed)}`],
    ["prover paid", H.PROVER_PAY === L.L.prover_pay.ON_MATCH ? "only when every query matched" : "on any answer"],
    ["combination", combinationWords(H)],
    ["created", slotWhen(H.CREATED_SLOT)], ["deadline", slotWhen(H.DEADLINE_SLOT)], ["committed", slotWhen(H.COMMIT_SLOT)],
    H.COMMIT_BY ? ["commit-by", slotWhen(H.COMMIT_BY), h("span", { class: "dim" }, " (the serving seat's bound, in its endorsement: the Commit landed before it)")] : null,
    H.COMMIT_BY ? ["release end", slotWhen(releaseEnd(H.COMMIT_BY, L.L)), h("span", { class: "dim" }, ` (the commit-by slot plus ${L.L.request_consts.RELEASE_WINDOW_SLOTS}: the last slot the seat's release can land)`)] : null,
    ["concluded", slotWhen(H.RESULT_SLOT)], ["server's Date", H.RESULT_DATE ? when(Number(H.RESULT_DATE)) : "—"], ["settled", slotWhen(H.SETTLE_SLOT)],
    ["records", `${H.N_RECORDS} records, ${H.BUFFER_LEN} bytes in buffer `, plainKey(H.BUFFER)],
    ["result code", `${H.RESULT_CODE} (${codeWords(H.RESULT_CODE, L.L)})`],
    ["requests", `${H.N_REQUESTS}, sent in sequence in one TLS session`, H.N_REQUESTS > 1 ? h("span", { class: "dim" }, " (the template digest is the list's; response i answers request i)") : ""],
    ["response limit", `${limitWords(H.MAX_RESPONSE_RECORDS, C.LARGEST_RECORDS, "records")}, ${limitWords(H.MAX_RESPONSE_BYTES, C.MAX_BUFFER, "bytes")} of records`],
    ["over the limit", H.OVER ? h("span", { class: "warn" }, "yes: the committed records cross a limit (the server sent more than the request allowed)") : "no"],
    concluded ? ["responses read whole", `${H.RESPONSES} of ${H.N_REQUESTS}`] : null,
    concluded && H.FIRST_MATCH ? ["first match", "a value taken at its first occurrence; the rest of its body not parsed (FIRST_MATCH)"] : null,
    H.STATE === S.UNANSWERED ? ["response that did not match", H.RESULT_RESPONSE >= H.N_REQUESTS ? `none: bytes followed the last response (${H.RESULT_RESPONSE})` : `${H.RESULT_RESPONSE}, query ${H.RESULT_QUERY}`] : null,
  ]), h("h3", {}, "Queries"), table(["#", "query"], queryRows),
    h("h3", {}, H.N_REQUESTS > 1 ? `Responses and the program's results (${H.N_REQUESTS})` : "The response and the program's results"),
    H.N_REQUESTS > 1 && !resultsData ? h("p", { class: "warn" }, "The results account, where responses 1.. keep their values, is not readable here.") : null,
    table(["response", "entry", "server's Date", ...r.queries.map((_, k) => `query ${k}`), "stands alone"], responseRows));
}

function createFields(c, g) {
  const d = c.d, L = ctx.L;
  const cr = L.roles("CREATE_REQUEST", c.accounts, d);
  const prover = g.commit ? L.roles("COMMIT", g.commit.accounts).submitter : null;
  return h("div", {}, h("h3", {}, "As created (from CreateRequest), and who acted"), kv([
    ["server", ascii(d.server_name)], ["url", ascii(d.url)], ["server key pin", h("span", { class: "hash" }, "SHA-256(SPKI) ", hex(d.spki_sha256))],
    ["mode", d.mode === L.L.modes.SELF ? "self: the requester is its own prover" : d.provers.length ? "pool: the provers it lists may commit it" : "pool: any prover may commit it"],
    d.mode === L.L.modes.POOL ? ["provers", ...proversWords(d.provers, BigInt(c.slot) + BigInt(L.L.request_consts.PROVER_WINDOW_SLOTS), `its creation's slot (${c.slot}; a Reopen starts the window again)`)] : null,
    ["requester", h("span", { class: "addr" }, cr.requester || "—")], ["paid rent", h("span", { class: "addr" }, cr.payer || "—")],
    ["prover", prover ? h("span", { class: "addr" }, prover) : h("span", { class: "dim" }, "none committed")],
    ["serving seat", g.commit ? addrLink("seat", L.roles("COMMIT", g.commit.accounts).seat) : h("span", { class: "dim" }, "none: nothing committed")],
    ["seats listed", L.listedSeats(c.accounts, d).map((a, i) => [i ? ", " : "", addrLink("seat", a)])],
    ["fees", `prover ${tokens(d.prover_fee)}, seat ${tokens(d.seat_fee)}`], ["prover paid", d.prover_pay === L.L.prover_pay.ON_MATCH ? "only when every query matched" : "on any answer"],
    ["engines", d.engines === L.L.engines.AUTHENTICATED_ONLY ? "the authenticated engine only" : "any"],
    ["answer", d.answer === L.L.answer.SEALED ? ["sealed to ", h("span", { class: "addr" }, b58encode(d.recipient))] : "public"],
    ["deadline", slotWhen(d.deadline_slot)],
    ["requests", `${d.n_requests}`], ["response limit", `${limitWords(d.max_response_records, L.L.request_consts.LARGEST_RECORDS, "records")}, ${limitWords(d.max_response_bytes, L.L.request_consts.MAX_BUFFER, "bytes")} of records`],
  ]), table(["#", "query"], d.queries.map((qq, k) => h("tr", {}, h("td", {}, k), h("td", {}, queryWords(qq))))));
}

/** The request the seat checked: the template's text (`bytes`, read from `from`) with its private
 *  ranges marked, and whether its Keccak-256 is the digest the request names (the program
 *  recomputed it the same way at CreateRequest). */
function templateView(bytes, digest, from) {
  const dom = ctx.L.L.domains.find((d) => d.domain.endsWith("request-template")).domain;
  const ok = eq(keccak256(new TextEncoder().encode(dom), bytes), digest);
  const t = decodeTemplate(bytes);
  const parts = [];
  if (t) {
    let at = 0;
    for (const [s, e] of t.ranges) { parts.push(printable(t.text.subarray(at, s)), h("mark", { title: "private: the prover's, never seen by the seat" }, `[private, ${e - s} bytes]`)); at = e; }
    parts.push(printable(t.text.subarray(at)));
  }
  return [h("h3", {}, "The request sent to the server"), h("p", {}, `${bytes.length} bytes from ${from}. Keccak-256("`, dom, "\" ‖ template) ", yes(ok, ok ? "is the template digest the request names" : "is not the template digest the request names"),
    t ? ` · ${t.ranges.length} private range${t.ranges.length === 1 ? "" : "s"}, zeroed` : ""), h("pre", {}, t ? parts : printable(bytes))];
}

function queryWords(qq) {
  const TW = TYPE_WORDS(ctx.L.L);
  const head = `${qq.contentType}${qq.requireDate ? ", Date required" : ""}, body ≤ ${qq.maxBody} B: `;
  if (qq.kind === "range") return head + `bytes ${qq.rangeOffset}..${qq.rangeOffset + qq.rangeLen} of the body`;
  return head + `the ${TW[qq.expectedType] || "value"} at /` + qq.path.map((s) => ("key" in s ? s.key : `[${s.index}]`)).join("/");
}

function printable(b) {
  return Array.from(b, (x) => (x === 10 || x === 13 || x === 9 || (x >= 32 && x < 127) ? String.fromCharCode(x) : x === 0 ? "·" : "�")).join("");
}

/** The attempts a Reopen ended (history.js `reopenedAttempts`), oldest first: each one's Commit,
 *  its seat's endorsement checked, the release end that passed without a release, and the Reopen,
 *  with whom it struck and what it returned, as the chain recorded it. */
function attemptsView(attempts) {
  const L = ctx.L;
  const tx = (x) => (x ? link(`tx/${x.sig}`, x.sig.slice(0, 10) + "…", "hash") : "");
  const E = L.L.statement_consts.ENGINES;
  const rows = attempts.map((a) => {
    const reopen = [" Reopened (", tx(a.reopen), `) at slot ${a.reopenSlot}`];
    if (!a.commit) return h("li", {}, `Attempt ${a.attempt + 1}: its Commit is not in the transactions read.`, reopen, ".");
    const back = a.reopen.tokens?.[L.roles("REOPEN", a.reopen.accounts).prover_token];
    const asym = a.engine === E.ASYMMETRIC;
    return h("li", { class: "check" }, `Attempt ${a.attempt + 1}: committed (`, tx(a.commit), `) at slot ${a.commitSlot} by `, h("span", { class: "addr" }, a.submitter || "—"),
      ", served by seat ", addrLink("seat", a.servingSeat), ` under the ${asym ? "asymmetric" : "authenticated"} engine. The seat's endorsement of attempt ${a.attempt + 1} `,
      a.jorts ? yes(a.jorts.ok, a.jorts.ok ? "verifies under its key" : "does not verify under its current key") : h("span", { class: "dim" }, "is not checked here (its key is not readable)"),
      `, with commit-by slot ${a.commitBy}; no release landed by slot ${a.releaseEnd}.`, reopen,
      a.struck.includes(a.servingSeat) ? [": ", h("span", { class: "bad" }, "the missing release was logged against the seat (pqtlsn/unreleased) and the seat struck from this request")]
        : asym ? ": under the asymmetric engine a seat that did not release and a failed proof look alike, so nobody was logged or struck" : ": nobody was struck",
      back && back.delta > 0n ? `; the prover's bond, ${tokens(back.delta)}, went back to it` : "", ".");
  });
  return h("div", {}, h("h2", {}, `Earlier attempts (${attempts.length})`),
    h("p", { class: "notice" }, "A request its seat did not release by the release end reopens before its deadline. Nothing is paid; the escrow stays whole. Each attempt's endorsement names its own attempt."),
    h("ol", {}, rows));
}

/** The centrepiece: the response's bytes from the chain, the checks that tie them to what the seat
 *  signed, and the decrypted response beside the chain's value. */
function responseView(o, r, g, seatAddr, kept = [], listed = [], resultsData = null) {
  const L = ctx.L;
  const box = h("div");
  const tx = (x) => (x ? link(`tx/${x.sig}`, x.sig.slice(0, 10) + "…", "hash") : "");
  const ED = L.L.endorsement_digest;
  const endorsement = () => h("li", { class: "check" }, `The prover wrote ${o.buffer.space.length} bytes in ${o.buffer.writes} Write${o.buffer.writes === 1 ? "" : "s"} before its Commit (`, tx(g.commit),
    "): first the seat's endorsement, its release lock ", h("span", { class: "hash" }, hex(o.buffer.lock)), ", its commit-by slot ", String(o.commitBy),
    " and its Jorts Everyday80 signature over Keccak-256(\"", ED.domain, "\" ‖ ", ED.order.join(" ‖ "), "), the instance being the request's creation slot",
    o.instance != null ? ` (${o.instance})` : "", `, the attempt ${o.attempt}`, " and R the Commit's: ",
    o.jorts ? (o.jorts.ok ? yes(true, `verifies under the seat's key (one-time leaf ${o.jorts.leaf}): the seat signed this statement and these records for this instance and attempt of the request, and bound the commitment to land before slot ${o.commitBy}`)
      : yes(false, o.jorts.epoch ? "does not verify under the seat's current key (it has rotated since; the key it signed with is not read here)" : "does not verify under the seat's key"))
      : h("span", { class: "dim" }, o.instance == null ? "not checked: the request's creation slot is not readable here (no account, and no CreateRequest in the ledger read)" : "not checked: the seat's account (its key) is not readable here"),
    o.commitSlot != null ? `. The Commit landed at slot ${o.commitSlot}, ${o.commitBy - o.commitSlot} slots before that bound` : "",
    `; the seat's release could land until slot ${o.releaseEnd}, ${L.L.request_consts.RELEASE_WINDOW_SLOTS} slots after it.`);
  if (o.stage === "uncommitted") {
    box.append(h("p", { class: "dim" }, g.reopened.length ? `No response is committed in attempt ${g.attempt + 1} yet.` : "No response was committed: no Commit in its transactions."));
    return box;
  }
  if (o.stage === "unreleased") {
    const E = L.L.expired;
    const bySeat = g.settles.some((s) => unreleasedEvents(s.logs, L).some((e) => e.seat === seatAddr));
    const code = r && r.head.STATE === L.L.states.EXPIRED ? r.head.RESULT_CODE : null;
    const asym = o.engine === L.L.statement_consts.ENGINES.ASYMMETRIC;
    box.append(h("ol", {}, endorsement()));
    box.append(bySeat || code === E.UNRELEASED_BY_SEAT
      ? h("p", { class: "bad" }, "The serving seat, ", addrLink("seat", seatAddr), `, did not release by slot ${o.releaseEnd}. The Commit landed before its commit-by slot ${o.commitBy}, and nobody reopened in time. Settled EXPIRED, the missing release logged against the seat (pqtlsn/unreleased). Every amount went back; the prover was not compensated.`)
      : g.settles.length || code === E.UNRELEASED
        ? h("p", { class: "warn" }, `Not released by slot ${o.releaseEnd}, under the `, asym ? "asymmetric" : "authenticated", " engine, and not reopened in time. Settled EXPIRED", asym ? ". Under this engine a silent seat and a failed proof look alike, so nobody is logged." : ".", " Every amount went back.")
        : h("p", {}, "Waiting for seat ", addrLink("seat", seatAddr), ` to release, until slot `, slotWhen(o.releaseEnd),
          r ? [". After that, before the deadline (", slotWhen(r.head.DEADLINE_SLOT), "), anyone may reopen", asym ? "" : ", striking this seat"] : "", "."));
    return box;
  }
  if (o.stage === "sealed") return sealedView(o, g, seatAddr, listed, endorsement, tx);
  const c = o.checks;
  box.append(trustLine(seatAddr, listed));
  box.append(h("ol", {},
    h("li", { class: "check" }, "The Commit (", tx(g.commit), ") carried the session's statement, committing to the server's secret, ", h("span", { class: "hash" }, hex(o.statement.sats_commit)),
      ", and to the prover's pad, ", h("span", { class: "hash" }, hex(o.statement.pad_commit)), ". Suite: ", yes(o.suiteOk, o.suiteOk ? SUITES[o.statement.suite & 0xff].name : `0x${o.statement.suite.toString(16)}`),
      o.accountOk ? [" Statement digest ", yes(o.accountOk.stmt, "is the one the request account stores")] : ""),
    h("li", { class: "check" }, "Its context, ", h("span", { class: "hash" }, hex(o.statement.context)), ", recomputed here as Keccak-256(\"", L.L.domains.find((d) => d.domain.startsWith("sol-pqtlsn/context/")).domain, "\" ‖ program ‖ the seat's genesis ‖ request ‖ submitter ‖ seat) from this program, the genesis ",
      o.context.genesis ? h("span", { class: "addr" }, o.context.genesis) : "(not read: the seat's account is not readable here)", ", this request, the Commit's signer ",
      o.context.submitter ? h("span", { class: "addr" }, o.context.submitter) : "(unknown)", " and the seat it names: ",
      o.context.ok === null ? h("span", { class: "dim" }, "not checked here") : yes(o.context.ok, o.context.ok ? "is the statement's, as the program found at Commit" : "is not the statement's"), "."),
    endorsement(),
    h("li", { class: "check" }, `Then ${c ? o.buffer.records.length : 0} bytes of TLS records: R = Keccak-256(records) = `, h("span", { class: "hash" }, hex(c.R)), " ",
      c.rOk === null ? h("span", { class: "dim" }, "(the R the seat's endorsement names: its signature above checks it)") : yes(c.rOk, "is the R the request account stores"), "."),
    h("li", { class: "check" }, "The Commit posted the prover's pad ", h("span", { class: "hash" }, hex(g.commit.d.pad)), " and salt: Keccak-256(\"pqtlsn/pad\" ‖ pad ‖ salt) = ",
      h("span", { class: "hash" }, hex(c.padCommit)), " ", yes(c.padOk, "opens the pad commitment"), "."),
    h("li", { class: "check" }, "The seat released (", tx(g.release), ") its token ", h("span", { class: "hash" }, hex(g.release.d.token)), ": Keccak-256(\"",
      L.L.domains.find((d) => d.domain.startsWith("sol-pqtlsn/release-lock/")).domain, "\" ‖ token) ", yes(c.lockOk, "opens the lock its endorsement signed"),
      "; and its masked secret ", h("span", { class: "hash" }, hex(g.release.d.masked)), ". Masked ⊕ pad = SATS_0 = ",
      h("span", { class: "hash" }, hex(c.secret)), "; Keccak-256(\"pqtlsn/sats\" ‖ SATS_0) ", yes(c.satsOk, "opens the secret commitment of the statement"), "."),
    o.error ? h("li", { class: "check bad" }, o.error) : h("li", { class: "check" }, `From SATS_0, TLS 1.3's HKDF-Expand-Label gives the record key and IV; each of the ${o.nRecords} records opens under ${o.suiteOk ? SUITES[o.statement.suite & 0xff].aead : "ChaCha20-Poly1305"} with its header as associated data:`),
  ));
  if (o.error) return box;
  box.append(table(["record", "bytes", "tag", "inner content"], o.opened.records.map((x) => h("tr", {}, h("td", {}, x.i, x.epoch ? ` (key ${x.epoch})` : ""), h("td", {}, x.len),
    h("td", {}, yes(x.ok, x.ok ? "verifies" : "fails"), h("span", { class: "hash dim" }, " ", hex(x.tag))), h("td", {}, x.what || "—")))));


  const http = o.http;
  const list = o.requests > 1;
  // A list's responses are shown as the stream the records carried; one response, de-chunked.
  const body = list ? o.opened.plaintext : http.decoded;
  const enc = new TextEncoder();
  const TW = TYPE_WORDS(L.L);
  // The program's walk of the decrypted application data, for the queries the request asked (from
  // its account, or from its CreateRequest once the account is closed): its splitter finds where
  // each response ends and its extractors read each one (pqtlsn-sol-extract, in wasm). The verdict
  // is then reached by the program's own rules (tls.js, a port of open.rs): the TLS layer and the
  // commit rule first, the responses only if they leave it open.
  const qbytes = r ? r.queryBytes : g.create?.d?.queryBytes || [];
  const walk = ctx.X && !o.opened.verdict && qbytes.length ? ctx.X.responses(qbytes, o.requests, o.opened.plaintext) : null;
  const outcome = chainOutcome(o.opened, walk, { requests: o.requests, over: o.over }, L.L);
  box.append(limitView(o, r));
  box.append(verdictView(outcome, r, walk, qbytes.length));
  // Each response read whole stands on its own (account::response) when the request concluded
  // FULFILLED, UNANSWERED or NO_ANSWER and every query matched it.
  const concludes = outcome && ["FULFILLED", "UNANSWERED", "NO_ANSWER"].includes(outcome.state);
  const stored = r ? L.responses(r, o.request, P(), resultsData) : null;
  const whole = walk ? walk.messages.filter((m) => m.whole) : [];
  const rows = whole.map((m) => {
    const st = stored?.[m.i] || null;
    const stands = concludes && m.code === 0;
    const cells = m.values.map((x, k) => {
      const sv = st?.read && st.values ? st.values[k] : null;
      // The code, the value's bytes and its kind (a number and a string can share bytes).
      const agree = sv ? sv.code === x.code && eq(sv.value, x.value) && (x.code !== 0 || sv.kind === x.kind) : null;
      return h("td", { class: "wrap" }, x.code === 0 ? [stands ? h("mark", {}, ascii(x.value)) : ascii(x.value), ` (${TW[x.kind] || "kind " + x.kind})`] : h("span", { class: "warn" }, codeWords(x.code, L.L)),
        agree === null ? "" : [" ", yes(agree, agree ? "as stored" : `stored: ${sv.code ? codeWords(sv.code, L.L) : ascii(sv.value)}`)]);
    });
    const entryAgree = st ? st.read && st.entry.code === m.code && st.entry.query === m.query && BigInt(st.entry.date) === m.date : null;
    return h("tr", {}, h("td", {}, m.i), h("td", {}, m.status || "—"), h("td", {}, m.date ? when(Number(m.date)) : "—"), ...cells,
      h("td", {}, stands ? yes(true, "stands") : h("span", { class: "dim" }, m.code ? `query ${m.query} did not match` : "no outcome lets it stand"),
        entryAgree === null ? "" : [" · ", yes(entryAgree, entryAgree ? "its entry is the account's" : "its entry differs from the account's")]));
  });
  const valueMarks = whole.filter((m) => concludes && m.code === 0).flatMap((m) => m.values.flatMap((x, k) => findAll(body, x.value).map((at) => ({ at, len: x.value.length, k: list ? `${m.i}.${k}` : k }))));
  const keptMarks = kept.flatMap((x) => findAll(body, enc.encode(x.rd.checksum)).map((at) => ({ at, len: x.rd.checksum.length, k: "sentry" })));
  const marks = [...valueMarks, ...keptMarks];
  const keptView = kept.length ? h("div", {}, h("p", {}, "The registry sentry recorded from this response:"), kept.map((x) => h("p", {}, x.where, ": checksum ", h("mark", { class: "hash" }, x.rd.checksum), " ",
    findAll(body, enc.encode(x.rd.checksum)).length ? yes(true, "found in the decrypted body") : yes(false, "not in the decrypted body"), x.rd.yanked ? " · yanked" : "", " · ", link("sentry", "the sentry")))) : null;
  const chainSide = h("div", {}, h("h3", {}, list ? `The values, response by response (${whole.length} of ${o.requests} read whole)` : "The value"),
    walk ? [h("p", { class: "dim" }, "The program's own splitter and extractor (pqtlsn-sol-extract, built to wasm), run here on the decrypted responses:"),
      rows.length ? table(["response", "status", "server's Date", ...qbytes.map((_, k) => `query ${k}`), ""], rows) : h("p", { class: "dim" }, "No response was read to its end.")]
      : h("p", { class: outcome ? "bad" : "dim" }, outcome ? "The program concludes that these records carry no answer, so no value stands, and none is shown as one." : !ctx.X ? "The extractor module did not load, so the queries are not run here." : "The queries this request asked are not in these layouts, so they are not run here."),
    r ? null : h("p", { class: "dim" }, "The request account is closed, so the results the program stored are gone with it", walk ? "; the values above are the same code run on the same bytes." : "."),
    keptView,
    trustLine(seatAddr, listed));
  const serverSide = h("div", {}, h("h3", {}, "The server's bytes, decrypted here"),
    list ? null : h("pre", {}, http.status || "", "\n", http.headers.map(([k, v]) => `${k}: ${v}`).join("\n")),
    h("div", { class: "dim" }, list ? `the stream of responses (${body.length} bytes of application data):` : `body (${body.length} bytes${http.decoded !== http.body ? ", de-chunked" : ""}):`), h("pre", {}, highlight(body, marks)));
  box.append(h("div", { class: "side" }, chainSide, serverSide));
  return box;
}

/** A sealed request's release: the checks that tie it to the statement the seat endorsed, as the
 *  program made them at Release, and no plaintext: the pad that keys the records is sealed to the
 *  recipient, and nothing here opens it. */
function sealedView(o, g, seatAddr, listed, endorsement, tx) {
  const c = o.checks, a = o.accountOk;
  return h("div", {}, trustLine(seatAddr, listed), h("ol", {},
    h("li", { class: "check" }, "The Commit (", tx(g.commit), ") carried the session's statement (kind 4, sealed release), committing to the server's secret, ", h("span", { class: "hash" }, hex(o.statement.sats_commit)),
      ", and to the seat's masked secret, ", h("span", { class: "hash" }, hex(o.statement.masked_commit)), a ? [". Statement digest ", yes(a.stmt, "is the one the request account stores")] : "", "."),
    endorsement(),
    h("li", { class: "check" }, `Then ${o.buffer.records.length} bytes of TLS records${o.nRecords != null ? ` (${o.nRecords} records)` : ""}: R = Keccak-256(records) = `, h("span", { class: "hash" }, hex(c.R)), " ",
      c.rOk === null ? h("span", { class: "dim" }, "(the R the seat's endorsement names: its signature above checks it)") : yes(c.rOk, "is the R the request account stores"), "."),
    h("li", { class: "check" }, "In the pad's place the Commit carried the pad sealed to ", o.recipient ? h("span", { class: "addr" }, b58encode(o.recipient)) : "the request's recipient", ": ",
      h("span", { class: "hash" }, hex(o.sealedPad)), " (HPKE: X25519 to the recipient's Curve25519 key, HKDF-SHA256, ChaCha20-Poly1305). No pad is on-chain."),
    h("li", { class: "check" }, "The seat released (", tx(g.release), ") its token ", h("span", { class: "hash" }, hex(g.release.d.token)), ": it ", yes(c.lockOk, "opens the lock its endorsement signed"),
      "; and its masked secret ", h("span", { class: "hash" }, hex(g.release.d.masked)), ": Keccak-256(\"pqtlsn/masked\" ‖ masked) = ", h("span", { class: "hash" }, hex(c.maskedCommit)), " ",
      yes(c.maskedOk, "opens the statement's masked-secret commitment, as the program checked before it concluded the request SEALED"), a ? [" ", yes(a.masked, "and is the masked secret the request account keeps")] : "", "."),
  ), h("p", { class: "notice" }, "Sealed: only the recipient can read the response. Its pad, from the sealed box, opens the records off-chain (pqtlsn-sol unseal). This page has no pad and decrypts nothing; the chain never read the response."));
}

/** The response limits the request declared and whether the committed records cross them (the
 *  request's OVER, which Commit computed from the records; recomputed here from them). */
function limitView(o, r) {
  const C = ctx.L.L.request_consts;
  const [recs, bytes] = o.limits;
  const mine = o.crossing.over === "crossed";
  return h("p", {}, `${o.requests} request${o.requests === 1 ? "" : "s"} in one TLS session; response limit ${limitWords(recs, C.LARGEST_RECORDS, "records")}, ${limitWords(bytes, C.MAX_BUFFER, "bytes")}: the ${o.nRecords} committed records `,
    o.crossing.over === "past" ? h("span", { class: "bad" }, "run past the record that crosses a limit, which Commit refuses")
      : mine ? `cross a limit at record ${o.crossing.at}, where the prover stopped reading` : "are within both",
    r ? [" ", yes((r.head.OVER === 1) === mine, (r.head.OVER === 1) === mine ? "as the request's OVER says" : `but the request's OVER is ${r.head.OVER}`)] : "", ".");
}

/** A declared limit in words: 0 at CreateRequest, or the largest it is stored as, is "the largest". */
function limitWords(n, largest, unit) {
  return !n || n === largest ? `the largest (${largest} ${unit})` : `${n} ${unit}`;
}

/** The outcome this page reaches by the program's rules, beside the one the program recorded (while
 *  the account exists); a disagreement is shown loudly: one of the two is wrong. */
function verdictView(outcome, r, walk, nQueries) {
  const L = ctx.L.L, S = L.states;
  const words = (state, code, query, response) => {
    const head = { STATE: S[state], RESULT_CODE: code, MODE: -1 };
    return [stateWords(head, L), state === "NO_ANSWER" || state === "UNANSWERED" ? ` (${codeWords(code, L)}${state === "UNANSWERED" ? `, response ${response}, query ${query}` : ""})` : ""];
  };
  const box = h("div", { class: "card" }, h("h3", {}, "The outcome"));
  if (!outcome) { box.append(h("p", { class: "dim" }, nQueries ? "Not reached here: the queries could not be run." : "Not reached here: the request's queries are not readable.")); return box; }
  box.append(h("p", {}, "By the program's rules, run here: ", h("b", {}, words(outcome.state, outcome.code, outcome.query, outcome.response)),
    walk ? ` · ${walk.whole} response${walk.whole === 1 ? "" : "s"} read whole` : ""));
  const concluded = r && [S.FULFILLED, S.UNANSWERED, S.NO_ANSWER, S.FAULTED].includes(r.head.STATE);
  if (concluded) {
    const H = r.head;
    const name = Object.keys(S).find((k) => S[k] === H.STATE);
    const dated = name === "FULFILLED" || name === "UNANSWERED";
    const same = name === outcome.state && H.RESULT_CODE === outcome.code && (name !== "UNANSWERED" || (H.RESULT_QUERY === outcome.query && H.RESULT_RESPONSE === outcome.response))
      && (!dated || BigInt(H.RESULT_DATE) === BigInt(outcome.date)) && (!walk || name === "FAULTED" || H.RESPONSES === Math.min(walk.whole, H.N_REQUESTS));
    box.append(same ? h("p", {}, yes(true, "is what the program recorded on-chain"))
      : h("p", { class: "bad" }, "✗ DISAGREES with what the program recorded on-chain: ", h("b", {}, words(name, H.RESULT_CODE, H.RESULT_QUERY, H.RESULT_RESPONSE)),
        dated ? ` (server's Date ${when(Number(H.RESULT_DATE))}; here ${when(Number(outcome.date))})` : "", walk ? `, ${H.RESPONSES} responses read whole (here ${walk.whole})` : "",
        ". One of the two is wrong; the chain's is the one that settled. Please report this request."));
  } else if (r) box.append(h("p", { class: "dim" }, "Not opened on-chain yet: this is what the program's Open will conclude from these bytes."));
  else box.append(h("p", { class: "dim" }, "The request account is closed, so what the program recorded is gone with it; this is the program's rule run on the same bytes."));
  return box;
}

function highlight(bytes, marks) {
  const parts = [];
  let at = 0;
  for (const m of [...marks].sort((a, b) => a.at - b.at)) {
    if (m.at < at) continue;
    parts.push(printable(bytes.subarray(at, m.at)), h("mark", { title: `query ${m.k}` }, printable(bytes.subarray(m.at, m.at + m.len))));
    at = m.at + m.len;
  }
  parts.push(printable(bytes.subarray(at)));
  return parts;
}

// -- one seat ------------------------------------------------------------------------------------

async function viewSeat(out, addr, show, alive, before = null) {
  const L = ctx.L;
  await slotNow();
  const acct = await ctx.rpc.account(addr);
  out.append(h("h2", {}, "Seat ", h("span", { class: "addr" }, addr)));
  let owner = null;
  if (!acct) out.append(h("p", { class: "dim" }, "No account at this address: never created, or closed by its owner. A closed seat's address never names a seat again."));
  else {
    const k = L.kind(acct.data);
    if (k.kind === "seat") {
      const s = L.seat(acct.data);
      owner = key(s.OWNER);
      out.append(kv([
        ["owner (paid its fees)", plainKey(s.OWNER)], ["Jorts key", h("span", { class: "hash" }, hex(s.PK_SEED), " ", hex(s.PK_ROOT))], ["epoch (rotations)", s.EPOCH],
        ["expiry", expiryWords(s.EXPIRY)], ["endorsements committed", `${popcount(s.LEAVES)} of ${(2 ** s.HEIGHT).toLocaleString("en-US")} one-time leaves of its current key (height ${s.HEIGHT}; the last is kept for a rotation; a leaf whose endorsement no prover committed is spent in the seat's journal only)`], ["genesis", plainKey(s.GENESIS)],
        ["link key", s.LINK_KEY ? [h("span", { class: "hash" }, hex(s.LINK_KEY)), h("span", { class: "dim" }, " (Keccak-256 of its ML-DSA-87 key: a prover talks to this seat only if the key in its hello hashes to this)")]
          : h("span", { class: "warn" }, `none: a seat of the layout before the link key (${k.magic}); the program still closes and pays it, but serves no new request with it`)],
        ["attested", !s.ATTESTED_UNTIL ? h("span", { class: "dim" }, "never: no attestation was registered for this seat")
          : [`its registration counts until ${when(s.ATTESTED_UNTIL)}`, h("span", { class: "dim" }, " (an attested seat keeps its key for good and is committed with only while a registration counts; a commitment taken in time is released after a lapse too; its record is the account [\"attest\", seat])")]],
      ]));
    } else out.append(h("p", { class: "warn" }, `Layout ${k.magic}: not a seat these decoders read.`));
  }
  show();
  status("reading the seat's transactions");
  const events = await history(ctx.rpc, L, P(), addr, { limit: 20, before, onTx: (i, n) => status(`reading the seat's transactions ${i}/${n}`) });
  if (!alive()) return;
  // Per request: what this seat did. A seat is named by a CreateRequest that lists it, by the
  // Commit it endorsed (the serving seat), by its Release, and by the Settle of a request it served,
  // whose logs carry a missing release the program logged against it (`pqtlsn/unreleased`).
  const per = new Map();
  for (const e of events) {
    if (e.err) continue;
    for (const ix of e.ixs) {
      const roles = L.roles(ix.d.name, ix.accounts, ix.d);
      const named = ix.d.name === "CREATE_REQUEST" ? L.listedSeats(ix.accounts, ix.d).includes(addr) : roles.seat === addr;
      if (!named || !roles.request) continue;
      const p = per.get(roles.request) || { request: roles.request, steps: [], first: e.slot, unreleased: false, engine: null };
      p.steps.push(ix.d.name);
      if (ix.d.name === "COMMIT") p.engine = ix.d.statement?.engine ?? null;
      if (ix.d.name === "SETTLE" && unreleasedEvents(e.logs, L).some((x) => x.request === roles.request && x.seat === addr)) p.unreleased = true;
      per.set(roles.request, p);
    }
  }
  const E = L.L.statement_consts.ENGINES;
  const verdict = (p) => {
    const st = p.steps;
    if (st.includes("RELEASE")) return h("span", { class: "ok" }, "endorsed the commitment and released");
    if (!st.includes("COMMIT")) return h("span", { class: "dim" }, "listed; it served no commitment");
    if (p.unreleased) return h("span", { class: "bad" }, "unreleased: committed inside its commit-by bound, not released by the release end, expired at the deadline. Logged against it.");
    if (st.includes("SETTLE")) return h("span", { class: "warn" }, p.engine === E.ASYMMETRIC ? "not released, under the asymmetric engine: a silent seat or a failed proof. Logged against nobody." : "not released");
    // A Reopen names the request, not the seat, so it is not among the seat's transactions.
    return h("span", { class: "dim" }, "endorsed; not released yet, or reopened. The request's page says which.");
  };
  const list = [...per.values()].sort((a, b) => b.first - a.first);
  const endorsed = list.filter((p) => p.steps.includes("COMMIT")).length;
  const released = list.filter((p) => p.steps.includes("RELEASE")).length;
  const unreleased = list.filter((p) => p.unreleased).length;
  out.append(h("p", {}, `${endorsed} commitment${endorsed === 1 ? "" : "s"} it endorsed, ${released} release${released === 1 ? "" : "s"}, ${unreleased} missing release${unreleased === 1 ? "" : "s"} logged against it, in the transactions read.`));
  out.append(h("h2", {}, `Requests that named this seat (${list.length}, from ${before ? "an earlier page of " : "its latest "}${events.length} transactions)`),
    table(["request", "what the seat did", "instructions naming it"], list.map((p) => h("tr", {}, h("td", {}, addrLink("request", p.request)), h("td", {}, verdict(p)), h("td", {}, p.steps.join(", "))))),
    events.older ? h("p", {}, link(`seat/${addr}/${events.older}`, "its earlier transactions →")) : null);
}

// -- contradictions --------------------------------------------------------------------------------

async function viewContradictions(out, show, alive) {
  const L = ctx.L;
  const C = L.L.request_consts;
  // Groups by (server id, template digest, response, query bytes): the same question to the same
  // server (of a list, the template digest is the list's, and response i answers its request i).
  const groups = new Map();
  const add = (server, template, q, label, qdec, item) => {
    const id = `${hex(server)}${hex(template)}.${item.response}.${hex(q)}`;
    const g = groups.get(id) || { label, qdec, items: [] };
    if (!g.items.some((i) => i.address === item.address)) g.items.push(item);
    groups.set(id, g);
  };
  let reqs;
  try { reqs = await requestAccounts(); } catch (e) {
    if (!e.refused && !e.limited) throw e;
    out.append(h("h2", {}, "Contradictions"), cannotList(e, "the open requests to compare"));
    return;
  }
  for (const { address, r } of reqs) {
    if (r.head.STATE !== L.L.states.FULFILLED) continue;
    // Response 0's values are in the request account (a list's others in its results account).
    r.queryBytes.forEach((qb, k) => add(r.head.SERVER_ID, r.head.TEMPLATE, qb, ascii(r.url), r.queries[k],
      { address, seat: key(r.head.SEAT), value: r.results[k]?.value || new Uint8Array(0), date: r.head.RESULT_DATE, k, response: 0, from: "the request account" }));
  }
  out.append(h("h2", {}, "Contradictions"), h("p", { class: "notice" },
    "Answers to the same server, template and query that differ. The value may have changed between the server's Dates, or a seat lied; the chain cannot tell. Each value shows the seat that vouched for it."));
  const results = h("div");
  const render = (what) => {
    const bad = [...groups.values()].filter((g) => new Set(g.items.map((i) => hex(i.value))).size > 1);
    results.replaceChildren(h("p", { class: bad.length ? "warn" : "ok" }, `${bad.length} of ${groups.size} groups disagree (${what}).`),
      ...bad.map((g) => h("div", { class: "card" }, h("p", {}, g.label, " · response ", g.items[0].response, ", query ", g.items[0].k, ": ", queryWords(g.qdec)),
        table(["value", "server's Date", "seat (vouched for it)", "request", "read from"], g.items.map((i) => h("tr", {}, h("td", {}, h("b", {}, ascii(i.value))),
          h("td", {}, i.date ? when(Number(i.date)) : "—"), h("td", {}, addrLink("seat", i.seat)), h("td", {}, addrLink("request", i.address)), h("td", { class: "dim" }, i.from)))))));
  };
  render(`${reqs.length} open request accounts`);
  // The ledger: released requests whose accounts are closed, each opened here and answered by the
  // program's extractor. Many RPC calls, so only when asked.
  const n = 60, cap = 12;
  const go = h("button", { type: "button" }, `Also open the requests released in the program's last ${n} transactions (up to ${cap}, about ${cap * 11 + n} RPC calls)`);
  go.onclick = async () => {
    go.disabled = true;
    if (!ctx.X) { results.append(h("p", { class: "warn" }, "The extractor module did not load: nothing to answer the queries with.")); return; }
    const sigs = await ctx.rpc.signaturePage(P(), { limit: n });
    const released = [];
    for (const [i, sg] of sigs.entries()) {
      if (!alive()) return;
      status(`finding released requests ${i + 1}/${sigs.length}`);
      const tx = sg.err ? null : await ctx.rpc.tx(sg.signature).catch(() => null);
      for (const ix of tx ? programInstructions(tx, P(), b58decode) : []) {
        const d = L.ixData(ix.data);
        const req = L.roles(d.name, ix.accounts).request;
        if (d.name === "RELEASE" && req && !released.includes(req) && released.length < cap) released.push(req);
      }
    }
    let opened = 0;
    for (const [i, req] of released.entries()) {
      if (!alive()) return;
      status(`opening released request ${i + 1}/${released.length} from the ledger`);
      const ev = await wholeHistory(ctx.rpc, L, P(), req, { alive });
      if (!ev) return;
      const g = gather(ev, req);
      const o = openFromLedger(g, L, { program: P(), request: req });
      const qbytes = g.create?.d?.queryBytes;
      if (o.stage !== "released" || o.error || o.opened.verdict || !qbytes) continue;
      // Only responses the program's own conclusion lets stand (tls.js chainOutcome,
      // account::response): read whole, every query matched, the request concluded with one.
      const walk = ctx.X.responses(qbytes, o.requests, o.opened.plaintext);
      const oc = chainOutcome(o.opened, walk, { requests: o.requests, over: o.over }, L.L);
      if (!oc || !["FULFILLED", "UNANSWERED", "NO_ANSWER"].includes(oc.state)) continue;
      opened++;
      const seat = L.roles("COMMIT", g.commit.accounts).seat;
      for (const m of walk.messages.filter((x) => x.whole && x.code === 0)) {
        m.values.forEach((x, k) => add(o.statement.server_id, o.statement.template, qbytes[k], ascii(g.create.d.url), g.create.d.queries[k],
          { address: req, seat, value: x.value, date: m.date, k, response: m.i, from: "the ledger, extracted here" }));
      }
    }
    status("");
    if (alive()) render(`${reqs.length} open request accounts, and ${opened} of ${released.length} released requests opened from the ledger (the others' queries are not in these layouts, or their records carry no response)`);
  };
  out.append(h("p", {}, go), results);
}

// -- the other programs ----------------------------------------------------------------------------

async function viewPrograms(out) {
  out.append(h("h2", {}, "Programs on this cluster"));
  const rows = [];
  const ids = Object.keys(PROGRAMS).map((k) => ctx.cluster.programs[k]).filter(Boolean);
  // One getMultipleAccounts for every id, each sliced to nothing: only whether it exists.
  const found = new Map((await ctx.rpc.accounts(ids, { slice: { offset: 0, length: 0 } }).catch(() => [])).map((a, i) => [ids[i], a]));
  for (const [k, what] of Object.entries(PROGRAMS)) {
    const id = ctx.cluster.programs[k];
    let state = h("span", { class: "dim" }, "not deployed on this cluster (or not known to this page yet)");
    if (id) {
      const a = found.get(id);
      state = a ? h("span", { class: "ok" }, "deployed") : h("span", { class: "bad" }, "no account at this id");
    }
    rows.push(h("tr", {}, h("td", {}, k), h("td", {}, what), h("td", { class: "addr" }, id || "—"), h("td", {}, state)));
  }
  out.append(table(["", "program", "id", ""], rows));
}

// -- the registry sentry ----------------------------------------------------------------------------

async function viewSentry(out, show) {
  const id = ctx.cluster.programs.sentry;
  out.append(h("h2", {}, PROGRAMS.sentry));
  if (!id) { out.append(h("p", { class: "dim" }, "Not deployed on this cluster.")); return; }
  const S = ctx.S.sentry;
  status("reading the sentry's accounts");
  let x;
  try { x = await readSentry(ctx.rpc, id, S); } catch (e) {
    if (!e.refused && !e.limited) throw e;
    out.append(cannotList(e, "the sentry's sentries and artifacts"));
    return;
  }
  out.append(h("p", { class: "notice" }, "Program ", h("span", { class: "addr" }, id), `: ${x.sentries.length} sentr${x.sentries.length === 1 ? "y" : "ies"}, ${x.artifacts.length} artifact${x.artifacts.length === 1 ? "" : "s"}`,
    x.unknown.length ? `, ${x.unknown.length} of an unknown layout (${[...new Set(x.unknown.map((u) => u.magic))].join(", ")}), not decoded` : "", "."));
  for (const s of x.sentries) {
    out.append(h("h3", {}, "Sentry ", h("span", { class: "addr" }, s.address)), kv([
      ["reads", s.name === s.source ? s.source : `${s.source} at ${s.name}`], ["admin", h("span", { class: "addr" }, s.admin || "none")],
      ["readings at most", `${s.maxAge} s old when recorded`], ["pinned server keys", s.spkis.map((k) => h("div", { class: "hash" }, "SHA-256(SPKI) ", k))],
      ["seats it trusts", s.seats.map((a) => h("div", {}, addrLink("seat", a)))],
    ]));
  }
  show();
  const reading = (r, label) => (r ? h("div", { class: "card" }, h("b", {}, label), kv([
    ["checksum", h("span", { class: "hash" }, r.checksum)], ["published", fromNs(r.created)], ["yanked", r.yanked ? h("span", { class: "warn" }, "yes") : "no"],
    ["server's Date", when(Number(r.date))], ["request", addrLink("request", r.request)], ["seat", addrLink("seat", r.seat)],
  ]), h("div", { class: "dim" }, "As trustworthy as seat ", addrLink("seat", r.seat), " alone.")) : null);
  for (const a of x.artifacts) {
    out.append(h("h3", {}, `${a.crate} ${a.version}`, " ", a.alarm ? h("span", { class: "bad" }, `ALARM: ${a.alarm}`) : "", a.yanked ? h("span", { class: "warn" }, " yanked") : ""),
      kv([["artifact", h("span", { class: "addr" }, a.address)], ["sentry", h("span", { class: "addr" }, a.sentry || "—")], ["readings", `${a.count} recorded (the first and the latest by Date are kept)`], ["contradictions found", a.alarmCount]]));
    if (a.alarm) {
      out.append(h("p", { class: "bad" }, `Two readings that cannot both be true (${a.alarm === "CHANGED" ? "same publication time, different checksum" : "different publication times"}), raised by `,
        h("span", { class: "addr" }, a.alarmBy || "—"), " at ", slotWhen(a.alarmSlot), ". The chain cannot say which seat lied, or whether crates.io changed its record."),
      h("div", { class: "side" }, reading(a.alarmA, "the reading stored first"), reading(a.alarmB, "the reading that contradicts it")));
    }
    out.append(h("div", { class: "side" }, reading(a.first, "first reading"), reading(a.latest, "latest reading")));
    if (a.firstYanked) out.append(reading(a.firstYanked, "the first reading that saw it yanked"));
  }
}

function viewLayouts(out) {
  const L = ctx.L.L;
  out.append(h("h2", {}, "The layouts this page decodes"), h("p", { class: "notice" }, "Generated from the wire crate by ", h("code", {}, L.generator), ". An account whose magic is neither one of these nor one of the attestation accounts named below is shown as an unknown layout, never decoded."),
    kv(Object.entries(L.magic).map(([k, v]) => [k, v])),
    h("p", { class: "notice" }, "Named, never decoded: the program's TDX attestation accounts (", h("code", {}, "pqtlsn_sol_wire::attest"), ")."),
    kv(Object.entries(L.attest_magic ?? {}).map(([k, v]) => [`attest::${k}`, v])));
  for (const t of ["seat", "request_head", STATEMENT_TABLES.shared, STATEMENT_TABLES.resumed, "admission_block", "seat_endorsement_message", "buffer_endorsement", "query"]) {
    out.append(h("h3", {}, L[t].title, ` (${L[t].len} bytes)`), table(["offset", "bytes", "field", "type"], L[t].fields.map((f) => h("tr", {}, h("td", {}, f.at), h("td", {}, f.len), h("td", {}, f.name), h("td", {}, f.ty)))));
  }
}

// ---------------------------------------------------------------------------------------------

async function main() {
  configure();
  $("nav").replaceChildren(...ROUTES.map(([r, t]) => link(r, t)));
  status("loading layouts");
  const res = await fetch("layouts.json");
  ctx.L = new Layouts(await res.json());
  ctx.rpc.useTiming(ctx.L.L.timing);
  ctx.S = await (await fetch("layouts-sol.json")).json();
  ctx.C = await (await fetch("combos.json")).json();
  ctx.X = await fetch("pqtlsn_extract.wasm").then((r) => (r.ok ? r.arrayBuffer() : Promise.reject(new Error(r.status)))).then(extractor).catch(() => null);
  addEventListener("hashchange", route);
  await route();
}

main().catch((e) => { $("main").replaceChildren(h("p", { class: "bad" }, `The explorer could not start: ${e.message}`)); });
