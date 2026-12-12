// DOM helpers for the demo pages. Every node is built with textContent: names in a lockfile, a
// server's bytes, an address in the URL are all someone else's.

import { slotWords } from "../explorer/rpc.js";

export const $ = (id) => document.getElementById(id);

/** An element: `attrs` may hold class, href, title, id, and any attribute; children are strings,
 *  nodes, arrays or null. */
export function h(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on") && typeof v === "function") e.addEventListener(k.slice(2), v);
    else if (["href", "title", "id", "value", "type", "checked", "disabled", "download", "htmlFor", "colSpan"].includes(k)) e[k] = v;
    else e.setAttribute(k, v);
  }
  const add = (k) => { if (k == null || k === false) return; if (Array.isArray(k)) k.forEach(add); else e.append(k instanceof Node ? k : String(k)); };
  kids.forEach(add);
  return e;
}

/** A click handler that runs `f` once at a time: its button is disabled while `f` runs, and a click
 *  meanwhile does nothing (a second request to a wallet, or a second transaction, never starts
 *  from a double click). `onError(e)` reports a failure. */
export function busy(f, onError) {
  let running = false;
  return async (ev) => {
    if (running) return;
    running = true;
    const b = ev?.currentTarget;
    if (b) b.disabled = true;
    try { await f(); } catch (e) { onError(e); } finally { running = false; if (b) b.disabled = false; }
  };
}

export const kv = (rows) => h("table", { class: "kv" }, rows.filter(Boolean).map(([k, ...v]) => h("tr", {}, h("td", {}, k), h("td", { class: "wrap" }, v))));
export const table = (head, rows) => h("table", {}, h("tr", {}, head.map((x) => h("th", {}, x))), rows);
export const yes = (ok, what) => h("span", { class: ok ? "ok" : ok === false ? "bad" : "dim" }, ok ? `✓ ${what}` : ok === false ? `✗ ${what}` : `· ${what}`);
export const addr = (a, href) => (a ? (href ? h("a", { href, class: "addr" }, a) : h("span", { class: "addr" }, a)) : h("span", { class: "dim" }, "none"));
export const short = (a) => (a ? `${a.slice(0, 4)}…${a.slice(-4)}` : "—");

/** The token's decimals, as its mint says (`chain.js` `loadMint`, at the page's start). Until they
 *  are read no amount is parsed, and none is shown as anything but base units. */
export const money = { decimals: null };

/** Base units of the cluster's token (DREGG, or a custom deployment's) in words. */
export function tokens(n, decimals = money.decimals, sym = "DREGG") {
  if (n == null) return "—";
  if (decimals == null) return `${BigInt(n)} base units (the mint's decimals are not read yet)`;
  const d = 10n ** BigInt(decimals), big = BigInt(n);
  const frac = decimals ? (big % d).toString().padStart(decimals, "0").replace(/0+$/, "") : "";
  return `${big / d}${frac ? "." + frac : ""} ${sym}`;
}
/** Whole tokens (a decimal string) to base units, at the mint's decimals; refused past a u64. */
export function units(s, decimals = money.decimals) {
  if (decimals == null) throw new Error("the token's decimals are not known yet (its mint is not read)");
  const m = /^\s*([0-9]+)(?:\.([0-9]*))?\s*$/.exec(String(s));
  if (!m) throw new Error(`${s}: not an amount`);
  if ((m[2] || "").length > decimals) throw new Error(`${s}: at most ${decimals} decimals`);
  const frac = (m[2] || "").padEnd(decimals, "0");
  const v = BigInt(m[1]) * 10n ** BigInt(decimals) + BigInt(frac || "0");
  if (v >= 1n << 64n) throw new Error(`${s}: more than a u64 of base units`);
  return v;
}

export const when = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC") : "—");
/** The cluster's slot time in ms (`chain.js` `loadSlotTime`, at the page's start: the cluster's
 *  recent performance samples, else the generated typical one). Until it is read a slot is shown
 *  as a slot, with no time. */
export const clock = { slotMs: null };

/** A slot, and how far it is from the slot `now`. */
export const slotWhen = (slot, now) => slotWords(slot, { now, slotMs: clock.slotMs });

/** The one line every value carries: who vouched for it, and what that means. */
export function trust(seats, labels = {}) {
  const list = (Array.isArray(seats) ? seats : [seats]).filter(Boolean);
  return h("div", { class: "trust" }, list.length ? ["Vouched for by seat", list.length > 1 ? "s " : " ", list.map((s, i) => [i ? ", " : "", h("span", { class: "addr" }, s), labels[s] ? ` (${labels[s]})` : ""])] : "No seat vouched for this.",
    ". A value here is exactly as trustworthy as that seat: the chain checked the seat's signature and the server's TLS key, not the seat's honesty, and a seat whose operator also proves can forge alone.");
}

/** A status line with the RPC calls counted. */
export function statusLine(el, rpc) {
  let msg = "", wait = null;
  const paint = () => { el.textContent = [msg, wait].filter(Boolean).join(" · ") + (rpc ? ` · ${rpc.calls} RPC reads` : ""); };
  return { set: (s) => { msg = s; paint(); }, wait: (w) => { wait = w; paint(); }, paint };
}

export function saveFile(name, bytes, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
