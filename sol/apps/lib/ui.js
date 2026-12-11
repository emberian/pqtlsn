// DOM helpers for the demo pages. Every node is built with textContent: names in a lockfile, a
// server's bytes, an address in the URL are all someone else's.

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

export const kv = (rows) => h("table", { class: "kv" }, rows.filter(Boolean).map(([k, ...v]) => h("tr", {}, h("td", {}, k), h("td", { class: "wrap" }, v))));
export const table = (head, rows) => h("table", {}, h("tr", {}, head.map((x) => h("th", {}, x))), rows);
export const yes = (ok, what) => h("span", { class: ok ? "ok" : ok === false ? "bad" : "dim" }, ok ? `✓ ${what}` : ok === false ? `✗ ${what}` : `· ${what}`);
export const addr = (a, href) => (a ? (href ? h("a", { href, class: "addr" }, a) : h("span", { class: "addr" }, a)) : h("span", { class: "dim" }, "none"));
export const short = (a) => (a ? `${a.slice(0, 4)}…${a.slice(-4)}` : "—");

/** DREGG (or any 6-decimal token) base units in words. */
export function tokens(n, decimals = 6, sym = "DREGG") {
  if (n == null) return "—";
  const d = 10n ** BigInt(decimals), big = BigInt(n);
  const frac = (big % d).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${big / d}${frac ? "." + frac : ""} ${sym}`;
}
/** Whole DREGG (a decimal string) to base units. */
export function units(s, decimals = 6) {
  const m = /^\s*([0-9]+)(?:\.([0-9]*))?\s*$/.exec(String(s));
  if (!m) throw new Error(`${s}: not an amount`);
  const frac = (m[2] || "").padEnd(decimals, "0");
  if (frac.length > decimals) throw new Error(`${s}: at most ${decimals} decimals`);
  return BigInt(m[1]) * 10n ** BigInt(decimals) + BigInt(frac || "0");
}

export const when = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC") : "—");
export function slotWhen(slot, now) {
  const s = Number(slot);
  if (!s) return "—";
  if (!now) return `slot ${s}`;
  const dt = Math.round((s - now) * 0.4), a = Math.abs(dt);
  const span = a < 120 ? `${a} s` : a < 7200 ? `${(a / 60) | 0} min` : a < 172800 ? `${(a / 3600).toFixed(1)} h` : `${(a / 86400).toFixed(1)} days`;
  return `slot ${s} (≈ ${dt >= 0 ? "in " + span : span + " ago"})`;
}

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
