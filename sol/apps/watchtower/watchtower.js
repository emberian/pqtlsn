// The watchtower page: a program's lockfile attestations read from the chain and checked here
// (docs/LOCKFILE_ATTESTATION.md, "What a reader checks"), and a new one created from a Cargo.lock
// with the visitor's wallet. Reads go through the explorer's queue (one call in flight, cached);
// a lookup costs at most 6 calls plus one per 100 readings. Every instruction is built by
// ../lib/lockfile.js, checked against the Rust client.

import { $, h, kv, table, yes, addr, short, tokens, units, slotWhen, when, trust, statusLine, saveFile } from "../lib/ui.js";
import { clusterFromQuery, clusterBanner, customSetup, loadLayouts, freshAccounts, checkGenesis, wallets, connect, localKey, sendAll, refusals, explorerLink, pda, ata } from "../lib/chain.js";
import { parseLock, entriesDigest, postBatches, heapLen, AttIx, artifactAddress, seatReadingAddress, decodeAttestation, decodeFlag, decodeProgramData, decodeProgramAccount, artifactKey } from "../lib/lockfile.js";
import { decode, b58encode, b58decode, b64decode, hex, eq, ascii, utf8 } from "../explorer/codec.js";
import { readingOf } from "../explorer/sentry.js";
import { rpc as rawRpc } from "../solana.js";

const LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const q = new URLSearchParams(location.search);
const frag = new URLSearchParams(location.hash.slice(1));
const manifest = JSON.parse($("manifest").textContent);
let st, C, L, S, ix, signer = null, lock = null;

refusals.words = {
  1: "ACCOUNT: an account is not the one expected", 2: "TERMS: the terms are refused (seats 1 to 8, quorum 1 to seats, a deadline, a watch pool needs a flag bounty and watch slots)",
  3: "STATE", 4: "NOT_PAYER", 5: "FULL", 6: "ORDER: an entry out of order or not a crates.io name and version", 7: "INDEX", 8: "SENTRY", 9: "SUBJECT", 10: "SEAT: not an accepted seat",
  11: "COUNTED: that seat already counted", 12: "NOT_WANTED", 13: "INCOMPLETE: not every entry posted", 14: "NOT_YET", 15: "TOKEN", 16: "PROGRAM: the subject is not an executable program, or its ProgramData is not its own", 17: "LATE",
};

/** The seats this site knows, in words (anything else is shown by address alone). */
const seatLabel = () => (!C.custom && C.name === "devnet" && C.services.seat ? { [C.services.seat]: "the project's devnet seat, on ember's machine bb2" } : {});

async function main() {
  C = clusterFromQuery(q, (w) => st?.wait(w));
  st = statusLine($("status"), C.rpc);
  $("rpc").value = C.url || "";
  $("rpc").onchange = () => { const p = new URLSearchParams(location.search); p.set("rpc", $("rpc").value.trim()); location.search = p.toString(); };
  $("cluster-notice").replaceChildren(clusterBanner(C, "Solana devnet, the demo deployment. Its program ids, its test DREGG and every account here change without notice when the code moves (sol/DEVNET.md); nothing on devnet is worth money. Research code, not audited.", h));
  if (C.custom) $("cluster-notice").classList.add("custom");
  if (C.custom && !C.entered) { customSetup($("view"), C, ["lockfile", "sentry"], h); $("create").classList.add("hidden"); st.set("a custom deployment: enter it below"); return; }
  if (!C.programs.lockfile || !C.url) { st.set("No lockfile program on this cluster (or no endpoint): nothing to read."); return; }
  st.set("loading the layouts");
  ({ L, S } = await loadLayouts(manifest));
  ix = new AttIx({ program: C.programs.lockfile, mint: C.mint, pda });
  await checkGenesis(C);
  $("seats").value = C.services.seat || "";
  $("osv").value = C.services.osvSentry || "";
  $("look").onclick = () => { location.hash = `#program=${$("target").value.trim()}`; };
  window.addEventListener("hashchange", () => route());
  setupCreate();
  await route();
}

async function route() {
  const f = new URLSearchParams(location.hash.slice(1));
  const t = f.get("attestation") || f.get("program");
  if (!t) { st.set("Enter a program id to see its attestations, or attest one below."); return; }
  $("target").value = t;
  try { await lookup(t); } catch (e) { st.set(`error: ${e.message}`); console.error(e); }
}

// --- reading -------------------------------------------------------------------------------------

async function attestationsOf(target) {
  const A = S.lockfile.attestation;
  const [acc] = await C.rpc.accounts([target]);
  if (acc && acc.owner === C.programs.lockfile && ascii(acc.data.subarray(0, 8)) === A.magic) return { subject: null, list: [{ address: target, data: acc.data }] };
  const filters = [{ memcmp: { offset: 0, bytes: b58encode(utf8(A.magic)) } }, { memcmp: { offset: A.fields.find((x) => x.name === "SUBJECT").at, bytes: target } }];
  const r = await C.rpc.call("getProgramAccounts", [C.programs.lockfile, { encoding: "base64", commitment: "confirmed", filters, withContext: true }], { slotOf: (v) => v?.context?.slot });
  const list = (Array.isArray(r) ? r : r.value).map((a) => ({ address: a.pubkey, data: b64decode(a.account.data[0]) }));
  return { subject: target, programAccount: acc, list };
}

async function lookup(target) {
  const view = $("view");
  view.replaceChildren(h("p", { class: "dim" }, "reading…"));
  st.set(`reading the attestations of ${target}`);
  const { subject, list } = await attestationsOf(target);
  const slot = await C.rpc.slot();
  if (!list.length) {
    view.replaceChildren(h("h2", {}, `No attestation of ${target}`), h("p", {}, "Nobody has attested this program's dependencies on this cluster. You can, below."));
    $("subject").value = target; $("subject").dispatchEvent(new Event("change"));
    st.set("none found");
    return;
  }
  const parts = [h("h2", {}, `${list.length} attestation${list.length > 1 ? "s" : ""} of ${subject || "this address"}`)];
  for (const a of list.sort((x, y) => (decodeAttestation(y.data, S)?.createdSlot > decodeAttestation(x.data, S)?.createdSlot ? 1 : -1))) parts.push(await renderAttestation(a.address, a.data, slot));
  view.replaceChildren(...parts);
  st.set(`read ${list.length} attestation${list.length > 1 ? "s" : ""}`);
}

/** Every reader check and every entry of one attestation. */
async function renderAttestation(address, data, slot) {
  const a = decodeAttestation(data, S);
  if (!a) return h("div", { class: "card" }, h("p", { class: "warn" }, `${address}: a layout this page does not know (not decoded).`));
  const sentryAdmin = C.services.sentryAdmin;
  const knownSentry = sentryAdmin ? b58encode((await pda([utf8("sentry"), b58decode(sentryAdmin)], C.programs.sentry))[0]) : null;
  const programData = b58encode(await ix.programData(a.subject));
  // One read: the subject, its ProgramData, the sentry, the accepted seats.
  const head = [a.subject, programData, a.sentry, ...a.seats];
  const [subj, pdAcc, sentryAcc, ...seatAccs] = await C.rpc.accounts(head);
  const pd = pdAcc && pdAcc.owner === LOADER ? decodeProgramData(pdAcc.data) : null;
  const progOk = subj && subj.owner === LOADER && decodeProgramAccount(subj.data) === programData;
  // One read per 100: each accepted seat's reading of each entry, and each entry's artifact.
  const readAddrs = [], artAddrs = [];
  for (const e of a.entries) {
    const art = b58encode(await artifactAddress(pda, a.sentryProgram, a.sentry, e.crate, e.version));
    artAddrs.push(art);
    for (const s of a.seats) readAddrs.push(b58encode(await seatReadingAddress(pda, a.sentryProgram, b58decode(art), s)));
  }
  const both = await C.rpc.accounts([...readAddrs, ...artAddrs]);
  const readings = both.slice(0, readAddrs.length), arts = both.slice(readAddrs.length);
  // The flags: one listing.
  const F = S.lockfile.flag;
  const fr = await C.rpc.call("getProgramAccounts", [C.programs.lockfile, { encoding: "base64", commitment: "confirmed", withContext: true,
    filters: [{ memcmp: { offset: 0, bytes: b58encode(utf8(F.magic)) } }, { memcmp: { offset: F.fields.find((x) => x.name === "ATTESTATION").at, bytes: address } }] }], { slotOf: (v) => v?.context?.slot });
  const flags = (Array.isArray(fr) ? fr : fr.value).map((x) => ({ address: x.pubkey, ...decodeFlag(b64decode(x.account.data[0]), S, a.seats) })).filter((x) => x.kind);

  const D = entriesDigest(a.entries);
  const digestOk = a.posted === a.nEntries && eq(D, a.digest);
  const alarms = arts.map((x, i) => (x ? { i, alarm: decode(S.sentry.artifact, x.data).ALARM } : null)).filter((x) => x && x.alarm);
  // Each check's verdict (true, false, or null: nothing to compare), shown below and summed up in
  // the badge: the badge is green only when the page is.
  const sentryOk = knownSentry ? a.sentry === knownSentry && !!sentryAcc : null;
  const authorityOk = a.authoritySigned && pd ? pd.authority === a.authority : null;
  const deployOk = pd ? pd.slot === a.deploySlot : a.deploySlot === 0n ? null : false;
  const verdict = { state: a.state, fails: [
    !progOk && "not an upgradeable program", sentryOk === false && "another sentry", authorityOk === false && "authority changed", deployOk === false && "redeployed since",
    !digestOk && a.posted === a.nEntries && "digest differs", alarms.length && "registry alarm", a.state === "FAILED" && "a checksum mismatch",
  ].filter(Boolean), unknown: [sentryOk === null && "no known sentry to compare", deployOk === null && "no ProgramData"].filter(Boolean) };
  const L1 = (k, v) => [k, v];
  const checks = [
    L1("1. owner", yes(true, `an account of the lockfile attestation program ${C.programs.lockfile} (this cluster's)`)),
    L1("   subject", [yes(progOk, progOk ? "an upgradeable program, ProgramData its own" : "not an upgradeable program whose ProgramData is its own"), " ", addr(a.subject)]),
    L1("2. sentry", [yes(sentryOk, knownSentry ? (a.sentry === knownSentry ? "the crates.io sentry this site knows" : "another sentry than the one this site knows") : "no sentry known here to compare"), " ", addr(a.sentry, explorerLink(C, "sentry")),
      sentryAcc ? h("span", { class: "dim" }, ` (${sentryWords(sentryAcc.data)})`) : h("span", { class: "bad" }, " (no such account)")]),
    L1("3. seats, quorum", [`${a.quorum} of ${a.seats.length} accepted seat${a.seats.length > 1 ? "s" : ""} must agree per entry: `, a.seats.map((s, k) => [k ? ", " : "", h("a", { href: explorerLink(C, `seat/${s}`), class: "addr" }, s), seatLabel()[s] ? ` (${seatLabel()[s]})` : "", seatAccs[k] ? "" : h("span", { class: "dim" }, " (closed)")])]),
    L1("4. state", h("b", { class: a.state === "COMPLETE" ? "ok" : a.state === "FAILED" ? "bad" : "warn" }, `${a.state}${a.state === "OPEN" ? `: ${a.present} of ${a.nEntries} entries present, waiting for keepers until ${slotWhen(a.deadlineSlot, slot)}` : ""}`)),
    L1("5. the owner's statement", a.authoritySigned
      ? yes(authorityOk, pd ? (pd.authority === a.authority ? `signed by the upgrade authority ${a.authority}, still the program's` : `signed by ${a.authority}, but the program's authority is now ${pd.authority || "none (immutable)"}`) : "signed by the then upgrade authority (the ProgramData is gone)")
      : yes(null, `not signed by the program's upgrade authority (paid by ${a.payer}: anyone may attest about any program)`)),
    L1("6. not redeployed since", pd ? yes(deployOk, deployOk ? `deployed at slot ${a.deploySlot}, as when attested` : `deployed again at slot ${pd.slot} (attested at ${a.deploySlot}): this list describes an older build`) : yes(deployOk, "no ProgramData to compare")),
    L1("7. entries digest D", [yes(digestOk, digestOk ? "recomputed here from the posted entries: equal" : a.posted < a.nEntries ? "not every entry posted yet" : "recomputed here, and it differs from the stored one"), " ", h("span", { class: "hash" }, hex(a.digest)),
      lock ? [" ", yes(eq(entriesDigest(lock.entries), a.digest), eq(entriesDigest(lock.entries), a.digest) ? "equals the Cargo.lock loaded below" : "differs from the Cargo.lock loaded below")] : h("span", { class: "dim" }, " (load a Cargo.lock below to compare it with yours)")]),
    L1("8. registry alarms", alarms.length ? h("span", { class: "bad" }, alarms.map((x) => `${a.entries[x.i].crate} ${a.entries[x.i].version}: CHANGED or REPUBLISHED on crates.io (two readings disagreed)`).join("; ")) : yes(true, "none on any entry's artifact")),
    L1("9. flags", flags.length ? h("span", { class: "warn" }, `${flags.length} (below)`) : yes(null, "none recorded (no flag proves nothing: nobody may have looked)")),
  ];
  const money = kv([
    ["paid by", addr(a.payer)],
    ["bounty", `${tokens(a.bounty)} per missing reading; ${tokens(a.paid)} paid, ${tokens(a.owed)} still owed`],
    ["watch", a.osvSentry ? `yanks and OSV advisories (OSV sentry ${short(a.osvSentry)}); flag bounty ${tokens(a.flagBounty)}, pool ${tokens(a.watchPool)}${a.watchUntil ? `, until ${slotWhen(a.watchUntil, slot)}` : ""}` : "yanks only (no OSV sentry named)"],
    ["created", slotWhen(a.createdSlot, slot)],
    ["others", a.others ? `${a.others} git or other-registry dependencies the payer declared, not attested` : "none declared"],
    ["lockfile SHA-256", h("span", { class: "hash" }, `${hex(a.lockfileSha256)} (the payer's statement, not checked on-chain)`)],
  ]);
  const rows = a.entries.map((e, i) => {
    const cells = a.seats.map((s, k) => {
      const r = readings[i * a.seats.length + k];
      if (!r) return h("div", { class: "dim" }, `${short(s)}: no reading`);
      const sr = decode(S.sentry.seat_reading, r.data);
      const rd = readingOf(sr.READING, S.sentry);
      const same = rd && hex(e.checksum) === rd.checksum;
      return h("div", {}, yes(same, `${short(s)} ${same ? "read this checksum" : `read ${rd ? rd.checksum.slice(0, 12) + "…" : "?"}`}`), " ",
        rd?.request ? h("a", { href: explorerLink(C, `request/${rd.request}`), title: "open the reading's response from the ledger, in the explorer" }, "evidence") : "",
        h("span", { class: "dim" }, ` ${rd?.date ? when(Number(rd.date)) : ""}${e.seatBits & (1 << k) ? "" : " · not counted yet"}${rd?.yanked ? " · yanked when read" : ""}`));
    });
    const fl = flags.filter((f) => f.index === i);
    return h("tr", {}, h("td", {}, `${e.crate} ${e.version}`), h("td", { class: e.state === "PRESENT" ? "ok" : e.state === "MISMATCH" ? "bad" : "dim" }, e.state),
      h("td", { class: "hash" }, hex(e.checksum).slice(0, 16) + "…"), h("td", {}, cells), h("td", {}, fl.map((f) => h("div", { class: "warn" }, `${f.kind}${f.id ? " " + f.id : ""}${f.confirmed ? "" : " (not confirmed)"}${f.latestListed ? "" : " (no longer listed)"}`))));
  });
  const flagRows = flags.map((f) => {
    const e = a.entries[f.index];
    return h("div", { class: "card" }, h("b", { class: "warn" }, `${f.kind} ${e ? `${e.crate} ${e.version}` : `entry ${f.index}`}${f.id ? `: ${f.id}` : ""}`),
      kv([
        ["what it means", f.kind === "YANKED" ? "crates.io said this version is yanked (its author withdrew it). The files are still the registry's; a reader decides what a yank means for it." : "OSV lists an advisory for this version. An advisory for a crate is not a vulnerability in the program: it may not use the affected code."],
        ["confirmed", f.confirmed ? `yes, by ${a.quorum} accepted seat${a.quorum > 1 ? "s" : ""}, ${slotWhen(f.confirmedSlot, slot)}` : `not yet (${f.evidence.length} of ${a.quorum})`],
        ["evidence", f.evidence.map((v) => h("div", {}, `seat ${short(v.seat)}: server Date ${when(v.date)}, `, h("a", { href: explorerLink(C, `request/${v.request}`) }, "the reading"), `, requester ${short(v.requester)}`))],
        ["latest reading", `${f.latestListed ? "still shows it" : "no longer shows it (the history stays)"}, server Date ${when(f.latestDate)}${f.latestSeat ? `, seat ${short(f.latestSeat)}` : ""}`],
        ["paid", tokens(f.paid)],
      ]), trust(f.evidence.map((v) => v.seat), seatLabel()));
  });
  const link = shareLink(address);
  const badge = badgeSvg(a, flags, slot, verdict);
  return h("div", { class: "card", id: `att-${address}` },
    h("h3", {}, "Attestation ", h("a", { href: link, class: "addr" }, address)),
    kv(checks), money,
    trust(a.seats, seatLabel()),
    h("h3", {}, `Entries (${a.posted} of ${a.nEntries} posted)`),
    table(["crate version", "state", "checksum (the lockfile's)", "each accepted seat's reading", "flags"], rows),
    flags.length ? [h("h3", {}, "Flags"), flagRows] : null,
    h("h3", {}, "Share it"),
    h("p", {}, "This attestation, checked again in the reader's own browser: ", h("a", { href: link }, link)),
    h("p", {}, h("img", { src: URL.createObjectURL(new Blob([badge], { type: "image/svg+xml" })), alt: /aria-label="([^"]*)"/.exec(badge)[1] }), " ",
      h("button", { onclick: () => saveFile(`lockfile-attestation-${address.slice(0, 8)}.svg`, badge, "image/svg+xml") }, "save the badge (SVG)")),
    h("pre", {}, `[![lockfile attestation](lockfile-attestation-${address.slice(0, 8)}.svg)](${link})`),
    h("p", { class: "notice" }, `The badge is a picture of what the chain said at slot ${slot}, and of the checks above as this page made them then: green only when the attestation is COMPLETE and none of them failed${verdict.fails.length ? ` (now it is red: ${verdict.fails.join(", ")})` : verdict.unknown.length ? ` (now it is grey: ${verdict.unknown.join(", ")})` : ""}. It does not change by itself. ${BADGE_LIMITS} What makes it worth anything is the link under it: the reader's browser reads the chain again and runs every check above. Commit the SVG next to your README with that markdown, and anyone who doubts it clicks.`));
}

function sentryWords(d) {
  const T = S.sentry.sentry;
  if (ascii(d.subarray(0, 8)) !== T.magic) return "not a sentry";
  const s = decode(T, d);
  return `${s.SOURCE === S.sentry.consts.SOURCE_CRATES_IO ? "crates.io" : s.SOURCE === S.sentry.consts.SOURCE_OSV ? "OSV" : "source " + s.SOURCE} at ${ascii(s.NAME.subarray(0, s.NAME_LEN))}, ${s.N_KEYS} pinned TLS key${s.N_KEYS === 1 ? "" : "s"}, admin ${short(b58encode(s.ADMIN))}`;
}

function shareLink(attestation) {
  const p = new URLSearchParams();
  if (C.name !== "devnet") p.set("cluster", C.name);
  if (q.get("rpc")) p.set("rpc", q.get("rpc"));
  const base = location.origin + location.pathname;
  return `${base}${p.toString() ? "?" + p : ""}#attestation=${attestation}`;
}

/** What an attestation, and so its badge, says nothing about. */
const BADGE_LIMITS = "It covers the crates.io entries of the lockfile as the accepted seats read them; not the program's own source, its path, git or other-registry dependencies, nor whether the deployed build was made from this lockfile.";

/** A flat badge, drawn here from the attestation as read and the page's own verdict on it: red when
 *  any reader check failed, grey when one had nothing to compare or the attestation is not
 *  COMPLETE, amber for a confirmed flag, green otherwise. */
export function badgeSvg(a, flags, slot, verdict) {
  const confirmed = flags.filter((f) => f.confirmed).length;
  const fails = verdict.fails, unknown = verdict.unknown;
  const right = fails.length ? `fails: ${fails.join(", ")}`
    : `${a.state.toLowerCase()} · ${a.nEntries} crates${confirmed ? ` · ${confirmed} flag${confirmed > 1 ? "s" : ""}` : ""}${a.state === "COMPLETE" && unknown.length ? " · unchecked" : ""}`;
  const left = "lockfile attested";
  const color = fails.length || a.state === "FAILED" ? "#b3261e" : a.state !== "COMPLETE" || unknown.length ? "#757575" : confirmed ? "#b07800" : "#2e7d32";
  const w = (s) => Math.round(s.length * 6.6 + 12);
  const lw = w(left), rw = w(right);
  const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  const title = `${left}: ${right} (sol-pqtlsn, ${C.name}, slot ${slot}${unknown.length ? `; not checked: ${unknown.join(", ")}` : ""}). ${BADGE_LIMITS}`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${lw + rw}" height="20" role="img" aria-label="${esc(left)}: ${esc(right)}"><title>${esc(title)}</title><rect width="${lw}" height="20" fill="#555"/><rect x="${lw}" width="${rw}" height="20" fill="${color}"/><g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle"><text x="${lw / 2}" y="14">${esc(left)}</text><text x="${lw + rw / 2}" y="14">${esc(right)}</text></g></svg>`;
}

// --- creating ------------------------------------------------------------------------------------

function log(s, cls) { $("progress").append(h("div", { class: cls }, s)); }

function setupCreate() {
  const take = async (text, bytes) => {
    try {
      lock = parseLock(text, bytes);
      const D = entriesDigest(lock.entries);
      $("lock-summary").replaceChildren(kv([
        ["crates.io entries", `${lock.entries.length} (attested)`],
        ["path crates", lock.paths.length ? `${lock.paths.length}: ${lock.paths.join(", ")} (your own source tree: a verified build covers it, not this)` : "none"],
        ["others", lock.others.length ? h("span", { class: "warn" }, `${lock.others.length} git or other-registry packages, not attested: ${lock.others.map((o) => `${o[0]} ${o[1]}`).join(", ")}`) : "none"],
        ["entries digest D", h("span", { class: "hash" }, hex(D))],
        ["file SHA-256", h("span", { class: "hash" }, hex(lock.sha256))],
      ]));
      if (lock.entries.length === 0) throw new Error("no crates.io entry: nothing to attest");
      ready();
      if ($("target").value) route();
    } catch (e) { $("lock-summary").replaceChildren(h("p", { class: "bad" }, e.message)); lock = null; ready(); }
  };
  const fromFile = async (f) => { const b = new Uint8Array(await f.arrayBuffer()); await take(new TextDecoder().decode(b), b); };
  $("file").onchange = () => $("file").files[0] && fromFile($("file").files[0]);
  $("paste").oninput = () => $("paste").value.trim() && take($("paste").value);
  const drop = $("drop");
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); const f = e.dataTransfer.files[0]; if (f) fromFile(f); };
  $("subject").onchange = () => subjectInfo().catch((e) => $("subject-info").replaceChildren(h("p", { class: "bad" }, e.message)));
  for (const id of ["seats", "quorum", "bounty", "deadline", "osv"]) $(id).oninput = ready;
  wallets().then((ws) => {
    $("wallet-list").replaceChildren(...(ws.length ? ws.map((w, i) => h("option", { value: String(i) }, w.name)) : [h("option", { value: "" }, "no Wallet Standard wallet found in this browser")]));
    $("connect").disabled = !ws.length;
    $("connect").onclick = async () => {
      try {
        signer = await connect(ws[Number($("wallet-list").value)], C);
        const lamports = (await rawRpc(C.url, "getBalance", [signer.address, { commitment: "confirmed" }])).value;
        $("wallet").replaceChildren(addr(signer.address), ` · ${(lamports / 1e9).toFixed(4)} SOL`, lamports < 20_000_000 && C.services.faucet ? [" · ", h("a", { href: C.services.faucet }, "get devnet SOL")] : "");
        subjectInfo().catch(() => {});
        ready();
      } catch (e) { $("wallet").textContent = `not connected: ${e.message}`; }
    };
  });
  $("attest").onclick = () => attest().catch((e) => { log(`stopped: ${e.message}`, "bad"); console.error(e); ready(); });
  // What was entered while the page loaded.
  if ($("paste").value.trim()) take($("paste").value);
  if ($("subject").value.trim()) $("subject").onchange();
}

let subject = null;
async function subjectInfo() {
  const id = $("subject").value.trim();
  subject = null;
  if (!id) return ready();
  const pdAddr = b58encode(await ix.programData(id));
  const [p, pdAcc] = await freshAccounts(C.rpc, [id, pdAddr]);
  if (!p || !p.executable || p.owner !== LOADER || decodeProgramAccount(p.data) !== pdAddr) throw new Error(`${id} is not an upgradeable program on this cluster (the attestation program refuses it: PROGRAM)`);
  const pd = pdAcc && decodeProgramData(pdAcc.data);
  subject = { id, authority: pd?.authority || null, slot: pd?.slot };
  const mine = signer && subject.authority === signer.address;
  $("subject-info").replaceChildren(kv([
    ["upgrade authority", subject.authority ? addr(subject.authority) : "none (immutable)"],
    ["deployed at", `slot ${subject.slot}`],
    ["your statement?", mine ? yes(true, "your wallet is the upgrade authority: it signs as such, and readers see authority_signed") : yes(null, "your wallet is not the upgrade authority: you attest as a third party (allowed; readers see who paid)")],
  ]));
  ready();
}

function terms() {
  const seats = $("seats").value.split(",").map((s) => s.trim()).filter(Boolean);
  seats.forEach((s) => { if (b58decode(s).length !== 32) throw new Error(`${s}: not an address`); });
  const quorum = Number($("quorum").value);
  if (!seats.length || seats.length > 8) throw new Error("one to eight accepted seats");
  if (!Number.isInteger(quorum) || quorum < 1 || quorum > seats.length) throw new Error("quorum: 1 to the number of seats");
  const deadlineSlots = BigInt($("deadline").value.trim());
  if (deadlineSlots <= 0n) throw new Error("a deadline of at least one slot");
  const osv = $("osv").value.trim();
  return { subject: subject.id, quorum, seats, bounty: units($("bounty").value), deadlineSlots, flagBounty: 0n, watchPool: 0n, watchSlots: 0n, osvSentry: osv || null };
}

function ready() {
  let why = !lock ? "load a Cargo.lock" : !subject ? "name a program" : !signer ? "connect a wallet" : null;
  if (!why) try { terms(); } catch (e) { why = e.message; }
  $("attest").disabled = !!why;
  $("attest").title = why || "";
}

async function attest() {
  $("attest").disabled = true;
  $("progress").replaceChildren();
  const t = terms();
  if (!C.services.sentryAdmin) throw new Error("this page knows no crates.io sentry on this cluster: attest with pqtlsn-registry-sentry's CLI");
  const sentry = b58encode((await pda([utf8("sentry"), b58decode(C.services.sentryAdmin)], C.programs.sentry))[0]);
  const keeperServes = t.seats.includes(C.services.seat);
  // What is already recorded: each accepted seat's reading of each entry (counted for free while
  // POSTING). A reading that names another checksum would make the attestation FAILED at once.
  log(`checking which readings crates.io already gave (${lock.entries.length} entries × ${t.seats.length} seats)`);
  const fillable = [];
  const addrs = [];
  for (let i = 0; i < lock.entries.length; i++) {
    const e = lock.entries[i];
    const art = await artifactAddress(pda, C.programs.sentry, sentry, e.crate, e.version);
    for (const s of t.seats) addrs.push({ i, s, at: b58encode(await seatReadingAddress(pda, C.programs.sentry, art, s)) });
  }
  const accs = await C.rpc.accounts(addrs.map((x) => x.at));
  for (let j = 0; j < addrs.length; j++) {
    if (!accs[j]) continue;
    const sr = decode(S.sentry.seat_reading, accs[j].data);
    const rd = readingOf(sr.READING, S.sentry);
    const e = lock.entries[addrs[j].i];
    if (rd.checksum !== hex(e.checksum)) throw new Error(`seat ${addrs[j].s} already read ${e.crate} ${e.version} from crates.io with checksum ${rd.checksum}, and your lockfile says ${hex(e.checksum)}: this attestation would be FAILED at once. Check the lockfile (or crates.io: a republished version?)`);
    fillable.push({ index: addrs[j].i, at: addrs[j].at, requester: b58encode(sr.REQUESTER) });
  }
  const missing = lock.entries.length * t.quorum - countFilled(fillable, t.quorum);
  const deposit = BigInt(missing) * t.bounty;
  const accountLen = S.lockfile.attestation.len + lock.entries.length * S.lockfile.entry.len + heapLen(lock.entries);
  const rent = await rawRpc(C.url, "getMinimumBalanceForRentExemption", [accountLen]);
  log(`${fillable.length} readings already recorded; ${missing} missing. You deposit ${tokens(deposit)} (bounty ${tokens(t.bounty)} × ${missing}) and lock ${(rent / 1e9).toFixed(5)} SOL of rent for ${accountLen} bytes, returned when you close it.`);
  if (!keeperServes && C.name === "devnet" && !C.custom) log(`None of your seats is the project's keeper's (${C.services.seat}): the devnet keeper will not fill this one. Someone running pqtlsn-registry-sentry keep-wanted for your seats must.`, "warn");
  const att = await localKey();
  const authority = subject.authority === signer.address ? signer.address : null;
  const create = await ix.create(signer.address, att.address, sentry, t, lock, authority);
  const txs = [[ix.createAccount(signer.address, att.address, rent, accountLen), create]], labels = ["create"];
  const extra = [[att]];
  for (const b of postBatches(lock.entries, 900)) { txs.push([ix.post(signer.address, att.address, b)]); labels.push(`post ${b[0]} entries`); }
  for (let k = 0; k < fillable.length; k += 5) {
    const group = [];
    for (const f of fillable.slice(k, k + 5)) group.push(await ix.fill(att.address, f.at, await ata(f.requester, C.mint), f.index));
    txs.push(group);
    labels.push(`count ${group.length} recorded readings`);
  }
  txs.push([await ix.createAta(signer.address, signer.address), await ix.seal(signer.address, att.address, await ata(signer.address, C.mint))]);
  labels.push("seal");
  log(`attestation ${att.address}: ${txs.length} transactions (${labels.join(", ")}). Your wallet asks once per group of 8.`);
  // What leaves the wallet, per group: the account's rent (a System CreateAccount, counted from the
  // instruction) and the deposit escrow's at Create; the deposit at Seal, which the program computes
  // then and which is at most a bounty for every reading of every entry.
  const most = BigInt(lock.entries.length * t.quorum) * t.bounty;
  for (let g = 0; g < txs.length; g += 8) {
    const hasCreate = g === 0, hasSeal = g + 8 >= txs.length;
    const spend = { tokens: hasSeal ? most : 0n, rentBytes: hasCreate ? [165] : [],
      words: `${hasCreate ? `Create attestation ${att.address} about ${t.subject} (its account's rent, ${(rent / 1e9).toFixed(5)} SOL, and its deposit escrow's come back when you close it)` : `Continue attestation ${att.address}`}${hasSeal ? `; Seal it, which moves the deposit (${tokens(deposit)} now, at most ${tokens(most)} if readings vanish meanwhile) into its escrow` : ""}.` };
    await sendAll(C, signer, txs.slice(g, g + 8), { spend, extra: extra.slice(g, g + 8), onSent: (i, sig) => log(h("span", {}, `✓ ${labels[g + i]} `, h("a", { href: `https://explorer.solana.com/tx/${sig}?cluster=${C.name === "devnet" ? "devnet" : "custom"}` }, sig.slice(0, 16) + "…"))) });
  }
  const link = shareLink(att.address);
  log(h("span", {}, "sealed. The link to share: ", h("a", { href: link }, link)), "ok");
  history.replaceState(null, "", link);
  await watch(att.address);
}

function countFilled(fillable, quorum) {
  const per = new Map();
  for (const f of fillable) per.set(f.index, Math.min(quorum, (per.get(f.index) || 0) + 1));
  return [...per.values()].reduce((n, x) => n + x, 0);
}

/** Read the attestation every 20 s until it is no longer OPEN (each read is one call). */
async function watch(address) {
  let last = -1;
  for (;;) {
    const [acc] = await freshAccounts(C.rpc, [address]);
    const a = acc && decodeAttestation(acc.data, S);
    if (!a) { log("the attestation is gone (closed?)", "bad"); return; }
    if (a.present !== last) {
      last = a.present;
      const now = a.entries.filter((e) => e.state === "PRESENT").map((e) => `${e.crate} ${e.version}`);
      log(`${a.state}: ${a.present} of ${a.nEntries} present${now.length && a.state === "OPEN" ? ` (latest: ${now[now.length - 1]})` : ""}${a.state === "OPEN" ? ". A keeper reads crates.io through a seat for each missing entry, about one to two minutes each on devnet; this page checks every 20 s." : ""}`, a.state === "COMPLETE" ? "ok" : a.state === "FAILED" ? "bad" : "");
    }
    if (a.state !== "OPEN") { await lookup(address); return; }
    await new Promise((r) => setTimeout(r, 20000));
  }
}

main().catch((e) => { (st ? st.set : console.error)(`error: ${e.message}`); console.error(e); });
