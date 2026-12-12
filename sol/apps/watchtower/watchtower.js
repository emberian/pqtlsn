// The watchtower page: a program's lockfile attestations read from the chain and checked here
// (docs/LOCKFILE_ATTESTATION.md, "What a reader checks"), and a new one created from a Cargo.lock
// (the dependency closure of the program's package) with the visitor's wallet. Reads go through the
// explorer's queue (one call in flight, cached); a lookup costs at most 5 calls plus one per 100
// entries (their artifacts at the sentry). Every instruction and the closure are built by
// ../lib/lockfile.js, checked against the Rust client.

import { $, h, kv, table, yes, addr, short, tokens, units, slotWhen, when, trust, statusLine, saveFile } from "../lib/ui.js";
import { clusterFromQuery, bindEndpoint, clusterBanner, customSetup, loadLayouts, loadMint, loadSlotTime, freshAccounts, checkGenesis, wallets, connect, sendAll, explorerLink } from "../lib/chain.js";
import { readLock, pathPackages, manifestName, advisorySummary, entriesDigest, postBatches, postRoom, accountLen as attestationLen, AttIx, artifactAddress, decodeAttestation, decodeFlag, decodeProgramData, decodeProgramAccount } from "../lib/lockfile.js";
import { decode, owned, b58encode, b58decode, b64decode, hex, eq, utf8, isAddress, acceptWire } from "../explorer/codec.js";
import { artifactOf, sentryOf } from "../explorer/sentry.js";
import { localKey, SendError, pending, signatureFate, refusals, pda, ata, balance, rentFor, fitsLegacy, withUnitLimit, CU_MAX } from "../solana.js";

const q = new URLSearchParams(location.search);
const manifest = JSON.parse($("manifest").textContent);
let st, C, L, S, ix, signer = null, lock = null;
/** The Cargo.lock loaded below (its text and bytes) and the members' Cargo.toml files given, by
 *  package name: `lock` is the closure of the root package named there. */
let lockText = null, lockBytes = null;
const manifests = new Map();
/** The route a lookup or a watch belongs to: one of an older route commits nothing. */
let generation = 0;

refusals.words = {
  1: "ACCOUNT: an account is not the one expected", 2: "TERMS: the terms are refused (at most 8 seats and 18 entries over seats, images, platforms and provers, at least one seat or image, images and platforms together or neither, quorum 1 to the listed seats or 8 with an image, a deadline, a watch pool needs a flag bounty and watch slots)",
  3: "STATE", 4: "NOT_PAYER", 5: "FULL", 6: "ORDER: an entry out of order or not a crates.io name and version", 7: "INDEX", 8: "SENTRY: the sentry, or the artifact, is not the attestation's sentry's",
  9: "SUBJECT: the artifact is of another crate and version, or holds no reading", 10: "SEAT: neither a listed seat nor an attested one",
  11: "COUNTED: that seat, or another identity of its machine, already counted", 12: "NOT_WANTED", 13: "INCOMPLETE: not every entry posted", 14: "NOT_YET", 15: "TOKEN", 16: "PROGRAM: the subject is not an executable program, or its ProgramData is not its own", 17: "LATE",
  18: "NOTHING_NEW", 19: "KIND", 20: "EVIDENCE: the request is not a reading of this entry under the sentry's terms",
  21: "IMAGE: an attested seat whose image the attestation does not list", 22: "FLOOR: an attested seat appraised below the attestation's floors", 23: "PROVER: the reading's prover is not one the attestation lists",
  24: "PLATFORM: an attested seat of a listed image, on a platform the attestation does not list",
};

/** Whether lists `t` (seats, images, platforms, floors, provers) accept reading `rd`
 *  (explorer/sentry.js readingOf): its seat listed, or attested with its image listed AND its
 *  platform listed AND over the floors; its prover listed, if any is (pqtlsn_sol_wire::accept). */
function accepts(t, rd) {
  const a = rd.attested, f = t.floors || {};
  const seatOk = t.seats.includes(rd.seat) || (!!a && t.images.includes(a.image) && t.platforms.includes(a.platform)
    && a.status <= (f.maxStatus ?? 1) && a.tcbEval >= (f.minTcbEval ?? 0) && a.tcbDate >= (f.minTcbDate ?? 0));
  return seatOk && (!t.provers.length || t.provers.includes(rd.prover));
}

/** A flag and why, as far as it can be known: an advisory names its id (OSV's word, read notarized);
 *  a yank has no reason anyone can notarize (crates.io records none), and a yank is not a
 *  vulnerability: its author withdrew the version, for whatever reason. */
const flagWhy = (f) => (f.kind === "ADVISORY" ? `ADVISORY ${f.id || "(no id)"}: an advisory OSV lists for this version` : f.kind === "YANKED" ? "YANKED: its author withdrew this version from new resolution; crates.io records no reason, so none can be notarized (a yank is not itself a vulnerability)" : f.kind);

/** How a reading's seat counts, in words: `listed`, or attested, by its image and platform, as its
 *  machine. */
const howAccepted = (t, rd) => (t.seats.includes(rd.seat) ? "listed" : rd.attested ? `attested, image ${rd.attested.image.slice(0, 12)}… on platform ${rd.attested.platform.slice(0, 12)}…, as machine ${rd.attested.machine.slice(0, 12)}…` : "not accepted");

/** The seats this site knows, in words (anything else is shown by address alone). */
const seatLabel = () => (!C.custom && C.name === "devnet" && C.services.seat ? { [C.services.seat]: "the project's devnet seat, on ember's machine bb2" } : {});

async function main() {
  C = clusterFromQuery(q, (w) => st?.wait(w));
  st = statusLine($("status"), C.rpc);
  bindEndpoint($("rpc"), C);
  $("cluster-notice").replaceChildren(clusterBanner(C, "Solana devnet, the demo deployment. Its program ids, its test DREGG and every account here change without notice when the code moves (sol/DEVNET.md); nothing on devnet is worth money. Research code, not audited.", h));
  if (C.custom) $("cluster-notice").classList.add("custom");
  if (C.custom && !C.entered) { customSetup($("view"), C, ["lockfile", "sentry"], h); $("create").classList.add("hidden"); st.set("a custom deployment: enter it below"); return; }
  if (!C.programs.lockfile || !C.url) { st.set("No lockfile program on this cluster (or no endpoint): nothing to read."); return; }
  st.set("loading the layouts");
  ({ L, S } = await loadLayouts(manifest));
  ix = new AttIx({ program: C.programs.lockfile, mint: C.mint, pda });
  await checkGenesis(C);
  await loadMint(C);
  await loadSlotTime(C, L);
  $("seats").value = C.services.seat || "";
  $("osv").value = C.services.osvSentry || "";
  // At least a day of slots (counted at the fastest plausible slot: pqtlsn_sol_wire::timing::DAY_SLOTS).
  $("deadline").value = String(L.timing.DAY_SLOTS);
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
  const gen = ++generation;
  try { await lookup(t, gen); } catch (e) { if (gen === generation) st.set(`error: ${e.message}`); console.error(e); }
}

// --- reading -------------------------------------------------------------------------------------

async function attestationsOf(target) {
  const A = S.lockfile.attestation;
  const [acc] = await C.rpc.accounts([target]);
  if (owned(acc, C.programs.lockfile, A, { min: true })) return { subject: null, list: [{ address: target, acc }] };
  const filters = [{ memcmp: { offset: 0, bytes: b58encode(utf8(A.magic)) } }, { memcmp: { offset: A.fields.find((x) => x.name === "SUBJECT").at, bytes: target } }];
  const r = await C.rpc.call("getProgramAccounts", [C.programs.lockfile, { encoding: "base64", commitment: "confirmed", filters, withContext: true }], { slotOf: (v) => v?.context?.slot });
  const list = (Array.isArray(r) ? r : r.value).map((a) => ({ address: a.pubkey, acc: { owner: a.account.owner, data: b64decode(a.account.data[0]) } }));
  return { subject: target, programAccount: acc, list };
}

async function lookup(target, gen = generation) {
  const view = $("view");
  view.replaceChildren(h("p", { class: "dim" }, "reading…"));
  st.set(`reading the attestations of ${target}`);
  let found;
  try { found = await attestationsOf(target); } catch (e) {
    // Finding a program's attestations is the one listing this page makes (an attestation's address
    // is its creator's key, not derived from the program); one link to an attestation needs none.
    if (!e.refused && !e.limited || gen !== generation) throw e;
    view.replaceChildren(h("h2", {}, `The attestations of ${target}`), h("p", { class: "warn" }, e.refused
      ? `This endpoint does not list a program's accounts (${e.message}), so the attestations of a program cannot be found through it.`
      : `This endpoint is still rate-limiting after the page waited and retried (${e.message}), so the attestations of a program cannot be found now.`),
    h("p", {}, "An attestation's own link (", h("code", {}, "#attestation=<its address>"), ", the link its creator shares) opens without a listing, every check included. With your own endpoint (above) the search comes back."));
    st.set("cannot list attestations through this endpoint");
    return;
  }
  const { subject, list } = found;
  const slot = await C.rpc.slot();
  if (gen !== generation) return;
  if (!list.length) {
    view.replaceChildren(h("h2", {}, `No attestation of ${target}`), h("p", {}, "Nobody has attested this program's dependencies on this cluster. You can, below."));
    $("subject").value = target; $("subject").dispatchEvent(new Event("change"));
    st.set("none found");
    return;
  }
  const parts = [h("h2", {}, `${list.length} attestation${list.length > 1 ? "s" : ""} of ${subject || "this address"}`)];
  const created = (a) => decodeAttestation(a.acc, C.programs.lockfile, S)?.createdSlot;
  for (const a of list.sort((x, y) => (created(y) > created(x) ? 1 : -1))) parts.push(await renderAttestation(a.address, a.acc, slot));
  if (gen !== generation) return;
  for (const u of badgeUrls.splice(0)) URL.revokeObjectURL(u);
  badgeUrls.push(...parts.flatMap((p) => [...(p.querySelectorAll?.("img[data-badge]") || [])].map((i) => i.src)));
  view.replaceChildren(...parts);
  st.set(`read ${list.length} attestation${list.length > 1 ? "s" : ""}`);
}

/** The flags of the attestation at `address` (`a` decoded, `arts` its entries' artifacts), read at
 *  their addresses, never listed: a flag lives at ["flag", attestation, its created slot, index,
 *  kind] (`AttIx.flagAddress`), and the attestation counts the flags made (N_FLAGS), so the page
 *  reads the likely ones first (a yanked artifact's YANKED, an entry OSV listed an advisory for's
 *  ADVISORY), then the others, a hundred to a getMultipleAccounts, until it has found as many as
 *  the attestation counts. None counted: no read at all. */
async function flagsOf(address, a, arts) {
  if (!a.nFlags) return [];
  const K = S.lockfile.consts;
  const likely = [], rest = [];
  a.entries.forEach((e, i) => {
    (arts[i]?.yanked ? likely : rest).push([i, K.YANKED]);
    (e.advisory === "LISTED" ? likely : rest).push([i, K.ADVISORY]);
  });
  const found = [];
  const order = [...likely, ...rest];
  for (let k = 0; k < order.length && found.length < a.nFlags; k += 100) {
    const at = (await Promise.all(order.slice(k, k + 100).map(([i, kind]) => ix.flagAddress(address, a.createdSlot, i, kind)))).map(b58encode);
    const accs = await C.rpc.accounts(at);
    accs.forEach((acc, j) => { const f = acc && decodeFlag(acc, C.programs.lockfile, S); if (f?.kind && f.attestation === address) found.push({ address: at[j], ...f }); });
  }
  return found;
}

/** The badge images of the shown attestations: revoked when the view is drawn again. */
const badgeUrls = [];

/** Every reader check and every entry of one attestation. */
async function renderAttestation(address, acc, slot) {
  const a = decodeAttestation(acc, C.programs.lockfile, S);
  if (!a) return h("div", { class: "card" }, h("p", { class: "warn" }, `${address}: a layout this page does not know (not decoded).`));
  const sentryAdmin = C.services.sentryAdmin;
  const knownSentry = sentryAdmin ? b58encode((await pda([utf8("sentry"), b58decode(sentryAdmin)], C.programs.sentry))[0]) : null;
  const programData = b58encode(await ix.programData(a.subject));
  // One read: the subject, its ProgramData, the sentry, the accepted seats.
  const head = [a.subject, programData, a.sentry, ...a.seats];
  const [subj, pdAcc, sentryAcc, ...seatAccs] = await C.rpc.accounts(head);
  const pd = decodeProgramData(pdAcc);
  const progOk = decodeProgramAccount(subj) === programData;
  // One read per 100 entries: each entry's artifact at the attestation's sentry, which keeps the
  // version's first and latest readings (nothing on-chain is kept per seat: an entry keeps the
  // seats it counted). Only an artifact of that sentry, of that crate and version, is shown.
  const artAddrs = [];
  for (const e of a.entries) artAddrs.push(b58encode(await artifactAddress(pda, a.sentryProgram, a.sentry, e.crate, e.version)));
  const arts = (await C.rpc.accounts(artAddrs)).map((x, i) => {
    const d = owned(x, a.sentryProgram, S.sentry.artifact, { min: true });
    const art = d && artifactOf(d, S.sentry);
    return art && art.sentry === a.sentry && art.crate === a.entries[i].crate && art.version === a.entries[i].version ? art : null;
  });
  const flags = await flagsOf(address, a, arts);

  const D = entriesDigest(a.entries);
  const digestOk = a.posted === a.nEntries && eq(D, a.digest);
  const alarms = arts.map((x, i) => x?.alarm && { i, alarm: x.alarm }).filter(Boolean);
  // The Cargo.lock loaded below, read as this attestation's closure: the closure of its root.
  let mine = null;
  if (lockText) try { mine = readLock(lockText, a.root, manifests, { bytes: lockBytes }); } catch (e) { mine = { error: e.message }; }
  const osv = advisorySummary(a);
  // Each check's verdict (true, false, or null: nothing to compare), shown below and summed up in
  // the badge: the badge is green only when the page is.
  // The known sentry is the sentry program's account at ["sentry", admin]: only that program could
  // write it, at its admin's Init. The sol-pqtlsn program a sentry reads is the one its sentry
  // program was built for (SOL_PQTLSN_BASE_PROGRAM), so this site's sentry program reads this
  // site's. The attestation's own sentry program (its creator's choice) must be that program too,
  // or its seat readings are another program's.
  const sentryD = sentryAcc?.owner === C.programs.sentry && sentryAcc.data ? sentryOf(sentryAcc.data, S.sentry) : null;
  const sentryOk = knownSentry ? a.sentry === knownSentry && a.sentryProgram === C.programs.sentry : null;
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
    L1("2. sentry", [yes(sentryOk, knownSentry ? (a.sentry !== knownSentry ? "another sentry than the one this site knows"
      : a.sentryProgram !== C.programs.sentry ? `the known sentry's address, but readings of another program (${a.sentryProgram})`
      : `the crates.io sentry this site knows, reading sol-pqtlsn ${C.programs.sol}`) : "no sentry known here to compare"), " ", addr(a.sentry, explorerLink(C, "sentry")),
      sentryAcc ? h("span", { class: "dim" }, ` (${sentryD ? sentryWords(sentryD) : "not a sentry of this cluster's sentry program"})`) : h("span", { class: "bad" }, " (no such account)")]),
    L1("3. who counts", [`${a.quorum} distinct accepted seat${a.quorum > 1 ? "s" : ""} must agree per entry, fixed when it was created. Seats by address: `,
      a.seats.length ? a.seats.map((s, k) => [k ? ", " : "", h("a", { href: explorerLink(C, `seat/${s}`), class: "addr" }, s), seatLabel()[s] ? ` (${seatLabel()[s]})` : "", seatAccs[k] ? "" : h("span", { class: "dim" }, " (closed)")]) : "none",
      a.images.length ? [". Any attested seat whose image is ", a.images.map((m, k) => [k ? " or " : "", h("span", { class: "hash" }, m)]),
        ", on the platform ", a.platforms.map((m, k) => [k ? " or " : "", h("span", { class: "hash" }, m)]),
        ` (Intel TCB ${a.floors.maxStatus === 0 ? "UpToDate" : "UpToDate or SWHardeningNeeded"}${a.floors.minTcbEval ? `, evaluation ${a.floors.minTcbEval} or later` : ""}): each such seat counts as its machine, whoever runs it, so this trusts every machine running a listed image on a listed platform`] : "",
      ". Provers: ", a.provers.length ? a.provers.map((p, k) => [k ? ", " : "", h("span", { class: "addr" }, p)]) : "anyone (a reading is then as good as its seat alone)"]),
    L1("4. state", h("b", { class: a.state === "COMPLETE" ? "ok" : a.state === "FAILED" ? "bad" : "warn" }, `${a.state}${a.state === "OPEN" ? `: ${a.present} of ${a.nEntries} entries present, waiting for keepers until ${slotWhen(a.deadlineSlot, slot)}` : ""}`)),
    L1("5. the owner's statement", a.authoritySigned
      ? yes(authorityOk, pd ? (pd.authority === a.authority ? `signed by the upgrade authority ${a.authority}, still the program's` : `signed by ${a.authority}, but the program's authority is now ${pd.authority || "none (immutable)"}`) : "signed by the then upgrade authority (the ProgramData is gone)")
      : yes(null, `not signed by the program's upgrade authority (paid by ${a.payer}: anyone may attest about any program)`)),
    L1("6. not redeployed since", pd ? yes(deployOk, deployOk ? `deployed at slot ${a.deploySlot}, as when attested` : `deployed again at slot ${pd.slot} (attested at ${a.deploySlot}): this list describes an older build`) : yes(deployOk, "no ProgramData to compare")),
    L1("7. entries digest D", [yes(digestOk, digestOk ? "recomputed here from the posted entries: equal" : a.posted < a.nEntries ? "not every entry posted yet" : "recomputed here, and it differs from the stored one"), " ", h("span", { class: "hash" }, hex(a.digest)),
      mine?.error ? [" ", yes(false, `the Cargo.lock loaded below gives no closure of ${a.root}: ${mine.error}`)]
      : mine ? [" ", yes(eq(entriesDigest(mine.entries), a.digest), eq(entriesDigest(mine.entries), a.digest) ? `equals the closure of ${a.root} in the Cargo.lock loaded below`
        : `differs from the closure of ${a.root} in the Cargo.lock loaded below${mine.unread.length ? ` (read without the Cargo.toml of ${mine.unread.join(", ")}: their dev-dependencies counted; add them below)` : ""}`)]
      : h("span", { class: "dim" }, " (load a Cargo.lock below to compare it with yours)")]),
    L1("8. registry alarms", alarms.length ? h("span", { class: "bad" }, alarms.map((x) => `${a.entries[x.i].crate} ${a.entries[x.i].version}: CHANGED or REPUBLISHED on crates.io (two readings disagreed)`).join("; ")) : yes(true, "none on any entry's artifact")),
    L1("9. flags", flags.length ? h("span", { class: "warn" }, `${flags.length} (below)`) : yes(null, "none recorded (no flag proves nothing: nobody may have looked)")),
    L1("10. OSV", a.osvSentry ? h("span", { class: osv.listed ? "warn" : osv.read ? "" : "dim" }, `OSV: ${osv.read} of ${a.nEntries} entries read, ${osv.listed} with an advisory, oldest reading dated ${osv.read ? when(osv.oldest) : "—"}`)
      : yes(null, "not watched: the attestation names no OSV sentry, so no advisory is read")),
  ];
  const money = kv([
    ["the closure of", [h("b", {}, a.root || "(no root)"), ": the crates.io packages this package reaches by normal and build edges, its workspace members' dev-dependencies left out, as the payer's client computed it from the lockfile"]],
    ["paid by", addr(a.payer)],
    ["bounty", `${tokens(a.bounty)} per missing reading; ${tokens(a.paid)} paid, ${tokens(a.owed)} still owed`],
    ["watch", a.osvSentry ? `yanks and OSV advisories (OSV sentry ${short(a.osvSentry)}); flag bounty ${tokens(a.flagBounty)}, pool ${tokens(a.watchPool)}${a.watchUntil ? `, until ${slotWhen(a.watchUntil, slot)}` : ""}` : "yanks only (no OSV sentry named)"],
    ["created", slotWhen(a.createdSlot, slot)],
    ["others", a.others ? `${a.others} git or other-registry dependencies in the closure, the payer declared, not attested` : "none declared"],
    ["lockfile SHA-256", h("span", { class: "hash" }, `${hex(a.lockfileSha256)} (the payer's statement, not checked on-chain)`)],
  ]);
  const rows = a.entries.map((e, i) => {
    // The seats this entry counted (the program checked each against the lists when it counted).
    const counted = e.counted.map((s) => h("div", {}, h("span", { class: "addr", title: s }, short(s)), h("span", { class: "dim" }, a.seats.includes(s) ? " (listed)" : " (an attested seat, by its image and platform, as its machine)")));
    if (e.state === "WANTED") counted.push(h("div", { class: "dim" }, `${e.counted.length} of ${a.quorum} seats so far`));
    // The sentry's first and latest readings of the version: which seat served each, how this
    // attestation's lists take it, who proved it, and whether it names this entry's checksum.
    const art = arts[i];
    const one = (x, y) => x && y && ["request", "seat", "prover", "checksum", "date", "slot", "yanked"].every((k) => x[k] === y[k]);
    const pair = !art ? [] : one(art.first, art.latest) ? [["first and latest", art.first]] : [["first", art.first], ["latest", art.latest]];
    const readings = pair.filter(([, rd]) => rd).map(([label, rd]) => {
      const same = hex(e.checksum) === rd.checksum;
      return h("div", {}, yes(same, `${short(rd.seat)} ${same ? "read this checksum" : `read ${rd.checksum.slice(0, 12)}…`}`), " ",
        rd.request ? h("a", { href: explorerLink(C, `request/${rd.request}`), title: "open the reading's response from the ledger, in the explorer" }, "evidence") : "",
        h("span", { class: "dim" }, ` (${label}; ${accepts(a, rd) ? howAccepted(a, rd) : "not a seat and prover this attestation accepts"}; proved by ${short(rd.prover)}) ${rd.date ? when(Number(rd.date)) : ""}${rd.yanked ? " · yanked when read" : ""}`));
    });
    if (!readings.length) readings.push(h("div", { class: "dim" }, "the sentry holds no reading of this version"));
    else if (art.count > pair.length) readings.push(h("div", { class: "dim" }, `${art.count} readings recorded in all`));
    // What the latest OSV batch reading that covered it said, and when.
    const adv = flags.find((f) => f.index === i && f.kind === "ADVISORY");
    const osvCell = e.advisory === "NONE" ? h("span", { class: "ok" }, `none listed (${when(e.advisoryDate)})`)
      : e.advisory === "LISTED" ? h("span", { class: "warn" }, `listed: ${adv?.id || "(no flag recorded yet)"} (${when(e.advisoryDate)})`)
      : h("span", { class: "dim" }, e.advisory === "UNREAD" ? "unread" : e.advisory);
    const fl = flags.filter((f) => f.index === i);
    return h("tr", {}, h("td", {}, `${e.crate} ${e.version}`), h("td", { class: e.state === "PRESENT" ? "ok" : e.state === "MISMATCH" ? "bad" : "dim" }, e.state),
      h("td", { class: "hash" }, hex(e.checksum).slice(0, 16) + "…"), h("td", {}, counted), h("td", {}, readings), h("td", {}, osvCell),
      h("td", {}, fl.map((f) => h("div", { class: "warn" }, `${flagWhy(f)}${f.confirmed ? "" : " (not confirmed)"}${f.latestListed ? "" : " (no longer listed)"}`))));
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
    a.images.length ? h("p", { class: "notice" }, "This attestation also counts attested seats nobody named, by what they run: a seat whose Intel TDX quote the chain checked, running a listed image on a listed platform. Each counts as its machine (the PPID Intel's certificate names), so seat identities of one machine count once; several machines may be one operator's. Seats accepted by image tolerate a fault of one machine, not a break of the TEE, of the image or of a listed platform's firmware.") : null,
    h("h3", {}, `Entries (${a.posted} of ${a.nEntries} posted)`),
    table(["crate version", "state", "checksum (the lockfile's)", "the seats it counted", "the sentry's first and latest readings", "OSV", "flags"], rows),
    flags.length ? [h("h3", {}, "Flags"), flagRows] : null,
    h("h3", {}, "Share it"),
    h("p", {}, "This attestation, checked again in the reader's own browser: ", h("a", { href: link }, link)),
    h("p", {}, h("img", { "data-badge": "1", src: URL.createObjectURL(new Blob([badge], { type: "image/svg+xml" })), alt: /aria-label="([^"]*)"/.exec(badge)[1] }), " ",
      h("button", { onclick: () => saveFile(`lockfile-attestation-${address.slice(0, 8)}.svg`, badge, "image/svg+xml") }, "save the badge (SVG)")),
    h("pre", {}, `[![lockfile attestation](lockfile-attestation-${address.slice(0, 8)}.svg)](${link})`),
    h("p", { class: "notice" }, `The badge is a picture of what the chain said at slot ${slot}, and of the checks above as this page made them then: green only when the attestation is COMPLETE and none of them failed${verdict.fails.length ? ` (now it is red: ${verdict.fails.join(", ")})` : verdict.unknown.length ? ` (now it is grey: ${verdict.unknown.join(", ")})` : ""}. It does not change by itself. ${BADGE_LIMITS} What makes it worth anything is the link under it: the reader's browser reads the chain again and runs every check above. Commit the SVG next to your README with that markdown, and anyone who doubts it clicks.`));
}

/** A sentry (`sentryOf`) in words. */
function sentryWords(s) {
  const n = (k, one) => `${k} ${one}${k === 1 ? "" : "s"}`;
  const who = `${n(s.seats.length, "seat")} by address${s.images.length ? `, attested seats of ${n(s.images.length, "image")} on ${n(s.platforms.length, "platform")}` : ""}, ${s.provers.length ? `${n(s.provers.length, "listed prover")}` : "any prover"}`;
  return `${s.source} at ${s.name}, ${n(s.spkis.length, "pinned TLS key")}, ${who}, admin ${short(s.admin)}`;
}

function shareLink(attestation) {
  const p = new URLSearchParams();
  if (C.name !== "devnet") p.set("cluster", C.name);
  if (q.get("rpc")) p.set("rpc", q.get("rpc"));
  const base = location.origin + location.pathname;
  return `${base}${p.toString() ? "?" + p : ""}#attestation=${attestation}`;
}

/** What an attestation, and so its badge, says nothing about. */
const BADGE_LIMITS = "It covers the crates.io entries of the program package's dependency closure in its lockfile, as the accepted seats read them; not the program's own source, its path, git or other-registry dependencies, nor whether the deployed build was made from this lockfile.";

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

/** The closure of the root package named on the page in the Cargo.lock loaded, under the
 *  manifests given (sol/client/src/closure.rs), shown; `lock` is it, or null. */
function closeOver() {
  lock = null;
  if (lockText == null) { $("lock-summary").replaceChildren(); return ready(); }
  try {
    const roots = pathPackages(lockText);
    $("roots").replaceChildren(...roots.map((r) => h("option", { value: r })));
    // The default root: the lockfile's only path package.
    if (!$("root").value.trim() && roots.length === 1) $("root").value = roots[0];
    const root = $("root").value.trim();
    if (!root) throw new Error(`name the program's package: one of the lockfile's path packages (${roots.join(", ") || "it has none"})`);
    lock = readLock(lockText, root, manifests, { bytes: lockBytes, maxEntries: S.lockfile.consts.MAX_ENTRIES });
    const D = entriesDigest(lock.entries);
    $("lock-summary").replaceChildren(kv([
      ["root package", h("b", {}, lock.root)],
      ["crates.io entries", `${lock.entries.length} of the lockfile's ${lock.lockfileEntries}: what ${lock.root} reaches by normal and build edges (attested)`],
      ["path crates", lock.paths.length ? `${lock.paths.length}: ${lock.paths.join(", ")} (your own source tree: a verified build covers it, not this)` : "none"],
      ["dev-dependencies", lock.unread.length
        ? h("span", { class: "warn" }, `The Cargo.toml of ${lock.unread.join(", ")} was not given: ${lock.unread.length > 1 ? "their" : "its"} dev-dependencies are counted in the closure as if they were normal ones (the lockfile does not tell them apart). Add ${lock.unread.length > 1 ? "those files" : "that file"} above to leave them out.`)
        : yes(true, `left out: the Cargo.toml of every path crate ${lock.root} reaches was read`)],
      ["others", lock.others.length ? h("span", { class: "warn" }, `${lock.others.length} git or other-registry packages in the closure, not attested: ${lock.others.map((o) => `${o[0]} ${o[1]}`).join(", ")}`) : "none"],
      ["entries digest D", h("span", { class: "hash" }, hex(D))],
      ["file SHA-256", h("span", { class: "hash" }, hex(lock.sha256))],
    ]));
    if (lock.entries.length === 0) throw new Error(`${lock.root} reaches no crates.io entry: nothing to attest`);
  } catch (e) { $("lock-summary").replaceChildren(h("p", { class: "bad" }, e.message)); lock = null; }
  ready();
  if ($("target").value) route();
}

/** The members' Cargo.toml files chosen, keyed by their `[package] name`; what was not taken, said. */
async function takeManifests(files) {
  manifests.clear();
  const notes = [], from = new Map();
  for (const f of files) {
    const text = new TextDecoder().decode(new Uint8Array(await f.arrayBuffer()));
    let name;
    try { name = manifestName(text); } catch (e) { notes.push(h("div", { class: "bad" }, `${f.name}: not read (${e.message})`)); continue; }
    if (!name) { notes.push(h("div", { class: "dim" }, `${f.name}: no [package] (a workspace root?): not needed`)); continue; }
    if (from.has(name)) { notes.push(h("div", { class: "bad" }, `${f.name} and ${from.get(name)} are both the Cargo.toml of ${name}: neither is used`)); manifests.delete(name); continue; }
    from.set(name, f.name);
    manifests.set(name, text);
  }
  if (manifests.size) notes.unshift(h("div", {}, `read the Cargo.toml of ${[...manifests.keys()].join(", ")}`));
  $("manifest-summary").replaceChildren(...notes);
  closeOver();
}

function setupCreate() {
  const take = (text, bytes) => { lockText = text; lockBytes = bytes ?? utf8(text); closeOver(); };
  const fromFile = async (f) => { const b = new Uint8Array(await f.arrayBuffer()); take(new TextDecoder().decode(b), b); };
  $("file").onchange = () => $("file").files[0] && fromFile($("file").files[0]);
  $("paste").oninput = () => $("paste").value.trim() && take($("paste").value);
  const drop = $("drop");
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); const f = e.dataTransfer.files[0]; if (f) fromFile(f); };
  $("root").oninput = closeOver;
  $("manifests").onchange = () => takeManifests([...$("manifests").files]).catch((e) => $("manifest-summary").replaceChildren(h("p", { class: "bad" }, e.message)));
  $("subject").onchange = () => subjectInfo().catch((e) => $("subject-info").replaceChildren(h("p", { class: "bad" }, e.message)));
  for (const id of ["seats", "images", "platforms", "provers", "quorum", "bounty", "deadline", "osv"]) $(id).oninput = ready;
  wallets().then((ws) => {
    $("wallet-list").replaceChildren(...(ws.length ? ws.map((w, i) => h("option", { value: String(i) }, w.name)) : [h("option", { value: "" }, "no Wallet Standard wallet found in this browser")]));
    $("connect").disabled = !ws.length;
    $("connect").onclick = async () => {
      try {
        signer = await connect(ws[Number($("wallet-list").value)], C);
        const lamports = await balance(C.url, signer.address);
        $("wallet").replaceChildren(addr(signer.address), ` · ${(lamports / 1e9).toFixed(4)} SOL`, lamports < 20_000_000 && C.faucet ? [" · ", h("a", { href: C.faucet }, "get devnet SOL")] : "");
        subjectInfo().catch(() => {});
        ready();
      } catch (e) { $("wallet").textContent = `not connected: ${e.message}`; }
    };
  });
  $("attest").onclick = () => attest().catch((e) => { log(`stopped: ${e.message}`, "bad"); console.error(e); ready(); });
  // What was entered while the page loaded.
  if ($("paste").value.trim()) take($("paste").value);
  if ($("manifests").files.length) $("manifests").onchange();
  if ($("subject").value.trim()) $("subject").onchange();
}

let subject = null;
async function subjectInfo() {
  const id = $("subject").value.trim();
  subject = null;
  if (!id) return ready();
  const pdAddr = b58encode(await ix.programData(id));
  const [p, pdAcc] = await freshAccounts(C.rpc, [id, pdAddr]);
  if (!p?.executable || decodeProgramAccount(p) !== pdAddr) throw new Error(`${id} is not an upgradeable program on this cluster (the attestation program refuses it: PROGRAM)`);
  const pd = decodeProgramData(pdAcc);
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
  const list = (id) => $(id).value.split(",").map((s) => s.trim()).filter(Boolean);
  const seats = list("seats"), provers = list("provers");
  const images = list("images").map((m) => m.toLowerCase()), platforms = list("platforms").map((m) => m.toLowerCase());
  [...seats, ...provers].forEach((s) => { if (!isAddress(s)) throw new Error(`${s}: not an address`); });
  images.forEach((m) => { if (!/^[0-9a-f]{64}$/.test(m)) throw new Error(`${m}: an image is 64 hex digits`); });
  platforms.forEach((m) => { if (!/^[0-9a-f]{64}$/.test(m)) throw new Error(`${m}: a platform is 64 hex digits`); });
  const floors = { maxStatus: 1, minTcbEval: 0, minTcbDate: 0 };
  acceptWire({ seats, images, platforms, floors, provers });
  const quorum = Number($("quorum").value);
  const most = images.length ? S.lockfile.consts.MAX_QUORUM : seats.length;
  if (!Number.isInteger(quorum) || quorum < 1 || quorum > most) throw new Error(`quorum: 1 to ${images.length ? `${most} (machines accepted by image are any number)` : "the number of seats"}`);
  const deadlineSlots = BigInt($("deadline").value.trim());
  if (deadlineSlots <= 0n) throw new Error("a deadline of at least one slot");
  const osv = $("osv").value.trim();
  if (osv && !isAddress(osv)) throw new Error("the OSV sentry: an address, or nothing");
  return { subject: subject.id, quorum, seats, images, platforms, floors, provers, bounty: units($("bounty").value), deadlineSlots, flagBounty: 0n, watchPool: 0n, watchSlots: 0n, osvSentry: osv || null };
}

function ready() {
  let why = !lock ? (lockText == null ? "load a Cargo.lock" : "name the program's package (see above)") : !subject ? "name a program" : !signer ? "connect a wallet" : null;
  if (!why) try { terms(); } catch (e) { why = e.message; }
  $("attest").disabled = !!why;
  $("attest").title = why || "";
}

/** The local key an attestation's Create was signed with, kept while this tab lives: a retry of a
 *  Create that never landed signs again for the same address. */
const attKeys = new Map();

async function attest() {
  $("attest").disabled = true;
  $("progress").replaceChildren();
  const t = terms();
  if (!C.services.sentryAdmin) throw new Error("this page knows no crates.io sentry on this cluster: attest with `pqtlsn-sol lockfile attest`");
  const sentry = b58encode((await pda([utf8("sentry"), b58decode(C.services.sentryAdmin)], C.programs.sentry))[0]);
  const keeperServes = t.seats.includes(C.services.seat) || t.images.length > 0;
  // One attestation per (program, lockfile, payer) in flight: a retry resumes it from the chain at
  // its first missing step, and never creates a second one while the first may still land.
  const key = `watchtower ${C.name} ${C.programs.lockfile} ${t.subject} ${lock.root} ${hex(entriesDigest(lock.entries))} ${signer.address}`;
  let prior = pending.get(key), now = null;
  if (prior) {
    const [acc] = await freshAccounts(C.rpc, [prior.attestation]);
    now = decodeAttestation(acc, C.programs.lockfile, S);
    if (now && now.payer === signer.address) log(`resuming attestation ${prior.attestation} from the chain: ${now.state}, ${now.posted} of ${now.nEntries} entries posted`);
    else {
      const fate = prior.created ? "landed" : await signatureFate(C.url, prior.createSig, prior.lastValid);
      if (fate === "unknown") throw new Error(`attestation ${prior.attestation}'s Create (${prior.createSig}) may still land: its outcome is known when its blockhash ages out, about a minute. Press Attest again then; nothing is created twice.`);
      if (fate === "landed") { pending.drop(key); throw new Error(`attestation ${prior.attestation} was created and is gone (closed): attest again to make a new one`); }
      log(`attestation ${prior.attestation} was never created (its Create ${fate}): creating it now`);
      now = null;
    }
  }
  if (now && now.state !== "POSTING") { pending.drop(key); log(`attestation ${prior.attestation} is ${now.state}: nothing left to send`, "ok"); return watch(prior.attestation); }
  // What is already recorded: each entry's artifact at the sentry (one read per 100 entries) keeps
  // the version's first and latest readings. Those from a seat and prover these terms accept count
  // while POSTING, unpaid (Reuse), at most what each entry still needs, each seat once: once an
  // entry is PRESENT the program refuses another (NOT_WANTED), and that refusal would undo the whole
  // transaction it is in. An accepted reading naming another checksum would make the attestation
  // FAILED at once: refused here before anything is sent.
  log(`checking which readings crates.io already gave (${lock.entries.length} entries)`);
  const artAddrs = [];
  for (const e of lock.entries) artAddrs.push(b58encode(await artifactAddress(pda, C.programs.sentry, sentry, e.crate, e.version)));
  const artAccs = [];
  for (let k = 0; k < artAddrs.length; k += 100) artAccs.push(...await freshAccounts(C.rpc, artAddrs.slice(k, k + 100)));
  const counted = (i) => (now ? now.entries[i].counted : []);
  const reusable = [];
  let missing = 0;
  lock.entries.forEach((e, i) => {
    let have = counted(i).length;
    const d = owned(artAccs[i], C.programs.sentry, S.sentry.artifact, { min: true });
    const art = d && artifactOf(d, S.sentry);
    if (art && art.sentry === sentry && art.crate === e.crate && art.version === e.version && art.count > 0 && (!now || now.entries[i].state === "WANTED")) {
      const seen = [];
      for (const [latest, rd] of [[false, art.first], [true, art.latest]]) {
        if (!rd || seen.includes(rd.seat) || !accepts(t, rd)) continue;
        seen.push(rd.seat);
        if (rd.checksum !== hex(e.checksum)) throw new Error(`seat ${rd.seat} already read ${e.crate} ${e.version} from crates.io with checksum ${rd.checksum}, and your lockfile says ${hex(e.checksum)}: this attestation would be FAILED at once. Check the lockfile (or crates.io: a republished version?)`);
        if (have >= t.quorum || counted(i).includes(rd.seat)) continue;
        have++;
        reusable.push({ index: i, artifact: artAddrs[i], latest });
      }
    }
    missing += t.quorum - Math.min(t.quorum, have);
  });
  const deposit = BigInt(missing) * t.bounty;
  const accountLen = attestationLen(S, lock, t);
  const rent = await rentFor(C.url)(accountLen);
  log(`${reusable.length} readings to count now; ${missing} missing. You deposit ${tokens(deposit)} (bounty ${tokens(t.bounty)} × ${missing})${now ? "" : ` and lock ${(rent / 1e9).toFixed(5)} SOL of rent for ${accountLen} bytes, returned when you close it`}.`);
  if (!keeperServes && C.name === "devnet" && !C.custom) log(`None of your seats is the project's keeper's (${C.services.seat}): the devnet keeper will not fill this one. Someone running pqtlsn-sol lockfile keep for your seats must.`, "warn");
  let att = null, address = prior?.attestation;
  if (!now) {
    att = (address && attKeys.get(address)) || await localKey();
    address = att.address;
    attKeys.set(address, att);
  }
  const authority = subject.authority === signer.address ? signer.address : null;
  const txs = [], labels = [], extra = [];
  if (!now) { txs.push([ix.createAccount(signer.address, address, rent, accountLen), await ix.create(signer.address, address, sentry, t, lock, authority)]); labels.push("create"); extra.push([att]); }
  // As many entries a transaction as this page's transactions hold (legacy, with the unit limit
  // `sendAll` sets).
  const room = postRoom((n) => fitsLegacy(signer.address, withUnitLimit([ix.post(signer.address, address, new Uint8Array(n))], CU_MAX)));
  for (const b of postBatches(lock.entries.slice(now ? now.posted : 0), room)) { txs.push([ix.post(signer.address, address, b)]); labels.push(`post ${b[0]} entries`); extra.push([]); }
  for (let k = 0; k < reusable.length; k += 8) {
    const group = reusable.slice(k, k + 8).map((f) => ix.reuse(address, f.artifact, f.index, f.latest));
    txs.push(group);
    labels.push(`count ${group.length} recorded readings`);
    extra.push([]);
  }
  txs.push([await ix.createAta(signer.address, signer.address), await ix.seal(signer.address, address, await ata(signer.address, C.mint))]);
  labels.push("seal");
  extra.push([]);
  log(`attestation ${address}: ${txs.length} transactions (${labels.join(", ")}). Your wallet asks once per group of 8.`);
  // What leaves the wallet, per group: the account's rent (a System CreateAccount, counted from the
  // instruction) and the deposit escrow's at Create; the deposit at Seal, which the program computes
  // then and which is at most a bounty for every reading of every entry.
  const most = BigInt(lock.entries.length * t.quorum) * t.bounty;
  const explorerTx = (sig) => h("a", { href: `https://explorer.solana.com/tx/${sig}?cluster=${C.name === "devnet" ? "devnet" : "custom"}` }, sig.slice(0, 16) + "…");
  for (let g = 0; g < txs.length; g += 8) {
    const hasCreate = g === 0 && !now, hasSeal = g + 8 >= txs.length;
    const spend = { tokens: hasSeal ? most : 0n, rentBytes: hasCreate ? [165] : [],
      words: `${hasCreate ? `Create attestation ${address} about ${t.subject} (its account's rent, ${(rent / 1e9).toFixed(5)} SOL, and its deposit escrow's come back when you close it)` : `Continue attestation ${address}`}${hasSeal ? `; Seal it, which moves the deposit (${tokens(deposit)} now, at most ${tokens(most)} if readings vanish meanwhile) into its escrow` : ""}.` };
    try {
      await sendAll(C, signer, txs.slice(g, g + 8), { spend, extra: extra.slice(g, g + 8),
        onSigned: (sigs, lastValid) => {
          if (hasCreate) pending.set(key, { attestation: address, createSig: sigs[0], lastValid });
          log(h("span", {}, `signed ${sigs.length} transaction${sigs.length > 1 ? "s" : ""}: `, sigs.map((x, i) => [i ? ", " : "", `${labels[g + i]} `, explorerTx(x)])));
        },
        onConfirmed: (i, sig) => {
          if (hasCreate && i === 0) pending.set(key, { ...pending.get(key), created: true });
          log(h("span", {}, `✓ ${labels[g + i]} `, explorerTx(sig)));
        } });
    } catch (e) {
      if (e instanceof SendError) {
        if (hasCreate && e.index === 0 && e.outcome !== "unknown") pending.drop(key);
        throw new Error(`${e.outcome === "unknown" ? "outcome unknown" : e.outcome}: ${e.message}. Press Attest again: it reads attestation ${address} from the chain and sends only what is missing.`);
      }
      throw e;
    }
  }
  pending.drop(key);
  const link = shareLink(address);
  log(h("span", {}, "sealed. The link to share: ", h("a", { href: link }, link)), "ok");
  history.replaceState(null, "", link);
  await watch(address);
}

/** Read the attestation every 20 s until it is no longer OPEN (each read is one call). */
async function watch(address, gen = generation) {
  let last = -1;
  for (;;) {
    if (gen !== generation) return;
    const [acc] = await freshAccounts(C.rpc, [address]);
    const a = decodeAttestation(acc, C.programs.lockfile, S);
    if (!a) { log("the attestation is gone (closed?)", "bad"); return; }
    if (a.present !== last) {
      last = a.present;
      const now = a.entries.filter((e) => e.state === "PRESENT").map((e) => `${e.crate} ${e.version}`);
      log(`${a.state}: ${a.present} of ${a.nEntries} present${now.length && a.state === "OPEN" ? ` (latest: ${now[now.length - 1]})` : ""}${a.state === "OPEN" ? ". A keeper reads crates.io through a seat for each missing entry, about one to two minutes each on devnet; this page checks every 20 s." : ""}`, a.state === "COMPLETE" ? "ok" : a.state === "FAILED" ? "bad" : "");
    }
    if (a.state !== "OPEN") { if (gen === generation) await lookup(address, gen); return; }
    await new Promise((r) => setTimeout(r, 20000));
  }
}

main().catch((e) => { (st ? st.set : console.error)(`error: ${e.message}`); console.error(e); });
