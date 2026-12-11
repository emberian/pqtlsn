// A deferred-release session for a request account, with the seat in this tab (page.js loads this for `?chain=1`):
//
// 1. The seat makes its keys here (a fresh Jorts Everyday80 key, in memory only).
// 2. "Create seat": the user's Solana key (a Wallet Standard wallet, or a throwaway key made here
//    for local testing) creates this tab's seat account with the program: owner = that key, the
//    Jorts key, the cluster's genesis hash, an expiry slot. A requester then names that seat.
// 3. "Serve": the page dials the prover (its registration: WebTransport, or wss) and the seat serves one
//    session. It admits only a request account that is open and lists this seat (key and owner),
//    for a submitter the request allows, and reads the chain itself from the RPC endpoints entered
//    here (never from the prover). At the session's end it endorses the statement and the records
//    with a commit-by slot (one leaf of its Jorts key) and hands the prover the endorsement; it
//    waits for the submitter's commitment and hands the page its Release (the masked secret and the
//    release token), which the page sends as a transaction signed by the same key, until the
//    request's release end. Before it signs the endorsement, the seat's worker writes the token and
//    the masked secret to this seat's release journal in the page's storage (worker.js); the seat
//    serves no chain-ordered session without it.
// 3a. A closed or reloaded tab owes what it endorsed: the page opened again (its next "Serve", or
//    "Release earlier sessions") releases, from the journals of earlier tabs' seats, every
//    authenticated-engine session whose request holds that commitment or may still before its
//    commit-by slot, signed by the key chosen here (anyone may pay for a release).
// 4. "Close seat": the owner closes it when it chooses; a 40-byte tombstone stays (the address is
//    never reused), the rest of the rent comes back. A request it serves afterwards is never
//    released and expires; releases made before still settle to the owner.
//
// Query parameters prefill the form: cluster=devnet|mainnet|localnet|custom, rpc= (repeatable; on
// devnet and mainnet only, whose genesis hash the endpoints must serve), min_seat_fee=, min_seat_fee_checked=,
// expiry_slots=, engine= (repeatable), server= (repeatable), signer=throwaway, wallet_chain=; the
// registration comes from the fragment's #direct= (page.js: it is a secret). Without cluster= or
// rpc= the page is on devnet. A program id never comes from the address: devnet's and mainnet's
// are built in (and the field is read-only); on localnet or a custom cluster the visitor types the
// endpoints and the program id and confirms that it is not the project's program before anything
// is signed, so a link alone cannot point this page's signatures at another program. Before a
// wallet signs, the page says what: the program by full id, the visitor's writable account, the
// most that can leave it.
// window.seatChain exposes the same steps to a test driver.

import { CLUSTERS as NAMED } from "./explorer/clusters.js";
import { b58encode, hex, unhex } from "./explorer/codec.js";
import * as sol from "./solana.js";
import { releaseAndOpen, releaseAlone, RELEASE_PRIORITY_FEE, CU_LIMIT } from "./release.js";

/** How the tab reaches the prover, as the seat's holder was given it: the prover's registration
 *  (hex), or the fragment a prover wrote for this tab (`#direct=<registration>&relay=<session id and
 *  ticket>`, a relayed seat's: `pqtlsn-sol ask` writes it beside its profile), pasted whole so a tab
 *  that already made its seat serves without reloading (its keys live in this tab's memory only).
 *  `relay` is left out when the text names none, so the page's own fragment still applies. */
export function proverLink(text) {
  const t = text.trim();
  if (!t) throw new Error("the prover's registration is needed");
  if (/^(?:[0-9a-f]{2})+$/i.test(t)) return { direct: t };
  const f = new URLSearchParams(t.replace(/^#/, ""));
  const direct = f.get("direct"), relay = f.get("relay");
  if (!direct) throw new Error("the prover's registration: its hex, or a fragment naming direct=");
  for (const k of f.keys()) if (k !== "direct" && k !== "relay") throw new Error(`the prover's fragment names ${k}=, which is not a registration's`);
  return relay ? { direct, relay } : { direct };
}

// The clusters the form offers: the site's (explorer/clusters.js, the ids of
// sol/wire/src/cluster.rs; devnet's also sol/DEVNET.md's: a demo deployment that may
// move to new ids; the page is republished when they change), and any other. Mainnet's program is
// not deployed: with no program id the page sends nothing there, and once there is one it sends
// only after the user accepts `notice`. A cluster is known by its genesis hash, not its URL.
const named = (c) => ({ ...c, rpc: c.rpc ? [c.rpc] : [], program: c.programs.sol || "" });
export const CLUSTERS = {
  mainnet: named(NAMED.mainnet),
  devnet: named(NAMED.devnet),
  localnet: named(NAMED.localnet),
  custom: { label: "another cluster (enter its RPC endpoints and program id)", rpc: [], program: "", genesis: null, wallet: "solana:localnet", airdrop: true },
};

/** The seat account's length and its key record's (explorer/layouts.json seat.len and
 *  seat_consts.KEY_LEN; explorer/test/sources.test.mjs checks): the rent a CreateSeat takes. */
export const SEAT_LEN = 369, KEY_RECORD_LEN = 8;
/** A release's transaction: the fee and its priority fee, nothing else (it names the request and
 *  this seat); solana.js counts the priority fee from its compute-budget instructions. */
const RELEASE_SPEND = { words: "Release: a fee and a priority fee; it pays you any seat fee." };

export async function start({ makeSeat, recoverJournals, showEvent, status, finish, q, direct, $ }) {
  const box = $("chain");
  box.classList.remove("hidden");
  const el = (tag, props = {}, ...kids) => {
    const e = document.createElement(tag);
    Object.assign(e, props);
    for (const k of kids) e.append(k);
    return e;
  };
  const field = (label, id, value, hint) => {
    const input = el("input", { id, value: value || "" });
    box.append(el("label", { htmlFor: id }, label, hint ? el("small", {}, " " + hint) : "", input));
    return input;
  };
  const line = (id) => { const p = el("p", { id }); box.append(p); return p; };

  box.append(el("h2", {}, "Chain-ordered session"));
  const clusterSel = el("select", { id: "cluster" });
  for (const [k, c] of Object.entries(CLUSTERS)) clusterSel.append(el("option", { value: k, textContent: c.label }));
  clusterSel.value = q.get("cluster") || (q.has("rpc") ? "custom" : "devnet");
  if (!CLUSTERS[clusterSel.value]) throw new Error(`cluster=${q.get("cluster")}: one of ${Object.keys(CLUSTERS).join(", ")}`);
  box.append(el("label", { htmlFor: "cluster" }, "Cluster", clusterSel));
  const clusterP = line("chain-cluster");
  const ackBox = el("input", { type: "checkbox", id: "mainnet-ack" });
  const rpcIn = field("RPC endpoints (yours, not the prover's; comma-separated, distinct hosts)", "rpc", "", "https://… (a public endpoint may answer HTTP 429 when busy: the page waits and asks again), or a validator on this machine, http://127.0.0.1:8899");
  const programIn = field("Program id", "program", "");
  // A custom program: typed by the visitor (never from the address) and confirmed as not the project's.
  const customAck = el("input", { type: "checkbox", id: "custom-ack" });
  const customP = el("p", { id: "chain-custom", className: "custom hidden" }, el("b", { textContent: "NOT the project's program. " }),
    "On this cluster the page knows no program: type the endpoints and the program id yourself, from someone you trust. ",
    el("label", {}, customAck, " I typed this program id myself; it is not the project's, and I trust its deployer with what my key signs to it."));
  box.append(customP);
  const regIn = field("Prover's registration (hex), or the fragment it wrote for this tab (#direct=…&relay=…); a secret", "registration", direct);
  const feeIn = field("Least seat fee (DREGG base units)", "min-fee", q.get("min_seat_fee") || "0");
  const feeCheckedIn = field("Least seat fee under the response check (the greater of the two applies)", "min-fee-checked", q.get("min_seat_fee_checked") || "0");
  const expiryIn = field("Seat key lifetime (slots)", "expiry", q.get("expiry_slots") || "216000", "about a day at 400 ms slots");
  const signerSel = el("select", { id: "signer" });
  box.append(el("label", { htmlFor: "signer" }, "Signs the seat's transactions", signerSel));
  const keysP = line("chain-keys");
  const signerP = line("chain-signer");
  const seatP = line("chain-seat");
  const txP = line("chain-txs");
  const buttons = el("p");
  box.append(buttons);
  const btn = (text, f) => { const b = el("button", { textContent: text }); b.onclick = () => run(text, f); buttons.append(b, " "); return b; };

  const state = { seat: null, seatAddress: null, signer: null, genesis: null, txs: [], releases: new Map(), withOpen: new Set(), report: null };
  window.seatChain = state;
  let airdropBtn = null;
  const note = (s) => { txP.append(el("div", {}, s)); };
  async function run(what, f) {
    try { status(`${what}...`); await f(); } catch (e) { status(`${what} failed: ${e.message || e}`); state.error = String(e && e.message || e); }
  }

  const cluster = () => CLUSTERS[clusterSel.value];
  const endpoints = () => rpcIn.value.split(",").map((s) => s.trim()).filter(Boolean);
  // A loopback endpoint as the seat writes it (host:port) and as fetch needs it (http://host:port/).
  const url = (e) => (e.startsWith("https://") ? e : `http://${e.replace(/^http:\/\//, "").replace(/\/$/, "")}/`);
  const program = () => sol.meta(programIn.value.trim()).key;

  // The cluster: its endpoints and program id fill the form (what the query named wins), and the
  // genesis hash its endpoints serve is shown (and, for a known cluster, must be its own).
  async function showCluster() {
    const c = cluster();
    clusterP.textContent = "";
    if (c.notice) {
      clusterP.append(el("span", { className: "warn", textContent: c.notice }), " ", c.walletNotice, ` You trust the program's upgrade authority (${c.upgradeAuthority}) and the seat you choose. `);
      if (!c.program) clusterP.append(el("span", { className: "warn", textContent: "sol-pqtlsn is not deployed on mainnet yet: this page sends nothing there. " }));
      else clusterP.append(el("label", {}, ackBox, " I accept this notice; send to mainnet."), " ");
    }
    if (c.rpcNote) clusterP.append(c.rpcNote, " ");
    if (c.mint) clusterP.append(`Fees and stakes are in one token, mint ${c.mint}. `);
    if (c.faucet) clusterP.append("Devnet SOL for your key: ", el("a", { href: c.faucet, target: "_blank", rel: "noopener noreferrer", textContent: c.faucet }), " (devnet refuses the RPC airdrop). ");
    const g = el("span", { textContent: "genesis: asking the endpoints..." });
    clusterP.append(g);
    try {
      g.textContent = `genesis hash ${b58encode(await genesis())}${c.genesis ? ` (${clusterSel.value}'s)` : ""}`;
    } catch (e) {
      g.textContent = `genesis: ${e.message || e}`;
      g.className = "warn";
    }
  }
  // A named cluster (one with a genesis hash) has its program built in; any other is custom.
  const isNamed = () => !!cluster().genesis;
  function fillCluster() {
    const c = cluster();
    rpcIn.value = q.has("rpc") && isNamed() ? q.getAll("rpc").join(", ") : c.rpc.join(", ");
    programIn.value = isNamed() ? c.program : "";
    programIn.readOnly = isNamed();
    customP.classList.toggle("hidden", isNamed());
    customAck.checked = false;
    if (airdropBtn) airdropBtn.hidden = !c.airdrop;
    state.signer = null;
    signerP.textContent = "";
    return showCluster();
  }
  clusterSel.onchange = () => { fillCluster(); };
  rpcIn.onchange = () => { showCluster(); };

  // The seat and its keys.
  const seat = await makeSeat({ onEvent: showEvent });
  state.seat = seat;
  keysP.textContent = `This tab's seat keys: Jorts ${seat.keys.jorts_pk} (keygen ${seat.keys.jorts_keygen_ms} ms; memory only); ML-DSA-87 SHA3 ${seat.keys.mldsa87_sha3}`;
  // The release journal lives in this page's storage. Persistent storage keeps the browser from
  // clearing it under storage pressure while no tab of the page is open; without it, reopen the
  // page before a commitment's release window ends.
  const persisted = navigator.storage && navigator.storage.persist ? await navigator.storage.persist().catch(() => false) : false;
  const journalP = line("chain-journal");
  journalP.textContent = `Release journal: this page's storage (each session's release token is written there before the seat endorses, so a reloaded page still releases). Persistent storage: ${persisted ? "granted" : "NOT granted: the browser may clear it while this page is closed; reopen the page before a commitment's release window ends"}.`;
  state.persisted = persisted;

  // Signers: wallets that announce themselves, and the throwaway key.
  const wallets = await sol.walletStandardWallets();
  for (const w of wallets) signerSel.append(el("option", { value: `wallet:${w.name}`, textContent: `${w.name} (wallet)` }));
  signerSel.append(el("option", { value: "throwaway", textContent: "throwaway key made in this tab (TESTING ONLY)" }));
  if (q.get("signer") === "throwaway" || !wallets.length) signerSel.value = "throwaway";

  async function signer() {
    if (state.signer && state.signerChoice === signerSel.value) return state.signer;
    const v = signerSel.value;
    state.signer = v === "throwaway" ? await sol.throwawaySigner() : await sol.walletSigner(wallets.find((w) => `wallet:${w.name}` === v), q.get("wallet_chain") || cluster().wallet);
    state.signerChoice = v;
    signerP.textContent = "";
    signerP.append(state.signer.kind === "throwaway" ? el("span", { className: "warn" }, "THROWAWAY KEY (testing only): ") : "", `${state.signer.label}: ${b58encode(state.signer.publicKey)}`);
    try { signerP.append(`, ${(await sol.balance(url(endpoints()[0]), state.signer.publicKey)) / 1e9} SOL`); } catch (_) {}
    return state.signer;
  }

  // The endpoints agree on the cluster: its genesis hash goes into the seat account and the session.
  async function genesis() {
    const hs = await Promise.all(endpoints().map((e) => sol.genesisHash(url(e))));
    if (!hs.length) throw new Error("name at least one RPC endpoint");
    if (hs.some((h) => b58encode(h) !== b58encode(hs[0]))) throw new Error("the RPC endpoints serve different clusters");
    const want = cluster().genesis;
    if (want && b58encode(hs[0]) !== want) throw new Error(`the RPC endpoints serve genesis ${b58encode(hs[0])}, not ${clusterSel.value}'s ${want}`);
    if (!want && b58encode(hs[0]) === CLUSTERS.mainnet.genesis) throw new Error("the RPC endpoints serve Solana mainnet: choose the mainnet cluster, whose notice applies");
    state.genesis = hs[0];
    return hs[0];
  }

  // Mainnet: nothing while the program is not deployed; afterwards only once its notice is
  // accepted. Checked before any step reads or sends anything, and again in sendTx.
  function mainnetGuard() {
    const c = cluster();
    if (c.notice && !c.program) throw new Error("sol-pqtlsn is not deployed on mainnet yet: nothing is sent");
    if (c.notice && !ackBox.checked) throw new Error("accept the mainnet notice first");
    programGuard();
  }
  // The program is this cluster's: the built-in one, or the one the visitor typed and confirmed.
  function programGuard() {
    const c = cluster();
    if (isNamed() && b58encode(program()) !== c.program) throw new Error(`the program is ${clusterSel.value}'s own, ${c.program || "none yet"}`);
    if (!isNamed() && !customAck.checked) throw new Error("confirm that the program id you typed is not the project's (the box under the cluster)");
  }
  // What a transaction of this page may name: the program, and the compute budget a Release+Open
  // asks for; any other is refused before anything is signed (solana.js `summarize`).
  const scope = () => ({
    known: { [b58encode(program())]: isNamed() ? `sol-pqtlsn, ${clusterSel.value}'s, built into this page` : "typed by you, not the project's", [sol.COMPUTE_BUDGET]: "the compute budget program" },
    custom: !isNamed(), where: `this cluster's program (${b58encode(program())})`,
  });
  // A wallet signs only after the visitor reads what (solana.js `confirmSigning`); a throwaway key
  // made in this tab holds nothing of theirs and signs without asking. `review` replaces the
  // question (a release, approved once for the session, is not asked again).
  async function sendTx(what, ixs, spend, review) {
    mainnetGuard();
    await genesis();
    const s = await signer();
    let r = null;
    await sol.sendAll(url(endpoints()[0]), s, [ixs], { scope: scope(), spend, review, pollMs: 500,
      onConfirmed: (_, signature, st) => { r = { signature, slot: st.slot, bytes: st.bytes }; } });
    state.txs.push({ what, ...r });
    note(`${what}: ${r.signature} (slot ${r.slot}, ${r.bytes} B)`);
    return r;
  }

  async function airdrop() {
    const s = await signer();
    const e = url(endpoints()[0]);
    const sig = await sol.rpc(e, "requestAirdrop", [b58encode(s.publicKey), 2e9]);
    for (let i = 0; i < 60; i++) {
      const st = (await sol.rpc(e, "getSignatureStatuses", [[sig]])).value[0];
      if (st && st.confirmationStatus) break;
      await new Promise((r) => setTimeout(r, 500));
    }
    note(`airdrop: ${await sol.balance(e, s.publicKey)} lamports`);
  }

  async function createSeat() {
    mainnetGuard();
    const s = await signer();
    const g = await genesis();
    const now = await sol.slot(url(endpoints()[0]));
    const expiry = now + Number(expiryIn.value);
    const { data, digest } = await seat.createSeatData(s.publicKey, g, expiry);
    const [address] = await sol.pda([new TextEncoder().encode("seat"), unhex(digest)], program());
    // The record of the seat's Jorts key (`account::KEY_SEED`): the program accepts a key once.
    // The data is the tag, the genesis (32), then pk_seed (20) and pk_root (20).
    const bytes = unhex(data);
    const [record] = await sol.pda([new TextEncoder().encode("jorts-key"), bytes.subarray(33, 53), bytes.subarray(53, 73)], program());
    await sendTx("CreateSeat", [{
      program: program(),
      keys: [sol.meta(s.publicKey, true, true), sol.meta(address, false, true), sol.meta(record, false, true), sol.meta(sol.SYSTEM, false, false)],
      data: bytes,
    }], { rentBytes: [SEAT_LEN, KEY_RECORD_LEN], words: "CreateSeat: the seat account's rent and its key record's (the seat's comes back when you close it), and the fee." });
    state.seatAddress = address;
    state.expiry = expiry;
    seatP.textContent = `This tab's seat account: ${b58encode(address)} (expires at slot ${expiry}). A requester lists this seat; the seat serves only such a request.`;
    status("seat created; waiting for you to serve");
  }

  // The seat's Release: sent once; the same release again only after the last one failed.
  // Its first post carries the request's first Open (web/release.js), so a small response is
  // answered by this one transaction; a refused pair, and any later post, is the release alone.
  // The release names the request's serving seat as its account records it (`account::request`
  // SEAT): this tab's seat, or an earlier tab's whose journal is being released.
  const SEAT_AT = 56;
  function onRelease(request, data) {
    const k = hex(request) + hex(data);
    const prior = state.releases.get(k);
    if (prior && prior.state !== "failed") return;
    const rec = { state: "sending", request: b58encode(request) };
    state.releases.set(k, rec);
    const asked = async () => {};
    const first = !state.withOpen.has(k);
    state.withOpen.add(k);
    (async () => {
      const acct = await sol.accountData(url(endpoints()[0]), request);
      const ours = acct && acct.owner === b58encode(program()) && acct.data.length >= SEAT_AT + 32;
      const release = {
        program: program(),
        keys: [
          { key: state.signer.publicKey, signer: true, writable: true },
          { key: request, signer: false, writable: true },
          { key: ours ? acct.data.slice(SEAT_AT, SEAT_AT + 32) : state.seatAddress, signer: false, writable: false },
        ],
        data,
      };
      const alone = () => sendTx("Release", releaseAlone(release), RELEASE_SPEND, asked);
      const ixs = first && ours ? releaseAndOpen(release, state.signer.publicKey, request, acct.data) : null;
      if (!ixs) return alone();
      return sendTx("Release+Open", ixs, RELEASE_SPEND, asked).catch((e) => { note(`Release+Open refused (${e.message || e}): the release alone`); return alone(); });
    })().then((r) => { rec.state = "confirmed"; rec.signature = r.signature; }, (e) => { rec.state = "failed"; rec.error = String(e.message || e); note(`Release failed: ${rec.error}`); });
  }

  // What earlier tabs' seats owe, from their journals in this page's storage (page.js
  // recoverJournals): released through onRelease, signed by the key chosen here.
  async function recoverEarlier() {
    mainnetGuard();
    await signer();
    const g = await genesis();
    const args = [...endpoints().map((e) => `rpc=${e}`), `program=${b58encode(program())}`, `genesis=${b58encode(g)}`].join("\n");
    const except = state.seatAddress ? `releases-${hex(state.seatAddress).slice(0, 32)}.journal` : null;
    state.recovery = "running";
    const reports = await recoverJournals({ args, onEvent: showEvent, onRelease, except });
    state.recovery = reports;
    for (const r of reports) {
      note(r.ok
        ? `earlier seat ${r.seat}: ${r.owed} owed, ${r.released.length} released${r.failed.length ? `, ${r.failed.length} failed (${r.failed.map((f) => f.error).join("; ")})` : ""}${r.done ? "; its journal is done and deleted" : ""}`
        : `journal ${r.journal}: ${r.error}`);
    }
    return reports;
  }

  async function serve() {
    mainnetGuard();
    if (!state.seatAddress) throw new Error("create the seat first");
    const link = proverLink(regIn.value);
    // The releases this session sends are signed as they come, without asking again: they are said
    // here, once.
    programGuard();
    if ((await signer()).kind === "wallet") {
      await sol.confirmSigning({ txs: [], custom: !isNamed(), words: `Release (and Open) transactions for each request this seat serves, as they come, to ${b58encode(program())} (${isNamed() ? `sol-pqtlsn, ${clusterSel.value}'s, built into this page` : "typed by you, not the project's"}).` },
        { title: "Your wallet will be asked to sign, as requests come", most: `a fee of 5,000 lamports per signature and a priority fee of at most ${(RELEASE_PRIORITY_FEE * CU_LIMIT / 1e6).toLocaleString("en")} lamports on each; nothing else (a release names the request and this seat, and pays you any seat fee)` });
    }
    const args = [
      ...endpoints().map((e) => `rpc=${e}`),
      `program=${b58encode(program())}`,
      `genesis=${b58encode(state.genesis)}`,
      `owner=${b58encode(state.signer.publicKey)}`,
      `min_seat_fee=${Number(feeIn.value) || 0}`,
      `min_seat_fee_checked=${Number(feeCheckedIn.value) || 0}`,
      ...q.getAll("engine").map((e) => `engine=${e}`),
      ...q.getAll("server").map((s) => `server=${s}`),
    ].join("\n");
    // Earlier tabs' journals are released beside this session.
    if (state.recovery === undefined) recoverEarlier().catch((e) => note(`releasing earlier sessions: ${e.message || e}`));
    // The release token and masked secret of an endorsement are in this seat's journal in the
    // page's storage before the endorsement leaves: a tab closed before its release lands owes it
    // until the page is opened again.
    status("serving: waiting for the prover's session (keep this tab open until its release lands, or reopen the page within the release window)");
    const report = await seat.serve({ args, onRelease, journal: hex(state.seatAddress), ...link });
    state.report = report;
    $("report").textContent = JSON.stringify(report, null, 2);
    status(report.ok ? (report.signed ? `released for request ${report.request}` : "session ended, nothing released") : "failed: " + report.error);
    finish(report);
  }

  async function closeSeat() {
    mainnetGuard();
    const s = await signer();
    await sendTx("CloseSeat", [{ program: program(), keys: [sol.meta(s.publicKey, true, true), sol.meta(state.seatAddress, false, true)], data: Uint8Array.of(35) }],
      { words: "CloseSeat: the seat's rent comes back to you." });
    seatP.textContent += " Closed.";
    status("seat closed");
  }

  btn("Use this signer", signer);
  airdropBtn = btn("Airdrop 2 SOL (test validators only)", airdrop);
  btn("Create seat", createSeat);
  btn("Serve", serve);
  btn("Release earlier sessions", recoverEarlier);
  btn("Close seat", closeSeat);
  await fillCluster();
  Object.assign(state, { airdrop, createSeat, serve, closeSeat, recoverEarlier, ready: true });
  status("seat keys made: create the seat");
}
