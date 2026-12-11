// A chain-ordered session with the seat in this tab (page.js loads this for `?chain=1`):
//
// 1. The seat makes its keys here (a fresh Jorts Everyday80 key, in memory only).
// 2. "Create seat": the user's Solana key (a Wallet Standard wallet, or a throwaway key made here
//    for local testing) creates this tab's seat account with the program: owner = that key, the
//    Jorts key, the cluster's genesis hash, an expiry slot. A requester then names that seat.
// 3. "Serve": the page dials the prover (its WebRTC Direct registration) and the seat serves one
//    session. It admits only a request account that is claimed and open and names this seat (key
//    and owner), reads the chain itself from the RPC endpoints entered here (never from the
//    prover), waits for the submitter's commitment, and hands the page its signed Release, which
//    the page sends as a transaction signed by the same key.
// 4. "Close seat": the owner closes it when it chooses; a 40-byte tombstone stays (the address is
//    never reused), the rest of the rent comes back. A request naming it afterwards is never
//    released and expires; releases made before still settle to the owner.
//
// Query parameters prefill the form: cluster=devnet|mainnet|localnet|custom, rpc= (repeatable; on
// devnet and mainnet only, whose genesis hash the endpoints must serve), commitment=, min_seat_fee=,
// expiry_slots=, engine= (repeatable), server= (repeatable), signer=throwaway, wallet_chain=; the
// registration comes from the fragment's #direct= (page.js: it is a secret). Without cluster= or
// rpc= the page is on devnet. A program id never comes from the address: devnet's and mainnet's
// are built in (and the field is read-only); on localnet or a custom cluster the visitor types the
// endpoints and the program id and confirms that it is not the project's program before anything
// is signed, so a link alone cannot point this page's signatures at another program. Before a
// wallet signs, the page says what: the program by full id, the visitor's writable account, the
// most that can leave it.
// window.seatChain exposes the same steps to a test driver.

// The clusters the form offers: the ids of crates/pqtlsn-sol-wire/src/cluster.rs (devnet's also
// sol/DEVNET.md's: a demo deployment that may move to new ids; the page is republished when they
// change). Mainnet's program is not deployed: with no program id the page sends nothing there, and
// once there is one it sends only after the user accepts `notice` (the CLI's
// --mainnet-public-and-upgradeable). A cluster is known by its genesis hash, not its URL.
export const CLUSTERS = {
  mainnet: {
    label: "Solana mainnet (not deployed yet)",
    // No default endpoint: api.mainnet-beta.solana.com (cluster.rs's, for the CLI) refuses a
    // request that carries a web page's Origin (HTTP 403 in Chromium, 415 to curl; 2026-12-10).
    rpc: [],
    rpcNote: "Solana's public mainnet endpoint refuses requests from web pages: enter one that serves browsers.",
    program: "",
    mint: "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump",
    genesis: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    upgradeAuthority: "9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB",
    wallet: "solana:mainnet",
    notice: "Experimental; upgradeable by its author (9WzXc4Rn…); use at your own risk; every response is public.",
    walletNotice: "Signing with a wallet extension on this page has not been tested with a real wallet yet.",
  },
  devnet: {
    label: "Solana devnet (the demo deployment)",
    rpc: ["https://api.devnet.solana.com"],
    program: "6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u",
    mint: "BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB",
    genesis: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    wallet: "solana:devnet",
    faucet: "https://faucet.solana.com",
  },
  localnet: { label: "a validator on this machine", rpc: ["http://127.0.0.1:8899"], program: "", wallet: "solana:localnet", airdrop: true },
  custom: { label: "another cluster (enter its RPC endpoints and program id)", rpc: [], program: "", wallet: "solana:localnet", airdrop: true },
};

/** The seat account's length and its key record's (explorer/layouts.json seat.len and
 *  seat_consts.KEY_LEN; explorer/test/sources.test.mjs checks): the rent a CreateSeat takes. */
export const SEAT_LEN = 369, KEY_RECORD_LEN = 8;

export async function start({ makeSeat, showEvent, status, finish, load, q, direct, $ }) {
  const sol = await load("solana.js");
  const { releaseAndOpen } = await load("release.js");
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
  const regIn = field("Prover's WebRTC Direct registration (hex, a secret)", "registration", direct);
  const feeIn = field("Least seat fee (DREGG base units)", "min-fee", q.get("min_seat_fee") || "0");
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
  const program = () => sol.key32(programIn.value.trim());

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
      g.textContent = `genesis hash ${sol.b58encode(await genesis())}${c.genesis ? ` (${clusterSel.value}'s)` : ""}`;
    } catch (e) {
      g.textContent = `genesis: ${e.message || e}`;
      g.className = "warn";
    }
  }
  // A named cluster (one with a genesis hash) has its program built in; any other is custom.
  const named = () => !!cluster().genesis;
  function fillCluster() {
    const c = cluster();
    rpcIn.value = q.has("rpc") && named() ? q.getAll("rpc").join(", ") : c.rpc.join(", ");
    programIn.value = named() ? c.program : "";
    programIn.readOnly = named();
    customP.classList.toggle("hidden", named());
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
    signerP.append(state.signer.kind === "throwaway" ? el("span", { className: "warn" }, "THROWAWAY KEY (testing only): ") : "", `${state.signer.label}: ${sol.b58encode(state.signer.publicKey)}`);
    try { signerP.append(`, ${(await sol.balance(url(endpoints()[0]), state.signer.publicKey)) / 1e9} SOL`); } catch (_) {}
    return state.signer;
  }

  // The endpoints agree on the cluster: its genesis hash goes into the seat account and the session.
  async function genesis() {
    const hs = await Promise.all(endpoints().map((e) => sol.genesisHash(url(e))));
    if (!hs.length) throw new Error("name at least one RPC endpoint");
    if (hs.some((h) => sol.b58encode(h) !== sol.b58encode(hs[0]))) throw new Error("the RPC endpoints serve different clusters");
    const want = cluster().genesis;
    if (want && sol.b58encode(hs[0]) !== want) throw new Error(`the RPC endpoints serve genesis ${sol.b58encode(hs[0])}, not ${clusterSel.value}'s ${want}`);
    if (!want && sol.b58encode(hs[0]) === CLUSTERS.mainnet.genesis) throw new Error("the RPC endpoints serve Solana mainnet: choose the mainnet cluster, whose notice applies");
    state.genesis = hs[0];
    return hs[0];
  }

  // Mainnet: nothing while the program is not deployed; afterwards only once its notice is
  // accepted. Checked before any step reads or sends anything, and again in sendTx.
  function mainnetGuard() {
    const c = cluster();
    if (c.notice && !c.program) throw new Error("sol-pqtlsn is not deployed on mainnet yet: nothing is sent");
    if (c.notice && !ackBox.checked) throw new Error("accept the mainnet notice first");
    programGuard([]);
  }
  // Every program a transaction names is this cluster's: the built-in one, or the one the visitor
  // typed and confirmed. A wallet signs only after the visitor reads what (`most`: words for the most
  // that can leave their key); a throwaway key made in this tab holds nothing of theirs.
  function programGuard(ixs) {
    const c = cluster();
    if (named() && sol.b58encode(program()) !== c.program) throw new Error(`the program is ${clusterSel.value}'s own, ${c.program || "none yet"}`);
    if (!named() && !customAck.checked) throw new Error("confirm that the program id you typed is not the project's (the box under the cluster)");
    for (const ix of ixs) if (sol.b58encode(ix.program) !== sol.b58encode(program())) throw new Error(`refusing to sign for program ${sol.b58encode(ix.program)}: not this cluster's ${sol.b58encode(program())}`);
  }
  function confirmSigning(what, ixs, most, s) {
    if (s.kind === "throwaway") return Promise.resolve();
    return new Promise((resolve, reject) => {
      const d = el("dialog", { id: "sign-summary", className: named() ? "" : "custom" },
        el("h3", { textContent: `Your wallet will be asked to sign: ${what}` }),
        named() ? "" : el("p", { className: "warn", textContent: "A program you typed, not the project's: whatever it does with your signature is its own." }),
        el("p", {}, "program: ", el("span", { className: "hash", textContent: sol.b58encode(program()) }), ` (${named() ? `sol-pqtlsn, ${clusterSel.value}'s, built into this page` : "typed by you"})`),
        el("p", {}, "your account it may change: ", el("span", { className: "hash", textContent: sol.b58encode(s.publicKey) }), " (fee payer)"),
        el("p", {}, el("b", { textContent: `The most that can leave it: ${most}` })),
        el("button", { id: "sign-ok", textContent: "Ask my wallet to sign", onclick: () => { d.close(); d.remove(); resolve(); } }), " ",
        el("button", { id: "sign-cancel", textContent: "Cancel", onclick: () => { d.close(); d.remove(); reject(new Error("you declined: nothing was signed")); } }));
      document.body.append(d);
      d.showModal();
    });
  }
  async function sendTx(what, ixs, most) {
    mainnetGuard();
    programGuard(ixs);
    await genesis();
    const s = await signer();
    if (most) await confirmSigning(what, ixs, most, s);
    const r = await sol.send(url(endpoints()[0]), s, ixs);
    state.txs.push({ what, ...r });
    note(`${what}: ${r.signature} (slot ${r.slot}, ${r.bytes} B)`);
    return r;
  }

  async function airdrop() {
    const s = await signer();
    const e = url(endpoints()[0]);
    const sig = await sol.rpc(e, "requestAirdrop", [sol.b58encode(s.publicKey), 2e9]);
    for (let i = 0; i < 60; i++) {
      const st = (await sol.rpc(e, "getSignatureStatuses", [[sig]])).value[0];
      if (st && st.confirmationStatus) break;
      await new Promise((r) => setTimeout(r, 500));
    }
    note(`airdrop: ${await sol.balance(e, s.publicKey)} lamports`);
  }

  async function rentWords(words, lens) {
    let lamports = 5000;
    for (const n of lens) lamports += Number(await sol.rpc(url(endpoints()[0]), "getMinimumBalanceForRentExemption", [n]));
    return `${(lamports / 1e9).toFixed(6)} SOL: ${words}`;
  }

  async function createSeat() {
    mainnetGuard();
    const s = await signer();
    const g = await genesis();
    const now = await sol.slot(url(endpoints()[0]));
    const expiry = now + Number(expiryIn.value);
    const { data, digest } = await seat.createSeatData(s.publicKey, g, expiry);
    const [address] = await sol.findProgramAddress([new TextEncoder().encode("seat"), sol.unhex(digest)], program());
    // The record of the seat's Jorts key (`account::KEY_SEED`): the program accepts a key once.
    // The data is the tag, the genesis (32), then pk_seed (20) and pk_root (20).
    const bytes = sol.unhex(data);
    const [record] = await sol.findProgramAddress([new TextEncoder().encode("jorts-key"), bytes.subarray(33, 53), bytes.subarray(53, 73)], program());
    await sendTx("CreateSeat", [{
      program: program(),
      keys: [
        { key: s.publicKey, signer: true, writable: true },
        { key: address, signer: false, writable: true },
        { key: record, signer: false, writable: true },
        { key: sol.SYSTEM_PROGRAM, signer: false, writable: false },
      ],
      data: sol.unhex(data),
    }], await rentWords("the seat account's rent and its key record's (the seat's comes back when you close it), and the fee", [SEAT_LEN, KEY_RECORD_LEN]));
    state.seatAddress = address;
    state.expiry = expiry;
    seatP.textContent = `This tab's seat account: ${sol.b58encode(address)} (expires at slot ${expiry}). A requester names this seat; the seat serves only such a request.`;
    status("seat created; waiting for you to serve");
  }

  // The seat's Release: sent once; the same signed release again only after the last one failed.
  // Its first post carries the request's first Open (web/release.js), so a small response is
  // answered by this one transaction; a refused pair, and any later post, is the release alone.
  function onRelease(request, data) {
    const k = sol.hex(request) + sol.hex(data.subarray(0, 33));
    const prior = state.releases.get(k);
    if (prior && prior.state !== "failed") return;
    const rec = { state: "sending", request: sol.b58encode(request) };
    state.releases.set(k, rec);
    const release = {
      program: program(),
      keys: [{ key: state.signer.publicKey, signer: true, writable: true }, { key: request, signer: false, writable: true }, { key: state.seatAddress, signer: false, writable: true }],
      data,
    };
    const alone = () => sendTx("Release", [release]);
    const first = !state.withOpen.has(k);
    state.withOpen.add(k);
    const withOpen = async () => {
      const acct = await sol.accountData(url(endpoints()[0]), request);
      const ixs = acct && sol.b58encode(acct.owner) === sol.b58encode(program()) ? releaseAndOpen(release, state.signer.publicKey, request, acct.data) : null;
      if (!ixs) return alone();
      return sendTx("Release+Open", ixs).catch((e) => { note(`Release+Open refused (${e.message || e}): the release alone`); return alone(); });
    };
    (first ? withOpen() : alone()).then((r) => { rec.state = "confirmed"; rec.signature = r.signature; }, (e) => { rec.state = "failed"; rec.error = String(e.message || e); note(`Release failed: ${rec.error}`); });
  }

  async function serve() {
    mainnetGuard();
    if (!state.seatAddress) throw new Error("create the seat first");
    if (!regIn.value.trim()) throw new Error("the prover's registration is needed");
    // The releases this session sends are signed as they come, without asking again: they are said
    // here, once.
    await confirmSigning("Release (and Open) transactions for each request this seat serves, as they come", [], "a fee of 5,000 lamports per signature on each; nothing else (a release names the request and this seat, and pays you any seat fee)", await signer());
    const args = [
      ...endpoints().map((e) => `rpc=${e}`),
      `program=${sol.b58encode(program())}`,
      `genesis=${sol.b58encode(state.genesis)}`,
      `owner=${sol.b58encode(state.signer.publicKey)}`,
      `commitment=${q.get("commitment") || "confirmed"}`,
      `min_seat_fee=${Number(feeIn.value) || 0}`,
      ...q.getAll("engine").map((e) => `engine=${e}`),
      ...q.getAll("server").map((s) => `server=${s}`),
    ].join("\n");
    status("serving: waiting for the prover's session");
    const report = await seat.serve({ args, onRelease, direct: regIn.value.trim() });
    state.report = report;
    $("report").textContent = JSON.stringify(report, null, 2);
    status(report.ok ? (report.signed ? `released for request ${report.request}` : "session ended, nothing released") : "failed: " + report.error);
    finish(report);
  }

  async function closeSeat() {
    mainnetGuard();
    const s = await signer();
    await sendTx("CloseSeat", [{
      program: program(),
      keys: [{ key: s.publicKey, signer: true, writable: true }, { key: state.seatAddress, signer: false, writable: true }],
      data: Uint8Array.of(35),
    }], "the fee (5,000 lamports); the seat's rent comes back to you");
    seatP.textContent += " Closed.";
    status("seat closed");
  }

  btn("Use this signer", signer);
  airdropBtn = btn("Airdrop 2 SOL (test validators only)", airdrop);
  btn("Create seat", createSeat);
  btn("Serve", serve);
  btn("Close seat", closeSeat);
  await fillCluster();
  Object.assign(state, { airdrop, createSeat, serve, closeSeat, ready: true });
  status("seat keys made: create the seat");
}
