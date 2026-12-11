// A real wallet extension driven headlessly, for seat/run-chain.mjs --wallet phantom:<unpacked dir>.
//
// The extension is Phantom as published (its .crx from the Chrome Web Store, unzipped; the caller
// fetches it into a directory of its own: it is third-party code). It runs in Playwright's Chromium
// with a persistent profile made for this run; the wallet in it is a new recovery-phrase wallet
// created here with a throwaway password, so no one's real wallet is involved and the key never
// leaves the profile. Onboarding stops before Phantom's username step (a username is registered with
// Phantom's servers; the wallet exists without one). Every connect and signature request the page
// makes opens Phantom's notification window, which approve() answers by clicking its approve button,
// recording what the window said.
//
// What this exercises that the injected test wallet (--wallet test) does not: a wallet's own content
// script announcing itself by the Wallet Standard, its connect, and its solana:signTransaction over
// the transactions the page builds (the wallet parses and simulates them before it signs).
import { join } from "node:path";

const PASSWORD = "Throwaway-Test-pw-91";

export async function phantomContext(chromium, { ext, profile, args = [], log = () => {}, shots = null }) {
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium", headless: true, viewport: { width: 1000, height: 900 },
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, ...args],
  });
  const sw = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker", { timeout: 30000 });
  const id = new URL(sw.url()).host;
  const approvals = [];
  // Phantom opens onboarding.html in a tab of its own on first start, and a popup.html opened
  // before there is a wallet closes itself.
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const open = async (path) => { const p = await context.newPage(); await p.goto(`chrome-extension://${id}/${path}`); await sleep(2500); return p; };
  const tid = (p, t) => p.locator(`[data-testid="${t}"]`).first();
  let ui = await open("popup.html");
  if (ui.isClosed() || await tid(ui, "unlock-form-password-input").count() === 0) {
    log("phantom: onboarding a new recovery-phrase wallet");
    if (!ui.isClosed()) await ui.close();
    const ob = await open("onboarding.html");
    await ob.getByText("Create a New Wallet", { exact: true }).first().click();
    await tid(ob, "create-manual-seed-phrase").click();
    await tid(ob, "onboarding-form-password-input").fill(PASSWORD);
    await tid(ob, "onboarding-form-confirm-password-input").fill(PASSWORD);
    await tid(ob, "onboarding-form-terms-of-service-checkbox").click({ force: true });
    await tid(ob, "onboarding-form-submit-button").click();
    await sleep(2500);
    // "I saved my recovery phrase"
    await ob.locator("input[type=checkbox]").first().click({ force: true });
    await tid(ob, "onboarding-form-submit-button").click();
    await sleep(3000);
    if (!ob.isClosed()) await ob.close();
    ui = await open("popup.html");
  }
  if (ui.isClosed()) throw new Error("phantom: popup.html closed itself after onboarding (no wallet)");
  if (await tid(ui, "unlock-form-password-input").count()) {
    await tid(ui, "unlock-form-password-input").fill(PASSWORD);
    await tid(ui, "unlock-form-submit-button").click();
    await sleep(2500);
  }
  if (!ui.isClosed()) await ui.close();

  // The notification window: answer each request by its approve button (ticking any "I understand"
  // box first), recording what the window said and a screenshot of each screen it showed.
  const APPROVE = /^(Connect|Confirm|Approve|Sign|Confirm \(unsafe\)|Continue|Yes, confirm \(unsafe\))$/;
  context.on("page", async (p) => {
    if (!p.url().includes(id) && !(await p.waitForURL(new RegExp(id), { timeout: 5000 }).then(() => true, () => false))) return;
    if (!p.url().includes("notification.html")) return;
    const n = approvals.length;
    const seen = { url: p.url(), screens: [], clicked: [] };
    approvals.push(seen);
    let last = "";
    try {
      for (let i = 0; i < 240 && !p.isClosed(); i++) {
        await new Promise((r) => setTimeout(r, 500));
        if (p.isClosed()) break;
        const text = (await p.locator("body").innerText().catch(() => "")).trim();
        if (text && text !== last) {
          last = text;
          seen.screens.push(text.slice(0, 1500));
          if (shots) await p.screenshot({ path: join(shots, `phantom-${n}-${seen.screens.length}.png`) }).catch(() => {});
          log(`phantom: window ${n} shows: ${text.replace(/\s+/g, " ").slice(0, 300)}`);
        }
        const pw = p.locator('[data-testid="unlock-form-password-input"]');
        if (await pw.count().catch(() => 0)) { await pw.fill(PASSWORD); await p.locator('[data-testid="unlock-form-submit-button"]').click(); continue; }
        const understand = p.getByText(/^I understand/).first();
        if (await understand.count().catch(() => 0) && !seen.clicked.includes("I understand")) {
          await understand.click().catch(() => {});
          seen.clicked.push("I understand");
          log(`phantom: window ${n}: ticked "I understand"`);
          continue;
        }
        // After "I understand", Phantom's last confirmation is a text link, not a button.
        const unsafe = p.getByText("Yes, confirm (unsafe)", { exact: true }).first();
        if (seen.clicked.includes("I understand") && await unsafe.count().catch(() => 0)) {
          await unsafe.click().catch(() => {});
          seen.clicked.push("Yes, confirm (unsafe)");
          log(`phantom: window ${n}: clicked Yes, confirm (unsafe)`);
          await new Promise((r) => setTimeout(r, 1000));
          continue;
        }
        for (const b of await p.locator("button, [role=button], div[tabindex]").all().catch(() => [])) {
          const t = (await b.innerText().catch(() => "")).trim();
          if (APPROVE.test(t) && await b.isEnabled().catch(() => false)) {
            await b.click().catch(() => {});
            seen.clicked.push(t);
            log(`phantom: window ${n}: clicked ${t}`);
            await new Promise((r) => setTimeout(r, 1000));
            break;
          }
        }
      }
    } catch (e) {
      seen.error = String(e);
    }
  });
  return { context, id, approvals };
}

export const phantomProfile = (dir) => join(dir, "phantom-profile");
