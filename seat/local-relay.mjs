// A browser seat on a validator on this machine, reached the way a prover reaches any browser seat
// without a public address: through `pqtlsn relay` (docs/RUNNING_A_PROVER.md, "The relay"). Shared by
// run-chain.mjs and run-escrow.mjs, which drive `pqtlsn-sol` with a profile in a scratch
// PQTLSN_SOL_HOME (never ~/.config/pqtlsn-sol).
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

/** `pqtlsn relay`'s arguments: WebTransport and wss on loopback, the provers listed in `provers`
 *  (a file of pins), its registration written to `registration`. */
export function relayArgs({ wt, wss, provers, http, cert, key, registration, secret, proversList }) {
  return ["relay", "--webtransport", `127.0.0.1:${wt}`, "--secret", secret, "--registration-out", registration,
    "--provers-listen", `127.0.0.1:${provers}`, "--provers", proversList,
    "--wss", `127.0.0.1:${wss}`, "--wss-cert", cert, "--wss-key", key, "--wss-origin", `http://127.0.0.1:${http}`];
}

/** A pairing for seat `name` of profile `profile`, written where `pqtlsn-sol ask` reads it, and the
 *  fragment the tab is given for it: the relay's link (what `--registration-out` wrote: its
 *  registration's hex, or `direct=<registration>&wss=<its URL>` with a wss listener), then
 *  `relay=<session id><ticket>`. */
export async function pairing(home, profile, name, relayLink) {
  const d = join(home, profile, `relay-${name}`);
  const session = randomBytes(32).toString("hex"), ticket = randomBytes(32).toString("hex");
  await mkdir(d, { recursive: true });
  await writeFile(join(d, "pairing"), `session ${session}\nticket ${ticket}\n`, { mode: 0o600 });
  const link = /^[0-9a-f]+$/i.test(relayLink) ? `direct=${relayLink.toLowerCase()}` : relayLink;
  return { fragmentFile: join(d, "fragment"), fragment: `${link}&relay=${session}${ticket}` };
}

/** Seat `name` of profile `profile` in `profilesFile`, reached through the relay and nothing else:
 *  an entry `seat create` wrote is replaced (its tcp would win over the relay), any other appended.
 *  The entry says `relay_map_ports = false` in so many words (it is the default): a local run never
 *  asks this network's router to open a port. */
export async function relaySeat(profilesFile, profile, name, account, relayAt, registrationFile, waitS = null) {
  const t = await readFile(profilesFile, "utf8");
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const block = new RegExp(`\\n\\[${esc(profile)}\\.seats\\.${esc(name)}\\]\\n[^\\[]*`);
  const entry = `\n[${profile}.seats.${name}]\naccount = "${account}"\nrelay = "${relayAt}"\nrelay_registration = "${registrationFile}"\nrelay_map_ports = false\n${waitS === null ? "" : `relay_wait_s = ${waitS}\n`}`;
  await writeFile(profilesFile, block.test(t) ? t.replace(block, entry) : `${t.trimEnd()}\n${entry}`);
}

/** The fragment `ask` wrote (`written`), checked against the pairing's (`fragment`): what the tab is
 *  given. As `ask` builds it, a prover whose router mapped it a port names its own endpoint first
 *  (`prover_direct=`, `prover_wss=`), then the relay's link and the pairing. A local run maps
 *  nothing, so a prover's part here means `ask` opened a port on this network's router: refused, as
 *  is a relay part other than the pairing's. */
export function askedFragment(written, fragment) {
  const parts = written.split("&");
  const own = parts.filter((p) => /^prover_[a-z]+=/.test(p));
  if (own.length) {
    throw new Error(`ask named the prover's own endpoint (${own.map((p) => p.split("=")[0]).join(", ")}): it asked this network's router for a port, which a local run never does`);
  }
  if (written !== fragment) throw new Error(`ask wrote the fragment ${written}, not the one its pairing gives (${fragment})`);
  return written;
}
