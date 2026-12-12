// The devnet recordings the page tests replay (explorer/test/page.test.mjs, sol/apps/test/pages.test.mjs).
// A recording holds what one devnet deployment answered, so it is stamped with the program ids
// clusters.js named for devnet when it was recorded. A replay runs only against a recording of the
// deployment clusters.js names now: a missing recording, or one of another deployment (an earlier
// devnet, or one recorded before recordings were stamped), skips its test by name and says which
// recording to make (EXPLORER_RECORD=1 / APPS_RECORD=1 against the current devnet).
import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";
import { CLUSTERS } from "../clusters.js";

const STAMP = "__deployment";
const current = () => CLUSTERS.devnet.programs;

/** `recorded` as a recording of the current devnet deployment, for writing. */
export function stamped(recorded) {
  return { [STAMP]: current(), ...recorded };
}

/** The recording at `path` (a path or file: URL): `{ tape, skip }`, where `skip` is false when it
 *  can be replayed and otherwise says why not (a test's skip reason). */
export function readTape(path, how) {
  const file = path instanceof URL ? fileURLToPath(path) : path;
  const name = basename(file);
  if (!existsSync(file)) return { tape: {}, skip: `no recording ${name}: record it from the current devnet (${how})` };
  const { [STAMP]: was, ...tape } = JSON.parse(readFileSync(file, "utf8"));
  const now = current();
  if (!was) return { tape, skip: `${name} names no deployment (recorded before recordings were stamped): re-record it from the current devnet (${how})` };
  const moved = Object.keys(now).filter((p) => was[p] !== now[p]);
  if (moved.length) return { tape, skip: `${name} is a recording of another devnet deployment (${moved.map((p) => `${p} ${was[p]}, now ${now[p]}`).join("; ")}): re-record it (${how})` };
  return { tape, skip: false };
}
