// The tab seat's release transaction carries the request's first `Open`, so a response within
// that Open's budget is answered by the release itself, one confirmation after the seat releases
// (`pqtlsn_sol_wire::ix::{open, open_budget_after_release}`; `pqtlsn-sol seat run` does the same).
// Its budget is the largest a simulation of the pair fits (`pick`, `opening::pick` line for line,
// from `openAfterRelease`, capped by the rest of the response); `budget` omitted, the constant.
// Every release transaction offers a priority fee, so it lands in its window under load as the
// Rust seats' do, and asks the compute units its simulation uses (solana.js `sendAll` sizes every
// priced transaction), on which the fee is paid. The offsets and constants are the wire crate's, as
// explorer/layouts.json prints them; seat/release-open.test.mjs checks them against it.

import { cat, key, le } from "./explorer/codec.js";
import { COMPUTE_BUDGET } from "./solana.js";

/** Request account offsets (`account::request`), its query limit, and where a response buffer's
 *  records begin (`request::BUFFER_RECORDS`). */
export const REQUEST = { N_QUERIES: 15, BUFFER: 408, SUITE: 1102, MAX_QUERIES: 8, BUFFER_RECORDS: 1060 };
/** `request::SUITE_AES_128_GCM`, `request::SUITE_CHACHA20_POLY1305`. */
export const SUITE = { AES_128_GCM: 1, CHACHA20_POLY1305: 3 };
/** `ix::RELEASE` and `ix::OPEN`, and `ix::RELEASE_LEN` (tag, masked secret, release token). */
export const RELEASE = 49;
export const OPEN = 25;
export const RELEASE_LEN = 1 + 32 + 32;
/** `ix::OPEN_BUDGET` and `ix::RELEASE_ROOM`. */
export const OPEN_BUDGET = 14336;
export const RELEASE_ROOM = 12000;
/** Micro-lamports per compute unit a release offers: `sol/client/src/seat_host.rs`
 *  `RELEASE_PRIORITY_FEE`, the least `seat run` and the attested seat offer. */
export const RELEASE_PRIORITY_FEE = 10000;

/** `SetComputeUnitPrice(RELEASE_PRIORITY_FEE)`. */
const price = () => ({ program: key(COMPUTE_BUDGET), keys: [], data: cat(Uint8Array.of(3), le(RELEASE_PRIORITY_FEE, 8)) });

/** `[SetComputeUnitPrice, Release]`: the release alone. */
export function releaseAlone(release) {
  return [price(), release];
}

/** `ix::opener_cu`: a ciphertext byte's compute units under the committed suite, and the opener's
 *  units once a transaction. */
export function openerCu(suite) {
  return suite === SUITE.AES_128_GCM ? [96, 1830] : [72, 0];
}

/** `ix::open_budget_after_release`: the bytes an Open opens beside the release's compute units,
 *  for a request of `nQueries` queries whose session ran `suite` (its SUITE byte). */
export function openAfterRelease(nQueries, suite) {
  const n = Math.min(Math.max(nQueries, 1), REQUEST.MAX_QUERIES);
  const [perByte, fixed] = openerCu(suite);
  return Math.floor((OPEN_BUDGET * 89 - RELEASE_ROOM - fixed) / (perByte + 17 * n)) & ~63;
}

/** `ix::RECORD_COST`: what a record costs in an `Open`'s budget besides its ciphertext bytes. */
export const RECORD_COST = 256;

/** The budget the rest of a response takes from a fresh open state (the seat's first `Open`):
 *  each record's ciphertext and `RECORD_COST` (`finish::work_left`), the records being the buffer's
 *  bytes after its head and endorsement; `null` for records that do not tile. */
export function restOfResponse(records) {
  let at = 0, work = 0;
  while (at < records.length) {
    if (at + 5 > records.length) return null;
    const len = (records[at + 3] << 8) | records[at + 4];
    if (len < 16 || at + 5 + len > records.length) return null;
    work += RECORD_COST + len - 16;
    at += 5 + len;
  }
  return work;
}

/** `opening::TARGET_CU`, `MAX_SIMULATIONS`, `FLOOR` (sol/seat-lib/src/opening.rs). */
export const TARGET_CU = Math.floor((1400000 * 95) / 100);
export const MAX_SIMULATIONS = 3;
export const FLOOR = 64;

/** `opening::clamp`: `n` in whole 64-byte pieces within `[FLOOR, cap]`. */
function clamp(n, cap) {
  n = Math.min(Math.floor(n), 0xffffffff);
  if (n >= cap) return Math.max(cap, FLOOR);
  return Math.max(n - (n % 64), FLOOR);
}

/**
 * `opening::pick`, line for line: the largest budget up to `cap` whose `Open` fits under
 * `TARGET_CU` by `simulate(budget)` (async, resolving to `{ units }`, `{ outOfUnits: true }` or
 * `{ refused }`), from `model` or what `memory` (units a byte, thousandths) says; at most
 * `MAX_SIMULATIONS`; `FLOOR` when nothing fits; a refusal throws its reason.
 * Resolves to `{ budget, units, memory }`.
 */
export async function pick(model, cap, memory, simulate) {
  let b = memory != null && memory > 0 ? clamp(Math.floor((TARGET_CU * 1000) / memory), cap) : clamp(model, cap);
  let fit = null, over = null;
  for (let i = 0; i < MAX_SIMULATIONS; i++) {
    const s = await simulate(b);
    if (s.refused != null) throw new Error(s.refused);
    if (s.units != null && s.units > TARGET_CU) {
      over = over == null ? b : Math.min(over, b);
      const floor = fit ? fit[0] + 64 : FLOOR;
      const next = Math.max(clamp(Math.floor((b * TARGET_CU) / s.units), cap), floor);
      if (next >= b) break;
      b = next;
    } else if (s.units != null) {
      if (!fit || b > fit[0]) fit = [b, s.units];
      if (b >= cap || s.units >= Math.floor((TARGET_CU * 9) / 10)) break;
      let next = clamp(Math.floor((b * TARGET_CU) / Math.max(s.units, 1)), cap);
      if (over != null) next = Math.min(next, Math.max(over - 64, FLOOR));
      if (next <= b) break;
      b = next;
    } else {
      over = over == null ? b : Math.min(over, b);
      const floor = fit ? fit[0] + 64 : FLOOR;
      if (b <= floor) break;
      b = Math.max(clamp(Math.floor(b / 2), cap), floor);
    }
  }
  return fit ? { budget: fit[0], units: fit[1], memory: Math.floor((fit[1] * 1000) / Math.max(fit[0], 1)) } : { budget: FLOOR, units: null, memory };
}

/**
 * `[SetComputeUnitPrice, Release, Open]` for the request whose account bytes are `account`,
 * `release` being the Release instruction (`{program, keys, data}`) the seat handed the page and
 * `payer` the key that signs, the `Open` asking `budget` bytes (`openAfterRelease` when omitted);
 * `null` when `release` is not a release or the account names no buffer.
 */
export function releaseAndOpen(release, payer, request, account, budget = null) {
  if (release.data.length !== RELEASE_LEN || release.data[0] !== RELEASE) return null;
  if (!account || account.length <= REQUEST.SUITE) return null;
  const buffer = account.subarray(REQUEST.BUFFER, REQUEST.BUFFER + 32);
  if (buffer.every((b) => b === 0)) return null;
  const open = {
    program: release.program,
    keys: [
      { key: payer, signer: true, writable: true },
      { key: request, signer: false, writable: true },
      { key: buffer.slice(), signer: false, writable: false },
    ],
    data: cat(Uint8Array.of(OPEN), le(budget ?? openAfterRelease(account[REQUEST.N_QUERIES], account[REQUEST.SUITE]), 4)),
  };
  return [price(), release, open];
}
