// The tab seat's release transaction carries the request's first `Open`, so a response within
// that Open's budget is answered by the release itself, one confirmation after the seat releases
// (`pqtlsn_sol_wire::ix::{open, open_budget_after_release}`; `pqtlsn-sol seat run` does the same).
// Every release transaction offers a priority fee, so it lands in its window under load as the
// Rust seats' do, and asks the compute units its simulation uses (solana.js `sendAll` sizes every
// priced transaction), on which the fee is paid. The offsets and constants are the wire crate's, as
// explorer/layouts.json prints them; seat/release-open.test.mjs checks them against it.

import { cat, key, le } from "./explorer/codec.js";
import { COMPUTE_BUDGET } from "./solana.js";

/** Request account offsets (`account::request`) and its query limit. */
export const REQUEST = { N_QUERIES: 15, BUFFER: 408, SUITE: 1102, MAX_QUERIES: 8 };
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

/**
 * `[SetComputeUnitPrice, Release, Open]` for the request whose account bytes are `account`,
 * `release` being the Release instruction (`{program, keys, data}`) the seat handed the page and
 * `payer` the key that signs; `null` when `release` is not a release or the account names no
 * buffer.
 */
export function releaseAndOpen(release, payer, request, account) {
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
    data: cat(Uint8Array.of(OPEN), le(openAfterRelease(account[REQUEST.N_QUERIES], account[REQUEST.SUITE]), 4)),
  };
  return [price(), release, open];
}
