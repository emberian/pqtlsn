// The tab seat's release transaction carries the request's first `Open`, so a response within
// that Open's budget is answered by the release itself, one confirmation after the seat signs
// (`pqtlsn_sol_wire::ix::{open, open_budget_after_release}`; the attested seat's `ChainReleaser`
// and `pqtlsn-sol release` do the same). The offsets and constants are the wire crate's, as
// explorer/layouts.json prints them; seat/release-open.test.mjs checks them against it. It imports
// nothing: the page loads its modules as checked blobs (page.js `load`).

/** Request account offsets (`account::request`) and its query limit. */
export const REQUEST = { N_QUERIES: 15, BUFFER: 408, MAX_QUERIES: 8 };
/** `ix::RELEASE` and `ix::OPEN`, and `ix::RELEASE_LEN` (tag, masked secret, Everyday80 signature). */
export const RELEASE = 33;
export const OPEN = 25;
export const RELEASE_LEN = 1 + 32 + 868;
/** `ix::OPEN_BUDGET` and `ix::RELEASE_ROOM`; the compute units a transaction may ask for. */
export const OPEN_BUDGET = 14336;
export const RELEASE_ROOM = 100000;
export const CU_LIMIT = 1400000;
/** `ComputeBudget111111111111111111111111111111`. */
export const COMPUTE_BUDGET = Uint8Array.from([3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0]);

/** `ix::open_budget_after_release`: the bytes an Open opens beside the release's compute units. */
export function openAfterRelease(nQueries) {
  const n = Math.min(Math.max(nQueries, 1), REQUEST.MAX_QUERIES);
  return Math.floor((OPEN_BUDGET * 89 - RELEASE_ROOM) / (72 + 17 * n)) & ~63;
}

const u32 = (v) => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];

/**
 * `[SetComputeUnitLimit(1.4M), Release, Open]` for the request whose account bytes are `account`,
 * `release` being the Release instruction (`{program, keys, data}`) the seat handed the page and
 * `payer` the key that signs; `null` when `release` is not a share release (a fact's FactRelease
 * concludes the request itself) or the account names no buffer.
 */
export function releaseAndOpen(release, payer, request, account) {
  if (release.data.length !== RELEASE_LEN || release.data[0] !== RELEASE) return null;
  if (!account || account.length < REQUEST.BUFFER + 32) return null;
  const buffer = account.subarray(REQUEST.BUFFER, REQUEST.BUFFER + 32);
  if (buffer.every((b) => b === 0)) return null;
  const limit = { program: COMPUTE_BUDGET, keys: [], data: Uint8Array.from([2, ...u32(CU_LIMIT)]) };
  const open = {
    program: release.program,
    keys: [
      { key: payer, signer: true, writable: true },
      { key: request, signer: false, writable: true },
      { key: buffer.slice(), signer: false, writable: false },
    ],
    data: Uint8Array.from([OPEN, ...u32(openAfterRelease(account[REQUEST.N_QUERIES]))]),
  };
  return [limit, release, open];
}
