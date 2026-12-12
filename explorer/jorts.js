// The Jorts Everyday80 verifier (`sol/wire/src/jorts.rs`, which the program runs), so
// a seat's endorsement is checked here as the chain checked it at `Commit`: over Keccak-256 of the
// endorsement message, which names the request's instance and attempt, the seat, the statement, the
// records, the release lock and the seat's commit-by slot.

import { keccak256 } from "./crypto.js";
import { le } from "./codec.js";

const PROFILE_EV80 = 1, N = 20, W_STEPS = 31, V = 32, TARGET_SUM = 640, MAX_GRIND = 1 << 24, MAX_HEIGHT = 16;
const ROLE = { WotsChainF: 1, WotsLeafPk: 2, MerkleTree: 3, DigestGrind: 4, MsgBind: 5 };
/** Signature bytes under a key of `height` (`jorts::sig_len`): the seat account's HEIGHT. */
export const sigLen = (height) => 4 + 4 + N + V * N + height * N;
const validHeight = (h) => Number.isInteger(h) && h >= 1 && h <= MAX_HEIGHT;

/** The signature of a key of `height` in a buffer's endorsement field (`InBuffer::signature`): its
 *  first `sigLen(height)` bytes, if every byte after them is zero; else null (`Commit` refuses it). */
export function signatureIn(field, height) {
  if (!validHeight(height) || field.length < sigLen(height)) return null;
  return field.subarray(sigLen(height)).every((b) => b === 0) ? field.subarray(0, sigLen(height)) : null;
}

function adrs(role, keyPair, idx1, idx2) {
  const a = new Uint8Array(16), dv = new DataView(a.buffer);
  a[0] = PROFILE_EV80; a[1] = role;
  dv.setUint32(4, keyPair, true); dv.setUint32(8, idx1, true); dv.setUint32(12, idx2, true);
  return a;
}

function digits(cw) {
  const out = new Uint8Array(V);
  let sum = 0;
  for (let g = 0; g < 4; g++) {
    let bits = 0n;
    for (let i = 4; i >= 0; i--) bits = (bits << 8n) | BigInt(cw[5 * g + i]);
    for (let k = 0; k < 8; k++) { const d = Number((bits >> BigInt(5 * k)) & 0x1fn); out[8 * g + k] = d; sum += d; }
  }
  return sum === TARGET_SUM ? out : null;
}

/** The leaf an Everyday80 signature used if it verifies on `digest` under `pk` (pk_seed ‖ pk_root),
 *  a key of `height` (its seat account's HEIGHT), else null. */
export function verify(pk, height, digest, sig) {
  if (!sig || !validHeight(height) || pk.length !== 2 * N || digest.length !== 32 || sig.length !== sigLen(height)) return null;
  const seed = pk.subarray(0, N);
  const dv = new DataView(sig.buffer, sig.byteOffset, sig.length);
  const leaf = dv.getUint32(0, true), ctr = dv.getUint32(4, true);
  if (leaf >= 2 ** height || ctr >= MAX_GRIND) return null;
  const salt = sig.subarray(8, 8 + N);
  const binding = keccak256(adrs(ROLE.MsgBind, leaf, 0, 0), pk, salt, digest);
  const d = digits(keccak256(adrs(ROLE.DigestGrind, leaf, 0, ctr), seed, binding).subarray(0, N));
  if (!d) return null;
  const endpoints = new Uint8Array(V * N);
  for (let c = 0; c < V; c++) {
    let node = sig.subarray(8 + N + c * N, 8 + N + (c + 1) * N);
    for (let step = d[c]; step < W_STEPS; step++) node = keccak256(adrs(ROLE.WotsChainF, leaf, c, step), seed, node).subarray(0, N);
    endpoints.set(node, c * N);
  }
  let cur = keccak256(adrs(ROLE.WotsLeafPk, leaf, 0, 0), seed, endpoints).subarray(0, N);
  const auth = sig.subarray(8 + N + V * N);
  for (let level = 0; level < height; level++) {
    const sib = auth.subarray(level * N, (level + 1) * N);
    const parent = leaf >>> (level + 1);
    const a = adrs(ROLE.MerkleTree, 0, level, parent);
    cur = ((leaf >>> level) & 1) === 0 ? keccak256(a, seed, cur, sib).subarray(0, N) : keccak256(a, seed, sib, cur).subarray(0, N);
  }
  for (let i = 0; i < N; i++) if (cur[i] !== pk[N + i]) return null;
  return leaf;
}

/** The digest a seat signs to endorse a session before the prover's commitment
 *  (`pqtlsn_sol_wire::release::Endorsement::digest`): Keccak-256 of the domain and the fields in
 *  the order layouts.json's `endorsement_digest` lists (`J` is layouts.json), each as wide as its
 *  `seat_endorsement_message` table says, the integers (`instance`, the request's CREATED_SLOT;
 *  `attempt`, its ATTEMPT; `commit_by`) little-endian. `e` names every field: `program_id`,
 *  `request`, `instance`, `attempt`, `seat`, `statement_digest` (Keccak-256 of the statement
 *  `Commit` carried), `resp_commit` (R, Keccak-256 of the buffer's records), `lock`, `commit_by` (all
 *  three from the buffer). */
export function endorsementDigest(J, e) {
  const D = J.endorsement_digest, T = J.seat_endorsement_message;
  const parts = D.order.map((name) => {
    const f = T.fields.find((x) => x.name === name);
    if (!f) throw new Error(`endorsement: layouts.json has no field ${name}`);
    if (e[name] == null) throw new Error(`endorsement: no ${name}`);
    const b = /^u(8|16|32|64)\b/.test(f.ty) ? le(e[name], f.len) : e[name];
    if (b.length !== f.len) throw new Error(`endorsement: ${name} is ${b.length} bytes, not ${f.len}`);
    return b;
  });
  return keccak256(new TextEncoder().encode(D.domain), ...parts);
}
