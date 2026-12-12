// The hashes and the AEADs the explorer checks the chain with: Keccak-256 with the legacy 0x01
// padding (what sol_keccak256 computes, not SHA3-256), SHA-256 and HMAC-SHA-256, TLS 1.3
// HKDF-Expand-Label, and opening ChaCha20-Poly1305 (RFC 8439) and AES-128-GCM records. None is
// written here: each is the RustCrypto crate crates/pqtlsn-crypto uses (sha3, sha2, hmac, hkdf,
// chacha20poly1305, aes-gcm), compiled to wasm (explorer/crypto-wasm) and embedded in
// crypto-wasm.js by seat/build.sh, instantiated once when this module loads, so every function is
// synchronous and runs the same in a page, a worker and node. Every function takes and returns
// Uint8Array.

import { WASM } from "./crypto-wasm.js";

const x = (await WebAssembly.instantiate(Uint8Array.from(atob(WASM), (c) => c.charCodeAt(0)), {})).instance.exports;
const CAP = x.crypto_io_cap();
const io = () => new Uint8Array(x.memory.buffer, x.crypto_io_ptr(), CAP);
const ok = (r, what) => {
  if (!r) throw new Error(`${what} refused its input`);
};

/** Feed `parts` through `absorb` in buffer-sized pieces, then `finish`: the 32-byte digest. */
function stream(absorb, finish, parts) {
  for (const p of parts) {
    for (let at = 0; at < p.length; at += CAP) {
      const piece = p.subarray(at, at + CAP);
      io().set(piece);
      ok(absorb(piece.length), "absorb");
    }
  }
  ok(finish(), "finish");
  return io().slice(0, 32);
}

/** Keccak-256 (0x01 padding) of the concatenation of `parts`. */
export function keccak256(...parts) {
  x.keccak256_reset();
  return stream(x.keccak256_absorb, x.keccak256_finish, parts);
}

/** SHA-256 of the concatenation of `parts`. */
export function sha256(...parts) {
  x.sha256_reset();
  return stream(x.sha256_absorb, x.sha256_finish, parts);
}

/** HMAC-SHA-256 of the concatenation of `parts` under `key`. */
export function hmacSha256(key, ...parts) {
  if (key.length > CAP) key = sha256(key);
  io().set(key);
  ok(x.hmac_sha256_reset(key.length), "HMAC key");
  return stream(x.hmac_sha256_absorb, x.hmac_sha256_finish, parts);
}

const enc = new TextEncoder();

/** TLS 1.3 HKDF-Expand-Label over SHA-256 (RFC 8446 §7.1): `length` bytes. */
export function expandLabel(secret, label, context, length) {
  const l = enc.encode("tls13 " + label);
  const info = new Uint8Array([length >> 8, length & 0xff, l.length, ...l, context.length, ...context]);
  io().set(secret);
  io().set(info, secret.length);
  ok(x.hkdf_expand_sha256(secret.length, info.length, length), "HKDF-Expand");
  return io().slice(0, length);
}

/** The record key and IV of a traffic secret under a SHA-256 suite (RFC 8446 §7.3): a 32-byte key
 *  for `TLS_CHACHA20_POLY1305_SHA256`, 16 for `TLS_AES_128_GCM_SHA256` (`keyLen`). */
export function trafficKeyIv(secret, keyLen = 32) {
  return { key: expandLabel(secret, "key", new Uint8Array(0), keyLen), iv: expandLabel(secret, "iv", new Uint8Array(0), 12) };
}

/** The next application traffic secret after a KeyUpdate (RFC 8446 §7.2). */
export function nextTrafficSecret(secret) {
  return expandLabel(secret, "traffic upd", new Uint8Array(0), 32);
}

/** `key ‖ nonce ‖ tag ‖ aad ‖ ct` through `open`: `{ ok, pt }`, `ok` whether the tag holds, `pt` the
 *  plaintext when it does and null when it does not (the crates release no plaintext of a forgery). */
function aeadOpen(open, keyLen, key, nonce, aad, ct, tag) {
  if (key.length !== keyLen || nonce.length !== 12 || tag.length !== 16) throw new Error("key, 12-byte nonce, 16-byte tag");
  const at = keyLen + 28;
  if (at + aad.length + ct.length > CAP) throw new Error(`a record of ${ct.length} bytes is more than the opener holds`);
  const b = io();
  b.set(key);
  b.set(nonce, keyLen);
  b.set(tag, keyLen + 12);
  b.set(aad, at);
  b.set(ct, at + aad.length);
  const ok = open(aad.length, ct.length) === 1;
  return { ok, pt: ok ? io().slice(at + aad.length, at + aad.length + ct.length) : null };
}

/** ChaCha20-Poly1305 opening: `{ ok, pt }` (see `aeadOpen`). */
export function chachaPolyOpen(key, nonce, aad, ct, tag) {
  return aeadOpen(x.chacha20poly1305_open, 32, key, nonce, aad, ct, tag);
}

/** AES-128-GCM opening: `{ ok, pt }` (see `aeadOpen`). */
export function aesGcmOpen(key, nonce, aad, ct, tag) {
  return aeadOpen(x.aes128gcm_open, 16, key, nonce, aad, ct, tag);
}
