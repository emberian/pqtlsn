// The hashes and the AEAD the explorer checks the chain with, in plain JavaScript (no WebCrypto, so
// it runs the same in a page, a worker and node): Keccak-256 with the legacy 0x01 padding (what
// sol_keccak256 computes, not SHA3-256), SHA-256 and HMAC-SHA-256, TLS 1.3 HKDF-Expand-Label, and
// ChaCha20-Poly1305 (RFC 8439). Every function takes and returns Uint8Array.

// ---------------------------------------------------------------------------------------------
// Keccak-f[1600] on 32-bit halves.

const RC = [
  [0x00000001, 0x00000000], [0x00008082, 0x00000000], [0x0000808a, 0x80000000], [0x80008000, 0x80000000],
  [0x0000808b, 0x00000000], [0x80000001, 0x00000000], [0x80008081, 0x80000000], [0x00008009, 0x80000000],
  [0x0000008a, 0x00000000], [0x00000088, 0x00000000], [0x80008009, 0x00000000], [0x8000000a, 0x00000000],
  [0x8000808b, 0x00000000], [0x0000008b, 0x80000000], [0x00008089, 0x80000000], [0x00008003, 0x80000000],
  [0x00008002, 0x80000000], [0x00000080, 0x80000000], [0x0000800a, 0x00000000], [0x8000000a, 0x80000000],
  [0x80008081, 0x80000000], [0x00008080, 0x80000000], [0x80000001, 0x00000000], [0x80008008, 0x80000000],
];
// Rotation offsets and the pi permutation, lane index x + 5y.
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const PI = new Array(25);
for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) PI[x + 5 * y] = y + 5 * ((2 * x + 3 * y) % 5);

function keccakF(lo, hi) {
  const clo = new Uint32Array(5), chi = new Uint32Array(5);
  const blo = new Uint32Array(25), bhi = new Uint32Array(25);
  for (let r = 0; r < 24; r++) {
    for (let x = 0; x < 5; x++) {
      clo[x] = lo[x] ^ lo[x + 5] ^ lo[x + 10] ^ lo[x + 15] ^ lo[x + 20];
      chi[x] = hi[x] ^ hi[x + 5] ^ hi[x + 10] ^ hi[x + 15] ^ hi[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const a = (x + 4) % 5, b = (x + 1) % 5;
      const dlo = clo[a] ^ ((clo[b] << 1) | (chi[b] >>> 31));
      const dhi = chi[a] ^ ((chi[b] << 1) | (clo[b] >>> 31));
      for (let y = 0; y < 25; y += 5) { lo[x + y] ^= dlo; hi[x + y] ^= dhi; }
    }
    for (let i = 0; i < 25; i++) {
      const n = ROT[i];
      let l = lo[i], h = hi[i];
      if (n >= 32) { const t = l; l = h; h = t; }
      const m = n % 32;
      const nl = m ? (l << m) | (h >>> (32 - m)) : l;
      const nh = m ? (h << m) | (l >>> (32 - m)) : h;
      blo[PI[i]] = nl; bhi[PI[i]] = nh;
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        lo[x + y] = blo[x + y] ^ (~blo[((x + 1) % 5) + y] & blo[((x + 2) % 5) + y]);
        hi[x + y] = bhi[x + y] ^ (~bhi[((x + 1) % 5) + y] & bhi[((x + 2) % 5) + y]);
      }
    }
    lo[0] ^= RC[r][0]; hi[0] ^= RC[r][1];
  }
}

/** Keccak-256, legacy padding, of the concatenation of `parts`. */
export function keccak256(...parts) {
  const rate = 136;
  const lo = new Uint32Array(25), hi = new Uint32Array(25);
  const block = new Uint8Array(rate);
  let fill = 0;
  const absorb = () => {
    const dv = new DataView(block.buffer);
    for (let i = 0; i < rate / 8; i++) { lo[i] ^= dv.getUint32(8 * i, true); hi[i] ^= dv.getUint32(8 * i + 4, true); }
    keccakF(lo, hi);
    block.fill(0); fill = 0;
  };
  for (const p of parts) for (let i = 0; i < p.length; i++) { block[fill++] = p[i]; if (fill === rate) absorb(); }
  block[fill] ^= 0x01;
  block[rate - 1] ^= 0x80;
  absorb();
  const out = new Uint8Array(32), dv = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) { dv.setUint32(8 * i, lo[i], true); dv.setUint32(8 * i + 4, hi[i], true); }
  return out;
}

// ---------------------------------------------------------------------------------------------
// SHA-256, HMAC, HKDF-Expand-Label.

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
  0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
  0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** SHA-256 of the concatenation of `parts`. */
export function sha256(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const total = Math.ceil((len + 9) / 64) * 64;
  const m = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { m.set(p, at); at += p.length; }
  m[len] = 0x80;
  const dv = new DataView(m.buffer);
  dv.setUint32(total - 8, Math.floor(len / 0x20000000), false);
  dv.setUint32(total - 4, (len * 8) >>> 0, false);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < total; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + 4 * i, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, k] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (k + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      k = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(4 * i, h[i], false);
  return out;
}

/** HMAC-SHA-256 of the concatenation of `parts` under `key`. */
export function hmacSha256(key, ...parts) {
  const k = new Uint8Array(64);
  k.set(key.length > 64 ? sha256(key) : key);
  const ipad = k.map((x) => x ^ 0x36), opad = k.map((x) => x ^ 0x5c);
  return sha256(opad, sha256(ipad, ...parts));
}

const enc = new TextEncoder();

/** TLS 1.3 HKDF-Expand-Label over SHA-256 (RFC 8446 §7.1), one output block (`length` <= 32). */
export function expandLabel(secret, label, context, length) {
  if (length > 32) throw new Error("one block only");
  const l = enc.encode("tls13 " + label);
  const info = new Uint8Array([length >> 8, length & 0xff, l.length, ...l, context.length, ...context, 1]);
  return hmacSha256(secret, info).slice(0, length);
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

// ---------------------------------------------------------------------------------------------
// ChaCha20-Poly1305 (RFC 8439).

function chachaBlock(key, counter, nonce) {
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  const kv = new DataView(key.buffer, key.byteOffset, 32), nv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  for (let i = 0; i < 8; i++) s[4 + i] = kv.getUint32(4 * i, true);
  s[12] = counter;
  for (let i = 0; i < 3; i++) s[13 + i] = nv.getUint32(4 * i, true);
  const x = s.slice();
  const q = (a, b, c, d) => {
    x[a] += x[b]; x[d] ^= x[a]; x[d] = (x[d] << 16) | (x[d] >>> 16);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = (x[b] << 12) | (x[b] >>> 20);
    x[a] += x[b]; x[d] ^= x[a]; x[d] = (x[d] << 8) | (x[d] >>> 24);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = (x[b] << 7) | (x[b] >>> 25);
  };
  for (let i = 0; i < 10; i++) {
    q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15);
    q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14);
  }
  const out = new Uint8Array(64), ov = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) ov.setUint32(4 * i, (x[i] + s[i]) >>> 0, true);
  return out;
}

/** ChaCha20 of `data` from block `counter`. */
export function chacha20(key, nonce, counter, data) {
  const out = new Uint8Array(data.length);
  for (let o = 0, c = counter; o < data.length; o += 64, c++) {
    const ks = chachaBlock(key, c, nonce);
    const n = Math.min(64, data.length - o);
    for (let i = 0; i < n; i++) out[o + i] = data[o + i] ^ ks[i];
  }
  return out;
}

const P1305 = (1n << 130n) - 5n;
const leInt = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };

/** Poly1305 of `msg` under the one-time key `key` (32 bytes). */
export function poly1305(key, msg) {
  const r = leInt(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leInt(key.subarray(16, 32));
  let acc = 0n;
  for (let o = 0; o < msg.length; o += 16) {
    const blk = msg.subarray(o, Math.min(o + 16, msg.length));
    acc = ((acc + leInt(blk) + (1n << BigInt(8 * blk.length))) * r) % P1305;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) { out[i] = Number(acc & 0xffn); acc >>= 8n; }
  return out;
}

function macData(aad, ct) {
  const pad = (n) => (16 - (n % 16)) % 16;
  const m = new Uint8Array(aad.length + pad(aad.length) + ct.length + pad(ct.length) + 16);
  m.set(aad, 0);
  const c = aad.length + pad(aad.length);
  m.set(ct, c);
  const dv = new DataView(m.buffer);
  const l = c + ct.length + pad(ct.length);
  dv.setUint32(l, aad.length, true);
  dv.setUint32(l + 8, ct.length, true);
  return m;
}

/** The tag ChaCha20-Poly1305 gives `ct` with `aad` under `key`, `nonce`. */
export function chachaPolyTag(key, nonce, aad, ct) {
  return poly1305(chachaBlock(key, 0, nonce).subarray(0, 32), macData(aad, ct));
}

/** ChaCha20-Poly1305 encryption: ciphertext and tag. */
export function chachaPolySeal(key, nonce, aad, pt) {
  const ct = chacha20(key, nonce, 1, pt);
  return { ct, tag: chachaPolyTag(key, nonce, aad, ct) };
}

/** ChaCha20-Poly1305 opening: `{ ok, pt, expected }` — the plaintext is returned either way so a
 *  reader can see what a failed record would have said; `ok` is whether the tag verified. */
export function chachaPolyOpen(key, nonce, aad, ct, tag) {
  const expected = chachaPolyTag(key, nonce, aad, ct);
  let d = 0;
  for (let i = 0; i < 16; i++) d |= expected[i] ^ tag[i];
  return { ok: d === 0, pt: chacha20(key, nonce, 1, ct), expected };
}

// ---------------------------------------------------------------------------------------------
// AES-128-GCM (FIPS 197, NIST SP 800-38D), written from the specifications: byte-wise AES, GHASH
// bit by bit over BigInt. Slow and plain; the program's own opener is sol/sbf-crypto/src/gcm.rs.

const SBOX = (() => {
  const s = new Uint8Array(256);
  const xt = (x) => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;
  let p = 1, q = 1;
  do {
    p ^= xt(p);
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    const r = (x, k) => ((x << k) | (x >> (8 - k))) & 0xff;
    s[p] = q ^ r(q, 1) ^ r(q, 2) ^ r(q, 3) ^ r(q, 4) ^ 0x63;
  } while (p !== 1);
  s[0] = 0x63;
  return s;
})();

/** The eleven AES-128 round keys of `key` (FIPS 197 §5.2), 176 bytes. */
export function aes128Expand(key) {
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t = w.slice(i - 4, i);
    if (i % 16 === 0) {
      t = Uint8Array.of(SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]);
      rcon = ((rcon << 1) ^ (rcon & 0x80 ? 0x1b : 0)) & 0xff;
    }
    for (let k = 0; k < 4; k++) w[i + k] = w[i - 16 + k] ^ t[k];
  }
  return w;
}

/** AES-128 of one 16-byte block under round keys `rk` (FIPS 197 §5.1). */
export function aes128Block(rk, block) {
  const s = Uint8Array.from(block);
  const xt = (x) => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;
  for (let i = 0; i < 16; i++) s[i] ^= rk[i];
  for (let r = 1; r <= 10; r++) {
    const t = new Uint8Array(16);
    // SubBytes and ShiftRows: row j of column c comes from column c + j.
    for (let c = 0; c < 4; c++) for (let j = 0; j < 4; j++) t[4 * c + j] = SBOX[s[4 * ((c + j) % 4) + j]];
    if (r < 10) {
      for (let c = 0; c < 4; c++) {
        const [a0, a1, a2, a3] = t.subarray(4 * c, 4 * c + 4);
        const all = a0 ^ a1 ^ a2 ^ a3;
        t[4 * c] = a0 ^ all ^ xt(a0 ^ a1);
        t[4 * c + 1] = a1 ^ all ^ xt(a1 ^ a2);
        t[4 * c + 2] = a2 ^ all ^ xt(a2 ^ a3);
        t[4 * c + 3] = a3 ^ all ^ xt(a3 ^ a0);
      }
    }
    for (let i = 0; i < 16; i++) s[i] = t[i] ^ rk[16 * r + i];
  }
  return s;
}

const beInt = (b) => { let n = 0n; for (const x of b) n = (n << 8n) | BigInt(x); return n; };
const R128 = 0xe1n << 120n;

/** `x · y` in GCM's GF(2^128) (SP 800-38D §6.3), blocks as big-endian integers. */
function gfMul(x, y) {
  let z = 0n, v = y;
  for (let i = 127; i >= 0; i--) {
    if ((x >> BigInt(i)) & 1n) z ^= v;
    v = v & 1n ? (v >> 1n) ^ R128 : v >> 1n;
  }
  return z;
}

/** The tag AES-128-GCM gives `ct` with `aad` under round keys `rk` and a 12-byte `nonce`. */
function gcmTag(rk, nonce, aad, ct) {
  const h = beInt(aes128Block(rk, new Uint8Array(16)));
  let y = 0n;
  for (const part of [aad, ct]) {
    for (let i = 0; i < part.length; i += 16) {
      const b = new Uint8Array(16);
      b.set(part.subarray(i, i + 16));
      y = gfMul(y ^ beInt(b), h);
    }
  }
  y = gfMul(y ^ ((BigInt(8 * aad.length) << 64n) | BigInt(8 * ct.length)), h);
  const j0 = new Uint8Array(16);
  j0.set(nonce);
  j0[15] = 1;
  const t = y ^ beInt(aes128Block(rk, j0));
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = Number((t >> BigInt(8 * (15 - i))) & 0xffn);
  return out;
}

/** The AES-128 counter-mode keystream from counter 2 (GCM's data blocks) XORed into `data`. */
function gcmCtr(rk, nonce, data) {
  const out = new Uint8Array(data.length);
  const cb = new Uint8Array(16);
  cb.set(nonce);
  for (let i = 0, ctr = 2; i < data.length; i += 16, ctr++) {
    new DataView(cb.buffer).setUint32(12, ctr >>> 0, false);
    const ks = aes128Block(rk, cb);
    for (let k = 0; k < 16 && i + k < data.length; k++) out[i + k] = data[i + k] ^ ks[k];
  }
  return out;
}

/** AES-128-GCM encryption: ciphertext and tag. */
export function aesGcmSeal(key, nonce, aad, pt) {
  const rk = aes128Expand(key);
  const ct = gcmCtr(rk, nonce, pt);
  return { ct, tag: gcmTag(rk, nonce, aad, ct) };
}

/** AES-128-GCM opening, as `chachaPolyOpen`: `{ ok, pt, expected }`. */
export function aesGcmOpen(key, nonce, aad, ct, tag) {
  const rk = aes128Expand(key);
  const expected = gcmTag(rk, nonce, aad, ct);
  let d = 0;
  for (let i = 0; i < 16; i++) d |= expected[i] ^ tag[i];
  return { ok: d === 0, pt: gcmCtr(rk, nonce, ct), expected };
}
