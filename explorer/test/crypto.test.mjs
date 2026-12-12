// node --test explorer/test/crypto.test.mjs
// The explorer's hashes and record openers (RustCrypto, through crypto-wasm.js) against published
// vectors and node's own implementations.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import { keccak256, sha256, hmacSha256, expandLabel, chachaPolyOpen, aesGcmOpen, trafficKeyIv } from "../crypto.js";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (s) => new Uint8Array(Buffer.from(s.replace(/\s+/g, ""), "hex"));
const utf8 = (s) => new TextEncoder().encode(s);

test("keccak256 is the legacy-padded Keccak (sol_keccak256), not SHA3-256", () => {
  assert.equal(hex(keccak256(new Uint8Array(0))), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(hex(keccak256(utf8("abc"))), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.notEqual(hex(keccak256(utf8("abc"))), createHash("sha3-256").update("abc").digest("hex"));
  // Parts are concatenated, across the 136-byte rate boundary.
  const m = randomBytes(400);
  for (const cut of [0, 1, 135, 136, 137, 271, 272, 399]) {
    assert.equal(hex(keccak256(m.subarray(0, cut), m.subarray(cut))), hex(keccak256(m)));
  }
});

test("sha256 and hmac agree with node at every padding boundary", () => {
  for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
    const m = randomBytes(n);
    assert.equal(hex(sha256(m)), createHash("sha256").update(m).digest("hex"));
    const k = randomBytes(n % 70 + 1);
    assert.equal(hex(hmacSha256(k, m)), createHmac("sha256", k).update(m).digest("hex"));
  }
});

test("HKDF-Expand-Label: RFC 8448 server application traffic key and iv", () => {
  // The values crates/pqtlsn-crypto/src/tls13.rs checks: the server's and the client's secrets.
  const none = new Uint8Array(0);
  const sats = unhex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643");
  assert.equal(hex(expandLabel(sats, "key", none, 16)), "9f02283b6c9c07efc26bb9f2ac92e356");
  assert.equal(hex(expandLabel(sats, "iv", none, 12)), "cf782b88dd83549aadf1e984");
  const cats = unhex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
  assert.equal(hex(expandLabel(cats, "key", none, 16)), "17422dda596ed5d9acd890e3c63f5051");
  assert.equal(hex(expandLabel(cats, "iv", none, 12)), "5b78923dee08579033e523d9");
});

/** node's ChaCha20-Poly1305 or AES-128-GCM seal: `{ ct, tag }`. */
function seal(alg, key, nonce, aad, pt) {
  const c = createCipheriv(alg, key, nonce, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: pt.length });
  const ct = Buffer.concat([c.update(pt), c.final()]);
  return { ct: new Uint8Array(ct), tag: new Uint8Array(c.getAuthTag()) };
}

test("ChaCha20-Poly1305: RFC 8439 section 2.8.2", () => {
  const key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const nonce = unhex("070000004041424344454647"), aad = unhex("50515253c0c1c2c3c4c5c6c7");
  const pt = utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const { ct, tag } = seal("chacha20-poly1305", key, nonce, aad, pt);
  assert.equal(hex(ct).slice(0, 64), "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6");
  assert.equal(hex(tag), "1ae10b594f09e26a7e902ecbd0600691");
  const o = chachaPolyOpen(key, nonce, aad, ct, tag);
  assert.ok(o.ok);
  assert.equal(hex(o.pt), hex(pt));
});

for (const [name, alg, keyLen, open, sizes] of [
  ["ChaCha20-Poly1305", "chacha20-poly1305", 32, chachaPolyOpen, [0, 1, 15, 16, 17, 63, 64, 65, 300, 16401]],
  ["AES-128-GCM", "aes-128-gcm", 16, aesGcmOpen, [0, 1, 15, 16, 17, 63, 64, 65, 300, 4097, 16401]],
]) {
  test(`${name} opens what node seals, and a flipped bit anywhere fails its tag with no plaintext`, () => {
    for (const n of sizes) {
      const key = randomBytes(keyLen), nonce = randomBytes(12), aad = randomBytes(5), pt = randomBytes(n);
      const { ct, tag } = seal(alg, key, nonce, aad, pt);
      const o = open(key, nonce, aad, ct, tag);
      assert.ok(o.ok);
      assert.equal(hex(o.pt), hex(pt));
      const flips = [[ct, n - 1], [aad, 0], [tag, 15], [nonce, 11]].filter(([b, i]) => i >= 0 && b.length);
      for (const [b, i] of flips) {
        b[i] ^= 1;
        const bad = open(key, nonce, aad, ct, tag);
        assert.ok(!bad.ok);
        assert.equal(bad.pt, null);
        b[i] ^= 1;
      }
    }
  });
}

test("AES-128-GCM opens the NIST test cases 1 to 4", () => {
  const K = "feffe9928665731c6d6a8f9467308308", IV = "cafebabefacedbaddecaf888";
  const P = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
  const C = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";
  const A = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
  const z16 = "00".repeat(16), z12 = "00".repeat(12);
  for (const [k, iv, aad, p, c, t] of [
    [z16, z12, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a"],
    [z16, z12, "", z16, "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"],
    [K, IV, "", P, C, "4d5c2af327cd64a62cf35abd2ba6fab4"],
    [K, IV, A, P.slice(0, 120), C.slice(0, 120), "5bc94fbc3221a5db94fae95ae7121a47"],
  ]) {
    const o = aesGcmOpen(unhex(k), unhex(iv), unhex(aad), unhex(c), unhex(t));
    assert.ok(o.ok);
    assert.equal(hex(o.pt), p);
  }
});

test("RFC 8448's TLS_AES_128_GCM_SHA256 server application key and IV", () => {
  const { key, iv } = trafficKeyIv(unhex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"), 16);
  assert.equal(hex(key), "9f02283b6c9c07efc26bb9f2ac92e356");
  assert.equal(hex(iv), "cf782b88dd83549aadf1e984");
});
