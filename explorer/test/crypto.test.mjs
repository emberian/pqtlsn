// node --test explorer/test/crypto.test.mjs
// The explorer's hashes and AEAD against published vectors and node's own implementations.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import { keccak256, sha256, hmacSha256, expandLabel, chacha20, poly1305, chachaPolySeal, chachaPolyOpen, aes128Expand, aes128Block, aesGcmSeal, aesGcmOpen, trafficKeyIv } from "../crypto.js";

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

test("ChaCha20 and Poly1305: RFC 8439 vectors", () => {
  const key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  const nonce = unhex("000000000000004a00000000");
  const pt = utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  assert.equal(
    hex(chacha20(key, nonce, 1, pt)).slice(0, 64),
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b",
  );
  const pk = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
  assert.equal(hex(poly1305(pk, utf8("Cryptographic Forum Research Group"))), "a8061dc1305136c6c22b8baf0c0127a9");
});

test("ChaCha20-Poly1305 agrees with node, and a flipped bit fails its tag", () => {
  for (const n of [0, 1, 15, 16, 17, 63, 64, 65, 300, 16401]) {
    const key = randomBytes(32), nonce = randomBytes(12), aad = randomBytes(5), pt = randomBytes(n);
    const c = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    c.setAAD(aad, { plaintextLength: n });
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const tag = c.getAuthTag();
    const mine = chachaPolySeal(key, nonce, aad, pt);
    assert.equal(hex(mine.ct), hex(ct));
    assert.equal(hex(mine.tag), hex(tag));
    const o = chachaPolyOpen(key, nonce, aad, ct, tag);
    assert.ok(o.ok);
    assert.equal(hex(o.pt), hex(pt));
    if (n) {
      const bad = Uint8Array.from(ct);
      bad[n - 1] ^= 1;
      assert.ok(!chachaPolyOpen(key, nonce, aad, bad, tag).ok);
    }
    const badAad = Uint8Array.from(aad);
    badAad[0] ^= 1;
    assert.ok(!chachaPolyOpen(key, nonce, badAad, ct, tag).ok);
  }
});

test("AES-128 meets FIPS 197 C.1 and A.1, and AES-128-GCM the NIST test cases 1 to 4", () => {
  assert.equal(hex(aes128Block(aes128Expand(unhex("000102030405060708090a0b0c0d0e0f")), unhex("00112233445566778899aabbccddeeff"))), "69c4e0d86a7b0430d8cdb78070b4c55a");
  assert.equal(hex(aes128Expand(unhex("2b7e151628aed2a6abf7158809cf4f3c")).subarray(160)), "d014f9a8c9ee2589e13f0cc8b6630ca6");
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
    const s = aesGcmSeal(unhex(k), unhex(iv), unhex(aad), unhex(p));
    assert.equal(hex(s.ct), c);
    assert.equal(hex(s.tag), t);
    const o = aesGcmOpen(unhex(k), unhex(iv), unhex(aad), unhex(c), unhex(t));
    assert.ok(o.ok);
    assert.equal(hex(o.pt), p);
  }
});

test("AES-128-GCM agrees with node, and a flipped bit fails its tag", () => {
  for (const n of [0, 1, 15, 16, 17, 63, 64, 65, 300, 4097]) {
    const key = randomBytes(16), nonce = randomBytes(12), aad = randomBytes(5), pt = randomBytes(n);
    const c = createCipheriv("aes-128-gcm", key, nonce);
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const tag = c.getAuthTag();
    const mine = aesGcmSeal(key, nonce, aad, pt);
    assert.equal(hex(mine.ct), hex(ct));
    assert.equal(hex(mine.tag), hex(tag));
    const o = aesGcmOpen(key, nonce, aad, ct, tag);
    assert.ok(o.ok);
    assert.equal(hex(o.pt), hex(pt));
    if (n) {
      const bad = Uint8Array.from(ct);
      bad[n - 1] ^= 1;
      assert.ok(!aesGcmOpen(key, nonce, aad, bad, tag).ok);
    }
    const badTag = Uint8Array.from(tag);
    badTag[15] ^= 0x80;
    assert.ok(!aesGcmOpen(key, nonce, aad, ct, badTag).ok);
  }
});

test("RFC 8448's TLS_AES_128_GCM_SHA256 server application key and IV", () => {
  const { key, iv } = trafficKeyIv(unhex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"), 16);
  assert.equal(hex(key), "9f02283b6c9c07efc26bb9f2ac92e356");
  assert.equal(hex(iv), "cf782b88dd83549aadf1e984");
});
