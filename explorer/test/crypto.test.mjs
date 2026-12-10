// node --test explorer/test/crypto.test.mjs
// The explorer's hashes and AEAD against published vectors and node's own implementations.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import { keccak256, sha256, hmacSha256, expandLabel, chacha20, poly1305, chachaPolySeal, chachaPolyOpen } from "../crypto.js";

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
