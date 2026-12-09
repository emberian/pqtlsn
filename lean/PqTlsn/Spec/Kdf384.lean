import PqTlsn.Spec.Sha512
import PqTlsn.Spec.Kdf

/-! # `PqTlsn.Spec.Kdf384` — SHA-384, HMAC, HKDF and the TLS 1.3 labels on bytes

The SHA-384 counterparts of `PqTlsn.Spec.Kdf`: FIPS 180-4 §5.1.2 padding (128-byte blocks, a
128-bit length), §5.2.2 big-endian 64-bit words, §6.5 SHA-384 (`sha512Compress` from the §5.3.4
initial value, the digest the first six words), RFC 2104 HMAC for keys of at most 128 bytes,
RFC 5869 HKDF for `L ≤ 48`, RFC 8446 §7.1 Expand-Label (`hkdfLabel` is shared). Checked in the
kernel: FIPS 180-4's SHA-384("abc") and RFC 4231 §4.3 (test case 2) HMAC-SHA-384. -/

namespace PqTlsn.Spec.Kdf384

open PqTlsn.Spec.Sha512 (sha512Compress)
open PqTlsn.Spec.Kdf (hkdfLabel hex)

set_option autoImplicit false

/-- §5.3.4 initial hash value of SHA-384. -/
def iv384 : Vector UInt64 8 :=
  #v[0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
     0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4]

/-- Word `i` of a byte string, big-endian (missing bytes are zero). -/
def beD (b : List UInt8) (i : Nat) : UInt64 :=
  ((b.getD (8 * i) 0).toUInt64 <<< 56) ||| ((b.getD (8 * i + 1) 0).toUInt64 <<< 48) |||
    ((b.getD (8 * i + 2) 0).toUInt64 <<< 40) ||| ((b.getD (8 * i + 3) 0).toUInt64 <<< 32) |||
    ((b.getD (8 * i + 4) 0).toUInt64 <<< 24) ||| ((b.getD (8 * i + 5) 0).toUInt64 <<< 16) |||
    ((b.getD (8 * i + 6) 0).toUInt64 <<< 8) ||| (b.getD (8 * i + 7) 0).toUInt64

/-- Block `k` (128 bytes from `128 k`) as sixteen big-endian words. -/
def blockOf (b : List UInt8) (k : Nat) : Vector UInt64 16 := Vector.ofFn fun i => beD b (16 * k + i.val)

/-- The sixteen bytes of `n`, big-endian. -/
def be128 (n : Nat) : List UInt8 := (List.range 16).map fun i => UInt8.ofNat (n / 2 ^ (8 * (15 - i)))

/-- §5.1.2: `msg ‖ 0x80 ‖ 0^z ‖ be128(8 |msg|)` with `|msg| + 1 + z ≡ 112 (mod 128)`. -/
def pad (msg : List UInt8) : List UInt8 :=
  msg ++ [0x80] ++ List.replicate ((239 - msg.length % 128) % 128) 0 ++ be128 (8 * msg.length)

def compressBlocks (h : Vector UInt64 8) (b : List UInt8) : Nat → Vector UInt64 8
  | 0 => h
  | n + 1 => sha512Compress (compressBlocks h b n) (blockOf b n)

/-- The 48 digest bytes of a chaining value, big-endian. -/
def digestBytes (h : Vector UInt64 8) : List UInt8 :=
  (List.range 48).map fun i => UInt8.ofNat ((h[i / 8]!).toNat / 2 ^ (8 * (7 - i % 8)))

/-- FIPS 180-4 SHA-384. -/
def sha384 (msg : List UInt8) : List UInt8 :=
  digestBytes (compressBlocks iv384 (pad msg) ((pad msg).length / 128))

/-- RFC 2104 HMAC-SHA384 for a key of at most 128 bytes. -/
def hmac (key msg : List UInt8) : List UInt8 :=
  let k := key ++ List.replicate (128 - key.length) 0
  sha384 (k.map (· ^^^ 0x5c) ++ sha384 (k.map (· ^^^ 0x36) ++ msg))

def hkdfExtract (salt ikm : List UInt8) : List UInt8 := hmac salt ikm

/-- RFC 5869 §2.3 for `L ≤ 48`. -/
def hkdfExpand1 (prk info : List UInt8) (len : Nat) : List UInt8 := (hmac prk (info ++ [1])).take len

def expandLabel (secret : List UInt8) (label : String) (ctx : List UInt8) (len : Nat) : List UInt8 :=
  hkdfExpand1 secret (hkdfLabel len label.toUTF8.toList ctx) len

def deriveSecret (secret : List UInt8) (label : String) (transcriptHash : List UInt8) : List UInt8 :=
  expandLabel secret label transcriptHash 48

/-- `Derive-Secret(HKDF-Extract(0, 0), "derived", "")` for SHA-384. -/
def earlyDerived : List UInt8 :=
  deriveSecret (hkdfExtract (List.replicate 48 0) (List.replicate 48 0)) "derived" (sha384 [])

/-- FIPS 180-4 SHA-384("abc") and RFC 4231 §4.3 HMAC-SHA-384 (key "Jefe"). -/
theorem kats :
    sha384 [0x61, 0x62, 0x63] =
      hex "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7" ∧
    hmac (hex "4a656665") (hex "7768617420646f2079612077616e7420666f72206e6f7468696e673f") =
      hex "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649" := by
  decide +kernel

end PqTlsn.Spec.Kdf384
