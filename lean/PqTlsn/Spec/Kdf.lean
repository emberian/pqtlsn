import PqTlsn.Spec.Sha256

/-! # `PqTlsn.Spec.Kdf` — SHA-256, HMAC, HKDF and the TLS 1.3 labels on bytes

* `sha256`: FIPS 180-4 §5.1.1 padding, §5.2.1 parsing into big-endian words, §6.2 iteration of
  `PqTlsn.Spec.Sha256.sha256Compress` from `shaH0`, the digest as big-endian bytes.
* `hmac`: RFC 2104 for keys of at most one block, `H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m))`.
* `hkdfExtract`, `hkdfExpand1` (RFC 5869 §2.2, §2.3 for `L ≤ HashLen`: `T(1)` truncated).
* `hkdfLabel`, `expandLabel`, `deriveSecret` (RFC 8446 §7.1).

`rfc8448_early_derived` checks the values of RFC 8448 §3 for the early secret and its
`"derived"` secret in the kernel. -/

namespace PqTlsn.Spec.Kdf

open PqTlsn.Spec.Sha256 (sha256Compress shaH0)

set_option autoImplicit false

/-- Word `i` of a byte string, big-endian (missing bytes are zero). -/
def beWord (b : List UInt8) (i : Nat) : UInt32 :=
  ((b.getD (4 * i) 0).toUInt32 <<< 24) ||| ((b.getD (4 * i + 1) 0).toUInt32 <<< 16) |||
    ((b.getD (4 * i + 2) 0).toUInt32 <<< 8) ||| (b.getD (4 * i + 3) 0).toUInt32

/-- Block `k` (64 bytes from `64 k`) as sixteen big-endian words. -/
def blockOf (b : List UInt8) (k : Nat) : Vector UInt32 16 := Vector.ofFn fun i => beWord b (16 * k + i.val)

/-- The eight bytes of `n`, big-endian. -/
def be64 (n : Nat) : List UInt8 := (List.range 8).map fun i => UInt8.ofNat (n / 2 ^ (8 * (7 - i)))

/-- §5.1.1: `msg ‖ 0x80 ‖ 0^z ‖ be64(8 |msg|)` with `|msg| + 1 + z ≡ 56 (mod 64)`. -/
def pad (msg : List UInt8) : List UInt8 :=
  msg ++ [0x80] ++ List.replicate ((119 - msg.length % 64) % 64) 0 ++ be64 (8 * msg.length)

/-- Compress the blocks `0 .. n - 1` of `b` into `h`. -/
def compressBlocks (h : Vector UInt32 8) (b : List UInt8) : Nat → Vector UInt32 8
  | 0 => h
  | n + 1 => sha256Compress (compressBlocks h b n) (blockOf b n)

/-- The digest bytes of a chaining value, big-endian. -/
def digestBytes (h : Vector UInt32 8) : List UInt8 :=
  (List.range 32).map fun i => UInt8.ofNat ((h[i / 4]!).toNat / 2 ^ (8 * (3 - i % 4)))

/-- FIPS 180-4 SHA-256. -/
def sha256 (msg : List UInt8) : List UInt8 :=
  digestBytes (compressBlocks shaH0 (pad msg) ((pad msg).length / 64))

/-- RFC 2104 HMAC-SHA256 for a key of at most 64 bytes. -/
def hmac (key msg : List UInt8) : List UInt8 :=
  let k := key ++ List.replicate (64 - key.length) 0
  sha256 (k.map (· ^^^ 0x5c) ++ sha256 (k.map (· ^^^ 0x36) ++ msg))

/-- RFC 5869 §2.2. -/
def hkdfExtract (salt ikm : List UInt8) : List UInt8 := hmac salt ikm

/-- RFC 5869 §2.3 for `L ≤ 32`: the first `L` bytes of `T(1) = HMAC(PRK, info ‖ 0x01)`. -/
def hkdfExpand1 (prk info : List UInt8) (len : Nat) : List UInt8 := (hmac prk (info ++ [1])).take len

/-- RFC 8446 §7.1 `HkdfLabel`: `uint16 length`, `opaque label<7..255> = "tls13 " ‖ Label`,
`opaque context<0..255>`. -/
def hkdfLabel (len : Nat) (label ctx : List UInt8) : List UInt8 :=
  [UInt8.ofNat (len / 256), UInt8.ofNat len, UInt8.ofNat (6 + label.length)] ++
    "tls13 ".toUTF8.toList ++ label ++ [UInt8.ofNat ctx.length] ++ ctx

/-- RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)`. -/
def expandLabel (secret : List UInt8) (label : String) (ctx : List UInt8) (len : Nat) : List UInt8 :=
  hkdfExpand1 secret (hkdfLabel len label.toUTF8.toList ctx) len

/-- RFC 8446 §7.1 `Derive-Secret(Secret, Label, Messages)`, given `Transcript-Hash(Messages)`. -/
def deriveSecret (secret : List UInt8) (label : String) (transcriptHash : List UInt8) : List UInt8 :=
  expandLabel secret label transcriptHash 32

/-- RFC 8446 §7.1: `Derive-Secret(Early Secret, "derived", "")` with `Early Secret =
HKDF-Extract(0, 0)`, the salt of the handshake secret. -/
def earlyDerived : List UInt8 :=
  deriveSecret (hkdfExtract (List.replicate 32 0) (List.replicate 32 0)) "derived" (sha256 [])

def hex (s : String) : List UInt8 :=
  let d (c : Char) : Nat := if c.isDigit then c.toNat - 48 else c.toNat - 87
  let cs := s.toList
  (List.range (cs.length / 2)).map fun i => UInt8.ofNat (16 * d (cs.getD (2 * i) '0') + d (cs.getD (2 * i + 1) '0'))

/-- RFC 8448 §3: the early secret, and its `"derived"` secret. -/
theorem rfc8448_early_derived :
    hkdfExtract (List.replicate 32 0) (List.replicate 32 0) =
      hex "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a" ∧
    earlyDerived = hex "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba" := by
  decide +kernel

end PqTlsn.Spec.Kdf
