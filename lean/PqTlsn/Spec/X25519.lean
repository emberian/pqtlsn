/-! # `PqTlsn.Spec.X25519`: RFC 7748 X25519, the specification

The function `X25519(k, u)` of RFC 7748 section 5, written as the RFC writes it: the scalar is
decoded with `decodeScalar25519` (clamping), the u-coordinate with `decodeUCoordinate` (the top bit
masked, non-canonical values reduced), and the Montgomery ladder of section 5 runs over the 255 bits
of the scalar in constant-swap form with `a24 = 121665`; the result is `x_2 · z_2^(p-2)` encoded little
endian. Field elements are natural numbers below `p = 2^255 - 19`.

Checked in the kernel (`decide +kernel`, no compiled code) against the RFC's test vectors: both
vectors of section 5.2, the first step of its iteration test, and the Diffie-Hellman example of
section 6.1 (both public keys and the shared secret computed from either side). -/

namespace PqTlsn.Spec.X25519

set_option autoImplicit false

/-- The field prime `2^255 - 19`. -/
def p : Nat := 2 ^ 255 - 19

def fadd (a b : Nat) : Nat := (a + b) % p
/-- Subtraction of reduced elements. -/
def fsub (a b : Nat) : Nat := (a + p - b) % p
def fmul (a b : Nat) : Nat := (a * b) % p

/-- `b^e mod p` by square-and-multiply over at most `n` bits of `e`. -/
def powMod : Nat → Nat → Nat → Nat
  | 0, _, _ => 1
  | n + 1, b, e =>
    if e = 0 then 1
    else
      let r := powMod n (b * b % p) (e / 2)
      if e % 2 = 1 then r * b % p else r

/-- The inverse `a^(p-2)` (zero for zero, as in the RFC). -/
def finv (a : Nat) : Nat := powMod 256 (a % p) (p - 2)

/-- `decodeLittleEndian`. -/
def decodeLE (b : List Nat) : Nat := b.foldr (fun x acc => x % 256 + 256 * acc) 0

/-- `encodeUCoordinate`: 32 bytes, little endian, of `u mod p`. -/
def encodeU (u : Nat) : List Nat := (List.range 32).map fun i => u % p / 256 ^ i % 256

/-- `decodeUCoordinate`: mask the top bit of the last byte; non-canonical values are reduced. -/
def decodeU (b : List Nat) : Nat := (decodeLE b % 2 ^ 255) % p

/-- `decodeScalar25519`: clear the low three bits and bit 255, set bit 254. -/
def decodeScalar (b : List Nat) : Nat :=
  let k := decodeLE b % 2 ^ 256
  (k - k % 8) % 2 ^ 255 % 2 ^ 254 + 2 ^ 254

/-- The ladder state `(x_2, z_2, x_3, z_3, swap)`. -/
structure LState where
  x2 : Nat
  z2 : Nat
  x3 : Nat
  z3 : Nat
  swap : Nat

/-- `cswap(swap, a, b)`. -/
def cswap (s a b : Nat) : Nat × Nat := if s = 1 then (b, a) else (a, b)

/-- One step of the RFC 7748 section 5 ladder at bit `k_t`. -/
def step (x1 kt : Nat) (st : LState) : LState :=
  let swap := (st.swap + kt) % 2
  let (x2, x3) := cswap swap st.x2 st.x3
  let (z2, z3) := cswap swap st.z2 st.z3
  let a := fadd x2 z2
  let aa := fmul a a
  let b := fsub x2 z2
  let bb := fmul b b
  let e := fsub aa bb
  let c := fadd x3 z3
  let d := fsub x3 z3
  let da := fmul d a
  let cb := fmul c b
  let s1 := fadd da cb
  let s2 := fsub da cb
  { x3 := fmul s1 s1
    z3 := fmul x1 (fmul s2 s2)
    x2 := fmul aa bb
    z2 := fmul e (fadd aa (fmul 121665 e))
    swap := kt }

/-- The ladder over bits `t - 1, ..., 0` of `k`. -/
def ladder (k x1 : Nat) : Nat → LState → LState
  | 0, st => st
  | t + 1, st => ladder k x1 t (step x1 (k / 2 ^ t % 2) st)

/-- The scalar multiplication on decoded inputs: `x_2 · z_2^(p-2)` after the ladder and the final
swap. -/
def scalarMult (k u : Nat) : Nat :=
  let st := ladder k u 255 ⟨1, 0, u, 1, 0⟩
  let (x2, _) := cswap st.swap st.x2 st.x3
  let (z2, _) := cswap st.swap st.z2 st.z3
  fmul x2 (finv z2)

/-- **RFC 7748 `X25519(k, u)`** on 32-byte strings (bytes as numbers below 256). -/
def x25519 (k u : List Nat) : List Nat := encodeU (scalarMult (decodeScalar k) (decodeU u))

/-- The base point `u = 9`. -/
def basePoint : List Nat := encodeU 9

/-- Bytes from a hex string. -/
def unhex (s : String) : List Nat :=
  let hexVal (c : Char) : Nat :=
    if c.isDigit then c.toNat - '0'.toNat else c.toLower.toNat - 'a'.toNat + 10
  let cs := s.toList
  (List.range (cs.length / 2)).map fun i => 16 * hexVal (cs.getD (2 * i) '0') + hexVal (cs.getD (2 * i + 1) '0')

/-! ## RFC 7748 test vectors, checked in the kernel -/

/-- Section 5.2, first vector. -/
theorem rfc7748_vector1 :
    x25519 (unhex "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
      (unhex "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c") =
      unhex "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552" := by
  decide +kernel

/-- Section 5.2, second vector (its u-coordinate has the top bit set, which is masked). -/
theorem rfc7748_vector2 :
    x25519 (unhex "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
      (unhex "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493") =
      unhex "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957" := by
  decide +kernel

/-- Section 5.2, the iteration test after one iteration (`k = u = 9`). -/
theorem rfc7748_iter1 :
    x25519 basePoint basePoint =
      unhex "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079" := by
  decide +kernel

/-- Section 6.1: Alice's private key. -/
def alicePriv : List Nat := unhex "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
/-- Section 6.1: Bob's private key. -/
def bobPriv : List Nat := unhex "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"

theorem rfc7748_alice_public :
    x25519 alicePriv basePoint =
      unhex "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" := by
  decide +kernel

theorem rfc7748_bob_public :
    x25519 bobPriv basePoint =
      unhex "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f" := by
  decide +kernel

/-- Section 6.1: the shared secret, computed by Alice from Bob's public key and by Bob from
Alice's. -/
theorem rfc7748_shared :
    x25519 alicePriv (x25519 bobPriv basePoint) =
        unhex "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" ∧
      x25519 bobPriv (x25519 alicePriv basePoint) =
        unhex "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" := by
  decide +kernel

end PqTlsn.Spec.X25519
