/-! # `PqTlsn.Spec.Sha512` — FIPS 180-4 SHA-512 compression, the specification

§6.4.2 on 64-bit words: the same shape as `PqTlsn.Spec.Sha256` with 80 rounds, the §4.2.3
constants and the §4.1.3 rotation amounts. SHA-384 (§6.5) is this compression from a different
initial value. `sha512Compress_abc` checks Appendix C.1 ("abc") in the kernel. -/

namespace PqTlsn.Spec.Sha512

set_option autoImplicit false

/-- §4.2.3 round constants. -/
def shaK : List UInt64 := [
  0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
  0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
  0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
  0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
  0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
  0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
  0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
  0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
  0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
  0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
  0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
  0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
  0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
  0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
  0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
  0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
  0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
  0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
  0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
  0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,]

/-- §5.3.5 initial hash value of SHA-512. -/
def shaH0 : Vector UInt64 8 :=
  #v[0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
     0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]

def rotr (x : UInt64) (r : Nat) : UInt64 := UInt64.ofBitVec (x.toBitVec.rotateRight r)

def bigSigma0 (x : UInt64) : UInt64 := rotr x 28 ^^^ rotr x 34 ^^^ rotr x 39
def bigSigma1 (x : UInt64) : UInt64 := rotr x 14 ^^^ rotr x 18 ^^^ rotr x 41
def smallSigma0 (x : UInt64) : UInt64 := rotr x 1 ^^^ rotr x 8 ^^^ (x >>> 7)
def smallSigma1 (x : UInt64) : UInt64 := rotr x 19 ^^^ rotr x 61 ^^^ (x >>> 6)
def chF (x y z : UInt64) : UInt64 := (x &&& y) ^^^ (~~~x &&& z)
def majF (x y z : UInt64) : UInt64 := (x &&& y) ^^^ (x &&& z) ^^^ (y &&& z)

/-- §6.4.2 step 1: `W_0 .. W_(15 + n)`. -/
def schedPrefix (m : Vector UInt64 16) : Nat → List UInt64
  | 0 => m.toList
  | n + 1 =>
    let ws := schedPrefix m n
    ws ++ [smallSigma1 (ws.getD (n + 14) 0) + ws.getD (n + 9) 0 + smallSigma0 (ws.getD (n + 1) 0) +
      ws.getD n 0]

/-- `W_0 .. W_79`. -/
def scheduleList (m : Vector UInt64 16) : List UInt64 := schedPrefix m 64

/-- One round of §6.4.2 step 3 on `(a, b, c, d, e, f, g, h)`. -/
def roundStep (s : Vector UInt64 8) (k w : UInt64) : Vector UInt64 8 :=
  let t1 := s[7] + bigSigma1 s[4] + chF s[4] s[5] s[6] + k + w
  let t2 := bigSigma0 s[0] + majF s[0] s[1] s[2]
  #v[t1 + t2, s[0], s[1], s[2], s[3] + t1, s[4], s[5], s[6]]

/-- The working variables entering round `t` (`t = 80`: after the last round). -/
def roundState (hin : Vector UInt64 8) (ws : Nat → UInt64) : Nat → Vector UInt64 8
  | 0 => hin
  | t + 1 => roundStep (roundState hin ws t) (shaK.getD t 0) (ws t)

/-- FIPS 180-4 §6.4.2: `H_out = H_in + (a..h after 80 rounds)`. -/
def sha512Compress (hin : Vector UInt64 8) (m : Vector UInt64 16) : Vector UInt64 8 :=
  let ws := scheduleList m
  let v := roundState hin (fun t => ws.getD t 0) 80
  Vector.ofFn fun i => hin[i] + v[i]

/-- The padded one-block message `"abc"`. -/
def abcBlock : Vector UInt64 16 :=
  #v[0x6162638000000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x18]

/-- FIPS 180-4 Appendix C.1, checked by the kernel. -/
theorem sha512Compress_abc : sha512Compress shaH0 abcBlock =
    #v[0xddaf35a193617aba, 0xcc417349ae204131, 0x12e6fa4e89a97ea2, 0x0a9eeee64b55d39a,
       0x2192992a274fc1a8, 0x36ba3c23a3feebbd, 0x454d4423643ce80e, 0x2a9ac94fa54ca49f] := by
  decide +kernel

end PqTlsn.Spec.Sha512
