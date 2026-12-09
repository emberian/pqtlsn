/-! # `PqTlsn.Spec.Sha256` — FIPS 180-4 SHA-256 compression, the specification

Copied from `Dsig.Emit.RealCrypto` (dregg-winter-workshop `dsig-v2/lean/Dsig/Emit/RealCryptoDescriptors.lean`),
the specification part only: the circuits in `PqTlsn.Circuit` are proved against these functions. -/

namespace PqTlsn.Spec.Sha256

set_option autoImplicit false

/-- §4.2.2 round constants. -/
def shaK : List Nat := [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

/-- §5.3.3 initial hash value. -/
def shaH0 : Vector UInt32 8 :=
  #v[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

def rotr (x : UInt32) (r : UInt32) : UInt32 := (x >>> r) ||| (x <<< (32 - r))

def bigSigma0 (x : UInt32) : UInt32 := rotr x 2 ^^^ rotr x 13 ^^^ rotr x 22
def bigSigma1 (x : UInt32) : UInt32 := rotr x 6 ^^^ rotr x 11 ^^^ rotr x 25
def smallSigma0 (x : UInt32) : UInt32 := rotr x 7 ^^^ rotr x 18 ^^^ (x >>> 3)
def smallSigma1 (x : UInt32) : UInt32 := rotr x 17 ^^^ rotr x 19 ^^^ (x >>> 10)
def chF (x y z : UInt32) : UInt32 := (x &&& y) ^^^ (~~~x &&& z)
def majF (x y z : UInt32) : UInt32 := (x &&& y) ^^^ (x &&& z) ^^^ (y &&& z)

/-- §6.2.2 step 1: `W_0 .. W_(15 + n)`. -/
def schedPrefix (m : Vector UInt32 16) : Nat → List UInt32
  | 0 => m.toList
  | n + 1 =>
    let ws := schedPrefix m n
    ws ++ [smallSigma1 (ws.getD (n + 14) 0) + ws.getD (n + 9) 0 + smallSigma0 (ws.getD (n + 1) 0) +
      ws.getD n 0]

/-- `W_0 .. W_63`. -/
def scheduleList (m : Vector UInt32 16) : List UInt32 := schedPrefix m 48

/-- One round of §6.2.2 step 3 on `(a, b, c, d, e, f, g, h)`. -/
def roundStep (s : Vector UInt32 8) (k w : UInt32) : Vector UInt32 8 :=
  let t1 := s[7] + bigSigma1 s[4] + chF s[4] s[5] s[6] + k + w
  let t2 := bigSigma0 s[0] + majF s[0] s[1] s[2]
  #v[t1 + t2, s[0], s[1], s[2], s[3] + t1, s[4], s[5], s[6]]

/-- The working variables entering round `t` (`t = 64`: after the last round). -/
def roundState (hin : Vector UInt32 8) (ws : Nat → UInt32) : Nat → Vector UInt32 8
  | 0 => hin
  | t + 1 => roundStep (roundState hin ws t) (UInt32.ofNat (shaK.getD t 0)) (ws t)

/-- FIPS 180-4 §6.2.2: `H_out = H_in + (a..h after 64 rounds)`. -/
def sha256Compress (hin : Vector UInt32 8) (m : Vector UInt32 16) : Vector UInt32 8 :=
  let ws := scheduleList m
  let v := roundState hin (fun t => ws.getD t 0) 64
  Vector.ofFn fun i => hin[i] + v[i]

/-- The padded one-block message `"abc"`. -/
def abcBlock : Vector UInt32 16 :=
  #v[0x61626380, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x18]

#guard sha256Compress shaH0 abcBlock ==
  #v[0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad]

end PqTlsn.Spec.Sha256
