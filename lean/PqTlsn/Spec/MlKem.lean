import PqTlsn.Spec.Sha3

/-! # `PqTlsn.Spec.MlKem` — FIPS 203 ML-KEM, executable

Every algorithm of FIPS 203 (August 2024) that ML-KEM-768 and ML-KEM-1024 use, numbered as in the
standard: BitsToBytes/BytesToBits (3, 4), ByteEncode/ByteDecode (5, 6), SampleNTT (7),
SamplePolyCBD (8), NTT and NTT⁻¹ (9, 10), MultiplyNTTs and BaseCaseMultiply (11, 12), K-PKE
(13–15), ML-KEM internal (16–18). Coefficients are `Fin 3329` with its modular arithmetic (in
Mathlib, `ZMod 3329` is this type); polynomials are `Vector Zq 256`.

The hash functions `G`, `H`, `J`, `PRF` and `XOF` are a parameter (`Hashes`), so the proofs can
treat them as random oracles; `sha3` instantiates them with FIPS 202 (`PqTlsn.Spec.Sha3`) for
evaluation. `MlKemKat.lean` checks this file against the NIST ACVP vectors in
`crates/pqtlsn-crypto/tests/kat/mlkem.kat.txt`.

Two presentational choices, both semantics-preserving:

* NTT and NTT⁻¹ (Algorithms 9, 10) are written one `len`-pass at a time (`nttLayer`,
  `invNttLayer`): within one pass every butterfly reads and writes its own two entries, which no
  other butterfly of that pass touches, so the in-place loop and the simultaneous map agree. The
  zeta of block `b` of the pass with half-length `len` is the `i` of Algorithm 9 at that block,
  `i = 128 / len + b` (and `i = 256 / len - 1 - b` in Algorithm 10).
* SampleNTT (Algorithm 7) has no a-priori bound. It is run here over `sampleNttFuel` = 64 blocks
  of SHAKE128 output, 3584 iterations, far above the 280 that FIPS 203 Appendix B allows an
  implementation to stop at (probability of reaching 280: `2^-261`); in the event the fuel runs
  out, the remaining coefficients are `0`.

`decapsNoFo` is the decapsulation the distributed client computes: `K' = G(m' ‖ h)[0:32]`,
without the re-encryption check of Algorithm 18 lines 7–11.
-/

namespace PqTlsn.Spec.MlKem

set_option autoImplicit false

/-- `q`. -/
abbrev q : Nat := 3329
/-- `ℤ_q`. -/
abbrev Zq := Fin q
/-- An element of `R_q` or `T_q` by its 256 coefficients. -/
abbrev Poly := Vector Zq 256
abbrev Bytes := List UInt8

/-! ## Parameters (FIPS 203 Table 2) -/

structure Params where
  k : Nat
  eta1 : Nat
  eta2 : Nat
  du : Nat
  dv : Nat
  deriving Repr, DecidableEq

def mlkem768 : Params := ⟨3, 2, 2, 10, 4⟩
def mlkem1024 : Params := ⟨4, 2, 2, 11, 5⟩

/-! ## Bits and bytes (Algorithms 3–6) -/

/-- Algorithm 4: bit `8 i + j` is bit `j` of byte `i`. -/
def bytesToBits (b : Bytes) : List Bool :=
  b.flatMap fun x => (List.range 8).map fun j => x.toNat / 2 ^ j % 2 == 1

/-- Algorithm 3: bits to bytes, little-endian within a byte. -/
def bitsToBytes (b : List Bool) : Bytes :=
  (List.range (b.length / 8)).map fun i =>
    UInt8.ofNat ((List.range 8).foldl (fun acc j => acc + (if b.getD (8 * i + j) false then 2 ^ j else 0)) 0)

/-- Algorithm 5: `d` bits per coefficient, little-endian. The inputs are `Nat`s below `2^d`
(below `q` for `d = 12`). -/
def byteEncode (d : Nat) (f : List Nat) : Bytes :=
  bitsToBytes (f.flatMap fun a => (List.range d).map fun j => a / 2 ^ j % 2 == 1)

/-- Algorithm 6: `F[i] = Σ_j b[i d + j] 2^j mod m`, `m = 2^d` for `d < 12` and `q` for `d = 12`. -/
def byteDecode (d : Nat) (B : Bytes) : List Nat :=
  let b := bytesToBits B
  let m := if d < 12 then 2 ^ d else q
  (List.range 256).map fun i =>
    ((List.range d).foldl (fun acc j => acc + (if b.getD (i * d + j) false then 2 ^ j else 0)) 0) % m

/-! ## Compression (§4.2.1) -/

/-- `Compress_d(x) = ⌈(2^d / q) x⌋ mod 2^d`, rounding half up. -/
def compress (d : Nat) (x : Zq) : Nat := (2 ^ (d + 1) * x.val + q) / (2 * q) % 2 ^ d

/-- `Decompress_d(y) = ⌈(q / 2^d) y⌋`. -/
def decompress (d : Nat) (y : Nat) : Zq := Fin.ofNat q ((2 * q * y + 2 ^ d) / 2 ^ (d + 1))

def polyOfNats (l : List Nat) : Poly := Vector.ofFn fun i => Fin.ofNat q (l.getD i.val 0)
def natsOfPoly (f : Poly) : List Nat := f.toList.map Fin.val

/-! ## Hash functions (§4.1) -/

/-- The hash functions as a parameter: `G : 𝔹* → 𝔹³² × 𝔹³²`, `H`, `J : 𝔹* → 𝔹³²`,
`PRF η : 𝔹³² → 𝔹 → 𝔹^{64η}`, and the XOF stream of SHAKE128 (`xof B n` is its first `n`
bytes). -/
structure Hashes where
  G : Bytes → Bytes × Bytes
  H : Bytes → Bytes
  J : Bytes → Bytes
  PRF : Nat → Bytes → UInt8 → Bytes
  xof : Bytes → Nat → Bytes

/-- FIPS 203 §4.1 with FIPS 202. -/
def sha3 : Hashes where
  G c := let o := Sha3.sha3_512 c; (o.take 32, o.drop 32)
  H := Sha3.sha3_256
  J s := Sha3.shake256 s 32
  PRF eta s b := Sha3.shake256 (s ++ [b]) (64 * eta)
  xof B n := Sha3.shake128 B n

/-! ## Sampling (Algorithms 7, 8) -/

/-- SHAKE128 blocks SampleNTT may read. -/
def sampleNttFuel : Nat := 64

/-- Algorithm 7 lines 4–16 over a byte stream: consume triples, accept `d < q`. -/
def sampleNttLoop : Nat → List UInt8 → Array Zq → Array Zq
  | 0, _, acc => acc
  | fuel + 1, c0 :: c1 :: c2 :: rest, acc =>
    if acc.size ≥ 256 then acc else
    let d1 := c0.toNat + 256 * (c1.toNat % 16)
    let d2 := c1.toNat / 16 + 16 * c2.toNat
    let acc := if h : d1 < q then acc.push ⟨d1, h⟩ else acc
    let acc := if h : d2 < q then (if acc.size < 256 then acc.push ⟨d2, h⟩ else acc) else acc
    sampleNttLoop fuel rest acc
  | _ + 1, _, acc => acc

/-- Algorithm 7: `SampleNTT(B)`. -/
def sampleNtt (hs : Hashes) (B : Bytes) : Poly :=
  let a := sampleNttLoop (56 * sampleNttFuel) (hs.xof B (168 * sampleNttFuel)) #[]
  Vector.ofFn fun i => a.getD i.val 0

/-- Algorithm 8: `SamplePolyCBD_η(B)`, `f[i] = x - y mod q`. -/
def samplePolyCbd (eta : Nat) (B : Bytes) : Poly :=
  let b := bytesToBits B
  let cnt (o : Nat) : Nat := ((List.range eta).filter fun j => b.getD (o + j) false).length
  Vector.ofFn fun i => Fin.ofNat q (cnt (2 * i.val * eta) + q - cnt (2 * i.val * eta + eta))

/-! ## The NTT (Algorithms 9–12) -/

/-- `BitRev7`. -/
def bitRev7 (i : Nat) : Nat := (List.range 7).foldl (fun acc j => acc + (i / 2 ^ j % 2) * 2 ^ (6 - j)) 0

/-- `ζ^e mod q` with `ζ = 17`. -/
def zetaPow (e : Nat) : Zq := Fin.ofNat q (17 ^ e)

/-- One pass of Algorithm 9 with half-length `len`: block `b = p / (2 len)` uses
`zeta = ζ^BitRev7(128/len + b)`; `f[j] + zeta f[j + len]` and `f[j] - zeta f[j + len]`. -/
def nttLayer (len : Nat) (f : Poly) : Poly :=
  Vector.ofFn fun p =>
    let b := p.val / (2 * len)
    let j := p.val % (2 * len)
    let z := zetaPow (bitRev7 (128 / len + b))
    if j < len then f[b * (2 * len) + j]! + z * f[b * (2 * len) + j + len]!
    else f[b * (2 * len) + j - len]! - z * f[b * (2 * len) + j]!

/-- Algorithm 9. -/
def ntt (f : Poly) : Poly :=
  [128, 64, 32, 16, 8, 4, 2].foldl (fun g len => nttLayer len g) f

/-- One pass of Algorithm 10 with half-length `len`: block `b` uses
`zeta = ζ^BitRev7(256/len - 1 - b)`; `f[j] + f[j + len]` and `zeta (f[j + len] - f[j])`. -/
def invNttLayer (len : Nat) (f : Poly) : Poly :=
  Vector.ofFn fun p =>
    let b := p.val / (2 * len)
    let j := p.val % (2 * len)
    let z := zetaPow (bitRev7 (256 / len - 1 - b))
    if j < len then f[b * (2 * len) + j]! + f[b * (2 * len) + j + len]!
    else z * (f[b * (2 * len) + j]! - f[b * (2 * len) + j - len]!)

/-- Algorithm 10, with the final multiplication by `3303 = 128⁻¹ mod q`. -/
def invNtt (f : Poly) : Poly :=
  ([2, 4, 8, 16, 32, 64, 128].foldl (fun g len => invNttLayer len g) f).map (· * 3303)

/-- Algorithm 12: `(a₀ + a₁X)(b₀ + b₁X) mod (X² - γ)`. -/
def baseCaseMultiply (a0 a1 b0 b1 gamma : Zq) : Zq × Zq :=
  (a0 * b0 + a1 * b1 * gamma, a0 * b1 + a1 * b0)

/-- `γ_i = ζ^(2 BitRev7(i) + 1)`. -/
def gamma (i : Nat) : Zq := zetaPow (2 * bitRev7 i + 1)

/-- Algorithm 11: `MultiplyNTTs`. -/
def multiplyNtts (f g : Poly) : Poly :=
  Vector.ofFn fun p =>
    let i := p.val / 2
    let c := baseCaseMultiply f[2 * i]! f[2 * i + 1]! g[2 * i]! g[2 * i + 1]! (gamma i)
    if p.val % 2 = 0 then c.1 else c.2

def polyAdd (f g : Poly) : Poly := Vector.ofFn fun i => f[i] + g[i]
def polySub (f g : Poly) : Poly := Vector.ofFn fun i => f[i] - g[i]
def polyZero : Poly := Vector.replicate 256 0

/-- `Σ_j a_j ∘ b_j` in `T_q`. -/
def dotNtt (a b : List Poly) : Poly :=
  (List.zipWith multiplyNtts a b).foldl polyAdd polyZero

/-! ## K-PKE (Algorithms 13–15) -/

/-- `Â[i][j] = SampleNTT(ρ ‖ j ‖ i)`. -/
def matrixA (p : Params) (hs : Hashes) (rho : Bytes) : List (List Poly) :=
  (List.range p.k).map fun i => (List.range p.k).map fun j =>
    sampleNtt hs (rho ++ [UInt8.ofNat j, UInt8.ofNat i])

/-- `k` CBD samples from `PRF_η(seed, N)`, `N = n0, n0 + 1, …`. -/
def sampleVec (hs : Hashes) (k eta : Nat) (seed : Bytes) (n0 : Nat) : List Poly :=
  (List.range k).map fun i => samplePolyCbd eta (hs.PRF eta seed (UInt8.ofNat (n0 + i)))

def encodePolys (d : Nat) (v : List Poly) : Bytes := v.flatMap fun f => byteEncode d (natsOfPoly f)

/-- `k` polynomials from `32 d` bytes each. -/
def decodePolys (d k : Nat) (B : Bytes) : List (List Nat) :=
  (List.range k).map fun i => byteDecode d ((B.drop (32 * d * i)).take (32 * d))

/-- Algorithm 13 from the seeds `(ρ, σ) = G(d ‖ k)`: the K-PKE secret `ŝ`, noise, and `t̂`. -/
def kpkeKeyGen (p : Params) (hs : Hashes) (d : Bytes) : Bytes × Bytes :=
  let (rho, sigma) := hs.G (d ++ [UInt8.ofNat p.k])
  let A := matrixA p hs rho
  let s := sampleVec hs p.k p.eta1 sigma 0
  let e := sampleVec hs p.k p.eta1 sigma p.k
  let sHat := s.map ntt
  let eHat := e.map ntt
  let tHat := List.zipWith polyAdd (A.map fun row => dotNtt row sHat) eHat
  (encodePolys 12 tHat ++ rho, encodePolys 12 sHat)

/-- Algorithm 14. -/
def kpkeEncrypt (p : Params) (hs : Hashes) (ek m r : Bytes) : Bytes :=
  let tHat := (decodePolys 12 p.k ek).map polyOfNats
  let rho := (ek.drop (384 * p.k)).take 32
  let A := matrixA p hs rho
  let y := sampleVec hs p.k p.eta1 r 0
  let e1 := sampleVec hs p.k p.eta2 r p.k
  let e2 := samplePolyCbd p.eta2 (hs.PRF p.eta2 r (UInt8.ofNat (2 * p.k)))
  let yHat := y.map ntt
  let At := (List.range p.k).map fun i => (List.range p.k).map fun j => (A.getD j []).getD i polyZero
  let u := List.zipWith polyAdd (At.map fun col => invNtt (dotNtt col yHat)) e1
  let mu : Poly := Vector.ofFn fun i => decompress 1 ((byteDecode 1 m).getD i.val 0)
  let v := polyAdd (polyAdd (invNtt (dotNtt tHat yHat)) e2) mu
  encodePolys p.du (u.map fun f => f.map fun x => Fin.ofNat q (compress p.du x)) |>.append
    (byteEncode p.dv ((natsOfPoly v).map fun x => compress p.dv (Fin.ofNat q x)))

/-- The polynomial `w = v' - NTT⁻¹(ŝᵀ ∘ NTT(u'))` of Algorithm 15, line 6. -/
def kpkeDecryptW (p : Params) (dk c : Bytes) : Poly :=
  let c1 := c.take (32 * p.du * p.k)
  let c2 := c.drop (32 * p.du * p.k)
  let u' := (decodePolys p.du p.k c1).map fun l => Vector.ofFn fun (i : Fin 256) => decompress p.du (l.getD i.val 0)
  let v' : Poly := Vector.ofFn fun i => decompress p.dv ((byteDecode p.dv c2).getD i.val 0)
  let sHat := (decodePolys 12 p.k dk).map polyOfNats
  polySub v' (invNtt (dotNtt sHat (u'.map ntt)))

/-- Algorithm 15. -/
def kpkeDecrypt (p : Params) (dk c : Bytes) : Bytes :=
  byteEncode 1 ((kpkeDecryptW p dk c).toList.map (compress 1))

/-! ## ML-KEM internal (Algorithms 16–18) -/

/-- Algorithm 16: `(ek, dk)`. -/
def keyGenInternal (p : Params) (hs : Hashes) (d z : Bytes) : Bytes × Bytes :=
  let (ekPke, dkPke) := kpkeKeyGen p hs d
  (ekPke, dkPke ++ ekPke ++ hs.H ekPke ++ z)

/-- Algorithm 17: `(K, c)`. -/
def encapsInternal (p : Params) (hs : Hashes) (ek m : Bytes) : Bytes × Bytes :=
  let (K, r) := hs.G (m ++ hs.H ek)
  (K, kpkeEncrypt p hs ek m r)

/-- Algorithm 18. -/
def decapsInternal (p : Params) (hs : Hashes) (dk c : Bytes) : Bytes :=
  let dkPke := dk.take (384 * p.k)
  let ekPke := (dk.drop (384 * p.k)).take (384 * p.k + 32)
  let h := (dk.drop (768 * p.k + 32)).take 32
  let z := (dk.drop (768 * p.k + 64)).take 32
  let m' := kpkeDecrypt p dkPke c
  let (K', r') := hs.G (m' ++ h)
  let Kbar := hs.J (z ++ c)
  let c' := kpkeEncrypt p hs ekPke m' r'
  if c ≠ c' then Kbar else K'

/-- What the distributed client computes: Algorithm 18 without lines 7–11 (no re-encryption,
no implicit rejection). -/
def decapsNoFo (p : Params) (hs : Hashes) (dk c : Bytes) : Bytes :=
  let dkPke := dk.take (384 * p.k)
  let h := (dk.drop (768 * p.k + 32)).take 32
  (hs.G (kpkeDecrypt p dkPke c ++ h)).1

end PqTlsn.Spec.MlKem
