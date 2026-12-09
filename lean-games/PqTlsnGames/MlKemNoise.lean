import PqTlsnGames.MlKemShares

/-!
# The decryption noise of K-PKE, as integers

Shared vocabulary for the decryption-failure bound. For an honest K-PKE ciphertext,
`w = v' - NTT⁻¹(ŝᵀ ∘ NTT(u'))` is `μ + eᵀy - sᵀc + d` in `R_q`, where `c = u' - NTT⁻¹(Âᵀ ŷ)` is `e₁`
plus the compression error of `u` and `d = Decompress(Compress(v)) - v + e₂`. Coefficient `j` of a
product in `R_q = ℤ_q[X]/(X²⁵⁶ + 1)` is the negacyclic convolution `negaDot`.
-/

namespace PqTlsnGames.MlKemNoise

open PqTlsn.Spec.MlKem PqTlsnGames.MlKemAlgebra PqTlsnGames.MlKemShares

set_option autoImplicit false

/-- The centred representative of `x ∈ ℤ_q`, in `[-1664, 1664]`. -/
def cen (x : Zq) : Int := if x.val ≤ 1664 then (x.val : Int) else (x.val : Int) - 3329

/-- Sign of the term `a_i b_(j-i)` in coefficient `j` of a product in `R_q`: `X²⁵⁶ = -1`. -/
def nsgn (i j : Fin 256) : Int := if i.val ≤ j.val then 1 else -1

/-- The partner index `(j - i) mod 256`. -/
def nidx (i j : Fin 256) : Fin 256 := ⟨(j.val + 256 - i.val) % 256, Nat.mod_lt _ (by norm_num)⟩

/-- Coefficient `j` of `Σ_l a_l b_l` in `R_q`, over the integers. -/
def negaDot {k : Nat} (a b : Fin k → Fin 256 → Int) (j : Fin 256) : Int :=
  ∑ l, ∑ i, nsgn i j * (a l i * b l (nidx i j))

/-- `Decompress_d(Compress_d(x))`. -/
def dc (d : Nat) (x : Zq) : Zq := decompress d (compress d x)

/-- A module vector as centred integer coefficients. -/
def cenVec (k : Nat) (v : List Poly) : Fin k → Fin 256 → Int :=
  fun l i => cen (v.getD l.val polyZero)[i]

/-- `μ = Decompress_1(ByteDecode_1(m))` (Algorithm 14, line 20). -/
def mu (m : Bytes) : Poly := Vector.ofFn fun i => decompress 1 ((byteDecode 1 m).getD i.val 0)

end PqTlsnGames.MlKemNoise
