import Mathlib
import PqTlsn.Spec.MlKem

/-!
# The algebra of FIPS 203, proved about the executable specification

Everything here is about the definitions in `lean/PqTlsn/Spec/MlKem.lean` (the ones checked
against the NIST ACVP vectors), read in Mathlib with `ZMod 3329 = Fin 3329`.

* `ntt_spec`: Algorithm 9 computes, for every `i < 128`, the remainder of `f` modulo
  `X² - γᵢ`, `γᵢ = ζ^(2 BitRev7(i) + 1)`: `NTT(f)[2i + t] = Σ_{s<128} f[2s + t] γᵢ^s`. The proof is
  the Cooley–Tukey invariant over the seven passes; the 127 identities between the zetas of
  consecutive passes are checked by the kernel.
* `invNtt_ntt`, `ntt_invNtt`: Algorithm 10 inverts Algorithm 9.
* `ntt_add`, `ntt_smul` and the ring statements in the second half: `toRq` maps a coefficient
  array into `R_q = ℤ_q[X]/(X²⁵⁶ + 1)` (a bijection, `toRq_bijective`), and
  `toRq_mul`: multiplying in the NTT domain (Algorithm 11) is multiplication in `R_q`:
  `toRq (NTT⁻¹ (MultiplyNTTs (NTT a) (NTT b))) = toRq a * toRq b`.
-/

open PqTlsn.Spec.MlKem

namespace PqTlsnGames.MlKemAlgebra

abbrev Z := ZMod 3329

/-- Coefficient `n` of an array, as the spec reads it (`f[n]!`), in `ZMod 3329`. -/
def co (f : Poly) (n : Nat) : Z := (f[n]! : Zq)

theorem co_ofFn (h : Fin 256 → Zq) (n : Nat) (hn : n < 256) :
    co (Vector.ofFn h) n = (h ⟨n, hn⟩ : Z) := by
  unfold co
  rw [getElem!_pos (Vector.ofFn h) n hn, Vector.getElem_ofFn]

/-- `ℤ_q` of the spec, read in `ZMod 3329` (the same type). -/
abbrev toZ (x : Zq) : Z := x
/-- The converse reading. -/
abbrev ofZ (x : Z) : Zq := x

theorem cast_add (a b : Zq) : ((a + b : Zq) : Z) = (a : Z) + (b : Z) := rfl
theorem cast_sub (a b : Zq) : ((a - b : Zq) : Z) = (a : Z) - (b : Z) := rfl
theorem cast_mul (a b : Zq) : ((a * b : Zq) : Z) = (a : Z) * (b : Z) := rfl

/-- Two arrays with the same coefficients are equal. -/
theorem poly_ext (f g : Poly) (h : ∀ n < 256, co f n = co g n) : f = g := by
  apply Vector.ext
  intro n hn
  have := h n hn
  unfold co at this
  rwa [getElem!_pos f n hn, getElem!_pos g n hn] at this

/-! ## One pass of Algorithm 9 -/

/-- The zeta of block `b` in the pass with half-length `len`. -/
def zf (len b : Nat) : Z := (zetaPow (bitRev7 (128 / len + b)) : Zq)

theorem block_div (len b t : Nat) (hlen : 0 < len) (ht : t < 2 * len) :
    (b * (2 * len) + t) / (2 * len) = b ∧ (b * (2 * len) + t) % (2 * len) = t := by
  constructor
  · rw [mul_comm, Nat.mul_add_div (by omega), Nat.div_eq_of_lt ht, add_zero]
  · rw [mul_comm, Nat.mul_add_mod, Nat.mod_eq_of_lt ht]

theorem nttLayer_lo (len : Nat) (hlen : 0 < len) (g : Poly) (b t : Nat) (ht : t < len)
    (hp : b * (2 * len) + t < 256) :
    co (nttLayer len g) (b * (2 * len) + t) =
      co g (b * (2 * len) + t) + zf len b * co g (b * (2 * len) + t + len) := by
  unfold nttLayer
  rw [co_ofFn _ _ hp]
  obtain ⟨h1, h2⟩ := block_div len b t hlen (by omega)
  simp only [h1, h2, ht, ↓reduceIte]
  rfl

theorem nttLayer_hi (len : Nat) (hlen : 0 < len) (g : Poly) (b t : Nat) (ht : t < len)
    (hp : b * (2 * len) + len + t < 256) :
    co (nttLayer len g) (b * (2 * len) + len + t) =
      co g (b * (2 * len) + t) - zf len b * co g (b * (2 * len) + len + t) := by
  unfold nttLayer
  rw [co_ofFn _ _ hp]
  have hlt : len + t < 2 * len := by omega
  obtain ⟨h1, h2⟩ := block_div len b (len + t) hlen hlt
  rw [← Nat.add_assoc] at h1 h2
  have hn : ¬(len + t < len) := by omega
  have hidx : b * (2 * len) + (len + t) - len = b * (2 * len) + t := by
    generalize b * (2 * len) = X; omega
  simp only [h1, h2, hn, ↓reduceIte]
  rw [hidx, ← Nat.add_assoc]
  rfl

/-! ## The Cooley–Tukey invariant -/

/-- After the passes so far, block `c` of size `B` holds `f mod (X^B - ω c)`:
`g[c B + t] = Σ_{s<N} f[t + s B] (ω c)^s`. -/
def Inv (N B : Nat) (ω : Nat → Z) (f g : Poly) : Prop :=
  ∀ c t, c < N → t < B → co g (c * B + t) = ∑ s ∈ Finset.range N, co f (t + s * B) * ω c ^ s

/-- `Σ_{s<2N} a(s) x^s = Σ_{s<N} a(2s) (x²)^s + x Σ_{s<N} a(2s+1) (x²)^s`. -/
theorem sum_split {R : Type*} [CommRing R] (a : Nat → R) (x : R) (N : Nat) :
    ∑ s ∈ Finset.range (2 * N), a s * x ^ s =
      ∑ s ∈ Finset.range N, a (2 * s) * (x ^ 2) ^ s +
        x * ∑ s ∈ Finset.range N, a (2 * s + 1) * (x ^ 2) ^ s := by
  induction N with
  | zero => simp
  | succ N ih =>
    rw [show 2 * (N + 1) = 2 * N + 1 + 1 by ring, Finset.sum_range_succ, Finset.sum_range_succ, ih,
      Finset.sum_range_succ, Finset.sum_range_succ]
    ring

/-- The roots of the next level: block `2b` gets `zf len b`, block `2b + 1` gets `-zf len b`. -/
def nextOmega (len : Nat) (c : Nat) : Z := if c % 2 = 0 then zf len (c / 2) else -zf len (c / 2)

theorem inv_step (N len : Nat) (hlen : 0 < len) (hN : N * (2 * len) = 256) (ω : Nat → Z)
    (f g : Poly) (hinv : Inv N (2 * len) ω f g) (hz : ∀ b < N, zf len b * zf len b = ω b) :
    Inv (2 * N) len (nextOmega len) f (nttLayer len g) := by
  intro c t hc ht
  obtain ⟨b, rfl | rfl⟩ := Nat.even_or_odd' c
  · have hb : b < N := by omega
    have hpos : 2 * b * len + t = b * (2 * len) + t := by ring
    have hp : b * (2 * len) + t < 256 := by
      have : b * (2 * len) + 2 * len ≤ N * (2 * len) := by nlinarith
      omega
    rw [hpos, nttLayer_lo len hlen g b t ht hp, hinv b t hb (by omega),
      show b * (2 * len) + t + len = b * (2 * len) + (t + len) by ring, hinv b (t + len) hb (by omega)]
    have hω : nextOmega len (2 * b) = zf len b := by simp [nextOmega]
    rw [hω, sum_split (fun s => co f (t + s * len)) (zf len b) N, sq, hz b hb]
    congr 1
    · refine Finset.sum_congr rfl fun s _ => ?_
      congr 2; ring
    · congr 1
      refine Finset.sum_congr rfl fun s _ => ?_
      congr 2; ring
  · have hb : b < N := by omega
    have hpos : (2 * b + 1) * len + t = b * (2 * len) + len + t := by ring
    have hp : b * (2 * len) + len + t < 256 := by
      have : b * (2 * len) + 2 * len ≤ N * (2 * len) := by nlinarith
      omega
    rw [hpos, nttLayer_hi len hlen g b t ht hp, hinv b t hb (by omega),
      show b * (2 * len) + len + t = b * (2 * len) + (t + len) by ring, hinv b (t + len) hb (by omega)]
    have hω : nextOmega len (2 * b + 1) = -zf len b := by
      have h2 : (2 * b + 1) / 2 = b := by omega
      have h3 : (2 * b + 1) % 2 = 1 := by omega
      simp only [nextOmega, h2, h3]
      rfl
    rw [hω, sum_split (fun s => co f (t + s * len)) (-zf len b) N, neg_sq, sq, hz b hb]
    rw [sub_eq_add_neg, ← neg_mul]
    congr 1
    · refine Finset.sum_congr rfl fun s _ => ?_
      congr 2; ring
    · congr 1
      refine Finset.sum_congr rfl fun s _ => ?_
      congr 2; ring

/-! ## The seven passes -/

def ω0 : Nat → Z := fun _ => -1
def ω1 := nextOmega 128
def ω2 := nextOmega 64
def ω3 := nextOmega 32
def ω4 := nextOmega 16
def ω5 := nextOmega 8
def ω6 := nextOmega 4
def ω7 := nextOmega 2

theorem all_range {N : Nat} {P : Nat → Prop} [DecidablePred P]
    (h : (List.range N).all (fun b => decide (P b)) = true) : ∀ b < N, P b := by
  intro b hb
  have := List.all_eq_true.1 h b (List.mem_range.2 hb)
  simpa using this

/-- The 127 identities `ζ_{next}² = ω` between consecutive passes, and `ω₇ = γ`, by the kernel. -/
theorem roots_ok :
    (∀ b < 1, zf 128 b * zf 128 b = ω0 b) ∧ (∀ b < 2, zf 64 b * zf 64 b = ω1 b) ∧
    (∀ b < 4, zf 32 b * zf 32 b = ω2 b) ∧ (∀ b < 8, zf 16 b * zf 16 b = ω3 b) ∧
    (∀ b < 16, zf 8 b * zf 8 b = ω4 b) ∧ (∀ b < 32, zf 4 b * zf 4 b = ω5 b) ∧
    (∀ b < 64, zf 2 b * zf 2 b = ω6 b) ∧ (∀ i < 128, ω7 i = toZ (gamma i)) := by
  refine ⟨all_range ?_, all_range ?_, all_range ?_, all_range ?_, all_range ?_, all_range ?_,
    all_range ?_, all_range ?_⟩ <;> decide +kernel

theorem inv_zero (f : Poly) : Inv 1 256 ω0 f f := by
  intro c t hc ht
  obtain rfl : c = 0 := by omega
  simp

theorem ntt_unfold (f : Poly) :
    ntt f = nttLayer 2 (nttLayer 4 (nttLayer 8 (nttLayer 16 (nttLayer 32 (nttLayer 64
      (nttLayer 128 f)))))) := rfl

/-- **Algorithm 9 computes the remainders modulo `X² - γᵢ`.** -/
theorem ntt_spec (f : Poly) (i t : Nat) (hi : i < 128) (ht : t < 2) :
    co (ntt f) (2 * i + t) = ∑ s ∈ Finset.range 128, co f (2 * s + t) * toZ (gamma i) ^ s := by
  obtain ⟨r0, r1, r2, r3, r4, r5, r6, r7⟩ := roots_ok
  have h1 := inv_step 1 128 (by norm_num) (by norm_num) ω0 f f (inv_zero f) r0
  have h2 := inv_step 2 64 (by norm_num) (by norm_num) ω1 f _ h1 r1
  have h3 := inv_step 4 32 (by norm_num) (by norm_num) ω2 f _ h2 r2
  have h4 := inv_step 8 16 (by norm_num) (by norm_num) ω3 f _ h3 r3
  have h5 := inv_step 16 8 (by norm_num) (by norm_num) ω4 f _ h4 r4
  have h6 := inv_step 32 4 (by norm_num) (by norm_num) ω5 f _ h5 r5
  have h7 := inv_step 64 2 (by norm_num) (by norm_num) ω6 f _ h6 r6
  have := h7 i t (by omega) ht
  rw [ntt_unfold, show 2 * i + t = i * 2 + t by ring, this,
    show nextOmega 2 i = toZ (gamma i) from r7 i hi, show 2 * 64 = 128 by rfl]
  refine Finset.sum_congr rfl fun s _ => ?_
  congr 2; ring

/-! ## Algorithm 10 inverts Algorithm 9 -/

/-- The zeta of block `b` in the pass of Algorithm 10 with half-length `len`. -/
def zi (len b : Nat) : Z := (zetaPow (bitRev7 (256 / len - 1 - b)) : Zq)

theorem invNttLayer_lo (len : Nat) (hlen : 0 < len) (g : Poly) (b t : Nat) (ht : t < len)
    (hp : b * (2 * len) + t < 256) :
    co (invNttLayer len g) (b * (2 * len) + t) =
      co g (b * (2 * len) + t) + co g (b * (2 * len) + t + len) := by
  unfold invNttLayer
  rw [co_ofFn _ _ hp]
  obtain ⟨h1, h2⟩ := block_div len b t hlen (by omega)
  simp only [h1, h2, ht, ↓reduceIte]
  rfl

theorem invNttLayer_hi (len : Nat) (hlen : 0 < len) (g : Poly) (b t : Nat) (ht : t < len)
    (hp : b * (2 * len) + len + t < 256) :
    co (invNttLayer len g) (b * (2 * len) + len + t) =
      zi len b * (co g (b * (2 * len) + len + t) - co g (b * (2 * len) + t)) := by
  unfold invNttLayer
  rw [co_ofFn _ _ hp]
  have hlt : len + t < 2 * len := by omega
  obtain ⟨h1, h2⟩ := block_div len b (len + t) hlen hlt
  rw [← Nat.add_assoc] at h1 h2
  have hn : ¬(len + t < len) := by omega
  have hidx : b * (2 * len) + (len + t) - len = b * (2 * len) + t := by
    generalize b * (2 * len) = X; omega
  simp only [h1, h2, hn, ↓reduceIte]
  rw [hidx, ← Nat.add_assoc]
  rfl

/-- Every position is in the low or the high half of its block. -/
theorem pos_cases (len p : Nat) (hlen : 0 < len) :
    (∃ b t, t < len ∧ p = b * (2 * len) + t) ∨ (∃ b t, t < len ∧ p = b * (2 * len) + len + t) := by
  have hd := Nat.div_add_mod p (2 * len)
  have hm := Nat.mod_lt p (show 0 < 2 * len by omega)
  by_cases h : p % (2 * len) < len
  · exact Or.inl ⟨p / (2 * len), p % (2 * len), h, by rw [mul_comm]; omega⟩
  · exact Or.inr ⟨p / (2 * len), p % (2 * len) - len, by omega, by rw [mul_comm]; omega⟩

/-- `g'` is `c` times `g`, coefficient by coefficient. -/
def Scaled (g' g : Poly) (c : Z) : Prop := ∀ n < 256, co g' n = c * co g n

theorem scaled_trans {x y z : Poly} {a b : Z} (h1 : Scaled x y a) (h2 : Scaled y z b) :
    Scaled x z (a * b) := fun n hn => by rw [h1 n hn, h2 n hn, mul_assoc]

theorem bound_lo {N len b t : Nat} (hN : N * (2 * len) = 256) (hp : b * (2 * len) + t < 256)
    (ht : t < len) : b < N := by
  by_contra hb
  have : N * (2 * len) ≤ b * (2 * len) := Nat.mul_le_mul_right _ (by omega)
  omega

theorem bound_hi {len b t : Nat} (hdiv : 2 * len ∣ 256) (hp : b * (2 * len) + t < 256) :
    b * (2 * len) + 2 * len ≤ 256 := by
  obtain ⟨N, hN⟩ := hdiv
  have hb : b < N := by
    have : b * (2 * len) < N * (2 * len) := by rw [mul_comm N]; omega
    exact Nat.lt_of_mul_lt_mul_right this
  have : (b + 1) * (2 * len) ≤ N * (2 * len) := Nat.mul_le_mul_right _ hb
  rw [mul_comm N] at this; linarith

theorem nttLayer_scaled (len : Nat) (hlen : 0 < len) (hdiv : 2 * len ∣ 256) {g' g : Poly} {c : Z}
    (h : Scaled g' g c) : Scaled (nttLayer len g') (nttLayer len g) c := by
  intro p hp
  rcases pos_cases len p hlen with ⟨b, t, ht, rfl⟩ | ⟨b, t, ht, rfl⟩
  · have := bound_hi hdiv hp
    rw [nttLayer_lo len hlen _ b t ht hp, nttLayer_lo len hlen _ b t ht hp, h _ (by omega),
      h _ (by omega)]; ring
  · rw [nttLayer_hi len hlen _ b t ht hp, nttLayer_hi len hlen _ b t ht hp, h _ (by omega),
      h _ (by omega)]; ring

theorem invNttLayer_scaled (len : Nat) (hlen : 0 < len) (hdiv : 2 * len ∣ 256) {g' g : Poly}
    {c : Z} (h : Scaled g' g c) : Scaled (invNttLayer len g') (invNttLayer len g) c := by
  intro p hp
  rcases pos_cases len p hlen with ⟨b, t, ht, rfl⟩ | ⟨b, t, ht, rfl⟩
  · have := bound_hi hdiv hp
    rw [invNttLayer_lo len hlen _ b t ht hp, invNttLayer_lo len hlen _ b t ht hp, h _ (by omega),
      h _ (by omega)]; ring
  · rw [invNttLayer_hi len hlen _ b t ht hp, invNttLayer_hi len hlen _ b t ht hp, h _ (by omega),
      h _ (by omega)]; ring

/-- One inverse pass undoes one forward pass, up to a factor 2, when `zi · zf = -1`. -/
theorem inv_layer (len N : Nat) (hlen : 0 < len) (hN : N * (2 * len) = 256)
    (hz : ∀ b < N, zi len b * zf len b = -1) (g : Poly) :
    Scaled (invNttLayer len (nttLayer len g)) g 2 := by
  intro p hp
  have hdiv : 2 * len ∣ 256 := ⟨N, by rw [← hN, mul_comm]⟩
  rcases pos_cases len p hlen with ⟨b, t, ht, rfl⟩ | ⟨b, t, ht, rfl⟩
  · have := bound_hi hdiv hp
    rw [invNttLayer_lo len hlen _ b t ht hp, nttLayer_lo len hlen _ b t ht hp,
      show b * (2 * len) + t + len = b * (2 * len) + len + t by ring,
      nttLayer_hi len hlen _ b t ht (by omega)]
    ring
  · have hb : b < N := bound_lo hN (show b * (2 * len) + t < 256 by omega) ht
    rw [invNttLayer_hi len hlen _ b t ht hp, nttLayer_lo len hlen _ b t ht (by omega),
      nttLayer_hi len hlen _ b t ht hp,
      show b * (2 * len) + t + len = b * (2 * len) + len + t by ring]
    linear_combination (-2 * co g (b * (2 * len) + len + t)) * hz b hb

theorem layer_inv (len N : Nat) (hlen : 0 < len) (hN : N * (2 * len) = 256)
    (hz : ∀ b < N, zi len b * zf len b = -1) (g : Poly) :
    Scaled (nttLayer len (invNttLayer len g)) g 2 := by
  intro p hp
  have hdiv : 2 * len ∣ 256 := ⟨N, by rw [← hN, mul_comm]⟩
  rcases pos_cases len p hlen with ⟨b, t, ht, rfl⟩ | ⟨b, t, ht, rfl⟩
  · have hb : b < N := bound_lo hN hp ht
    have := bound_hi hdiv hp
    rw [nttLayer_lo len hlen _ b t ht hp, invNttLayer_lo len hlen _ b t ht hp,
      show b * (2 * len) + t + len = b * (2 * len) + len + t by ring,
      invNttLayer_hi len hlen _ b t ht (by omega)]
    linear_combination (co g (b * (2 * len) + len + t) - co g (b * (2 * len) + t)) * hz b hb
  · have hb : b < N := bound_lo hN (show b * (2 * len) + t < 256 by omega) ht
    rw [nttLayer_hi len hlen _ b t ht hp, invNttLayer_lo len hlen _ b t ht (by omega),
      invNttLayer_hi len hlen _ b t ht hp,
      show b * (2 * len) + t + len = b * (2 * len) + len + t by ring]
    linear_combination (-(co g (b * (2 * len) + len + t) - co g (b * (2 * len) + t))) * hz b hb

/-- `zi · zf = -1` for every block of every pass, by the kernel. -/
theorem inv_roots_ok :
    (∀ b < 1, zi 128 b * zf 128 b = -1) ∧ (∀ b < 2, zi 64 b * zf 64 b = -1) ∧
    (∀ b < 4, zi 32 b * zf 32 b = -1) ∧ (∀ b < 8, zi 16 b * zf 16 b = -1) ∧
    (∀ b < 16, zi 8 b * zf 8 b = -1) ∧ (∀ b < 32, zi 4 b * zf 4 b = -1) ∧
    (∀ b < 64, zi 2 b * zf 2 b = -1) ∧ (3303 : Z) * 128 = 1 := by
  refine ⟨all_range ?_, all_range ?_, all_range ?_, all_range ?_, all_range ?_, all_range ?_,
    all_range ?_, ?_⟩ <;> decide +kernel

theorem invNtt_unfold (f : Poly) :
    invNtt f = (invNttLayer 128 (invNttLayer 64 (invNttLayer 32 (invNttLayer 16 (invNttLayer 8
      (invNttLayer 4 (invNttLayer 2 f))))))).map (· * 3303) := by
  simp only [invNtt, List.foldl]

theorem co_map3303 (v : Poly) (n : Nat) (hn : n < 256) :
    co (v.map (· * 3303)) n = 3303 * co v n := by
  unfold co
  rw [getElem!_pos _ n hn, getElem!_pos _ n hn, Vector.getElem_map, cast_mul, mul_comm]
  rfl

theorem scaled_refl (g : Poly) : Scaled g g 1 := fun n _ => by ring

/-- **Algorithm 10 is a left inverse of Algorithm 9.** -/
theorem invNtt_ntt (f : Poly) : invNtt (ntt f) = f := by
  obtain ⟨r0, r1, r2, r3, r4, r5, r6, r7⟩ := inv_roots_ok
  set A1 := nttLayer 128 f
  set A2 := nttLayer 64 A1
  set A3 := nttLayer 32 A2
  set A4 := nttLayer 16 A3
  set A5 := nttLayer 8 A4
  set A6 := nttLayer 4 A5
  have s7 : Scaled (invNttLayer 2 (nttLayer 2 A6)) A6 2 := inv_layer 2 64 (by norm_num) (by norm_num) r6 A6
  have s6 := scaled_trans (invNttLayer_scaled 4 (by norm_num) (by norm_num) s7) (inv_layer 4 32 (by norm_num) (by norm_num) r5 A5)
  have s5 := scaled_trans (invNttLayer_scaled 8 (by norm_num) (by norm_num) s6) (inv_layer 8 16 (by norm_num) (by norm_num) r4 A4)
  have s4 := scaled_trans (invNttLayer_scaled 16 (by norm_num) (by norm_num) s5) (inv_layer 16 8 (by norm_num) (by norm_num) r3 A3)
  have s3 := scaled_trans (invNttLayer_scaled 32 (by norm_num) (by norm_num) s4) (inv_layer 32 4 (by norm_num) (by norm_num) r2 A2)
  have s2 := scaled_trans (invNttLayer_scaled 64 (by norm_num) (by norm_num) s3) (inv_layer 64 2 (by norm_num) (by norm_num) r1 A1)
  have s1 := scaled_trans (invNttLayer_scaled 128 (by norm_num) (by norm_num) s2) (inv_layer 128 1 (by norm_num) (by norm_num) r0 f)
  apply poly_ext
  intro n hn
  rw [invNtt_unfold, ntt_unfold, co_map3303 _ n hn, s1 n hn]
  linear_combination (co f n) * r7

/-- **Algorithm 9 is a left inverse of Algorithm 10.** -/
theorem ntt_invNtt (f : Poly) : ntt (invNtt f) = f := by
  obtain ⟨r0, r1, r2, r3, r4, r5, r6, r7⟩ := inv_roots_ok
  set B1 := invNttLayer 2 f
  set B2 := invNttLayer 4 B1
  set B3 := invNttLayer 8 B2
  set B4 := invNttLayer 16 B3
  set B5 := invNttLayer 32 B4
  set B6 := invNttLayer 64 B5
  set B7 := invNttLayer 128 B6
  have m : Scaled (B7.map (· * 3303)) B7 3303 := fun n hn => co_map3303 B7 n hn
  have s7 := scaled_trans (nttLayer_scaled 128 (by norm_num) (by norm_num) m) (layer_inv 128 1 (by norm_num) (by norm_num) r0 B6)
  have s6 := scaled_trans (nttLayer_scaled 64 (by norm_num) (by norm_num) s7) (layer_inv 64 2 (by norm_num) (by norm_num) r1 B5)
  have s5 := scaled_trans (nttLayer_scaled 32 (by norm_num) (by norm_num) s6) (layer_inv 32 4 (by norm_num) (by norm_num) r2 B4)
  have s4 := scaled_trans (nttLayer_scaled 16 (by norm_num) (by norm_num) s5) (layer_inv 16 8 (by norm_num) (by norm_num) r3 B3)
  have s3 := scaled_trans (nttLayer_scaled 8 (by norm_num) (by norm_num) s4) (layer_inv 8 16 (by norm_num) (by norm_num) r4 B2)
  have s2 := scaled_trans (nttLayer_scaled 4 (by norm_num) (by norm_num) s3) (layer_inv 4 32 (by norm_num) (by norm_num) r5 B1)
  have s1 := scaled_trans (nttLayer_scaled 2 (by norm_num) (by norm_num) s2) (layer_inv 2 64 (by norm_num) (by norm_num) r6 f)
  apply poly_ext
  intro n hn
  rw [ntt_unfold, invNtt_unfold, s1 n hn]
  linear_combination (co f n) * r7

theorem ntt_bijective : Function.Bijective ntt :=
  ⟨Function.LeftInverse.injective invNtt_ntt, Function.RightInverse.surjective ntt_invNtt⟩

/-! ## Linearity -/

theorem co_polyAdd (f g : Poly) (n : Nat) (hn : n < 256) : co (polyAdd f g) n = co f n + co g n := by
  unfold polyAdd; rw [co_ofFn _ _ hn]; unfold co; rw [getElem!_pos f n hn, getElem!_pos g n hn]; rfl

theorem co_polySub (f g : Poly) (n : Nat) (hn : n < 256) : co (polySub f g) n = co f n - co g n := by
  unfold polySub; rw [co_ofFn _ _ hn]; unfold co; rw [getElem!_pos f n hn, getElem!_pos g n hn]; rfl

/-- Every position `p < 256` is `2 i + t` with `i < 128`, `t < 2`. -/
theorem pos_pair (p : Nat) (hp : p < 256) : ∃ i t, i < 128 ∧ t < 2 ∧ p = 2 * i + t :=
  ⟨p / 2, p % 2, by omega, by omega, by omega⟩

theorem ntt_add (f g : Poly) : ntt (polyAdd f g) = polyAdd (ntt f) (ntt g) := by
  apply poly_ext
  intro p hp
  obtain ⟨i, t, hi, ht, rfl⟩ := pos_pair p hp
  rw [co_polyAdd _ _ _ hp, ntt_spec _ i t hi ht, ntt_spec _ i t hi ht, ntt_spec _ i t hi ht,
    ← Finset.sum_add_distrib]
  refine Finset.sum_congr rfl fun s hs => ?_
  have : 2 * s + t < 256 := by simp at hs; omega
  rw [co_polyAdd _ _ _ this]; ring

theorem ntt_sub (f g : Poly) : ntt (polySub f g) = polySub (ntt f) (ntt g) := by
  apply poly_ext
  intro p hp
  obtain ⟨i, t, hi, ht, rfl⟩ := pos_pair p hp
  rw [co_polySub _ _ _ hp, ntt_spec _ i t hi ht, ntt_spec _ i t hi ht, ntt_spec _ i t hi ht,
    ← Finset.sum_sub_distrib]
  refine Finset.sum_congr rfl fun s hs => ?_
  have : 2 * s + t < 256 := by simp at hs; omega
  rw [co_polySub _ _ _ this]; ring

theorem invNtt_add (f g : Poly) : invNtt (polyAdd f g) = polyAdd (invNtt f) (invNtt g) := by
  apply ntt_bijective.1
  rw [ntt_add, ntt_invNtt, ntt_invNtt, ntt_invNtt]

theorem invNtt_sub (f g : Poly) : invNtt (polySub f g) = polySub (invNtt f) (invNtt g) := by
  apply ntt_bijective.1
  rw [ntt_sub, ntt_invNtt, ntt_invNtt, ntt_invNtt]

/-! ## `R_q = ℤ_q[X]/(X²⁵⁶ + 1)` and multiplication in the NTT domain -/

open Polynomial

/-- `X²⁵⁶ + 1`. -/
noncomputable def modPoly : Z[X] := X ^ 256 + 1

/-- `R_q`. -/
abbrev Rq := AdjoinRoot modPoly

/-- The polynomial with the array's coefficients. -/
noncomputable def toPoly (f : Poly) : Z[X] := ∑ n ∈ Finset.range 256, C (co f n) * X ^ n

/-- The element of `R_q` an array denotes. -/
noncomputable def toRq (f : Poly) : Rq := AdjoinRoot.mk modPoly (toPoly f)

/-- `X² - γᵢ`. -/
noncomputable def quad (i : Nat) : Z[X] := X ^ 2 - C (toZ (gamma i))

theorem gamma_pow (i : Nat) (hi : i < 128) : toZ (gamma i) ^ 128 = -1 := by
  have h : ∀ i < 128, toZ (gamma i) ^ 128 = -1 := all_range (by decide +kernel)
  exact h i hi

instance : Fact (Nat.Prime 3329) := ⟨by norm_num⟩

theorem root_sq (i : Nat) :
    AdjoinRoot.root (quad i) ^ 2 = AdjoinRoot.of (quad i) (toZ (gamma i)) := by
  have h : AdjoinRoot.mk (quad i) (X ^ 2 - C (toZ (gamma i))) = 0 := AdjoinRoot.mk_self
  rw [map_sub, map_pow, AdjoinRoot.mk_X, AdjoinRoot.mk_C] at h
  exact sub_eq_zero.1 h

/-- The `i`-th component of the CRT map `R_q → ℤ_q[X]/(X² - γᵢ)`, well defined because
`X² - γᵢ` divides `X²⁵⁶ + 1`. -/
noncomputable def red (i : Nat) (hi : i < 128) : Rq →+* AdjoinRoot (quad i) :=
  AdjoinRoot.lift (AdjoinRoot.of (quad i)) (AdjoinRoot.root (quad i)) (by
    have hr := root_sq i
    simp only [modPoly, eval₂_add, eval₂_X_pow, eval₂_one]
    rw [show 256 = 2 * 128 by rfl, pow_mul, hr, ← map_pow, gamma_pow i hi, map_neg, map_one]
    ring)

/-- **The NTT is the CRT map**: the `i`-th component of `f` in `ℤ_q[X]/(X² - γᵢ)` is
`NTT(f)[2i] + NTT(f)[2i+1] X`. -/
theorem red_toRq (f : Poly) (i : Nat) (hi : i < 128) :
    red i hi (toRq f) = AdjoinRoot.of (quad i) (co (ntt f) (2 * i)) +
      AdjoinRoot.of (quad i) (co (ntt f) (2 * i + 1)) * AdjoinRoot.root (quad i) := by
  unfold red toRq toPoly
  rw [AdjoinRoot.lift_mk]
  simp only [eval₂_finsetSum, eval₂_mul, eval₂_C, eval₂_X_pow]
  rw [show (256 : Nat) = 2 * 128 by rfl,
    sum_split (fun n => AdjoinRoot.of (quad i) (co f n)) (AdjoinRoot.root (quad i)) 128, root_sq,
    show 2 * i = 2 * i + 0 by rfl, ntt_spec f i 0 hi (by norm_num), ntt_spec f i 1 hi (by norm_num)]
  simp only [map_sum, map_mul, map_pow, add_zero]
  rw [mul_comm (AdjoinRoot.root (quad i))]

/-- In `ℤ_q[X]/(X² - γ)` the representation `a + b X` is unique. -/
theorem lin_inj (i : Nat) (a0 a1 b0 b1 : Z)
    (h : AdjoinRoot.of (quad i) a0 + AdjoinRoot.of (quad i) a1 * AdjoinRoot.root (quad i) =
      AdjoinRoot.of (quad i) b0 + AdjoinRoot.of (quad i) b1 * AdjoinRoot.root (quad i)) :
    a0 = b0 ∧ a1 = b1 := by
  have hmk : AdjoinRoot.mk (quad i) (C a0 + C a1 * X) = AdjoinRoot.mk (quad i) (C b0 + C b1 * X) := by
    simpa [AdjoinRoot.mk_C, AdjoinRoot.mk_X] using h
  rw [AdjoinRoot.mk_eq_mk] at hmk
  have hdeg : degree (C a0 + C a1 * X - (C b0 + C b1 * X)) < degree (quad i) := by
    rw [show C a0 + C a1 * X - (C b0 + C b1 * X) = C (a1 - b1) * X + C (a0 - b0) by
      simp only [map_sub]; ring, quad, degree_X_pow_sub_C (by norm_num)]
    exact lt_of_le_of_lt (degree_linear_le) (by norm_num)
  have h0 := eq_zero_of_dvd_of_degree_lt hmk hdeg
  have c0 := Polynomial.ext_iff.mp h0 0
  have c1 := Polynomial.ext_iff.mp h0 1
  simp at c0 c1
  exact ⟨sub_eq_zero.1 c0, sub_eq_zero.1 c1⟩

/-- Two arrays whose CRT components agree are equal. -/
theorem eq_of_red (f g : Poly) (h : ∀ i (hi : i < 128), red i hi (toRq f) = red i hi (toRq g)) :
    f = g := by
  apply ntt_bijective.1
  apply poly_ext
  intro p hp
  obtain ⟨i, t, hi, ht, rfl⟩ := pos_pair p hp
  have := h i hi
  rw [red_toRq, red_toRq] at this
  obtain ⟨h0, h1⟩ := lin_inj i _ _ _ _ this
  interval_cases t
  · simpa using h0
  · exact h1

theorem modPoly_monic : modPoly.Monic := by
  unfold modPoly
  rw [show (1 : Z[X]) = C 1 by simp]
  exact monic_X_pow_add_C _ (by norm_num)

theorem modPoly_natDegree : modPoly.natDegree = 256 := by
  unfold modPoly
  rw [show (1 : Z[X]) = C 1 by simp, natDegree_X_pow_add_C]

/-- Every element of `R_q` is denoted by an array. -/
theorem toRq_surjective : Function.Surjective toRq := by
  intro x
  obtain ⟨p, rfl⟩ := Ideal.Quotient.mk_surjective x
  set r := p %ₘ modPoly
  have hr : r.natDegree < 256 := by
    have := natDegree_modByMonic_lt p modPoly_monic (by
      intro h; have := congrArg natDegree h; rw [modPoly_natDegree] at this; simp at this)
    rwa [modPoly_natDegree] at this
  refine ⟨Vector.ofFn fun n => ofZ (r.coeff n.val), ?_⟩
  show AdjoinRoot.mk modPoly _ = AdjoinRoot.mk modPoly p
  rw [AdjoinRoot.mk_eq_mk]
  have hsum : toPoly (Vector.ofFn fun n => ofZ (r.coeff n.val)) = r := by
    unfold toPoly
    conv_rhs => rw [as_sum_range' r 256 hr]
    refine Finset.sum_congr rfl fun n hn => ?_
    rw [co_ofFn _ _ (Finset.mem_range.1 hn)]
    exact C_mul_X_pow_eq_monomial
  rw [hsum]
  have := modByMonic_add_div p modPoly
  exact ⟨-(p /ₘ modPoly), by linear_combination this⟩

theorem toRq_injective : Function.Injective toRq := fun f g h =>
  eq_of_red f g fun i hi => by rw [h]

/-- **Arrays and `R_q` are in bijection.** -/
theorem toRq_bijective : Function.Bijective toRq := ⟨toRq_injective, toRq_surjective⟩

theorem toRq_add (f g : Poly) : toRq (polyAdd f g) = toRq f + toRq g := by
  unfold toRq toPoly
  rw [← map_add, ← Finset.sum_add_distrib]
  refine congrArg _ (Finset.sum_congr rfl fun n hn => ?_)
  rw [co_polyAdd _ _ _ (Finset.mem_range.1 hn), map_add, add_mul]

theorem toRq_sub (f g : Poly) : toRq (polySub f g) = toRq f - toRq g := by
  unfold toRq toPoly
  rw [← map_sub, ← Finset.sum_sub_distrib]
  refine congrArg _ (Finset.sum_congr rfl fun n hn => ?_)
  rw [co_polySub _ _ _ (Finset.mem_range.1 hn), map_sub, sub_mul]

theorem co_multiplyNtts_lo (F G : Poly) (i : Nat) (hi : i < 128) :
    co (multiplyNtts F G) (2 * i) =
      co F (2 * i) * co G (2 * i) + co F (2 * i + 1) * co G (2 * i + 1) * toZ (gamma i) := by
  unfold multiplyNtts
  rw [co_ofFn _ _ (by omega)]
  have h1 : 2 * i / 2 = i := by omega
  have h2 : 2 * i % 2 = 0 := by omega
  simp only [h1, h2, ↓reduceIte, baseCaseMultiply]
  rfl

theorem co_multiplyNtts_hi (F G : Poly) (i : Nat) (hi : i < 128) :
    co (multiplyNtts F G) (2 * i + 1) =
      co F (2 * i) * co G (2 * i + 1) + co F (2 * i + 1) * co G (2 * i) := by
  unfold multiplyNtts
  rw [co_ofFn _ _ (by omega)]
  have h1 : (2 * i + 1) / 2 = i := by omega
  have h2 : (2 * i + 1) % 2 = 1 := by omega
  simp only [h1, h2, one_ne_zero, ↓reduceIte, baseCaseMultiply]
  rfl

/-- **Multiplication in the NTT domain is multiplication in `R_q`** (FIPS 203 eq. 4.9):
`NTT⁻¹(NTT(a) ×_{T_q} NTT(b)) = a ×_{R_q} b`. -/
theorem toRq_mul (a b : Poly) :
    toRq (invNtt (multiplyNtts (ntt a) (ntt b))) = toRq a * toRq b := by
  obtain ⟨d, hd⟩ := toRq_surjective (toRq a * toRq b)
  rw [← hd]
  congr 1
  apply eq_of_red
  intro i hi
  rw [hd, map_mul, red_toRq, red_toRq, red_toRq, ntt_invNtt, co_multiplyNtts_lo _ _ i hi,
    co_multiplyNtts_hi _ _ i hi]
  simp only [map_add, map_mul]
  linear_combination (-(AdjoinRoot.of (quad i) (co (ntt a) (2 * i + 1)) *
    AdjoinRoot.of (quad i) (co (ntt b) (2 * i + 1)))) * root_sq i

/-- The same with the product formed in `T_q` and only then read back. -/
theorem toRq_dot (a b : Poly) :
    toRq (invNtt (multiplyNtts a b)) = toRq (invNtt a) * toRq (invNtt b) := by
  rw [← toRq_mul, ntt_invNtt, ntt_invNtt]

end PqTlsnGames.MlKemAlgebra
