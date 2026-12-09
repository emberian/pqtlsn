import PqTlsnGames.MlKemNoiseSpec
import PqTlsnGames.Prob

/-!
# The decryption noise leaves the margin with small probability

For an honest K-PKE ciphertext, coefficient `j` of `w` is `μ_j + N_j + d_j` with
`N_j = (eᵀy)_j - (sᵀc)_j` (`PqTlsnGames.MlKemNoise`): `s, e, y` and `e₁` are `CBD_2` vectors and
`c_lm = g(y)_lm(e₁_lm)`, where `g` is any function (it is `e₁` plus the compression error of `u`,
which depends on `y` through `Âᵀy`; nothing is assumed about `Â`). `d_j` (`e₂` plus the compression
error of `v`) is bounded deterministically.

`tail_bound`: a Chernoff bound with a rational base `β > 1` (Markov's inequality on `β^N`). The
sum over the sample space factors coordinate by coordinate because each coordinate of `e` and of
`s` occurs exactly once in `N_j`; the coordinates of `c` are reindexed by `i ↦ (j - i) mod 256`.
Every number is a finite sum checked by the kernel or by `norm_num`.
-/

namespace PqTlsnGames.DecodeFailure

open PqTlsn.Spec.MlKem PqTlsnGames.MlKemNoise PqTlsnGames

set_option autoImplicit false

/-! ## `CBD_2` and its moment generating function -/

/-- The `CBD_2` value of four bits: `a₁ + a₂ - b₁ - b₂` (Algorithm 8). -/
def cbdI (u : Fin 4 → Bool) : Int := (u 0).toNat + (u 1).toNat - (u 2).toNat - (u 3).toNat

/-- Four bits as a tuple. -/
def bitsEquiv : (Fin 4 → Bool) ≃ Bool × Bool × Bool × Bool where
  toFun u := (u 0, u 1, u 2, u 3)
  invFun x := ![x.1, x.2.1, x.2.2.1, x.2.2.2]
  left_inv u := by funext i; fin_cases i <;> rfl
  right_inv x := by rcases x with ⟨a, b, c, d⟩; rfl

/-- The `CBD_2` weights `1, 4, 6, 4, 1`. -/
theorem sum_cbd (f : Int → ℝ) :
    ∑ u : Fin 4 → Bool, f (cbdI u) = f (-2) + 4 * f (-1) + 6 * f 0 + 4 * f 1 + f 2 := by
  rw [← bitsEquiv.symm.sum_comp]
  simp only [Fintype.sum_prod_type, Fintype.sum_bool]
  simp [bitsEquiv, cbdI]
  ring

/-- Sixteen times `E[β^(X c)]` for `X ~ CBD_2`. -/
noncomputable def chi (β : ℝ) (c : Int) : ℝ := ∑ u : Fin 4 → Bool, β ^ (cbdI u * c)

theorem chi_nonneg (β : ℝ) (hβ : 0 < β) (c : Int) : 0 ≤ chi β c :=
  Finset.sum_nonneg fun _ _ => (zpow_pos hβ _).le

theorem chi_eq (β : ℝ) (c : Int) :
    chi β c = β ^ (-2 * c) + 4 * β ^ (-1 * c) + 6 + 4 * β ^ (1 * c) + β ^ (2 * c) := by
  unfold chi
  rw [sum_cbd (fun t => β ^ (t * c))]
  simp

theorem zpow_sum' {ι : Type} (β : ℝ) (hβ : β ≠ 0) (s : Finset ι) (f : ι → ℤ) :
    β ^ (∑ i ∈ s, f i) = ∏ i ∈ s, β ^ f i := by
  classical
  refine Finset.induction_on s (by simp) ?_
  intro a s ha ih
  rw [Finset.sum_insert ha, Finset.prod_insert ha, zpow_add₀ hβ, ih]

/-! ## Factoring sums over the sample space -/

/-- `k` polynomials of `CBD_2` coefficients, as their bits. -/
abbrev V (k : Nat) := Fin k → Fin 256 → Fin 4 → Bool

/-- The integer coefficients. -/
def ints {k : Nat} (X : V k) : Fin k → Fin 256 → Int := fun l i => cbdI (X l i)

theorem sum_prod_prod {k : Nat} (f : Fin k → Fin 256 → (Fin 4 → Bool) → ℝ) :
    ∑ X : V k, ∏ l, ∏ i, f l i (X l i) = ∏ l, ∏ i, ∑ u, f l i u := by
  symm
  calc ∏ l, ∏ i, ∑ u, f l i u = ∏ l, ∑ v : Fin 256 → Fin 4 → Bool, ∏ i, f l i (v i) := by
        refine Finset.prod_congr rfl fun l _ => ?_
        exact Fintype.prod_sum (fun i u => f l i u)
    _ = ∑ X : V k, ∏ l, ∏ i, f l i (X l i) := by
        rw [Fintype.prod_sum (fun l (v : Fin 256 → Fin 4 → Bool) => ∏ i, f l i (v i))]

theorem nidx_nidx (i j : Fin 256) : nidx (nidx i j) j = i := by
  apply Fin.ext
  have hi := i.isLt
  have hj := j.isLt
  show (j.val + 256 - (j.val + 256 - i.val) % 256) % 256 = i.val
  omega

/-- `i ↦ (j - i) mod 256` is an involution. -/
def nidxEquiv (j : Fin 256) : Fin 256 ≃ Fin 256 where
  toFun i := nidx i j
  invFun i := nidx i j
  left_inv i := nidx_nidx i j
  right_inv i := nidx_nidx i j

theorem nsgn_cases (i j : Fin 256) : nsgn i j = 1 ∨ nsgn i j = -1 := by
  unfold nsgn; split <;> simp

theorem pm_mul {a b : Int} (ha : a = 1 ∨ a = -1) (hb : b = 1 ∨ b = -1) : a * b = 1 ∨ a * b = -1 := by
  rcases ha with rfl | rfl <;> rcases hb with rfl | rfl <;> simp

/-- The sample: `(y, e₁, e, s)`. -/
abbrev Ω (k : Nat) := V k × V k × V k × V k

/-- `N_j = (eᵀy)_j - (sᵀc)_j` with `c_lm = g(y)_lm(e₁_lm)`. -/
def noise {k : Nat} (g : V k → Fin k → Fin 256 → (Fin 4 → Bool) → Int) (ω : Ω k)
    (j : Fin 256) : Int :=
  negaDot (ints ω.2.2.1) (ints ω.1) j -
    negaDot (ints ω.2.2.2) (fun l m => g ω.1 l m (ω.2.1 l m)) j

theorem zpow_negaDot {k : Nat} (β : ℝ) (hβ : β ≠ 0) (σ : Int) (a b : Fin k → Fin 256 → Int)
    (j : Fin 256) :
    β ^ (σ * negaDot a b j) = ∏ l, ∏ i, β ^ (a l i * (σ * nsgn i j * b l (nidx i j))) := by
  unfold negaDot
  rw [Finset.mul_sum, zpow_sum' β hβ]
  refine Finset.prod_congr rfl fun l _ => ?_
  rw [Finset.mul_sum, zpow_sum' β hβ]
  refine Finset.prod_congr rfl fun i _ => ?_
  congr 1
  ring

/-- **The moment generating function of `±N_j` factors.** -/
theorem sum_zpow_noise {k : Nat} (β : ℝ) (hβ : 0 < β) (σ : Int) (hσ : σ = 1 ∨ σ = -1)
    (g : V k → Fin k → Fin 256 → (Fin 4 → Bool) → Int) (Ψ₀ Φ₀ : ℝ)
    (hΨ : ∀ τ : Int, (τ = 1 ∨ τ = -1) → ∑ u, chi β (τ * cbdI u) ≤ Ψ₀)
    (hΦ : ∀ Y l m (τ : Int), (τ = 1 ∨ τ = -1) → ∑ u, chi β (τ * g Y l m u) ≤ Φ₀)
    (hΦ0 : 0 ≤ Φ₀) (j : Fin 256) :
    ∑ ω : Ω k, β ^ (σ * noise g ω j) ≤ Ψ₀ ^ (k * 256) * Φ₀ ^ (k * 256) := by
  have hβ0 : β ≠ 0 := hβ.ne'
  -- the `e`-part, for fixed `y`
  have hE : ∀ Y : V k, ∑ E : V k, ∏ l, ∏ i,
      β ^ (ints E l i * (σ * nsgn i j * ints Y l (nidx i j))) =
        ∏ l, ∏ i, chi β (σ * nsgn i j * ints Y l (nidx i j)) := by
    intro Y
    exact sum_prod_prod (fun l i u => β ^ (cbdI u * (σ * nsgn i j * ints Y l (nidx i j))))
  -- the `s`-part, for fixed `y, e₁`
  have hS : ∀ (C : Fin k → Fin 256 → Int), ∑ S : V k, ∏ l, ∏ i,
      β ^ (ints S l i * (-σ * nsgn i j * C l (nidx i j))) =
        ∏ l, ∏ i, chi β (-σ * nsgn i j * C l (nidx i j)) := by
    intro C
    exact sum_prod_prod (fun l i u => β ^ (cbdI u * (-σ * nsgn i j * C l (nidx i j))))
  -- the `e₁`-part, for fixed `y`
  have hE1 : ∀ Y : V k, ∑ E1 : V k, ∏ l, ∏ i,
      chi β (-σ * nsgn i j * g Y l (nidx i j) (E1 l (nidx i j))) ≤ Φ₀ ^ (k * 256) := by
    intro Y
    have hre : ∀ E1 : V k, ∏ l, ∏ i,
        chi β (-σ * nsgn i j * g Y l (nidx i j) (E1 l (nidx i j))) =
          ∏ l, ∏ m, chi β (-σ * nsgn (nidx m j) j * g Y l m (E1 l m)) := by
      intro E1
      refine Finset.prod_congr rfl fun l _ => ?_
      rw [← (nidxEquiv j).prod_comp]
      refine Finset.prod_congr rfl fun m _ => ?_
      simp only [nidxEquiv, Equiv.coe_fn_mk, nidx_nidx]
    simp only [hre]
    rw [sum_prod_prod (fun l m u => chi β (-σ * nsgn (nidx m j) j * g Y l m u))]
    calc ∏ l, ∏ m, ∑ u, chi β (-σ * nsgn (nidx m j) j * g Y l m u)
        ≤ ∏ _l : Fin k, ∏ _m : Fin 256, Φ₀ := by
          refine Finset.prod_le_prod₀ (fun l _ => Finset.prod_nonneg fun m _ =>
            Finset.sum_nonneg fun u _ => chi_nonneg β hβ _) fun l _ => ?_
          refine Finset.prod_le_prod₀ (fun m _ => Finset.sum_nonneg fun u _ => chi_nonneg β hβ _)
            fun m _ => ?_
          exact hΦ Y l m _ (pm_mul (by rcases hσ with rfl | rfl <;> simp) (nsgn_cases _ _))
      _ = Φ₀ ^ (k * 256) := by
          simp only [Finset.prod_const, Finset.card_univ, Fintype.card_fin]
          rw [← pow_mul, Nat.mul_comm]
  -- the `y`-part
  have hY : ∑ Y : V k, ∏ l, ∏ i, chi β (σ * nsgn i j * ints Y l (nidx i j)) ≤ Ψ₀ ^ (k * 256) := by
    have hre : ∀ Y : V k, ∏ l, ∏ i, chi β (σ * nsgn i j * ints Y l (nidx i j)) =
        ∏ l, ∏ m, chi β (σ * nsgn (nidx m j) j * cbdI (Y l m)) := by
      intro Y
      refine Finset.prod_congr rfl fun l _ => ?_
      rw [← (nidxEquiv j).prod_comp]
      refine Finset.prod_congr rfl fun m _ => ?_
      simp only [nidxEquiv, Equiv.coe_fn_mk, nidx_nidx, ints]
    simp only [hre]
    rw [sum_prod_prod (fun l m u => chi β (σ * nsgn (nidx m j) j * cbdI u))]
    calc ∏ l, ∏ m, ∑ u, chi β (σ * nsgn (nidx m j) j * cbdI u)
        ≤ ∏ _l : Fin k, ∏ _m : Fin 256, Ψ₀ := by
          refine Finset.prod_le_prod₀ (fun l _ => Finset.prod_nonneg fun m _ =>
            Finset.sum_nonneg fun u _ => chi_nonneg β hβ _) fun l _ => ?_
          refine Finset.prod_le_prod₀ (fun m _ => Finset.sum_nonneg fun u _ => chi_nonneg β hβ _)
            fun m _ => ?_
          exact hΨ _ (pm_mul hσ (nsgn_cases _ _))
      _ = Ψ₀ ^ (k * 256) := by
          simp only [Finset.prod_const, Finset.card_univ, Fintype.card_fin]
          rw [← pow_mul, Nat.mul_comm]
  -- assemble
  have hsplit : ∀ ω : Ω k, β ^ (σ * noise g ω j) =
      (∏ l, ∏ i, β ^ (ints ω.2.2.1 l i * (σ * nsgn i j * ints ω.1 l (nidx i j)))) *
      (∏ l, ∏ i, β ^ (ints ω.2.2.2 l i *
        (-σ * nsgn i j * g ω.1 l (nidx i j) (ω.2.1 l (nidx i j))))) := by
    intro ω
    unfold noise
    rw [mul_sub, sub_eq_add_neg, zpow_add₀ hβ0, zpow_negaDot β hβ0, ← neg_mul,
      zpow_negaDot β hβ0]
  simp only [hsplit, Fintype.sum_prod_type]
  calc ∑ Y : V k, ∑ E1 : V k, ∑ E : V k, ∑ S : V k,
        (∏ l, ∏ i, β ^ (ints E l i * (σ * nsgn i j * ints Y l (nidx i j)))) *
        (∏ l, ∏ i, β ^ (ints S l i * (-σ * nsgn i j * g Y l (nidx i j) (E1 l (nidx i j)))))
      = ∑ Y : V k, (∏ l, ∏ i, chi β (σ * nsgn i j * ints Y l (nidx i j))) *
          ∑ E1 : V k, ∏ l, ∏ i, chi β (-σ * nsgn i j * g Y l (nidx i j) (E1 l (nidx i j))) := by
        refine Finset.sum_congr rfl fun Y _ => ?_
        rw [Finset.mul_sum]
        refine Finset.sum_congr rfl fun E1 _ => ?_
        rw [← Finset.sum_mul_sum, hE Y, hS (fun l m => g Y l m (E1 l m))]
    _ ≤ ∑ Y : V k, (∏ l, ∏ i, chi β (σ * nsgn i j * ints Y l (nidx i j))) * Φ₀ ^ (k * 256) := by
        refine Finset.sum_le_sum fun Y _ => ?_
        exact mul_le_mul_of_nonneg_left (hE1 Y)
          (Finset.prod_nonneg fun l _ => Finset.prod_nonneg fun i _ => chi_nonneg β hβ _)
    _ = (∑ Y : V k, ∏ l, ∏ i, chi β (σ * nsgn i j * ints Y l (nidx i j))) * Φ₀ ^ (k * 256) := by
        rw [Finset.sum_mul]
    _ ≤ Ψ₀ ^ (k * 256) * Φ₀ ^ (k * 256) :=
        mul_le_mul_of_nonneg_right hY (pow_nonneg hΦ0 _)

/-! ## Markov and the union bound -/

theorem Pr_le_avg {S : Type} [Fintype S] (E : S → Prop) (f : S → ℝ) (hf0 : ∀ s, 0 ≤ f s)
    (hf1 : ∀ s, E s → 1 ≤ f s) : Pr E ≤ (∑ s, f s) / Fintype.card S := by
  classical
  unfold Pr
  rw [ncard_eq_filter, Nat.card_eq_fintype_card]
  gcongr
  calc ((Finset.univ.filter E).card : ℝ) = ∑ s ∈ Finset.univ.filter E, (1 : ℝ) := by simp
    _ ≤ ∑ s ∈ Finset.univ.filter E, f s :=
        Finset.sum_le_sum fun s hs => hf1 s (Finset.mem_filter.1 hs).2
    _ ≤ ∑ s, f s := Finset.sum_le_sum_of_subset_of_nonneg (Finset.filter_subset _ _)
        fun s _ _ => hf0 s

/-- **Chernoff bound for the noise.** For `β ≥ 1` and any threshold `T`, the probability that some
coefficient of the noise has `|N_j| ≥ T` is at most `512 Ψ₀^(256k) Φ₀^(256k) / (|Ω| β^T)`. -/
theorem tail_bound {k : Nat} (β : ℝ) (hβ : 1 ≤ β) (g : V k → Fin k → Fin 256 → (Fin 4 → Bool) → Int)
    (Ψ₀ Φ₀ : ℝ) (hΨ : ∀ τ : Int, (τ = 1 ∨ τ = -1) → ∑ u, chi β (τ * cbdI u) ≤ Ψ₀)
    (hΦ : ∀ Y l m (τ : Int), (τ = 1 ∨ τ = -1) → ∑ u, chi β (τ * g Y l m u) ≤ Φ₀)
    (hΦ0 : 0 ≤ Φ₀) (T : Int) :
    Pr (fun ω : Ω k => ∃ j, T ≤ |noise g ω j|) ≤
      256 * (2 * (Ψ₀ ^ (k * 256) * Φ₀ ^ (k * 256) / (Fintype.card (Ω k) * β ^ T))) := by
  have hβ0 : 0 < β := lt_of_lt_of_le one_pos hβ
  have hcard : (0 : ℝ) < Fintype.card (Ω k) := by exact_mod_cast Fintype.card_pos
  have one_sided : ∀ (σ : Int), (σ = 1 ∨ σ = -1) → ∀ j : Fin 256,
      Pr (fun ω : Ω k => T ≤ σ * noise g ω j) ≤
        Ψ₀ ^ (k * 256) * Φ₀ ^ (k * 256) / (Fintype.card (Ω k) * β ^ T) := by
    intro σ hσ j
    refine (Pr_le_avg _ (fun ω => β ^ (σ * noise g ω j - T)) (fun ω => (zpow_pos hβ0 _).le)
      fun ω h => one_le_zpow₀ hβ (by omega)).trans ?_
    have hsum : ∑ ω : Ω k, β ^ (σ * noise g ω j - T) = (∑ ω : Ω k, β ^ (σ * noise g ω j)) / β ^ T := by
      rw [Finset.sum_div]
      refine Finset.sum_congr rfl fun ω _ => ?_
      rw [zpow_sub₀ hβ0.ne']
    rw [hsum, div_div, mul_comm (β ^ T)]
    gcongr
    exact sum_zpow_noise β hβ0 σ hσ g Ψ₀ Φ₀ hΨ hΦ hΦ0 j
  refine (Pr_le_sum_cover _ (fun j ω => T ≤ |noise g ω j|) fun ω h => h).trans ?_
  calc ∑ j : Fin 256, Pr (fun ω : Ω k => (∃ j, T ≤ |noise g ω j|) ∧ T ≤ |noise g ω j|)
      ≤ ∑ _j : Fin 256, 2 * (Ψ₀ ^ (k * 256) * Φ₀ ^ (k * 256) / (Fintype.card (Ω k) * β ^ T)) := by
        refine Finset.sum_le_sum fun j _ => ?_
        refine (Pr_mono (F := fun ω => T ≤ 1 * noise g ω j ∨ T ≤ -1 * noise g ω j) fun ω h => ?_).trans
          ((Pr_or_le _ _).trans ?_)
        · rcases abs_cases (noise g ω j) with ⟨h1, _⟩ | ⟨h1, _⟩
          · left; rw [one_mul, ← h1]; exact h.2
          · right; rw [neg_one_mul, ← h1]; exact h.2
        · rw [two_mul]
          exact add_le_add (one_sided 1 (Or.inl rfl) j) (one_sided (-1) (Or.inr rfl) j)
    _ = 256 * (2 * (Ψ₀ ^ (k * 256) * Φ₀ ^ (k * 256) / (Fintype.card (Ω k) * β ^ T))) := by
        simp


/-! ## ML-KEM-768 and ML-KEM-1024 -/

open PqTlsnGames.MlKemShares (cbdCoeff)

/-- An integer in `[-q, ∞)` as an element of `ℤ_q`. -/
def zq (t : Int) : Zq := Fin.ofNat q (t + 3329).toNat

theorem cbdCoeff_eq (u : Fin 4 → Bool) : cbdCoeff u = zq (cbdI u) := by
  obtain ⟨x, rfl⟩ := bitsEquiv.symm.surjective u
  rcases x with ⟨a, b, c, d⟩
  cases a <;> cases b <;> cases c <;> cases d <;> decide

theorem cen_cbdCoeff (u : Fin 4 → Bool) : cen (cbdCoeff u) = cbdI u := by
  obtain ⟨x, rfl⟩ := bitsEquiv.symm.surjective u
  rcases x with ⟨a, b, c, d⟩
  cases a <;> cases b <;> cases c <;> cases d <;> decide

/-- `c = Decompress_du(Compress_du(a + e₁)) - a`: `e₁` plus the compression error of `u`, for the
noise-free part `a` of a coefficient of `u` (any `a`: nothing is assumed about `Â` or `y`). -/
def cErr (du : Nat) (a : Zq) (u : Fin 4 → Bool) : Int := cen (dc du (a + cbdCoeff u) - a)

/-- `Φ` of a tuple `(c(-2), c(-1), c(0), c(1), c(2))`. -/
noncomputable def phiOf (β : ℝ) (τ : Int) (l : List Int) : ℝ :=
  chi β (τ * l.getD 0 0) + 4 * chi β (τ * l.getD 1 0) + 6 * chi β (τ * l.getD 2 0) +
    4 * chi β (τ * l.getD 3 0) + chi β (τ * l.getD 4 0)

theorem sum_cErr (β : ℝ) (τ : Int) (du : Nat) (a : Zq) :
    ∑ u, chi β (τ * cErr du a u) =
      phiOf β τ ([3327, 3328, 0, 1, 2].map fun t : Zq => cen (dc du (a + t) - a)) := by
  simp only [cErr, cbdCoeff_eq]
  rw [sum_cbd (fun t => chi β (τ * cen (dc du (a + zq t) - a)))]
  rfl

/-- The tuples `(c(-2), …, c(2))` that occur for `d_u = 10`, over all `a ∈ ℤ_q`. -/
def tuples768 : List (List Int) :=
  [[-4, 0, 0, 0, 3], [-3, -3, 1, 1, 1], [-3, 0, 0, 0, 0], [-3, 0, 0, 0, 3], [-3, 0, 0, 0, 4],
   [-3, 1, 1, 1, 1], [-2, -2, -2, 2, 2], [-2, -2, 1, 1, 1], [-2, -2, 2, 2, 2], [-1, -1, -1, -1, 3],
   [-1, -1, -1, 2, 2], [-1, -1, -1, 3, 3], [0, 0, 0, 0, 3]]

/-- The tuples for `d_u = 11`. -/
def tuples1024 : List (List Int) :=
  [[-3, -1, 0, 0, 2], [-3, -1, 1, 1, 2], [-2, -2, 0, 1, 1], [-2, -2, 0, 2, 2], [-2, -1, -1, 1, 2],
   [-2, -1, -1, 1, 3], [-2, -1, 1, 1, 2], [-2, 0, 0, 1, 1], [-2, 0, 0, 1, 3], [-1, -1, 0, 0, 2],
   [-1, -1, 0, 2, 2]]

set_option maxRecDepth 100000 in
theorem tuples768_cover : ∀ a : Zq,
    ([3327, 3328, 0, 1, 2].map fun t : Zq => cen (dc 10 (a + t) - a)) ∈ tuples768 := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem tuples1024_cover : ∀ a : Zq,
    ([3327, 3328, 0, 1, 2].map fun t : Zq => cen (dc 11 (a + t) - a)) ∈ tuples1024 := by
  decide +kernel

theorem phi768 (τ : Int) (hτ : τ = 1 ∨ τ = -1) :
    ∀ l ∈ tuples768, phiOf (6 / 5) τ l ≤ 256 * (1069 / 1000) := by
  simp only [tuples768, List.forall_mem_cons, List.not_mem_nil, IsEmpty.forall_iff,
    implies_true, and_true]
  rcases hτ with rfl | rfl <;> norm_num [phiOf, chi_eq]

theorem phi1024 (τ : Int) (hτ : τ = 1 ∨ τ = -1) :
    ∀ l ∈ tuples1024, phiOf (11 / 9) τ l ≤ 256 * (1053 / 1000) := by
  simp only [tuples1024, List.forall_mem_cons, List.not_mem_nil, IsEmpty.forall_iff,
    implies_true, and_true]
  rcases hτ with rfl | rfl <;> norm_num [phiOf, chi_eq]

theorem psi768 (τ : Int) (hτ : τ = 1 ∨ τ = -1) : ∑ u, chi (6 / 5) (τ * cbdI u) ≤ 256 * (1017 / 1000) := by
  rw [sum_cbd (fun t => chi (6 / 5) (τ * t))]
  rcases hτ with rfl | rfl <;> norm_num [chi_eq]

theorem psi1024 (τ : Int) (hτ : τ = 1 ∨ τ = -1) : ∑ u, chi (11 / 9) (τ * cbdI u) ≤ 256 * (1021 / 1000) := by
  rw [sum_cbd (fun t => chi (11 / 9) (τ * t))]
  rcases hτ with rfl | rfl <;> norm_num [chi_eq]

theorem card_V (k : Nat) : Fintype.card (V k) = 16 ^ (k * 256) := by
  rw [Fintype.card_fun, Fintype.card_fun, Fintype.card_fun, Fintype.card_bool, Fintype.card_fin,
    Fintype.card_fin, Fintype.card_fin, ← pow_mul, Nat.mul_comm 256 k]
  rfl

theorem card_Ω (k : Nat) : (Fintype.card (Ω k) : ℝ) = (65536 : ℝ) ^ (k * 256) := by
  rw [Fintype.card_prod, Fintype.card_prod, Fintype.card_prod, card_V]
  push_cast
  rw [← mul_pow, ← mul_pow, ← mul_pow]
  norm_num

/-- The bound of `tail_bound` with `Ψ₀ = 256 ψ`, `Φ₀ = 256 φ`. -/
theorem tail_norm (k : Nat) (ψ φ β : ℝ) (hβ : 0 < β) (T : Int) :
    256 * (2 * ((256 * ψ) ^ (k * 256) * (256 * φ) ^ (k * 256) / (Fintype.card (Ω k) * β ^ T))) =
      512 * (ψ * φ) ^ (k * 256) / β ^ T := by
  rw [card_Ω, ← mul_pow, show 256 * ψ * (256 * φ) = 65536 * (ψ * φ) by ring, mul_pow]
  have h1 : (0 : ℝ) < 65536 ^ (k * 256) := by positivity
  have h2 : (0 : ℝ) < β ^ T := zpow_pos hβ T
  generalize (65536 : ℝ) ^ (k * 256) = M at *
  field_simp
  ring

/-- **ML-KEM-768, the noise tail.** For every way `a` the noise-free part of `u` may depend on `y`
(every public matrix), the probability over `CBD_2` vectors `s, e, y, e₁` that some coefficient
of `eᵀy - sᵀc` reaches `T` in absolute value is at most
`512 (1017/1000 · 1069/1000)^768 / (6/5)^T`. -/
theorem tail768 (a : V 3 → Fin 3 → Fin 256 → Zq) (T : Int) :
    Pr (fun ω : Ω 3 => ∃ j, T ≤ |noise (fun Y l m u => cErr 10 (a Y l m) u) ω j|) ≤
      512 * ((1017 / 1000 : ℝ) * (1069 / 1000)) ^ (3 * 256) / (6 / 5 : ℝ) ^ T := by
  refine (tail_bound (6 / 5) (by norm_num) _ (256 * (1017 / 1000)) (256 * (1069 / 1000)) psi768
    (fun Y l m τ hτ => by
      rw [sum_cErr]
      exact phi768 τ hτ _ (tuples768_cover _)) (by norm_num) T).trans (le_of_eq ?_)
  rw [tail_norm 3 _ _ _ (by norm_num) T]

/-- **ML-KEM-1024, the noise tail**, base `11/9`. -/
theorem tail1024 (a : V 4 → Fin 4 → Fin 256 → Zq) (T : Int) :
    Pr (fun ω : Ω 4 => ∃ j, T ≤ |noise (fun Y l m u => cErr 11 (a Y l m) u) ω j|) ≤
      512 * ((1021 / 1000 : ℝ) * (1053 / 1000)) ^ (4 * 256) / (11 / 9 : ℝ) ^ T := by
  refine (tail_bound (11 / 9) (by norm_num) _ (256 * (1021 / 1000)) (256 * (1053 / 1000)) psi1024
    (fun Y l m τ hτ => by
      rw [sum_cErr]
      exact phi1024 τ hτ _ (tuples1024_cover _)) (by norm_num) T).trans (le_of_eq ?_)
  rw [tail_norm 4 _ _ _ (by norm_num) T]


/-! ## The numbers -/

set_option exponentiation.threshold 2000 in
theorem num768 : 512 * ((1017 / 1000 : ℝ) * (1069 / 1000)) ^ (3 * 256) / (6 / 5 : ℝ) ^ (674 : ℤ) ≤ 2 ^ (-75 : ℤ) ∧
    512 * ((1017 / 1000 : ℝ) * (1069 / 1000)) ^ (3 * 256) / (6 / 5 : ℝ) ^ (648 : ℤ) ≤ 2 ^ (-68 : ℤ) ∧
    512 * ((1017 / 1000 : ℝ) * (1069 / 1000)) ^ (3 * 256) / (6 / 5 : ℝ) ^ (661 : ℤ) ≤ 2 ^ (-72 : ℤ) := by
  norm_num

set_option exponentiation.threshold 2000 in
theorem num1024 : 512 * ((1021 / 1000 : ℝ) * (1053 / 1000)) ^ (4 * 256) / (11 / 9 : ℝ) ^ (726 : ℤ) ≤ 2 ^ (-94 : ℤ) ∧
    512 * ((1021 / 1000 : ℝ) * (1053 / 1000)) ^ (4 * 256) / (11 / 9 : ℝ) ^ (700 : ℤ) ≤ 2 ^ (-86 : ℤ) ∧
    512 * ((1021 / 1000 : ℝ) * (1053 / 1000)) ^ (4 * 256) / (11 / 9 : ℝ) ^ (713 : ℤ) ≤ 2 ^ (-90 : ℤ) := by
  norm_num

/-! ## From a small noise to a clear, correct decode -/

theorem cen_bound (y : Zq) : |cen y| ≤ 1664 := by
  have : y.val < 3329 := y.isLt
  unfold cen
  split <;> rw [abs_le] <;> constructor <;> omega

theorem cen_add (a b : Zq) (h : |cen a| + |cen b| ≤ 1664) : cen (a + b) = cen a + cen b := by
  have ha : a.val < 3329 := a.isLt
  have hb : b.val < 3329 := b.isLt
  have hab : (a + b).val = (a.val + b.val) % 3329 := Fin.val_add a b
  have hs := abs_le.1 ((abs_add_le (cen a) (cen b)).trans h)
  clear h
  unfold cen at hs ⊢
  split_ifs at hs ⊢ <;> omega

set_option maxRecDepth 100000 in
/-- The compression error of `v`: `|Decompress_4(Compress_4(x)) - x| ≤ 104` for every `x`. -/
theorem dv4_err : ∀ x : Zq, |cen (dc 4 x - x)| ≤ 104 := by
  decide +kernel

set_option maxRecDepth 100000 in
/-- `|Decompress_5(Compress_5(x)) - x| ≤ 52`. -/
theorem dv5_err : ∀ x : Zq, |cen (dc 5 x - x)| ≤ 52 := by
  decide +kernel

theorem cen_small_mem (t : Zq) (ht : t ∈ ([3327, 3328, 0, 1, 2] : List Zq)) : |cen t| ≤ 2 := by
  simp only [List.mem_cons, List.mem_nil_iff, or_false] at ht
  rcases ht with rfl | rfl | rfl | rfl | rfl <;> decide

theorem cbdCoeff_mem (u : Fin 4 → Bool) : cbdCoeff u ∈ ([3327, 3328, 0, 1, 2] : List Zq) := by
  obtain ⟨x, rfl⟩ := bitsEquiv.symm.surjective u
  rcases x with ⟨a, b, c, d⟩
  cases a <;> cases b <;> cases c <;> cases d <;> decide

/-- **A coefficient `μ + x` with `|x| ≤ (q - margin - 3)/4` is clear of the margin and decodes to
`μ`'s bit.** -/
theorem decode_ok (margin : Nat) (hm : margin ≤ 400) (μ : Zq) (hμ : μ = 0 ∨ μ = 1665) (x : Int)
    (hx : 4 * |x| ≤ 3329 - margin - 3) (w : Zq)
    (hw : MlKemAlgebra.toZ w = MlKemAlgebra.toZ μ + (x : ZMod 3329)) :
    PqTlsn.LocalRounding.Clear margin w.val ∧
      (PqTlsn.LocalRounding.SpecOne w.val ↔ μ = 1665) := by
  have hv := congrArg ZMod.val hw
  rw [ZMod.val_add] at hv
  have hxv : (((x : ZMod 3329).val : Nat) : Int) = x % 3329 := ZMod.val_intCast x
  have hwv : ZMod.val (MlKemAlgebra.toZ w) = w.val := rfl
  have hμv : ZMod.val (MlKemAlgebra.toZ μ) = μ.val := rfl
  rw [hwv, hμv] at hv
  have hwl : w.val < 3329 := w.isLt
  have hx1 : -(|x|) ≤ x := neg_abs_le x
  have hx2 : x ≤ |x| := le_abs_self x
  simp only [PqTlsn.LocalRounding.Clear, PqTlsn.LocalRounding.SpecOne, PqTlsn.LocalRounding.q]
  rcases hμ with rfl | rfl
  · have h0 : (0 : Zq).val = 0 := rfl
    rw [h0] at hv
    refine ⟨by omega, ⟨fun h => by omega, fun h => absurd h (by decide)⟩⟩
  · have h0 : (1665 : Zq).val = 1665 := rfl
    rw [h0] at hv
    exact ⟨by omega, ⟨fun _ => rfl, fun _ => by omega⟩⟩


/-! ## Honest ciphertexts of the real K-PKE -/

open PqTlsnGames.MlKemShares (cbdPoly decodeMargin AllClear compress_one decryptW keyGenFrom)
open PqTlsnGames.MlKemAlgebra (co)

instance instFintypeΩe (k : Nat) : Fintype (Ω k × (Fin 256 → Fin 4 → Bool)) := instFintypeProd _ _

/-- `k` polynomials of `CBD_2` coefficients from their bits (`SamplePolyCBD_2` of the bits,
`PqTlsnGames.MlKemShares.samplePolyCbd_eq`). -/
def polys {k : Nat} (X : V k) : List Poly := List.ofFn fun l => cbdPoly (X l)

theorem polys_length {k : Nat} (X : V k) : (polys X).length = k := by simp [polys]

theorem polys_coef {k : Nat} (X : V k) (l : Fin k) (i : Fin 256) :
    ((polys X).getD l.val polyZero)[i] = cbdCoeff (X l i) := by
  simp [polys, cbdPoly, List.getD_eq_getElem?_getD]

theorem cenVec_polys {k : Nat} (X : V k) : cenVec k (polys X) = ints X := by
  funext l i
  simp only [cenVec, ints]
  rw [polys_coef, cen_cbdCoeff]

/-- The `c` of the noise for the real encryption: `e₁` plus the compression error of `u`. -/
def gOf (p : Params) (hs : Hashes) (rho : Bytes) : V p.k → Fin p.k → Fin 256 → (Fin 4 → Bool) → Int :=
  fun Y l m u => cErr p.du (((uClean p hs rho (polys Y)).getD l.val polyZero)[m]) u

/-- `w` of K-PKE.Decrypt on the honest encryption of `m` under the key of `(s, e)`, with all five
noise vectors from the sample: `(y, e₁, e, s)` and `e₂`. -/
def Wof (p : Params) (hs : Hashes) (rho m : Bytes) (x : Ω p.k × (Fin 256 → Fin 4 → Bool)) : Poly :=
  decryptW p ((polys x.1.2.2.2).map ntt)
    (encryptFrom p hs (keyGenFrom p hs rho (polys x.1.2.2.2) (polys x.1.2.2.1)).1 (polys x.1.1)
      (polys x.1.2.1) (cbdPoly x.2) m)

/-- Every coefficient is outside the margin for `n` parties, and its FIPS 203 decode bit is the
message bit. -/
def Good (n : Nat) (m : Bytes) (W : Poly) : Prop :=
  AllClear n W ∧ ∀ j : Fin 256, compress 1 W[j] = (byteDecode 1 m).getD j.val 0

theorem cbdI_bound (u : Fin 4 → Bool) : |cbdI u| ≤ 2 := by
  obtain ⟨x, rfl⟩ := bitsEquiv.symm.surjective u
  rcases x with ⟨a, b, c, d⟩
  cases a <;> cases b <;> cases c <;> cases d <;> decide

theorem byteDecode_one_lt (m : Bytes) (j : Fin 256) : (byteDecode 1 m).getD j.val 0 < 2 := by
  simp only [byteDecode, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range j.isLt,
    Option.map_some, Option.getD_some]
  exact Nat.mod_lt _ (by norm_num)

theorem decodeMargin_le (n : Nat) : decodeMargin n ≤ 312 := by
  unfold decodeMargin; split_ifs <;> omega

/-- **A small noise gives a clear, correct decode, over the real spec.** If every coefficient of
`eᵀy - sᵀc` is below `T` in absolute value and `4 (T - 1 + B_v + 2) ≤ q - margin - 3`, every
coefficient of `w` is outside the margin and decodes to the message bit. -/
theorem good_of_small (p : Params) (hp : p = mlkem768 ∨ p = mlkem1024) (hs : Hashes) (rho : Bytes)
    (hrho : rho.length = 32) (m : Bytes) (n : Nat) (Bv : Int) (hBv0 : Bv ≤ 1600)
    (hBv : ∀ x : Zq, |cen (dc p.dv x - x)| ≤ Bv) (T : Int)
    (hT : 4 * (T - 1 + Bv + 2) ≤ 3329 - (decodeMargin n : Int) - 3)
    (x : Ω p.k × (Fin 256 → Fin 4 → Bool)) (hx : ∀ j, |noise (gOf p hs rho) x.1 j| < T) :
    Good n m (Wof p hs rho m x) := by
  have key : ∀ j : Fin 256, PqTlsn.LocalRounding.Clear (decodeMargin n) (Wof p hs rho m x)[j].val ∧
      (PqTlsn.LocalRounding.SpecOne (Wof p hs rho m x)[j].val ↔ (mu m)[j] = 1665) := by
    intro j
    have hw := honest_w p hp hs rho hrho (polys x.1.2.2.2) (polys x.1.2.2.1) (polys x.1.1)
      (polys x.1.2.1) (polys_length _) (polys_length _) (polys_length _) (polys_length _)
      (cbdPoly x.2) m j
    rw [cenVec_polys, cenVec_polys, cenVec_polys] at hw
    have hC : (fun (l : Fin p.k) (i : Fin 256) => cen (dc p.du
        (((uClean p hs rho (polys x.1.1)).getD l.val polyZero)[i] + ((polys x.1.2.1).getD l.val polyZero)[i]) -
          ((uClean p hs rho (polys x.1.1)).getD l.val polyZero)[i])) =
        fun l i => gOf p hs rho x.1.1 l i (x.1.2.1 l i) := by
      funext l i
      rw [polys_coef]
      rfl
    rw [hC] at hw
    set X := (vClean p hs rho (polys x.1.2.2.2) (polys x.1.2.2.1) (polys x.1.1))[j] + (cbdPoly x.2)[j] + (mu m)[j]
    have he2 : (cbdPoly x.2)[j] = cbdCoeff (x.2 j) := by simp [cbdPoly]
    have hd : |cen (dc p.dv X - X + (cbdPoly x.2)[j])| ≤ Bv + 2 := by
      rw [he2]
      have h1 := hBv X
      have h2 : |cen (cbdCoeff (x.2 j))| ≤ 2 := by rw [cen_cbdCoeff]; exact cbdI_bound _
      rw [cen_add _ _ (by linarith)]
      exact (abs_add_le _ _).trans (by linarith)
    have hnoise : noise (gOf p hs rho) x.1 j = negaDot (ints x.1.2.2.1) (ints x.1.1) j -
        negaDot (ints x.1.2.2.2) (fun l i => gOf p hs rho x.1.1 l i (x.1.2.1 l i)) j := rfl
    rw [← hnoise, ← cen_cast (dc p.dv X - X + (cbdPoly x.2)[j]), co_fin, co_fin] at hw
    have hw' : MlKemAlgebra.toZ (Wof p hs rho m x)[j] = MlKemAlgebra.toZ (mu m)[j] +
        (((noise (gOf p hs rho) x.1 j + cen (dc p.dv X - X + (cbdPoly x.2)[j]) : Int)) : ZMod 3329) := by
      unfold Wof
      rw [hw]
      push_cast
      simp only [MlKemAlgebra.toZ]
    have hb := byteDecode_one_lt m j
    have hμ : (mu m)[j] = 0 ∨ (mu m)[j] = 1665 := by
      have hmu : (mu m)[j] = decompress 1 ((byteDecode 1 m).getD j.val 0) := by simp [mu]
      rw [hmu]
      generalize (byteDecode 1 m).getD j.val 0 = b at hb ⊢
      rcases (show b = 0 ∨ b = 1 by omega) with rfl | rfl
      · left; decide
      · right; decide
    have hxj := hx j
    exact decode_ok (decodeMargin n) (by have := decodeMargin_le n; omega) _ hμ _
      (by
        have := (abs_add_le (noise (gOf p hs rho) x.1 j) (cen (dc p.dv X - X + (cbdPoly x.2)[j]))).trans
          (add_le_add (Int.le_sub_one_of_lt hxj) hd)
        linarith) _ hw'
  refine ⟨fun j => (key j).1, fun j => ?_⟩
  rw [compress_one]
  have hb := byteDecode_one_lt m j
  have hmu : (mu m)[j] = decompress 1 ((byteDecode 1 m).getD j.val 0) := by simp [mu]
  have kj := (key j).2
  rw [hmu] at kj
  generalize (byteDecode 1 m).getD j.val 0 = b at hb kj ⊢
  rcases (show b = 0 ∨ b = 1 by omega) with rfl | rfl
  · rw [decide_eq_false (fun hs1 => absurd (kj.1 hs1) (by decide))]; rfl
  · rw [decide_eq_true (kj.2 (by decide))]; rfl

/-- The noise threshold for `n` parties: one more than the largest `|eᵀy - sᵀc|` that
`good_of_small` accepts with `|d| ≤ B_v + 2`. -/
def thr (n : Nat) (Bv : Int) : Int := (3326 - (decodeMargin n : Int)) / 4 + 1 - (Bv + 2)

theorem thr_ok (n : Nat) (Bv : Int) : 4 * (thr n Bv - 1 + Bv + 2) ≤ 3329 - (decodeMargin n : Int) - 3 := by
  unfold thr; omega

/-- **Item 2 for ML-KEM-768.** For every `ρ` (so every public matrix), every hash family, every
message, and `n` parties, the probability over the `CBD_2` noise of key generation (`s, e`) and
encryption (`y, e₁, e₂`), uniform bits, that the honest ciphertext's `w` leaves the margin of
`PqTlsn.LocalRounding` somewhere or decodes to a wrong bit is at most
`512 (1017/1000 · 1069/1000)^768 / (6/5)^thr`. -/
theorem honest_fail_768 (hs : Hashes) (rho : Bytes) (hrho : rho.length = 32) (m : Bytes) (n : Nat) :
    Pr (fun x : Ω 3 × (Fin 256 → Fin 4 → Bool) => ¬ Good n m (Wof mlkem768 hs rho m x)) ≤
      512 * ((1017 / 1000 : ℝ) * (1069 / 1000)) ^ (3 * 256) / (6 / 5 : ℝ) ^ thr n 104 := by
  refine (Pr_mono (F := fun x : Ω 3 × (Fin 256 → Fin 4 → Bool) =>
      ∃ j, thr n 104 ≤ |noise (gOf mlkem768 hs rho) x.1 j|) fun x hbad => ?_).trans ?_
  · by_contra hno
    simp only [not_exists, not_le] at hno
    exact hbad (good_of_small mlkem768 (Or.inl rfl) hs rho hrho m n 104 (by norm_num) dv4_err
      (thr n 104) (thr_ok n 104) x hno)
  · rw [Pr_fst (fun ω : Ω 3 => ∃ j, thr n 104 ≤ |noise (gOf mlkem768 hs rho) ω j|)]
    exact tail768 (fun Y l i => ((uClean mlkem768 hs rho (polys Y)).getD l.val polyZero)[i]) _

/-- **Item 2 for ML-KEM-1024**, base `11/9`. -/
theorem honest_fail_1024 (hs : Hashes) (rho : Bytes) (hrho : rho.length = 32) (m : Bytes) (n : Nat) :
    Pr (fun x : Ω 4 × (Fin 256 → Fin 4 → Bool) => ¬ Good n m (Wof mlkem1024 hs rho m x)) ≤
      512 * ((1021 / 1000 : ℝ) * (1053 / 1000)) ^ (4 * 256) / (11 / 9 : ℝ) ^ thr n 52 := by
  refine (Pr_mono (F := fun x : Ω 4 × (Fin 256 → Fin 4 → Bool) =>
      ∃ j, thr n 52 ≤ |noise (gOf mlkem1024 hs rho) x.1 j|) fun x hbad => ?_).trans ?_
  · by_contra hno
    simp only [not_exists, not_le] at hno
    exact hbad (good_of_small mlkem1024 (Or.inr rfl) hs rho hrho m n 52 (by norm_num) dv5_err
      (thr n 52) (thr_ok n 52) x hno)
  · rw [Pr_fst (fun ω : Ω 4 => ∃ j, thr n 52 ≤ |noise (gOf mlkem1024 hs rho) ω j|)]
    exact tail1024 (fun Y l i => ((uClean mlkem1024 hs rho (polys Y)).getD l.val polyZero)[i]) _

/-- **The numbers, at the code's widths** (`decode_rounding_bits`): ML-KEM-768 fails with
probability at most `2^-75` (2 or 4 parties), `2^-68` (3), `2^-72` (5); ML-KEM-1024 at most
`2^-94`, `2^-86`, `2^-94`, `2^-90`. -/
theorem honest_fail_numbers (hs : Hashes) (rho : Bytes) (hrho : rho.length = 32) (m : Bytes) :
    Pr (fun x : Ω 3 × (Fin 256 → Fin 4 → Bool) => ¬ Good 2 m (Wof mlkem768 hs rho m x)) ≤ 2 ^ (-75 : ℤ) ∧
    Pr (fun x : Ω 3 × (Fin 256 → Fin 4 → Bool) => ¬ Good 3 m (Wof mlkem768 hs rho m x)) ≤ 2 ^ (-68 : ℤ) ∧
    Pr (fun x : Ω 3 × (Fin 256 → Fin 4 → Bool) => ¬ Good 4 m (Wof mlkem768 hs rho m x)) ≤ 2 ^ (-75 : ℤ) ∧
    Pr (fun x : Ω 3 × (Fin 256 → Fin 4 → Bool) => ¬ Good 5 m (Wof mlkem768 hs rho m x)) ≤ 2 ^ (-72 : ℤ) ∧
    Pr (fun x : Ω 4 × (Fin 256 → Fin 4 → Bool) => ¬ Good 2 m (Wof mlkem1024 hs rho m x)) ≤ 2 ^ (-94 : ℤ) ∧
    Pr (fun x : Ω 4 × (Fin 256 → Fin 4 → Bool) => ¬ Good 3 m (Wof mlkem1024 hs rho m x)) ≤ 2 ^ (-86 : ℤ) ∧
    Pr (fun x : Ω 4 × (Fin 256 → Fin 4 → Bool) => ¬ Good 4 m (Wof mlkem1024 hs rho m x)) ≤ 2 ^ (-94 : ℤ) ∧
    Pr (fun x : Ω 4 × (Fin 256 → Fin 4 → Bool) => ¬ Good 5 m (Wof mlkem1024 hs rho m x)) ≤ 2 ^ (-90 : ℤ) := by
  obtain ⟨a1, a2, a3⟩ := num768
  obtain ⟨b1, b2, b3⟩ := num1024
  have t2 : thr 2 104 = 674 := by decide
  have t3 : thr 3 104 = 648 := by decide
  have t4 : thr 4 104 = 674 := by decide
  have t5 : thr 5 104 = 661 := by decide
  have u2 : thr 2 52 = 726 := by decide
  have u3 : thr 3 52 = 700 := by decide
  have u4 : thr 4 52 = 726 := by decide
  have u5 : thr 5 52 = 713 := by decide
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact (honest_fail_768 hs rho hrho m 2).trans (by rw [t2]; exact a1)
  · exact (honest_fail_768 hs rho hrho m 3).trans (by rw [t3]; exact a2)
  · exact (honest_fail_768 hs rho hrho m 4).trans (by rw [t4]; exact a1)
  · exact (honest_fail_768 hs rho hrho m 5).trans (by rw [t5]; exact a3)
  · exact (honest_fail_1024 hs rho hrho m 2).trans (by rw [u2]; exact b1)
  · exact (honest_fail_1024 hs rho hrho m 3).trans (by rw [u3]; exact b2)
  · exact (honest_fail_1024 hs rho hrho m 4).trans (by rw [u4]; exact b1)
  · exact (honest_fail_1024 hs rho hrho m 5).trans (by rw [u5]; exact b3)

end PqTlsnGames.DecodeFailure
