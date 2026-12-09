import Mathlib

/-!
# Uniform probability on a finite sample space

Every game in this package is a deterministic function of a tuple drawn uniformly from a finite
type, so a probability is a ratio of cardinalities. `Pr_eq_pmf` shows the definition is Mathlib's
`PMF.uniformOfFintype` measure of the event. Game hops are then bijections and injections of the
sample space.
-/

namespace PqTlsnGames

/-- The probability of `E` when the sample is drawn uniformly from the finite type `S`. -/
noncomputable def Pr {S : Type*} [Fintype S] (E : S → Prop) : ℝ :=
  (Nat.card {s // E s} : ℝ) / Nat.card S

section
variable {S : Type*} [Fintype S]

theorem ncard_eq_filter (E : S → Prop) [DecidablePred E] :
    Nat.card {s // E s} = (Finset.univ.filter E).card := by
  rw [Nat.card_eq_fintype_card, Fintype.card_subtype]

/-- `Pr` is Mathlib's uniform distribution on the sample space, applied to the event. -/
theorem Pr_eq_uniform [MeasurableSpace S] [MeasurableSingletonClass S] (E : S → Prop) :
    Pr E = (MeasureTheory.Measure.uniformOfFinset (Finset.univ : Finset S) {s | E s}).toReal := by
  classical
  rw [MeasureTheory.Measure.uniformOfFinset_apply, ENNReal.toReal_div, Pr]
  simp only [ENNReal.toReal_natCast, Nat.card_eq_fintype_card, Finset.card_univ,
    Set.mem_ofPred_eq, Fintype.card_subtype]

theorem Pr_nonneg (E : S → Prop) : 0 ≤ Pr E := by
  unfold Pr; positivity

theorem Pr_le_one [Nonempty S] (E : S → Prop) : Pr E ≤ 1 := by
  unfold Pr
  have h0 : (0 : ℝ) < Nat.card S := by exact_mod_cast Nat.card_pos
  rw [div_le_one h0]
  exact_mod_cast Finite.card_subtype_le E

theorem Pr_congr {E F : S → Prop} (h : ∀ s, E s ↔ F s) : Pr E = Pr F := by
  have : E = F := funext fun s => propext (h s)
  rw [this]

theorem Pr_mono {E F : S → Prop} (h : ∀ s, E s → F s) : Pr E ≤ Pr F := by
  unfold Pr
  gcongr
  exact Nat.card_le_card_of_injective (fun x => ⟨x.1, h x.1 x.2⟩)
    (fun x y hxy => Subtype.ext (congrArg Subtype.val hxy :))

/-- An injection from the event `E` into the event `F` bounds `Pr E` by `Pr F`. -/
theorem Pr_le_of_injective {E F : S → Prop} (f : {s // E s} → {s // F s})
    (hf : Function.Injective f) : Pr E ≤ Pr F := by
  unfold Pr
  gcongr
  exact Nat.card_le_card_of_injective f hf

theorem Pr_true [Nonempty S] : Pr (fun _ : S => True) = 1 := by
  unfold Pr
  have h0 : (0 : ℝ) < Nat.card S := by exact_mod_cast Nat.card_pos
  rw [Nat.card_congr (Equiv.subtypeUnivEquiv (fun _ => trivial))]
  exact div_self h0.ne'

/-- Splitting an event on a second one. -/
theorem Pr_split (E F : S → Prop) :
    Pr (fun s => E s ∧ F s) + Pr (fun s => E s ∧ ¬F s) = Pr E := by
  classical
  unfold Pr
  rw [← add_div]
  congr 1
  rw [ncard_eq_filter, ncard_eq_filter, ncard_eq_filter]
  have := Finset.card_filter_add_card_filter_not (s := Finset.univ.filter E) F
  rw [Finset.filter_filter, Finset.filter_filter] at this
  exact_mod_cast this

theorem Pr_compl [Nonempty S] (E : S → Prop) : Pr E + Pr (fun s => ¬E s) = 1 := by
  have := Pr_split (fun _ : S => True) E
  simp only [true_and] at this
  rw [this, Pr_true]

theorem Pr_or_le (E F : S → Prop) : Pr (fun s => E s ∨ F s) ≤ Pr E + Pr F := by
  classical
  unfold Pr
  rw [← add_div]
  gcongr
  rw [ncard_eq_filter, ncard_eq_filter, ncard_eq_filter, Finset.filter_or]
  exact_mod_cast Finset.card_union_le _ _

/-- The fundamental lemma of game playing: two events that agree outside `B` differ in
probability by at most `Pr B`. -/
theorem abs_Pr_sub_le {E F B : S → Prop} (h : ∀ s, ¬B s → (E s ↔ F s)) :
    |Pr E - Pr F| ≤ Pr B := by
  have h1 : Pr E ≤ Pr F + Pr B := by
    calc Pr E ≤ Pr (fun s => F s ∨ B s) := Pr_mono fun s hs => by
            by_cases hb : B s
            · exact Or.inr hb
            · exact Or.inl ((h s hb).1 hs)
      _ ≤ _ := Pr_or_le _ _
  have h2 : Pr F ≤ Pr E + Pr B := by
    calc Pr F ≤ Pr (fun s => E s ∨ B s) := Pr_mono fun s hs => by
            by_cases hb : B s
            · exact Or.inr hb
            · exact Or.inl ((h s hb).2 hs)
      _ ≤ _ := Pr_or_le _ _
  rw [abs_sub_le_iff]
  constructor <;> linarith

/-- A bijection of the sample space preserves probabilities. -/
theorem Pr_equiv {S' : Type*} [Fintype S'] (e : S ≃ S') (E : S' → Prop) :
    Pr (fun s => E (e s)) = Pr E := by
  unfold Pr
  rw [Nat.card_congr (e.subtypeEquiv (fun _ => Iff.rfl)), Nat.card_congr e]

/-- An event of the first coordinate of a product. -/
theorem Pr_fst {T : Type*} [Fintype T] [Nonempty T] (E : S → Prop) :
    Pr (fun p : S × T => E p.1) = Pr E := by
  unfold Pr
  rw [Nat.card_congr (Equiv.prodSubtypeFstEquivSubtypeProd (p := E)), Nat.card_prod,
    Nat.card_prod]
  have hT : (0 : ℝ) < Nat.card T := by exact_mod_cast Nat.card_pos
  push_cast
  rw [mul_div_mul_right _ _ hT.ne']

/-- An involution that keeps `A` and flips `C` splits `A` evenly. -/
theorem Pr_half_of_involution (σ : S → S) (hσ : Function.Involutive σ) (A C : S → Prop)
    (hA : ∀ s, A (σ s) ↔ A s) (hC : ∀ s, C (σ s) ↔ ¬C s) :
    Pr (fun s => A s ∧ C s) = Pr A / 2 := by
  have heq : Pr (fun s => A s ∧ C s) = Pr (fun s => A s ∧ ¬C s) := by
    rw [← Pr_equiv hσ.toPerm (fun s => A s ∧ ¬C s)]
    apply Pr_congr
    intro s
    simp only [Function.Involutive.coe_toPerm, hA, hC, not_not]
  have := Pr_split A C
  linarith

/-- A union bound over a finite cover. -/
theorem Pr_le_sum_cover {n : ℕ} (E : S → Prop) (P : Fin n → S → Prop)
    (hcover : ∀ s, E s → ∃ i, P i s) :
    Pr E ≤ ∑ i, Pr (fun s => E s ∧ P i s) := by
  classical
  unfold Pr
  rw [← Finset.sum_div]
  gcongr
  rw [ncard_eq_filter]
  simp only [ncard_eq_filter]
  have hsub : Finset.univ.filter E ⊆
      Finset.univ.biUnion (fun i => Finset.univ.filter (fun s => E s ∧ P i s)) := by
    intro s hs
    rw [Finset.mem_filter] at hs
    obtain ⟨i, hi⟩ := hcover s hs.2
    exact Finset.mem_biUnion.2 ⟨i, Finset.mem_univ _, Finset.mem_filter.2 ⟨Finset.mem_univ _, hs.2, hi⟩⟩
  exact_mod_cast (Finset.card_le_card hsub).trans Finset.card_biUnion_le

/-- Drawing an index uniformly from `Fin n` averages the per-index probabilities. -/
theorem Pr_index {n : ℕ} [NeZero n] (E : S → Fin n → Prop) :
    Pr (fun p : S × Fin n => E p.1 p.2) = (∑ i, Pr (fun s => E s i)) / n := by
  classical
  unfold Pr
  rw [← Finset.sum_div, div_div, Nat.card_prod, Nat.card_eq_fintype_card (α := Fin n),
    Fintype.card_fin]
  push_cast
  rw [mul_comm (Nat.card S : ℝ)]
  congr 1
  simp only [ncard_eq_filter]
  rw [Finset.card_filter, Fintype.sum_prod_type, Finset.sum_comm]
  push_cast
  refine Finset.sum_congr rfl fun i _ => ?_
  rw [Finset.card_filter]
  push_cast
  rfl

/-- A coordinate drawn uniformly from `M` lands in a set of at most `n` values that does not
depend on it with probability at most `n / |M|`. -/
theorem Pr_mem_le {A M : Type*} [Fintype A] [Fintype M] [Nonempty M] [DecidableEq M]
    (L : A → Finset M) (n : ℕ) (hL : ∀ a, (L a).card ≤ n) :
    Pr (fun p : A × M => p.2 ∈ L p.1) ≤ n / Fintype.card M := by
  classical
  unfold Pr
  rw [Nat.card_prod, Nat.card_eq_fintype_card (α := M), ncard_eq_filter]
  have hcount : (Finset.univ.filter (fun p : A × M => p.2 ∈ L p.1)).card =
      ∑ a, (L a).card := by
    rw [Finset.card_filter, Fintype.sum_prod_type]
    refine Finset.sum_congr rfl fun a _ => ?_
    rw [← Finset.card_filter]
    congr 1
    ext m
    simp
  rw [hcount]
  have hsum : (∑ a, (L a).card : ℕ) ≤ Fintype.card A * n := by
    calc (∑ a, (L a).card : ℕ) ≤ ∑ _a : A, n := Finset.sum_le_sum fun a _ => hL a
      _ = _ := by rw [Finset.sum_const, smul_eq_mul, Finset.card_univ]
  have hM : (0 : ℝ) < Fintype.card M := by exact_mod_cast Fintype.card_pos
  rcases (Nat.card A).eq_zero_or_pos with hA | hA
  · rw [hA]; simp only [Nat.cast_zero, zero_mul, div_zero]; positivity
  · have hA' : (0 : ℝ) < Nat.card A := by exact_mod_cast hA
    rw [div_le_div_iff₀ (by positivity) hM]
    rw [Nat.card_eq_fintype_card] at hA' ⊢
    have : ((∑ a, (L a).card : ℕ) : ℝ) ≤ Fintype.card A * n := by exact_mod_cast hsum
    calc ((∑ a, (L a).card : ℕ) : ℝ) * Fintype.card M ≤ (Fintype.card A * n) * Fintype.card M := by
          gcongr
      _ = n * (Fintype.card A * Fintype.card M) := by ring
      _ = _ := by push_cast; ring

end

end PqTlsnGames
