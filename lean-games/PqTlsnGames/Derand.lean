import PqTlsnGames.Kem

/-!
# Derandomised encryption coins: `r = G(m ‖ H(ek))`

ML-KEM's encapsulation does not draw its encryption coins: `(K, r) = G(m ‖ H(ek))` (FIPS 203
Algorithm 17). The game `dgWin` models that with one random-oracle family `H'` on
`M × Option T` with answers `K × Re`, domain-separated by the second coordinate:

* `H'(m, none)` is `G(m ‖ H(ek))` for the session's key (answers `(K, r)`);
* `H'(m, some t)` is the key schedule over the shared secret derived from `m` and the transcript
  hash `t` (its first component is the traffic key; the second is ignored).

The modelling assumption, stated: `G(· ‖ H(ek))` and `(m, t) ↦ KDF(G(m ‖ H(ek))[0:32], t)` are
jointly a random oracle on `M × Option T`. The two-stage structure of the second function
(a random oracle `KDF` applied to the first output of a random oracle `G`) is not reduced to
this here; see `lean-games/README.md`.

`derand_le`: the derandomised game loses at most twice the bound of `ind1cca_le_col` against
the independent-coins game: swapping `G(m*).2` with independent coins is an involution of the
sample space, and the two games agree unless the adversary queries `H'` at `(m*, none)`, an
event inside the "queries `(m*, ·)`" event that the reduction already pays for.
-/

namespace PqTlsnGames

variable {Rk Re PK SK M C T K Ω : Type} [DecidableEq M] [DecidableEq C] [DecidableEq T]
  [Inhabited K] [Inhabited Re]
variable (P : Pke Rk Re PK SK M C) (tr : C → T) (qH : ℕ)

/-- The transcript coordinate of the domain-separated oracle. -/
abbrev trS (tr : C → T) : C → Option T := fun c => some (tr c)

/-- The derandomised encryption coins `G(m*).2`. -/
def dgCoins (s : Sample Rk M Re (Option T) (K × Re) Ω) : Re := (s.H (s.m, none)).2

def dgCt (s : Sample Rk M Re (Option T) (K × Re) Ω) : C := P.enc (s.pk P) s.m (dgCoins s)

/-- The run of the derandomised game. -/
def dgRun (A : CcaAdv PK C M (Option T) (K × Re) Ω) (s : Sample Rk M Re (Option T) (K × Re) Ω) :
    Out (M × Option T) C Bool :=
  run qH (fun _ x => s.H x) (decapOracle P (trS tr) s.H (s.sk P) (dgCt P s))
    (A (s.pk P) (dgCt P s) (if s.b then s.k else s.H (s.m, some (tr (dgCt P s)))) s.ω) [] none

/-- The IND-1CCA game with derandomised coins. -/
def dgWin (A : CcaAdv PK C M (Option T) (K × Re) Ω) (s : Sample Rk M Re (Option T) (K × Re) Ω) :
    Prop :=
  (dgRun P tr qH A s).val = s.b

noncomputable def advDerand [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K]
    [Fintype Ω] (A : CcaAdv PK C M (Option T) (K × Re) Ω) : ℝ :=
  |Pr (dgWin P tr qH A) - 1 / 2|

/-- Swap `G(m*).2` with the independent coins. -/
def swapD (s : Sample Rk M Re (Option T) (K × Re) Ω) : Sample Rk M Re (Option T) (K × Re) Ω :=
  { s with H := Function.update s.H (s.m, none) ((s.H (s.m, none)).1, s.re), re := (s.H (s.m, none)).2 }

theorem swapD_involutive :
    Function.Involutive (swapD (Rk := Rk) (M := M) (Re := Re) (T := T) (K := K) (Ω := Ω)) := by
  intro s
  obtain ⟨rk, m, re, H, k, b, ω⟩ := s
  simp only [swapD, Function.update_self, Function.update_idem, Prod.mk.eta, Function.update_eq_self]

/-- The adversary queries `(m*, ·)` in the real game `G0`. -/
def QG0 (A : CcaAdv PK C M T K Ω) (s : Sample Rk M Re T K Ω) : Prop :=
  s.m ∈ (realRun P tr (qH := qH) A (if s.b then s.k else s.H (s.pstar P tr)) s).hist.map Prod.fst

/-- The derandomised game on `s` is the independent-coins game on `swapD s`, unless the
adversary queries `(m*, ·)`. -/
theorem dg_run_eq (A : CcaAdv PK C M (Option T) (K × Re) Ω) (s : Sample Rk M Re (Option T) (K × Re) Ω)
    (h : ¬QG0 P (trS tr) qH A (swapD s)) :
    dgRun P tr qH A s =
      realRun P (trS tr) (qH := qH) A
        (if (swapD s).b then (swapD s).k else (swapD s).H ((swapD s).pstar P (trS tr))) (swapD s) := by
  obtain ⟨rk, m, re, H, k, b, ω⟩ := s
  have hne : ∀ t : T, ((m, some t) : M × Option T) ≠ (m, none) := fun t h => by cases h
  have hkey : (swapD ⟨rk, m, re, H, k, b, ω⟩).H ((swapD ⟨rk, m, re, H, k, b, ω⟩).pstar P (trS tr)) =
      H (m, some (tr (dgCt P ⟨rk, m, re, H, k, b, ω⟩))) := by
    simp only [swapD, Sample.pstar]
    rw [Function.update_of_ne (hne _)]
    rfl
  unfold QG0 at h
  rw [hkey] at h
  unfold dgRun realRun
  rw [show (if (swapD ⟨rk, m, re, H, k, b, ω⟩).b then (swapD ⟨rk, m, re, H, k, b, ω⟩).k
      else (swapD ⟨rk, m, re, H, k, b, ω⟩).H ((swapD ⟨rk, m, re, H, k, b, ω⟩).pstar P (trS tr))) =
      (if b then k else H (m, some (tr (dgCt P ⟨rk, m, re, H, k, b, ω⟩)))) by
    rw [hkey]; rfl]
  apply run_congr
  · intro h' x hx
    have hxm := hx.subset (List.mem_append_right _ (List.mem_singleton_self x))
    have hx1 : x.1 ≠ m := fun he => h (List.mem_map.2 ⟨x, hxm, he⟩)
    have hxne : x ≠ (m, none) := fun he => hx1 (by rw [he])
    show (swapD ⟨rk, m, re, H, k, b, ω⟩).H x = H x
    simp only [swapD]
    rw [Function.update_of_ne hxne]
  · intro c _ _
    show decapOracle P (trS tr) (Function.update H (m, none) ((H (m, none)).1, re)) (P.keygen rk).2
        (dgCt P ⟨rk, m, re, H, k, b, ω⟩) c =
      decapOracle P (trS tr) H (P.keygen rk).2 (dgCt P ⟨rk, m, re, H, k, b, ω⟩) c
    have hne' : ∀ (a : M) (t : T), ((a, some t) : M × Option T) ≠ (m, none) := fun a t h => by
      simp at h
    unfold decapOracle
    by_cases hc : c = dgCt P ⟨rk, m, re, H, k, b, ω⟩
    · simp only [hc, ↓reduceIte]
    · simp only [hc, ↓reduceIte]
      rw [Function.update_of_ne (hne' _ _)]

section Probabilities
variable [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K] [Fintype Ω]
  [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty Ω]

omit [Inhabited Re] [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty Ω] in
/-- In the real game, querying `(m*, ·)` is no likelier than querying it in `G1` or colliding. -/
theorem QG0_le {T' K' : Type} [DecidableEq T'] [Fintype T'] [Fintype K'] [Inhabited K']
    (tr' : C → T') (A : CcaAdv PK C M T' K' Ω) :
    Pr (QG0 P tr' qH A) ≤ Pr (Q1 P tr' qH A) + Pr (Col P tr' qH A) := by
  rw [← Pr_equiv (swap1_involutive P tr').toPerm (QG0 P tr' qH A)]
  refine (Pr_mono fun s hs => ?_).trans (Pr_or_le _ _)
  by_contra hn
  have hrun := g0_run_eq P tr' qH A s hn
  simp only [Function.Involutive.coe_toPerm] at hs
  unfold QG0 at hs
  rw [hrun] at hs
  have hm : (swap1 P tr' s).m = s.m := by unfold swap1; split <;> rfl
  rw [hm] at hs
  exact hn (Or.inl hs)

/-- **Derandomised coins cost a factor two**: for every adversary,
`Adv^{IND-1CCA}_{derand} ≤ 2 Pr[Col] + 2 (2 (qH+1) Adv^{IND-CPA}(reduction) + qH (qH+1) / |M|)`. -/
theorem derand_le (A : CcaAdv PK C M (Option T) (K × Re) Ω) :
    advDerand P tr qH A ≤ 2 * Pr (Col P (trS tr) qH A) +
      2 * (2 * (qH + 1) * advCpa P (reduction qH A) + qH * (qH + 1) / Fintype.card M) := by
  have h1 : |Pr (dgWin P tr qH A) - Pr (cca1Win P (trS tr) qH A)| ≤ Pr (QG0 P (trS tr) qH A) := by
    rw [← Pr_equiv swapD_involutive.toPerm (cca1Win P (trS tr) qH A),
      ← Pr_equiv swapD_involutive.toPerm (QG0 P (trS tr) qH A)]
    apply abs_Pr_sub_le
    intro s hs
    simp only [Function.Involutive.coe_toPerm] at hs ⊢
    unfold dgWin cca1Win
    rw [dg_run_eq P tr qH A s hs]
    rfl
  have h2 := QG0_le P qH (trS tr) A
  have h3 := adv_le_Q1 P (trS tr) qH A
  have h4 := g1_g2 P (trS tr) qH A
  have h5 := g2_cpa P qH A
  have hq : (0 : ℝ) ≤ qH + 1 := by positivity
  have h6 : (qH + 1) * Pr (Q2 P qH A) ≤
      (qH + 1) * (2 * advCpa P (reduction qH A) + qH / Fintype.card M) :=
    mul_le_mul_of_nonneg_left h5 hq
  have h7 : ((qH : ℝ) + 1) * (2 * advCpa P (reduction qH A) + qH / Fintype.card M) =
      2 * (qH + 1) * advCpa P (reduction qH A) + qH * (qH + 1) / Fintype.card M := by ring
  unfold advDerand
  unfold advCca1 at h3
  have h8 : |Pr (dgWin P tr qH A) - 1 / 2| ≤
      |Pr (dgWin P tr qH A) - Pr (cca1Win P (trS tr) qH A)| +
        |Pr (cca1Win P (trS tr) qH A) - 1 / 2| := abs_sub_le _ _ _
  linarith

/-- With an injective transcript map, no collision term. -/
theorem derand_le_inj (htr : Function.Injective tr) (A : CcaAdv PK C M (Option T) (K × Re) Ω) :
    advDerand P tr qH A ≤
      2 * (2 * (qH + 1) * advCpa P (reduction qH A) + qH * (qH + 1) / Fintype.card M) := by
  have h := derand_le P tr qH A
  rw [Col_zero P (trS tr) qH (fun a b h => htr (Option.some.inj h)) A] at h
  linarith

end Probabilities

end PqTlsnGames
