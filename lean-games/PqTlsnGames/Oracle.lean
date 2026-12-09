import PqTlsnGames.Prob

/-!
# Oracle programs

An adversary is a program in the free monad over two oracles: the random oracle (`hash`, input
`X`, output `K`) and the decapsulation oracle (`decap`, input `C`, output `K`). Its own coins are
an argument of the program, drawn uniformly by the game.

`run` executes a program against an implementation of both oracles. The hash implementation may
read the history of earlier hash queries (the reduction's reprogrammed oracle does); the
decapsulation oracle answers only the first query, and later ones get `default`, which is the
notary's one-shot key share (`PqTlsn.OneShotKeyShare.at_most_one_answer` in `lean/`). Hash queries
beyond the budget `qH` are answered `default` and not recorded, so every program is an adversary
making at most `qH` random-oracle queries.
-/

namespace PqTlsnGames

/-- An oracle program returning `α`. -/
inductive Prog (X C K α : Type) : Type where
  | ret : α → Prog X C K α
  | hash : X → (K → Prog X C K α) → Prog X C K α
  | decap : C → (K → Prog X C K α) → Prog X C K α

/-- The outcome of a run: the value, the recorded hash queries in order, and the decapsulation
query if one was made. -/
structure Out (X C α : Type) where
  val : α
  hist : List X
  dec : Option C

variable {X C K α : Type} [Inhabited K]

/-- Run a program against a hash implementation `ha` (given the earlier queries and the new
input) and a decapsulation implementation `da`, from history `h` and decapsulation state `d`. -/
def run (qH : ℕ) (ha : List X → X → K) (da : C → K) : Prog X C K α → List X → Option C → Out X C α
  | .ret a, h, d => ⟨a, h, d⟩
  | .hash x k, h, d =>
    if h.length < qH then run qH ha da (k (ha h x)) (h ++ [x]) d
    else run qH ha da (k default) h d
  | .decap c k, h, d =>
    match d with
    | none => run qH ha da (k (da c)) h (some c)
    | some c' => run qH ha da (k default) h (some c')

variable (qH : ℕ) (ha : List X → X → K) (da : C → K)

theorem run_hist_prefix (P : Prog X C K α) (h : List X) (d : Option C) :
    h <+: (run qH ha da P h d).hist := by
  induction P generalizing h d with
  | ret a => exact List.prefix_refl h
  | hash x k ih =>
    simp only [run]
    split
    · exact (List.prefix_append h [x]).trans (ih _ _ _)
    · exact ih _ _ _
  | decap c k ih =>
    cases d with
    | none => exact ih _ _ _
    | some c' => exact ih _ _ _

theorem run_hist_length (P : Prog X C K α) (h : List X) (d : Option C) (hh : h.length ≤ qH) :
    (run qH ha da P h d).hist.length ≤ qH := by
  induction P generalizing h d with
  | ret a => exact hh
  | hash x k ih =>
    simp only [run]
    split
    · next hlt => exact ih _ _ _ (by simp; omega)
    · exact ih _ _ _ hh
  | decap c k ih =>
    cases d with
    | none => exact ih _ _ _ hh
    | some c' => exact ih _ _ _ hh

theorem run_dec_some (P : Prog X C K α) (h : List X) (c : C) :
    (run qH ha da P h (some c)).dec = some c := by
  induction P generalizing h with
  | ret a => rfl
  | hash x k ih =>
    simp only [run]
    split <;> exact ih _ _
  | decap c' k ih => exact ih _ _

/-- Two oracle implementations that give the same answers to the queries a run actually makes
produce the same run. -/
theorem run_congr (ha₂ : List X → X → K) (da₂ : C → K) (P : Prog X C K α) (h : List X)
    (d : Option C)
    (hh : ∀ h' x, h' ++ [x] <+: (run qH ha da P h d).hist → ha h' x = ha₂ h' x)
    (hd : ∀ c, d = none → (run qH ha da P h d).dec = some c → da c = da₂ c) :
    run qH ha₂ da₂ P h d = run qH ha da P h d := by
  induction P generalizing h d with
  | ret a => rfl
  | hash x k ih =>
    simp only [run] at hh hd ⊢
    split
    · next hlt =>
      simp only [hlt, ↓reduceIte] at hh hd
      have hx : ha h x = ha₂ h x :=
        hh h x (run_hist_prefix qH ha da _ _ _)
      rw [← hx]
      exact ih _ _ _ hh hd
    · next hlt =>
      simp only [hlt, ↓reduceIte] at hh hd
      exact ih _ _ _ hh hd
  | decap c k ih =>
    cases d with
    | none =>
      simp only [run] at hh hd ⊢
      have hc : da c = da₂ c := hd c (by simp) (run_dec_some qH ha da _ _ _)
      rw [← hc]
      exact ih _ _ _ hh (fun _ h => by cases h)
    | some c' =>
      simp only [run] at hh hd ⊢
      exact ih _ _ _ hh (fun _ h => by cases h)

end PqTlsnGames
