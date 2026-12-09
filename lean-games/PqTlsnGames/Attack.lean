import PqTlsnGames.Kem

/-!
# The games are inhabited, and the binding is what the theorem needs

* `toyPke`: one coefficient of K-PKE over `ℤ_3329` (`t = a s + e`, `u = a r + e₁`,
  `v = t r + e₂ + m ⌈q/2⌋`, decode `v − s u` with FIPS 203 `Compress_1`), with secrets and noise
  drawn uniformly from `{−1, 0, 1}`.
* `maulAttack`: the Huguenin-Dumittan–Vaudenay one-query attack (Eurocrypt 2022, ePrint 2021/844,
  "Remark on IND-CPA vs IND-1CCA"): ask for the decapsulation of `(u, v + 1)`, which decrypts to
  the same message, and compare the answer with the challenge key.
* `unbound_attack_wins`: in the formal IND-1CCA game with the ciphertext left out of the key
  derivation (`tr` constant), this adversary wins with probability `1 − 1/(2|K|)`, advantage
  `1/2 − 1/(2|K|)` (in the real-or-random normalisation `2·Adv = 1 − 1/|K|`).
* `zero_queries_no_advantage`: with the ciphertext bound in (`tr` injective), every adversary that
  makes no random-oracle query has advantage `0`, whatever the PKE: a consequence of `ind1cca_le`,
  since the reduction then never sees a hash query and guesses by a coin. In particular
  `bound_attack_fails`: the same attack program against the same PKE gets advantage `0` once the
  ciphertext is in the transcript. `ind1cca_le` therefore fails without the injectivity hypothesis.
-/

namespace PqTlsnGames

/-! ## With no random-oracle query the bound KEM leaks nothing -/

section ZeroQueries
variable {Rk Re PK SK M C T K Ω : Type} [DecidableEq M] [DecidableEq C] [DecidableEq T]
  [Inhabited K] [Fintype Rk] [Fintype Re] [Fintype M] [Fintype T] [Fintype K] [Fintype Ω]
  [Nonempty Rk] [Nonempty Re] [Nonempty M] [Nonempty Ω]

/-- With `qH = 0` the reduction sees no hash query and answers with its coin. -/
theorem advCpa_reduction_zero (P : Pke Rk Re PK SK M C) (tr : C → T) (A : CcaAdv PK C M T K Ω) :
    advCpa P (reduction tr 0 A) = 0 := by
  have hnil : ∀ pk c k ω H kbar (i : ℕ), (simRun 0 A pk c k ω H kbar i).hist = [] :=
    fun _ _ _ _ _ _ _ =>
      List.eq_nil_of_length_eq_zero (Nat.le_zero.1 (run_hist_length 0 _ _ _ [] none le_rfl))
  have hwin : ∀ x, cpaWin P (reduction tr 0 A) x ↔ x.ω.coin = x.b := by
    intro x
    unfold cpaWin reduction
    simp [hnil]
  let σ : CpaSample Rk Re (RedCoins M T K Ω 0) → CpaSample Rk Re (RedCoins M T K Ω 0) :=
    fun x => { x with ω := { x.ω with coin := !x.ω.coin } }
  have hσ : Function.Involutive σ := fun x => by simp [σ]
  have h := Pr_half_of_involution σ hσ (fun _ => True) (fun x => x.ω.coin = x.b) (fun _ => Iff.rfl)
    (fun x => by
      change (!x.ω.coin) = x.b ↔ ¬x.ω.coin = x.b
      cases x.ω.coin <;> cases x.b <;> simp)
  simp only [true_and, Pr_true] at h
  unfold advCpa
  rw [Pr_congr hwin, h]
  norm_num

/-- An adversary that makes no random-oracle query has no advantage against the transcript-bound
KEM, whatever the PKE. -/
theorem zero_queries_no_advantage (P : Pke Rk Re PK SK M C) (tr : C → T)
    (htr : Function.Injective tr) (A : CcaAdv PK C M T K Ω) : advCca1 P tr 0 A = 0 := by
  have h := ind1cca_le P tr 0 htr A
  rw [advCpa_reduction_zero] at h
  simp only [CharP.cast_eq_zero, zero_add, mul_one, mul_zero, zero_div, add_zero] at h
  exact le_antisymm h (abs_nonneg _)

end ZeroQueries

/-! ## One coefficient of K-PKE -/

namespace Toy

/-- `ℤ_3329`. -/
abbrev R := ZMod 3329

/-- A uniform draw from `{−1, 0, 1}`. -/
def small (x : Fin 3) : ℤ := (x : ℤ) - 1

/-- The public matrix entry (in ML-KEM, expanded from the seed `ρ` in the public key). -/
def a₀ : R := 1234

/-- `⌈q/2⌋`. -/
def half : R := 1665

/-- FIPS 203 `Compress_1`: one iff `q/4 < w < 3q/4`. -/
def decode (w : R) : Bool := decide (3329 < 4 * w.val ∧ 4 * w.val < 3 * 3329)

/-- Key generation from `(s, e)`: public `t = a s + e`, secret `s`. -/
def keygen (rk : Fin 3 × Fin 3) : R × R := (a₀ * small rk.1 + small rk.2, (small rk.1 : R))

/-- Encryption of a bit with coins `(r, e₁, e₂)`. -/
def enc (t : R) (m : Bool) (re : Fin 3 × Fin 3 × Fin 3) : R × R :=
  (a₀ * small re.1 + small re.2.1, t * small re.1 + small re.2.2 + (if m then half else 0))

/-- Decryption: decode `v − s u`. -/
def dec (s : R) (c : R × R) : Bool := decode (c.2 - s * c.1)

def toyPke : Pke (Fin 3 × Fin 3) (Fin 3 × Fin 3 × Fin 3) R R Bool (R × R) := ⟨keygen, enc, dec⟩

/-- The mauled ciphertext `(u, v + 1)`. -/
def maul (c : R × R) : R × R := (c.1, c.2 + 1)

theorem maul_ne (c : R × R) : maul c ≠ c := by
  intro h
  have h2 := congrArg Prod.snd h
  simp only [maul, add_eq_left] at h2
  exact absurd h2 (by decide)

theorem small_bounds (x : Fin 3) : -1 ≤ small x ∧ small x ≤ 1 := by
  fin_cases x <;> decide

theorem decode_noise (m : Bool) (n : ℤ) (h1 : -2 ≤ n) (h2 : n ≤ 4) :
    decode ((if m then half else 0) + (n : R)) = m := by
  interval_cases n <;> cases m <;> decide

/-- The mauled ciphertext decrypts to the encrypted message, for every key and every coins. -/
theorem dec_maul (rk : Fin 3 × Fin 3) (m : Bool) (re : Fin 3 × Fin 3 × Fin 3) :
    dec (keygen rk).2 (maul (enc (keygen rk).1 m re)) = m := by
  obtain ⟨s, e⟩ := rk
  obtain ⟨r, e₁, e₂⟩ := re
  have hw : (maul (enc (keygen (s, e)).1 m (r, e₁, e₂))).2 -
      (keygen (s, e)).2 * (maul (enc (keygen (s, e)).1 m (r, e₁, e₂))).1 =
      (if m then half else 0) +
        ((small e * small r + small e₂ - small s * small e₁ + 1 : ℤ) : R) := by
    simp only [maul, enc, keygen]
    push_cast
    ring
  unfold dec
  rw [hw]
  obtain ⟨hs1, hs2⟩ := small_bounds s
  obtain ⟨he1, he2⟩ := small_bounds e
  obtain ⟨hr1, hr2⟩ := small_bounds r
  obtain ⟨ha1, ha2⟩ := small_bounds e₁
  obtain ⟨hb1, hb2⟩ := small_bounds e₂
  apply decode_noise
  · nlinarith
  · nlinarith

/-- The attack: decapsulate `(u, v + 1)`; say "random" (`true`) iff the answer differs from the
challenge key. No random-oracle query. -/
def maulAttack {T K : Type} [DecidableEq K] : CcaAdv R (R × R) Bool T K Unit :=
  fun _ c k _ => Prog.decap (maul c) (fun k' => Prog.ret (decide (k' ≠ k)))

section Unbound
variable {K : Type} [Fintype K] [DecidableEq K] [Inhabited K]

omit [Fintype K] in
/-- Winning the unbound game is losing only when the uniform key collides with the real one. -/
theorem unbound_win_iff (qH : ℕ) (s : Sample (Fin 3 × Fin 3) Bool (Fin 3 × Fin 3 × Fin 3) Unit K Unit) :
    cca1Win toyPke (fun _ => ()) qH maulAttack s ↔ ¬(s.b = true ∧ s.k = s.H (s.m, ())) := by
  obtain ⟨rk, m, re, H, k, b, ω⟩ := s
  have hd : decapOracle toyPke (fun _ => ()) H (keygen rk).2 (enc (keygen rk).1 m re)
      (maul (enc (keygen rk).1 m re)) = H (m, ()) := by
    unfold decapOracle
    simp only [maul_ne, ↓reduceIte]
    exact congrArg H (Prod.ext (dec_maul rk m re) rfl)
  unfold cca1Win realRun maulAttack
  simp only [run, Sample.sk, Sample.ct, Sample.pk, Sample.pstar]
  change (decide (decapOracle toyPke (fun _ => ()) H (keygen rk).2 (enc (keygen rk).1 m re)
      (maul (enc (keygen rk).1 m re)) ≠ (if b = true then k else H (m, ())))) = b ↔ _
  rw [hd]
  cases b <;> by_cases hk : k = H (m, ())
  · simp [hk]
  · simp
  · simp [hk]
  · have hk' : H (m, ()) ≠ k := Ne.symm hk
    simp [hk, hk']

omit [DecidableEq K] in
/-- The collision event has probability `1 / (2 |K|)`. -/
theorem Pr_collide :
    Pr (fun s : Sample (Fin 3 × Fin 3) Bool (Fin 3 × Fin 3 × Fin 3) Unit K Unit =>
      s.b = true ∧ s.k = s.H (s.m, ())) = 1 / (2 * Fintype.card K) := by
  let e : {s : Sample (Fin 3 × Fin 3) Bool (Fin 3 × Fin 3 × Fin 3) Unit K Unit //
      s.b = true ∧ s.k = s.H (s.m, ())} ≃
      (Fin 3 × Fin 3) × Bool × (Fin 3 × Fin 3 × Fin 3) × (Bool × Unit → K) × Unit :=
    { toFun := fun s => (s.1.rk, s.1.m, s.1.re, s.1.H, s.1.ω)
      invFun := fun y => ⟨⟨y.1, y.2.1, y.2.2.1, y.2.2.2.1, y.2.2.2.1 (y.2.1, ()), true, y.2.2.2.2⟩,
        rfl, rfl⟩
      left_inv := by
        rintro ⟨⟨rk, m, re, H, k, b, ω⟩, hb, hk⟩
        simp only at hb hk
        subst hb hk
        rfl
      right_inv := fun _ => rfl }
  unfold Pr
  rw [Nat.card_congr e, Nat.card_congr Sample.equiv]
  simp only [Nat.card_eq_fintype_card, Fintype.card_prod, Fintype.card_bool, Fintype.card_unit]
  have hK : (0 : ℝ) < Fintype.card K := by exact_mod_cast Fintype.card_pos
  have hH : (0 : ℝ) < Fintype.card (Bool × Unit → K) := by exact_mod_cast Fintype.card_pos
  push_cast
  field_simp

/-- **The attack on the unbound KEM** wins the formal IND-1CCA game with probability
`1 − 1/(2|K|)`, for every random-oracle budget. -/
theorem unbound_attack_wins (qH : ℕ) :
    Pr (cca1Win toyPke (fun _ => ()) qH (maulAttack (K := K))) = 1 - 1 / (2 * Fintype.card K) := by
  rw [Pr_congr (unbound_win_iff qH), ← Pr_collide]
  have := Pr_compl (fun s : Sample (Fin 3 × Fin 3) Bool (Fin 3 × Fin 3 × Fin 3) Unit K Unit =>
    s.b = true ∧ s.k = s.H (s.m, ()))
  linarith

theorem unbound_attack_advantage (qH : ℕ) :
    advCca1 toyPke (fun _ => ()) qH (maulAttack (K := K)) = 1 / 2 - 1 / (2 * Fintype.card K) := by
  unfold advCca1
  rw [unbound_attack_wins]
  have hK : (1 : ℝ) ≤ Fintype.card K := by exact_mod_cast Fintype.card_pos
  have h : 1 / (2 * (Fintype.card K : ℝ)) ≤ 1 / 2 := by
    apply one_div_le_one_div_of_le (by norm_num); linarith
  rw [abs_of_nonneg (by linarith)]
  ring

/-- **The same attack against the transcript-bound KEM** (`tr = id`, the ciphertext is in the
key derivation) has advantage `0`. -/
theorem bound_attack_fails :
    advCca1 toyPke (id : R × R → R × R) 0 (maulAttack (K := K)) = 0 :=
  zero_queries_no_advantage toyPke id Function.injective_id maulAttack

end Unbound

end Toy

end PqTlsnGames
