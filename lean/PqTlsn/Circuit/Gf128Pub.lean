import PqTlsn.Circuit.Gf128
import PqTlsn.Spec.Gf128Alg

/-! # `PqTlsn.Circuit.Gf128Pub` — a `GF(2^128)` product for a public first operand

`mulPubCircuit` computes `gmul a b` like `PqTlsn.Circuit.Gf128.mulCircuit`, with the same inputs
(`a` at `0 .. 127`, `b` at `128 .. 255`, coefficients) and outputs, by Horner in `a`'s bits from the
top: `acc ← acc • x ⊕ a_i · b`, 128 steps of 128 rows, each row `a_i · b_k ⊕ (acc • x)_k`. With
both operands secret it costs 16,384 AND rows (the Karatsuba circuit costs 2,187), so it is meant for
a public `a`: every row then folds, and the replay is left with a few XORs a row (the running
accumulator of each coefficient gains `b_k` where `a_i = 1`, and the reduction by `x^128 = x^7 + x^2
+ x + 1` moves one coefficient into four), against about 21,000 XOR wires for the Karatsuba circuit
replayed with a public operand, whose committed levels are linear rows. The response check's GHASH
multiplies every public block by a power of `H` with it. `gf128pub_circuit_eval` says that evaluating
the emitted rows in order computes `gmul`. -/

namespace PqTlsn.Circuit.Gf128Pub

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Gf128 PqTlsn.Spec.Gf128

set_option autoImplicit false
set_option linter.deprecated false

/-- `(p • x)_k` as forms, for `p` given by its 128 coefficient forms: `p_(k-1)`, plus `p_127` at the
coefficients of `x^7 + x^2 + x + 1`. -/
def mulXF (p : List Lin) : List Lin :=
  (List.range 128).map fun k =>
    (if k = 0 then c0 else gd p (k - 1)).add (if k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 7 then gd p 127 else c0)

/-- Step `n` (bit `a_(127 - n)`): `acc • x ⊕ a_(127-n) · b`, one row a coefficient. -/
def stepB (n : Nat) (acc : List Lin) : B (List Lin) :=
  forB (fun k => emit (Lin.wire (127 - n)) (Lin.wire (128 + k)) (gd (mulXF acc) k)) (List.range 128)

/-- Steps `n, n + 1, .., n + r - 1`. -/
def loopB : Nat → Nat → List Lin → B (List Lin)
  | _, 0, acc => pure acc
  | n, r + 1, acc => do
    let acc' ← stepB n acc
    loopB (n + 1) r acc'

def mulPubB : B (List Lin) := loopB 0 128 (List.replicate 128 c0)

def mulPubRaw : Circuit := circuit 256 mulPubB id

/-- Multiplication in `GF(2^128)` (SP 800-38D §6.3), shaped for a public first operand. -/
def mulPubCircuit : Circuit := mulPubRaw.norm

/-! ## What the steps compute -/

/-- After `n` steps: `Σ_(j < n) a_(127-j) • x^(n-1-j)` applied to `b`, i.e. `gmul (a >>> (128 - n)) b`. -/
def hv (a b : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => mulX (hv a b n) ^^^ (if a.testBit (127 - n) then b else 0)

theorem mulX_lt (p : Nat) (hp : p < 2 ^ 128) : mulX p < 2 ^ 128 := by
  apply Nat.lt_pow_two_of_testBit
  intro i hi
  rw [mulX, Nat.testBit_xor, Nat.testBit_shiftLeft]
  have hpi : p.testBit (i - 1) = false ∨ i = 128 := by
    by_cases h : i = 128
    · exact Or.inr h
    · exact Or.inl (Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hp (Nat.pow_le_pow_right (by decide) (by omega))))
  by_cases h127 : p.testBit 127 = true
  · rw [if_pos h127]
    rcases hpi with h | h
    · have : poly.testBit i = false := by
        rw [poly]
        rcases Nat.lt_or_ge i 129 with hlt | hge
        · have : i ≠ 128 := by
            intro he; subst he
            exact absurd h (by rw [show 128 - 1 = 127 from rfl, h127]; decide)
          have hi129 : 129 ≤ i ∨ i < 129 := Or.inr hlt
          have : i > 128 := by omega
          omega
        · exact Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (by decide) (Nat.pow_le_pow_right (by decide) hge))
      simp [h, this]
    · subst h; simp [h127, poly_testBit_128]
  · rw [if_neg h127]
    rcases hpi with h | h
    · simp [h]
    · subst h; simpa using h127

theorem hv_lt (a b : Nat) (hb : b < 2 ^ 128) : ∀ n, hv a b n < 2 ^ 128
  | 0 => Nat.two_pow_pos _
  | n + 1 => by
    rw [hv]
    refine Nat.xor_lt_two_pow (mulX_lt _ (hv_lt a b hb n)) ?_
    split
    · exact hb
    · exact Nat.two_pow_pos _

theorem gmul_two (q : Nat) (hq : q < 2 ^ 128) : gmul 2 q = mulX q := by
  have := gmul_two_pow_mulXn 1 q (by decide) hq
  simpa [mulXn] using this

theorem mulX_small (q : Nat) (hq : q < 2 ^ 127) : mulX q = q <<< 1 := by
  rw [mulX, if_neg (by rw [Nat.testBit_lt_two_pow hq]; decide), Nat.xor_zero]

theorem shr_succ (a n : Nat) (hn : n < 128) :
    a >>> (128 - (n + 1)) = ((a >>> (128 - n)) <<< 1) ^^^ (if a.testBit (127 - n) then 1 else 0) := by
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_xor, Nat.testBit_shiftRight, Nat.testBit_shiftLeft]
  rcases Nat.eq_zero_or_pos i with rfl | hi
  · split
    · rename_i h; simp [h]
    · rename_i h; simp [h]
  · rw [Nat.testBit_shiftRight, show 128 - n + (i - 1) = 128 - (n + 1) + i by omega]
    have h1 : (if a.testBit (127 - n) = true then 1 else 0 : Nat).testBit i = false := by
      split
      · rw [show (1 : Nat) = 2 ^ 0 from rfl, Nat.testBit_two_pow]; simp; omega
      · simp
    rw [h1]; simp [show 1 ≤ i by omega]

/-- **Horner in `a`'s bits gives the product.** -/
theorem hv_eq (a b : Nat) (ha : a < 2 ^ 128) (hb : b < 2 ^ 128) : ∀ n, n ≤ 128 → hv a b n = gmul (a >>> (128 - n)) b
  | 0, _ => by
    rw [hv, show 128 - 0 = 128 from rfl, Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt ha, gmul_zero_left]
  | n + 1, hn => by
    have hq : a >>> (128 - n) < 2 ^ 127 := by
      rw [Nat.shiftRight_eq_div_pow]
      apply Nat.div_lt_of_lt_mul
      calc a < 2 ^ 128 := ha
        _ ≤ 2 ^ (128 - n) * 2 ^ 127 := by rw [← Nat.pow_add]; exact Nat.pow_le_pow_right (by decide) (by omega)
    rw [hv, hv_eq a b ha hb n (by omega), shr_succ a n (by omega), gmul_xor_left', ← mulX_small _ hq,
      ← gmul_two _ (Nat.lt_trans hq (by decide)), gmul_assoc 2 _ b (by decide) (Nat.lt_trans hq (by decide)) hb,
      gmul_two _ (gmul_lt _ _ hb)]
    congr 1
    split
    · rw [gmul_one_left b hb]
    · rw [gmul_zero_left]

/-! ## The rows -/

theorem mulXF_den (w : Nat → Bool) (p : List Lin) (V : Nat) (hV : V < 2 ^ 128) (h : DenL w p V.testBit) :
    DenL w (mulXF p) (mulX V).testBit := fun k => by
  rw [mulXF, gd_map_range]
  by_cases hk : k < 128
  · rw [if_pos hk, Lin.val_add, mulX, Nat.testBit_xor, Nat.testBit_shiftLeft]
    have hpoly : poly.testBit k = (k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 7 : Bool) := by
      have : poly.testBit k = (0x87 : Nat).testBit k := by
        rw [poly, Nat.testBit_two_pow_add_gt (by omega)]
      rw [this]
      have : ∀ k, k < 128 → (0x87 : Nat).testBit k = decide (k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 7) := by decide
      rw [this k hk]
    by_cases h0 : k = 0
    · subst h0
      simp only [ite_true, c0_val, Bool.false_xor, true_or]
      rw [h 127]
      by_cases ht : V.testBit 127 <;> simp [ht, hpoly]
    · simp only [h0, ite_false, show 1 ≤ k by omega, decide_true, Bool.true_and]
      rw [h (k - 1)]
      by_cases hs : k = 1 ∨ k = 2 ∨ k = 7
      · rw [if_pos (Or.inr hs), h 127]
        by_cases ht : V.testBit 127 <;> simp [ht, hpoly, hs, h0]
      · rw [if_neg (by intro h'; simp only [false_or] at h'; exact hs h'), c0_val, Bool.xor_false]
        by_cases ht : V.testBit 127 <;> simp [ht, hpoly, hs, h0]
  · rw [if_neg hk, c0_val, Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (mulX_lt V hV) (Nat.pow_le_pow_right (by decide) (by omega)))]

theorem stepB_sound (a b n : Nat) (hb : b < 2 ^ 128) (acc : List Lin) :
    Sound (stepB n acc) fun w o => (w (127 - n) = a.testBit (127 - n)) → (∀ k, k < 128 → w (128 + k) = b.testBit k) →
      DenL w acc (hv a b n).testBit → o.length = 128 ∧ DenL w o (hv a b (n + 1)).testBit := by
  refine (Sound.forB _ (fun k w (o : Lin) => o.val w = (((Lin.wire (127 - n)).val w && (Lin.wire (128 + k)).val w) ^^
    (gd (mulXF acc) k).val w)) (fun k => Sound.emit _ _ _) (List.range 128)).mono ?_
  intro w o h ha hbw hacc
  simp only [List.length_range] at h
  refine ⟨h.1, fun k => ?_⟩
  by_cases hk : k < 128
  · have := h.2 k hk c0
    simp only [List.getElem_range, Lin.val_wire] at this
    rw [gd, this, ha, hbw k hk, mulXF_den w acc _ (hv_lt a b hb n) hacc k, hv, Nat.testBit_xor]
    split <;> simp_all [Bool.xor_comm]
  · rw [gd_len (by omega), c0_val,
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (hv_lt a b hb _) (Nat.pow_le_pow_right (by decide) (by omega)))]

theorem loopB_sound (a b : Nat) (hb : b < 2 ^ 128) : ∀ r n, n + r ≤ 128 → ∀ acc : List Lin,
    Sound (loopB n r acc) fun w o => (∀ i, i < 128 → w i = a.testBit i) → (∀ k, k < 128 → w (128 + k) = b.testBit k) →
      DenL w acc (hv a b n).testBit → DenL w o (hv a b (n + r)).testBit
  | 0, n, _, acc => Sound.pure _ fun _ _ _ h => h
  | r + 1, n, hr, acc => by
    unfold loopB
    refine Sound.bind (stepB_sound a b n hb acc) fun acc' => (loopB_sound a b hb r (n + 1) (by omega) acc').mono ?_
    intro w o h hs ha hbw hacc
    rw [show n + (r + 1) = n + 1 + r by omega]
    exact h ha hbw (hs (ha _ (by omega)) hbw hacc).2

/-- `fresh_forB` with the hypothesis on the list's elements only. -/
theorem fresh_forB_mem {α β : Type} (f : α → B β) {k : Nat} (V : Nat → β → Prop)
    (hV : ∀ n n' b, n ≤ n' → V n b → V n' b) :
    ∀ as : List α, (∀ a ∈ as, Fresh (f a) k V) → Fresh (forB f as) k fun n l => ∀ b ∈ l, V n b
  | [], _ => Fresh.pure _ fun _ _ _ hb => absurd hb List.not_mem_nil
  | a :: as, hf => by
    refine Fresh.bind (hf a (List.mem_cons_self ..)) fun b n hkn hb => ?_
    refine Fresh.bind ((fresh_forB_mem f V hV as fun a' ha' => hf a' (List.mem_cons_of_mem _ ha')).weaken hkn)
      fun bs n' hnn' hbs => ?_
    refine Fresh.pure _ fun n'' hn'' b' hb' => ?_
    rcases List.mem_cons.mp hb' with rfl | hm
    · exact hV _ _ _ (by omega) hb
    · exact hV _ _ _ hn'' (hbs b' hm)

theorem fresh_stepB (n : Nat) {acc : List Lin} {k : Nat} (hk : 256 ≤ k) (h : LBelow k acc) :
    Fresh (stepB n acc) k fun m o => LBelow m o := by
  have hx : LBelow k (mulXF acc) := fun l hl => by
    simp only [mulXF, List.mem_map, List.mem_range] at hl
    obtain ⟨j, _, rfl⟩ := hl
    refine Lin.below_add ?_ ?_
    · split
      · exact c0_below _
      · exact h.gd _
    · split
      · exact h.gd _
      · exact c0_below _
  refine (fresh_forB_mem _ (fun m (o : Lin) => o.below m = true) (fun _ _ _ hle ho => Lin.below_mono ho hle) _
    fun j hj => ?_).mono fun _ _ hl => hl
  have hj' : j < 128 := by simpa using hj
  refine fresh_emit ?_ ?_ (hx.gd j)
  · simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true]; exact decide_eq_true (by omega)
  · simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true]; exact decide_eq_true (by omega)

theorem fresh_loopB : ∀ (r n : Nat) {acc : List Lin} {k : Nat}, 256 ≤ k → LBelow k acc →
    Fresh (loopB n r acc) k fun m o => LBelow m o
  | 0, _, _, _, _, h => Fresh.pure _ fun _ hm => h.mono hm
  | r + 1, n, _, k, hk, h => by
    unfold loopB
    exact Fresh.bind (fresh_stepB n hk h) fun acc' m hkm hacc => fresh_loopB r (n + 1) (by omega) hacc

theorem mulPubRaw_wf : mulPubRaw.Wf = true :=
  Fresh.wf (fresh_loopB 128 0 (Nat.le_refl _) fun l hl => by rw [List.eq_of_mem_replicate hl]; exact c0_below _) _

theorem mulPubCircuit_wf : mulPubCircuit.Wf = true := Circuit.wf_norm mulPubRaw_wf

set_option linter.unusedVariables false in
/-- **The emitted public-operand multiplier multiplies in `GF(2^128)`.** For `a, b < 2^128`,
evaluating the rows of `mulPubCircuit` from the bits of `(a, b)` (what `pqtlsn-mpc` does with
`gf128_mul_pub.xorand`), output `i < 128` is the coefficient of `x^i` in `gmul a b`. -/
theorem gf128pub_circuit_eval (a b : Nat) (ha : a < 2 ^ 128) (hb : b < 2 ^ 128) (i : Nat) (hi : i < 128) :
    (mulPubCircuit.outputs.getD i (Lin.const false)).val (mulPubCircuit.eval (mulInput a b)) = (gmul a b).testBit i := by
  rw [mulPubCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hsat := mulPubRaw.eval_sat mulPubRaw_wf (mulInput a b)
  have hin : ∀ t, t < 256 → mulPubRaw.eval (mulInput a b) t = mulInput a b t :=
    fun t ht => mulPubRaw.eval_input mulPubRaw_wf _ t ht
  have h := (loopB_sound a b hb 128 0 (Nat.le_refl _) (List.replicate 128 c0)).circuit 256 id _ hsat
    (fun t ht => by rw [hin t (by omega), mulInput, if_pos ht])
    (fun k hk => by rw [hin (128 + k) (by omega), mulInput, if_neg (by omega), show 128 + k - 128 = k by omega])
    (fun t => by
      rw [hv]; simp only [Nat.zero_testBit]
      rw [gd, List.getD_eq_getElem?_getD, List.getElem?_replicate]; split <;> rfl)
  have e := h i
  rw [hv_eq a b ha hb 128 (Nat.le_refl _), show 128 - 128 = 0 from rfl, Nat.shiftRight_zero] at e
  exact e

end PqTlsn.Circuit.Gf128Pub
