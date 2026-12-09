import PqTlsn.Circuit.XorAnd
import PqTlsn.LocalRounding

/-! # `PqTlsn.Circuit.Decode` — the rounded ML-KEM decode of one coefficient

Each of `n` parties inputs its locally rounded share `r_p = roundShare m w_p` (`m = k + 2` bits,
party `p`'s bit `j` at wire `m p + j`). The circuit adds them modulo `2^m` with `n - 1` adders
(`addN`, `m - 1` AND rows each) and outputs the XOR of the top two bits of the sum, which is one
exactly when the sum lies in the middle half of the circle (`top2_six`, `top2_seven`).

`decode_circuit_eval` says that evaluating the emitted rows computes `RoundedOneN m` of the
shares; the instance theorems compose it with `PqTlsn.LocalRounding` (`rounded_six`,
`rounded_seven`, `rounded3_k6`, `rounded4_k7`, `rounded5_k7`): when the coefficient
`(Σ w_p) mod q` lies outside the proved margin of both decision boundaries, the circuit's output
is the FIPS 203 decode bit `SpecOne`. -/

namespace PqTlsn.Circuit.Decode

open PqTlsn.Circuit.XorAnd
open PqTlsn.LocalRounding (q SpecOne roundShare roundedSumN RoundedOneN RoundedOne roundedSum Clear
  rounded_six rounded_seven rounded3_k6 rounded4_k7 rounded5_k7 roundedOneN_two)

set_option autoImplicit false

/-- Party `p`'s `k + 2` input bits. -/
def shareIn (k p : Nat) : Vector Lin (k + 2) := Vector.ofFn fun j => Lin.wire ((k + 2) * p + j.val)

/-- The sum of the shares of parties `0 .. n` modulo `2^(k+2)`. -/
def sumShares (k : Nat) : Nat → B (Vector Lin (k + 2))
  | 0 => pure (shareIn k 0)
  | n + 1 => do
    let acc ← sumShares k n
    addN acc (shareIn k (n + 1))

/-- `n + 1` parties' rounded shares of `k + 2` bits: the bit is the XOR of the top two bits of
their sum. -/
def decodeRaw (k n : Nat) : Circuit :=
  circuit ((k + 2) * (n + 1)) (sumShares k n) fun acc => [acc[k + 1].add acc[k]]

/-- The emitted circuit. -/
def decodeCircuit (k n : Nat) : Circuit := (decodeRaw k n).norm

/-- `r 0 + .. + r (n - 1)`. -/
def psum (r : Nat → Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => psum r n + r n

theorem psum_succ' (r : Nat → Nat) : ∀ n, psum r (n + 1) = r 0 + psum (fun p => r (p + 1)) n
  | 0 => by simp [psum]
  | n + 1 => by
    show psum r (n + 1) + r (n + 1) = r 0 + (psum (fun p => r (p + 1)) n + r (n + 1))
    rw [psum_succ' r n, Nat.add_assoc]

theorem psum_getD : ∀ rs : List Nat, psum (fun p => rs.getD p 0) rs.length = rs.sum
  | [] => rfl
  | a :: l => by
    rw [List.length_cons, psum_succ', List.sum_cons]
    simp only [List.getD_cons_zero, List.getD_cons_succ]
    rw [psum_getD l]

theorem sumShares_sound (k : Nat) (r : Nat → Nat) : ∀ n, Sound (sumShares k n) fun w acc =>
    (∀ p, p ≤ n → DenN w (shareIn k p) (BitVec.ofNat (k + 2) (r p))) →
      DenN w acc (BitVec.ofNat (k + 2) (psum r (n + 1)))
  | 0 => Sound.pure _ fun w h => by simpa [psum] using h 0 (Nat.le_refl 0)
  | n + 1 => by
    refine Sound.bind (sumShares_sound k r n) fun acc => (addN_sound (X := BitVec.ofNat (k + 2) (psum r (n + 1)))
      (Y := BitVec.ofNat (k + 2) (r (n + 1)))).mono ?_
    intro w z hz hacc h
    have := hz (hacc fun p hp => h p (by omega)) (h (n + 1) (Nat.le_refl _))
    rwa [BitVec.ofNat_add_ofNat] at this

theorem fresh_sumShares (k : Nat) : ∀ n, Fresh (sumShares k n) ((k + 2) * (n + 1)) fun m acc => VBelow m acc
  | 0 => Fresh.pure _ fun m hm j hj => by
      simp only [shareIn, Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil,
        Bool.and_true, decide_eq_true_eq]
      omega
  | n + 1 => by
    refine Fresh.bind ((fresh_sumShares k n).weaken (by rw [Nat.mul_succ (k + 2) (n + 1)]; omega))
      fun acc m hkm hacc => fresh_addN hacc fun j hj => ?_
    simp only [shareIn, Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil,
      Bool.and_true, decide_eq_true_eq]
    have : (k + 2) * (n + 1) + j < (k + 2) * (n + 1 + 1) := by rw [Nat.mul_succ (k + 2) (n + 1)]; omega
    omega

theorem decodeCircuit_wf (k n : Nat) : (decodeCircuit k n).Wf = true :=
  Circuit.wf_norm (Fresh.wf (fresh_sumShares k n) _)

/-- The input bits: party `p`'s bit `j` is bit `j` of `rs[p]`. -/
def decodeInput (m : Nat) (rs : List Nat) (t : Nat) : Bool := (rs.getD (t / m) 0).testBit (t % m)

/-- **The emitted circuit computes the rounded decode.** Evaluating the rows of
`decodeCircuit k n` from the rounded shares `rs` (`n + 1` of them, `k + 2` bits each), the
output is the XOR of the top two bits of `(Σ rs) mod 2^(k+2)`. -/
theorem decode_circuit_eval (k n : Nat) (rs : List Nat) (hlen : rs.length = n + 1) :
    ((decodeCircuit k n).outputs.getD 0 (Lin.const false)).val ((decodeCircuit k n).eval (decodeInput (k + 2) rs)) =
      ((rs.sum % 2 ^ (k + 2)).testBit (k + 1) ^^ (rs.sum % 2 ^ (k + 2)).testBit k) := by
  rw [decodeCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hwf := Fresh.wf (fresh_sumShares k n) (fun acc => [acc[k + 1].add acc[k]])
  have h := (sumShares_sound k (fun p => rs.getD p 0) n).circuit ((k + 2) * (n + 1)) _ _
    ((decodeRaw k n).eval_sat hwf (decodeInput (k + 2) rs)) (fun p hp j hj => by
      simp only [shareIn, Vector.getElem_ofFn, Lin.val_wire]
      rw [(decodeRaw k n).eval_input hwf _ _ (by
        show (k + 2) * p + j < (k + 2) * (n + 1)
        have : (k + 2) * p + (k + 2) ≤ (k + 2) * (n + 1) := by rw [← Nat.mul_succ]; exact Nat.mul_le_mul_left _ (by omega)
        omega)]
      have e1 : ((k + 2) * p + j) / (k + 2) = p := by
        rw [Nat.add_comm, Nat.add_mul_div_left _ _ (by omega), Nat.div_eq_of_lt hj]; simp
      have e2 : ((k + 2) * p + j) % (k + 2) = j := by
        rw [Nat.add_comm, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hj]
      simp only [decodeInput, e1, e2]
      rw [BitVec.getLsbD_ofNat]; simp [hj])
  have hsum : psum (fun p => rs.getD p 0) (n + 1) = rs.sum := by rw [← hlen]; exact psum_getD rs
  rw [hsum] at h
  show ((((sumShares k n).run ((k + 2) * (n + 1))).val[k + 1]).add
    (((sumShares k n).run ((k + 2) * (n + 1))).val[k])).val _ = _
  rw [Lin.val_add, h (k + 1) (by omega), h k (by omega), BitVec.getLsbD_ofNat, BitVec.getLsbD_ofNat,
    Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow]

/-! ## Composition with `PqTlsn.LocalRounding` -/

/-- The XOR of the top two bits of a `k + 2`-bit value is one exactly in the middle half. -/
def Top2 (k : Nat) : Prop :=
  ∀ S, S < 2 ^ (k + 2) → (S.testBit (k + 1) ^^ S.testBit k) = decide (2 ^ (k + 2) ≤ 4 * S ∧ 4 * S < 3 * 2 ^ (k + 2))

theorem top2_six : Top2 4 := by unfold Top2; decide
theorem top2_seven : Top2 5 := by unfold Top2; decide

/-- Evaluated on the parties' rounded shares of `ws`, the circuit outputs `RoundedOneN`. -/
theorem decode_rounded (k n : Nat) (htop : Top2 k) (ws : List Nat) (hlen : ws.length = n + 1) :
    ((decodeCircuit k n).outputs.getD 0 (Lin.const false)).val
        ((decodeCircuit k n).eval (decodeInput (k + 2) (ws.map (roundShare (k + 2))))) =
      decide (RoundedOneN (k + 2) ws) := by
  rw [decode_circuit_eval k n _ (by simpa using hlen), htop _ (Nat.mod_lt _ (Nat.two_pow_pos _))]
  simp only [RoundedOneN, roundedSumN]
  exact decide_eq_decide.mpr Iff.rfl

/-- The circuit's bit for shares `ws`. -/
abbrev decodeBit (k n : Nat) (ws : List Nat) : Bool :=
  ((decodeCircuit k n).outputs.getD 0 (Lin.const false)).val
    ((decodeCircuit k n).eval (decodeInput (k + 2) (ws.map (roundShare (k + 2)))))

/-- **Two shares, `k = 6`** (`decode_rounded_n2_k6.xorand`): FIPS 203 decode outside distance 52. -/
theorem decode_n2_k6 (w₁ w₂ : Nat) (h₁ : w₁ < q) (h₂ : w₂ < q) (hclear : Clear 208 ((w₁ + w₂) % q)) :
    decodeBit 4 1 [w₁, w₂] = decide (SpecOne ((w₁ + w₂) % q)) := by
  exact (decode_rounded 4 1 top2_six _ rfl).trans <| decide_eq_decide.mpr <| ((roundedOneN_two 6 w₁ w₂).trans (rounded_six w₁ w₂ h₁ h₂ hclear))

/-- **Two shares, `k = 7`** (`decode_rounded_n2_k7.xorand`): FIPS 203 decode outside distance 26. -/
theorem decode_n2_k7 (w₁ w₂ : Nat) (h₁ : w₁ < q) (h₂ : w₂ < q) (hclear : Clear 104 ((w₁ + w₂) % q)) :
    decodeBit 5 1 [w₁, w₂] = decide (SpecOne ((w₁ + w₂) % q)) := by
  exact (decode_rounded 5 1 top2_seven _ rfl).trans <| decide_eq_decide.mpr <| ((roundedOneN_two 7 w₁ w₂).trans (rounded_seven w₁ w₂ h₁ h₂ hclear))

/-- **Three shares, `k = 6`** (`decode_rounded_n3_k6.xorand`). -/
theorem decode_n3_k6 (a b c : Nat) (ha : a < q) (hb : b < q) (hc : c < q)
    (hclear : Clear 313 ((a + b + c) % q)) :
    decodeBit 4 2 [a, b, c] = decide (SpecOne ((a + b + c) % q)) := by
  exact (decode_rounded 4 2 top2_six _ rfl).trans <| decide_eq_decide.mpr <| (rounded3_k6 a b c ha hb hc hclear)

/-- **Four shares, `k = 7`** (`decode_rounded_n4_k7.xorand`). -/
theorem decode_n4_k7 (a b c d : Nat) (ha : a < q) (hb : b < q) (hc : c < q) (hd : d < q)
    (hclear : Clear 209 ((a + b + c + d) % q)) :
    decodeBit 5 3 [a, b, c, d] = decide (SpecOne ((a + b + c + d) % q)) := by
  exact (decode_rounded 5 3 top2_seven _ rfl).trans <| decide_eq_decide.mpr <| (rounded4_k7 a b c d ha hb hc hd hclear)

/-- **Five shares, `k = 7`** (`decode_rounded_n5_k7.xorand`). -/
theorem decode_n5_k7 (a b c d e : Nat) (ha : a < q) (hb : b < q) (hc : c < q) (hd : d < q) (he : e < q)
    (hclear : Clear 261 ((a + b + c + d + e) % q)) :
    decodeBit 5 4 [a, b, c, d, e] = decide (SpecOne ((a + b + c + d + e) % q)) := by
  exact (decode_rounded 5 4 top2_seven _ rfl).trans <| decide_eq_decide.mpr <| (rounded5_k7 a b c d e ha hb hc hd he hclear)

/-- The hypotheses are satisfiable on both sides of the decision: shares of a coefficient `0`
(bit zero) and of `1665` (bit one), clear of both boundaries for every margin above. -/
theorem decode_instances :
    Clear 313 ((3000 + 329) % q) ∧ ¬ SpecOne ((3000 + 329) % q) ∧
    Clear 313 ((3000 + 1994) % q) ∧ SpecOne ((3000 + 1994) % q) := by decide

end PqTlsn.Circuit.Decode
