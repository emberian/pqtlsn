/-!
# Decoding ML-KEM message bits from locally rounded additive shares

This is Algorithm 13 ("ThresholdAtoB") of Coron, Gérard, Montoya and Zeitoun, *High-order
Table-based Conversion Algorithms and Masking Lattice-based Encryption*, TCHES 2022 (ePrint
2021/1314), used here as a share conversion between the parties of the MPC rather than as a
masking gadget.

Two parties hold `w₁ + w₂ ≡ w (mod 3329)`, one coefficient of `v - sᵀu`. FIPS 203 decodes the
message bit as `q/4 < w < 3q/4`. Computing that on the shares directly costs a 12-bit modular
adder and two comparisons per coefficient inside the secure computation.

Instead each party rounds its own share to `k` bits, `round(2ᵏ wᵢ / q) mod 2ᵏ`, with no
interaction. Rounding is additive up to an error below `q / 2ᵏ` in total, and reduction mod `q`
becomes reduction mod `2ᵏ`, which a `k`-bit adder performs for free. The message bit is then
the XOR of the top two bits of the `k`-bit sum: `k - 1` AND gates per coefficient.

The theorems below state exactly when the rounded decode equals the FIPS 203 decode: whenever
`w` is at distance at least `q / 2ᵏ` from both decision boundaries. The `tight` lemmas exhibit
shares just inside that distance on which the two disagree, so the bound cannot be improved.
How often an honest ciphertext lands that close is a statement about the ML-KEM noise
distribution and is computed in `analysis/decode_failure.py`.
-/

namespace PqTlsn.LocalRounding

/-- The ML-KEM modulus. -/
abbrev q : Nat := 3329

/-- FIPS 203 decoding: the message bit of a coefficient `w < q` is one. -/
abbrev SpecOne (w : Nat) : Prop := q < 4 * w ∧ 4 * w < 3 * q

/-- `round(2ᵏ x / q) mod 2ᵏ`, rounding half up: what one party computes on its own share. -/
abbrev roundShare (k x : Nat) : Nat := ((2 ^ (k + 1) * x + q) / (2 * q)) % 2 ^ k

/-- The `k`-bit sum of the two rounded shares. -/
abbrev roundedSum (k w₁ w₂ : Nat) : Nat := (roundShare k w₁ + roundShare k w₂) % 2 ^ k

/-- The bit read from the rounded sum is one: the sum lies in the middle half of the circle,
which is the XOR of its top two bits. -/
abbrev RoundedOne (k w₁ w₂ : Nat) : Prop :=
  2 ^ k ≤ 4 * roundedSum k w₁ w₂ ∧ 4 * roundedSum k w₁ w₂ < 3 * 2 ^ k

/-- `w` is at distance at least `margin / 4` from both decision boundaries `q/4` and `3q/4`. -/
abbrev Clear (margin w : Nat) : Prop :=
  4 * w + margin ≤ q ∨ (q + margin ≤ 4 * w ∧ 4 * w + margin ≤ 3 * q) ∨ 3 * q + margin ≤ 4 * w

/-- `k = 7`, six AND gates per coefficient: exact outside distance 26 of a boundary. -/
theorem rounded_seven (w₁ w₂ : Nat) (h₁ : w₁ < q) (h₂ : w₂ < q)
    (hclear : Clear 104 ((w₁ + w₂) % q)) :
    RoundedOne 7 w₁ w₂ ↔ SpecOne ((w₁ + w₂) % q) := by
  simp only [RoundedOne, roundedSum, roundShare, SpecOne, Clear, q, Nat.reducePow, Nat.reduceAdd,
    Nat.reduceMul] at *
  have hd : (256 * w₁ + 3329) / 6658 / 128 = 0 ∨ (256 * w₁ + 3329) / 6658 / 128 = 1 := by omega
  have hf : (256 * w₂ + 3329) / 6658 / 128 = 0 ∨ (256 * w₂ + 3329) / 6658 / 128 = 1 := by omega
  have hg : ((256 * w₁ + 3329) / 6658 % 128 + (256 * w₂ + 3329) / 6658 % 128) / 128 = 0 ∨
      ((256 * w₁ + 3329) / 6658 % 128 + (256 * w₂ + 3329) / 6658 % 128) / 128 = 1 := by omega
  have hh : (w₁ + w₂) / 3329 = 0 ∨ (w₁ + w₂) / 3329 = 1 := by omega
  rcases hd with hd | hd <;> rcases hf with hf | hf <;> rcases hg with hg | hg <;>
    rcases hh with hh | hh <;> omega

/-- `k = 6`, five AND gates: exact outside distance 52. -/
theorem rounded_six (w₁ w₂ : Nat) (h₁ : w₁ < q) (h₂ : w₂ < q)
    (hclear : Clear 208 ((w₁ + w₂) % q)) :
    RoundedOne 6 w₁ w₂ ↔ SpecOne ((w₁ + w₂) % q) := by
  simp only [RoundedOne, roundedSum, roundShare, SpecOne, Clear, q, Nat.reducePow, Nat.reduceAdd,
    Nat.reduceMul] at *
  have hd : (128 * w₁ + 3329) / 6658 / 64 = 0 ∨ (128 * w₁ + 3329) / 6658 / 64 = 1 := by omega
  have hf : (128 * w₂ + 3329) / 6658 / 64 = 0 ∨ (128 * w₂ + 3329) / 6658 / 64 = 1 := by omega
  have hg : ((128 * w₁ + 3329) / 6658 % 64 + (128 * w₂ + 3329) / 6658 % 64) / 64 = 0 ∨
      ((128 * w₁ + 3329) / 6658 % 64 + (128 * w₂ + 3329) / 6658 % 64) / 64 = 1 := by omega
  have hh : (w₁ + w₂) / 3329 = 0 ∨ (w₁ + w₂) / 3329 = 1 := by omega
  rcases hd with hd | hd <;> rcases hf with hf | hf <;> rcases hg with hg | hg <;>
    rcases hh with hh | hh <;> omega

/-- `k = 5`, four AND gates: exact outside distance 104. -/
theorem rounded_five (w₁ w₂ : Nat) (h₁ : w₁ < q) (h₂ : w₂ < q)
    (hclear : Clear 416 ((w₁ + w₂) % q)) :
    RoundedOne 5 w₁ w₂ ↔ SpecOne ((w₁ + w₂) % q) := by
  simp only [RoundedOne, roundedSum, roundShare, SpecOne, Clear, q, Nat.reducePow, Nat.reduceAdd,
    Nat.reduceMul] at *
  have hd : (64 * w₁ + 3329) / 6658 / 32 = 0 ∨ (64 * w₁ + 3329) / 6658 / 32 = 1 := by omega
  have hf : (64 * w₂ + 3329) / 6658 / 32 = 0 ∨ (64 * w₂ + 3329) / 6658 / 32 = 1 := by omega
  have hg : ((64 * w₁ + 3329) / 6658 % 32 + (64 * w₂ + 3329) / 6658 % 32) / 32 = 0 ∨
      ((64 * w₁ + 3329) / 6658 % 32 + (64 * w₂ + 3329) / 6658 % 32) / 32 = 1 := by omega
  have hh : (w₁ + w₂) / 3329 = 0 ∨ (w₁ + w₂) / 3329 = 1 := by omega
  rcases hd with hd | hd <;> rcases hf with hf | hf <;> rcases hg with hg | hg <;>
    rcases hh with hh | hh <;> omega

/-- `k = 4`, three AND gates: exact outside distance 208. -/
theorem rounded_four (w₁ w₂ : Nat) (h₁ : w₁ < q) (h₂ : w₂ < q)
    (hclear : Clear 832 ((w₁ + w₂) % q)) :
    RoundedOne 4 w₁ w₂ ↔ SpecOne ((w₁ + w₂) % q) := by
  simp only [RoundedOne, roundedSum, roundShare, SpecOne, Clear, q, Nat.reducePow, Nat.reduceAdd,
    Nat.reduceMul] at *
  have hd : (32 * w₁ + 3329) / 6658 / 16 = 0 ∨ (32 * w₁ + 3329) / 6658 / 16 = 1 := by omega
  have hf : (32 * w₂ + 3329) / 6658 / 16 = 0 ∨ (32 * w₂ + 3329) / 6658 / 16 = 1 := by omega
  have hg : ((32 * w₁ + 3329) / 6658 % 16 + (32 * w₂ + 3329) / 6658 % 16) / 16 = 0 ∨
      ((32 * w₁ + 3329) / 6658 % 16 + (32 * w₂ + 3329) / 6658 % 16) / 16 = 1 := by omega
  have hh : (w₁ + w₂) / 3329 = 0 ∨ (w₁ + w₂) / 3329 = 1 := by omega
  rcases hd with hd | hd <;> rcases hf with hf | hf <;> rcases hg with hg | hg <;>
    rcases hh with hh | hh <;> omega

/-- The margin for `k = 7` cannot be lowered: these shares sum to `w = 2471`, at distance
`25.75` from `3q/4`, where FIPS 203 decodes a one and the rounded sum does not. -/
theorem rounded_seven_tight :
    (2484 + 3316) % q = 2471 ∧ Clear 103 2471 ∧ SpecOne 2471 ∧ ¬ RoundedOne 7 2484 3316 := by
  decide

/-- With one bit per share and no adder, rounding is wrong on shares of a coefficient in the
middle of the "one" region: local rounding shrinks the interaction, it does not remove it. -/
theorem one_bit_is_wrong :
    (833 + 833) % q = 1666 ∧ SpecOne 1666 ∧ (roundShare 1 833 + roundShare 1 833) % 2 = 0 := by
  decide


/-! ## Any number of shares

With `n` parties the rounding errors add: the `k`-bit sum is `2ᵏ w / q + ε` with `|ε| ≤ n/2`, so
the rounded decode is exact whenever `w` is farther than `n q / 2^(k+1)` from both boundaries.
`sum_error` states the summed error for any list of shares; the theorems below instantiate it for
the share counts and widths the MPC uses (`k = 6` for two and three shares, `k = 7` for four and
five), chosen in `analysis/decode_failure.py` so that the decode fails with probability below
`2^-128` per decapsulation for ML-KEM-768 and ML-KEM-1024. -/

/-- The rounded sum of a list of shares, reduced once: `(Σ roundShare) mod 2^k`. -/
def roundedSumN (k : Nat) (ws : List Nat) : Nat := (ws.map (roundShare k)).sum % 2 ^ k

/-- The bit read from the rounded sum of a list of shares. -/
abbrev RoundedOneN (k : Nat) (ws : List Nat) : Prop :=
  2 ^ k ≤ 4 * roundedSumN k ws ∧ 4 * roundedSumN k ws < 3 * 2 ^ k

/-- Reducing each rounded share mod `2^k` first does not change the sum mod `2^k`. -/
theorem roundedSumN_unreduced (k : Nat) (ws : List Nat) :
    roundedSumN k ws = (ws.map (fun x => (2 ^ (k + 1) * x + q) / (2 * q))).sum % 2 ^ k := by
  unfold roundedSumN
  induction ws with
  | nil => simp
  | cons x xs ih =>
    simp only [List.map_cons, List.sum_cons]
    rw [Nat.add_mod, ih]
    simp

/-- One party's rounding error is at most half a unit: `|2^(k+1) x - 2q · round| ≤ q`. -/
theorem round_error (k x : Nat) :
    2 * q * ((2 ^ (k + 1) * x + q) / (2 * q)) ≤ 2 ^ (k + 1) * x + q ∧
    2 ^ (k + 1) * x + q < 2 * q * ((2 ^ (k + 1) * x + q) / (2 * q)) + 2 * q := by
  constructor
  · exact Nat.mul_div_le _ _
  · have := Nat.lt_mul_div_succ (2 ^ (k + 1) * x + q) (show 0 < 2 * q by decide)
    omega

/-- The summed rounding error of `n` shares is at most `n/2` units. -/
theorem sum_error (k : Nat) (ws : List Nat) :
    2 * q * (ws.map (fun x => (2 ^ (k + 1) * x + q) / (2 * q))).sum ≤ 2 ^ (k + 1) * ws.sum + q * ws.length ∧
    2 ^ (k + 1) * ws.sum + q * ws.length <
      2 * q * (ws.map (fun x => (2 ^ (k + 1) * x + q) / (2 * q))).sum + 2 * q * ws.length + 1 := by
  induction ws with
  | nil => simp
  | cons x xs ih =>
    have h := round_error k x
    simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.mul_add, Nat.mul_one] at *
    omega

/-- Two shares in the list form agree with `RoundedOne`. -/
theorem roundedOneN_two (k a b : Nat) : RoundedOneN k [a, b] ↔ RoundedOne k a b := by
  simp [RoundedOneN, RoundedOne, roundedSumN, roundedSum, Nat.add_mod]

/-- 3 shares rounded to `k = 6` bits: exact outside distance `313/4` of a boundary
(the bound is `3 q / 2^7`, about 78.02). -/
theorem rounded3_k6 (a b c : Nat) (ha : a < q) (hb : b < q) (hc : c < q)
    (hclear : Clear 313 ((a + b + c) % q)) :
    RoundedOneN 6 [a, b, c] ↔ SpecOne ((a + b + c) % q) := by
  have he := sum_error 6 [a, b, c]
  rw [RoundedOneN, roundedSumN_unreduced]
  simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, List.length_cons, List.length_nil,
    SpecOne, Clear, q, Nat.reducePow, Nat.reduceAdd, Nat.reduceMul, Nat.add_zero] at *
  generalize (128 * a + 3329) / 6658 + ((128 * b + 3329) / 6658 + ((128 * c + 3329) / 6658)) = G at *
  have k1 : 6658 * G ≤ 128 * (a + b + c) + 9987 := by omega
  have k2 : 128 * (a + b + c) + 9987 < 6658 * G + 19975 := by omega
  clear he
  have hw : (a + b + c) / 3329 = 0 ∨ (a + b + c) / 3329 = 1 ∨ (a + b + c) / 3329 = 2 := by omega
  have hW : a + b + c < 3 * 3329 := by omega
  generalize a + b + c = W at *
  clear ha hb hc
  have hg : G / 64 = 0 ∨ G / 64 = 1 ∨ G / 64 = 2 ∨ G / 64 = 3 := by omega
  rcases hw with hw | hw | hw <;> rcases hg with hg | hg | hg | hg <;> omega

/-- 4 shares rounded to `k = 7` bits: exact outside distance `209/4` of a boundary
(the bound is `4 q / 2^8`, about 52.02). -/
theorem rounded4_k7 (a b c d : Nat) (ha : a < q) (hb : b < q) (hc : c < q) (hd : d < q)
    (hclear : Clear 209 ((a + b + c + d) % q)) :
    RoundedOneN 7 [a, b, c, d] ↔ SpecOne ((a + b + c + d) % q) := by
  have he := sum_error 7 [a, b, c, d]
  rw [RoundedOneN, roundedSumN_unreduced]
  simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, List.length_cons, List.length_nil,
    SpecOne, Clear, q, Nat.reducePow, Nat.reduceAdd, Nat.reduceMul, Nat.add_zero] at *
  generalize (256 * a + 3329) / 6658 + ((256 * b + 3329) / 6658 + ((256 * c + 3329) / 6658 + ((256 * d + 3329) / 6658))) = G at *
  have k1 : 6658 * G ≤ 256 * (a + b + c + d) + 13316 := by omega
  have k2 : 256 * (a + b + c + d) + 13316 < 6658 * G + 26633 := by omega
  clear he
  have hw : (a + b + c + d) / 3329 = 0 ∨ (a + b + c + d) / 3329 = 1 ∨ (a + b + c + d) / 3329 = 2 ∨ (a + b + c + d) / 3329 = 3 := by omega
  have hW : a + b + c + d < 4 * 3329 := by omega
  generalize a + b + c + d = W at *
  clear ha hb hc hd
  have hg : G / 128 = 0 ∨ G / 128 = 1 ∨ G / 128 = 2 ∨ G / 128 = 3 ∨ G / 128 = 4 := by omega
  rcases hw with hw | hw | hw | hw <;> rcases hg with hg | hg | hg | hg | hg <;> omega

/-- 5 shares rounded to `k = 7` bits: exact outside distance `261/4` of a boundary
(the bound is `5 q / 2^8`, about 65.02). -/
theorem rounded5_k7 (a b c d e : Nat) (ha : a < q) (hb : b < q) (hc : c < q) (hd : d < q) (he : e < q)
    (hclear : Clear 261 ((a + b + c + d + e) % q)) :
    RoundedOneN 7 [a, b, c, d, e] ↔ SpecOne ((a + b + c + d + e) % q) := by
  have he := sum_error 7 [a, b, c, d, e]
  rw [RoundedOneN, roundedSumN_unreduced]
  simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, List.length_cons, List.length_nil,
    SpecOne, Clear, q, Nat.reducePow, Nat.reduceAdd, Nat.reduceMul, Nat.add_zero] at *
  generalize (256 * a + 3329) / 6658 + ((256 * b + 3329) / 6658 + ((256 * c + 3329) / 6658 + ((256 * d + 3329) / 6658 + ((256 * e + 3329) / 6658)))) = G at *
  have k1 : 6658 * G ≤ 256 * (a + b + c + d + e) + 16645 := by omega
  have k2 : 256 * (a + b + c + d + e) + 16645 < 6658 * G + 33291 := by omega
  clear he
  have hw : (a + b + c + d + e) / 3329 = 0 ∨ (a + b + c + d + e) / 3329 = 1 ∨ (a + b + c + d + e) / 3329 = 2 ∨ (a + b + c + d + e) / 3329 = 3 ∨ (a + b + c + d + e) / 3329 = 4 := by omega
  have hW : a + b + c + d + e < 5 * 3329 := by omega
  generalize a + b + c + d + e = W at *
  clear ha hb hc hd he
  have hg : G / 128 = 0 ∨ G / 128 = 1 ∨ G / 128 = 2 ∨ G / 128 = 3 ∨ G / 128 = 4 ∨ G / 128 = 5 := by omega
  rcases hw with hw | hw | hw | hw | hw <;> rcases hg with hg | hg | hg | hg | hg | hg <;> omega

/-- The two-share margin for `k = 6` cannot drop below 208: these shares sum to `w = 2445`, at
distance `51.75` from `3q/4`, where FIPS 203 decodes a one and the rounded sum does not. -/
theorem rounded_six_tight :
    (2679 + 3095) % q = 2445 ∧ Clear 207 2445 ∧ SpecOne 2445 ∧ ¬ RoundedOne 6 2679 3095 := by
  decide

/-- Three shares, `k = 6`: a disagreement at distance `60.75` (margin 243). The proved margin
313 is an upper bound; the true worst case lies between 244 and 313. -/
theorem rounded3_k6_witness :
    (2679 + 2679 + 407) % q = 2436 ∧ Clear 243 2436 ∧ SpecOne 2436 ∧ ¬ RoundedOneN 6 [2679, 2679, 407] := by
  decide

/-- Four shares, `k = 7`: a disagreement at distance `51.75` (margin 207), so the proved margin
209 is within two quarter-units of tight. -/
theorem rounded4_k7_tight :
    (3004 + 3004 + 3108 + 3316) % q = 2445 ∧ Clear 207 2445 ∧ SpecOne 2445 ∧
      ¬ RoundedOneN 7 [3004, 3004, 3108, 3316] := by
  decide

/-- Five shares, `k = 7`: a disagreement at distance `60.75` (margin 243); proved margin 261. -/
theorem rounded5_k7_witness :
    (3004 + 3004 + 3004 + 3004 + 407) % q = 2436 ∧ Clear 243 2436 ∧ SpecOne 2436 ∧
      ¬ RoundedOneN 7 [3004, 3004, 3004, 3004, 407] := by
  decide

end PqTlsn.LocalRounding
