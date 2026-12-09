/-!
# Decoding ML-KEM message bits from locally rounded additive shares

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

end PqTlsn.LocalRounding
