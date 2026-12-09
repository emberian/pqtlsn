import PqTlsn.Circuit.ModArith

/-! # `PqTlsn.Circuit.Arith` — the emitted arithmetic circuits

Two-operand circuits on `m`-bit inputs (`x` at wires `0 .. m - 1`, `y` at `m .. 2m - 1`, least
significant bit first), each with a theorem about the emitted rows:

* `addModCircuit n p`: `(X + Y) mod p` for `X + Y < 2 p` (Poly1305's `2^130 - 5`, Curve25519's
  `2^255 - 19`, ML-KEM's `q = 3329`);
* `subModCircuit n p`: `(X + p - Y) mod p` for `X < p`, `Y ≤ p`;
* `addCircuit n`: `X + Y` modulo `2^(n+2)` (Poly1305's final `acc + s mod 2^128`).

And two small ones whose theorems are checked on every input: `printableCircuit` (8 bits to the
bit `0x20 ≤ v ≤ 0x7E`) and `cbdCountCircuit` (`(a1, a2, b1, b2)` to `a1 + a2 + ¬b1 + ¬b2` on three
bits, the `CBD_2` count shifted by `2`; `cbd_shares` is the key-generation consequence). -/

namespace PqTlsn.Circuit.Arith

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.ModArith

set_option autoImplicit false

/-- The `m` input wires from `base`. -/
def inV (m base : Nat) : Vector Lin m := Vector.ofFn fun i => Lin.wire (base + i.val)

/-- The inputs: `X` then `Y`, `m` bits each. -/
def binInput (m X Y : Nat) (t : Nat) : Bool := if t < m then X.testBit t else Y.testBit (t - m)

/-- The circuit of a two-operand action on `m`-bit vectors, normalised. -/
def binCircuit (m : Nat) (f : Vector Lin m → Vector Lin m → B (Vector Lin m)) : Circuit :=
  (circuit (2 * m) (f (inV m 0) (inV m m)) fun o => o.toList).norm

theorem vbelow_inV (m base k : Nat) (h : base + m ≤ k) : VBelow k (inV m base) := fun i hi => by
  simp only [inV, Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true,
    decide_eq_true_eq]; omega

theorem binCircuit_eval (m : Nat) (f : Vector Lin m → Vector Lin m → B (Vector Lin m))
    (hfresh : Fresh (f (inV m 0) (inV m m)) (2 * m) fun k o => VBelow k o) (X Y R : Nat)
    (hs : Sound (f (inV m 0) (inV m m)) fun w o => DenV w (inV m 0) X → DenV w (inV m m) Y → DenV w o R) :
    ∀ (i : Nat) (_ : i < m),
      ((binCircuit m f).outputs.getD i (Lin.const false)).val ((binCircuit m f).eval (binInput m X Y)) =
        R.testBit i := by
  intro i hi
  rw [binCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hwf := Fresh.wf hfresh fun o => o.toList
  have hin := (circuit (2 * m) (f (inV m 0) (inV m m)) fun o => o.toList).eval_input hwf (binInput m X Y)
  have h := hs.circuit (2 * m) _ _ ((circuit (2 * m) (f (inV m 0) (inV m m)) fun o => o.toList).eval_sat hwf
    (binInput m X Y))
    (fun j hj => by
      rw [show (inV m 0)[j] = Lin.wire j by simp [inV], Lin.val_wire, hin j (by show j < 2 * m; omega)]
      simp [binInput, hj])
    (fun j hj => by
      rw [show (inV m m)[j] = Lin.wire (m + j) by simp [inV], Lin.val_wire,
        hin (m + j) (by show m + j < 2 * m; omega)]
      simp [binInput, show ¬ (m + j < m) by omega])
  show (((f (inV m 0) (inV m m)).run (2 * m)).val.toList.getD i (Lin.const false)).val _ = _
  rw [List.getD_eq_getElem?_getD, Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, Option.getD_some]
  exact h i hi

/-! ## The instances -/

def addModCircuit (n p : Nat) : Circuit := binCircuit (n + 2) (addMod n p)
def subModCircuit (n p : Nat) : Circuit := binCircuit (n + 2) (subMod n p)
def addCircuit (n : Nat) : Circuit := binCircuit (n + 2) addN

/-- **The emitted modular adder.** For `0 < p ≤ 2^(n+2)` and `X + Y < 2 p` (in particular
`X, Y < p`), output bit `i` is bit `i` of `(X + Y) mod p`. -/
theorem addMod_circuit_eval (n p X Y : Nat) (hX : X < 2 ^ (n + 2)) (hY : Y < 2 ^ (n + 2)) (hp : 0 < p)
    (hpm : p ≤ 2 ^ (n + 2)) (hXY : X + Y < 2 * p) :
    ∀ (i : Nat) (_ : i < n + 2),
      ((addModCircuit n p).outputs.getD i (Lin.const false)).val
        ((addModCircuit n p).eval (binInput (n + 2) X Y)) = ((X + Y) % p).testBit i :=
  binCircuit_eval _ _ (fresh_addMod (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))) X Y _
    (addMod_sound n p _ _ X Y hX hY hp hpm hXY)

/-- **The emitted modular subtractor.** For `p < 2^(n+2)`, `X < p` and `Y ≤ p`, output bit `i` is
bit `i` of `(X + p - Y) mod p`, i.e. of `X - Y` modulo `p`. -/
theorem subMod_circuit_eval (n p X Y : Nat) (hX : X < p) (hY : Y ≤ p) (hpm : p < 2 ^ (n + 2)) :
    ∀ (i : Nat) (_ : i < n + 2),
      ((subModCircuit n p).outputs.getD i (Lin.const false)).val
        ((subModCircuit n p).eval (binInput (n + 2) X Y)) = ((X + p - Y) % p).testBit i :=
  binCircuit_eval _ _ (fresh_subMod (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))) X Y _
    (subMod_sound n p _ _ X Y hX hY hpm)

/-- **The emitted adder modulo `2^(n+2)`.** Output bit `i` is bit `i` of `X + Y`. -/
theorem add_circuit_eval (n X Y : Nat) :
    ∀ (i : Nat) (_ : i < n + 2),
      ((addCircuit n).outputs.getD i (Lin.const false)).val ((addCircuit n).eval (binInput (n + 2) X Y)) =
        (X + Y).testBit i :=
  binCircuit_eval _ _ (fresh_addN (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))) X Y _ addN_val

/-- Poly1305's prime `2^130 - 5` (RFC 8439 §2.5.1), on 130 bits. -/
abbrev p1305 : Nat := 2 ^ 130 - 5
/-- Curve25519's prime `2^255 - 19` (RFC 7748 §4.1), on 255 bits. -/
abbrev p25519 : Nat := 2 ^ 255 - 19
/-- ML-KEM's `q` (FIPS 203 §2.4), on 12 bits. -/
abbrev q : Nat := 3329

/-- The hypotheses of the instances hold on both sides of each range: the theorems are not
vacuous. -/
theorem instances_satisfiable :
    (p1305 - 1) + (p1305 - 1) < 2 * p1305 ∧ p1305 ≤ 2 ^ 130 ∧ (p25519 - 1) + (p25519 - 1) < 2 * p25519 ∧
      p25519 < 2 ^ 255 ∧ (q - 1) + (q - 1) < 2 * q ∧ q < 2 ^ 12 := by simp [p1305, p25519, q]

/-- An instance: in `GF(2^130 - 5)`, `(p - 1) + 2 = 1` and `1 - 2 = p - 1`. -/
example : ((p1305 - 1 + 2) % p1305 = 1) ∧ ((1 + p1305 - 2) % p1305 = p1305 - 1) := by simp [p1305]

/-! ## Printable ASCII -/

/-- `acc · x_1 · .. · x_k`, one AND row each. -/
def andChain : Lin → List Lin → B Lin
  | acc, [] => pure acc
  | acc, x :: xs => do
    let a ← emit acc x (Lin.const false)
    andChain a xs

/-- `¬b7 · (b6 ∨ b5) · ¬(b0 · .. · b6)`: nine AND rows. -/
def printableAct : B Lin := do
  let b := Lin.wire
  let ones ← andChain (b 0) [b 1, b 2, b 3, b 4, b 5, b 6]
  let some ← emit (b 6) (b 5) ((b 6).add (b 5))
  let ok ← emit ((b 7).add (Lin.const true)) some (Lin.const false)
  emit ok (ones.add (Lin.const true)) (Lin.const false)

def printableCircuit : Circuit := (circuit 8 printableAct fun o => [o]).norm

/-- **The emitted class check.** On the bits of a byte `v`, the output is `0x20 ≤ v ≤ 0x7E`
(printable ASCII: not a control character, not DEL, not 8-bit). Checked on all 256 bytes. -/
theorem printable_circuit_eval :
    ∀ v, v < 256 → (printableCircuit.outputs.getD 0 (Lin.const false)).val (printableCircuit.eval v.testBit) =
      decide (0x20 ≤ v ∧ v ≤ 0x7E) := by decide +kernel

/-! ## The `CBD_2` count -/

/-- `a1 + a2 + ¬b1 + ¬b2` on three bits, with `a1, a2, b1, b2` at wires `0 .. 3`: three AND rows
(the majority carry, then two half-adder carries). -/
def cbdCountAct : B (Vector Lin 3) := do
  let a1 := Lin.wire 0
  let a2 := Lin.wire 1
  let nb1 := (Lin.wire 2).add (Lin.const true)
  let nb2 := (Lin.wire 3).add (Lin.const true)
  let c1 ← emit (a1.add nb1) (a2.add nb1) nb1
  let s1 := a1.add (a2.add nb1)
  let c2 ← emit s1 nb2 (Lin.const false)
  let b2 ← emit c1 c2 (Lin.const false)
  pure #v[s1.add nb2, c1.add c2, b2]

def cbdCountCircuit : Circuit := (circuit 4 cbdCountAct fun o => o.toList).norm

/-- **The emitted count.** On the bits `a1 a2 b1 b2` (wires `0 .. 3`, the bits of `v < 16`), output
bit `i` is bit `i` of `a1 + a2 + (1 - b1) + (1 - b2)`. Checked on all 16 inputs. -/
theorem cbdCount_circuit_eval :
    ∀ v, v < 16 → ∀ i, i < 3 → (cbdCountCircuit.outputs.getD i (Lin.const false)).val (cbdCountCircuit.eval v.testBit) =
      ((v.testBit 0).toNat + (v.testBit 1).toNat + (1 - (v.testBit 2).toNat) + (1 - (v.testBit 3).toNat)).testBit i := by
  decide

/-- The key-generation consequence. Party 0 holds `out = (c + Σ_j r_j) mod q`, where
`c = a1 + a2 + (1 - b1) + (1 - b2)` is the count above and each seat `j ≥ 1` its uniform `r_j < q`;
seat 1 holds `-r_1 - 2` and every other seat `-r_j`. The shares sum to `a1 + a2 - b1 - b2` modulo
`q`: a `CBD_2` sample when one party's bits are uniform (FIPS 203 Algorithm 8, `η = 2`). -/
theorem cbd_shares (a1 a2 b1 b2 : Bool) (r : List Int) (hr : r ≠ []) :
    ((((a1.toNat + a2.toNat + (1 - b1.toNat) + (1 - b2.toNat) : Nat) : Int) + r.sum) % q +
        (-(r.head hr) - 2) + (r.tail.map (fun x => -x)).sum) % q =
      ((a1.toNat : Int) + a2.toNat - b1.toNat - b2.toNat) % q := by
  obtain ⟨x, xs, rfl⟩ : ∃ x xs, r = x :: xs := ⟨r.head hr, r.tail, (List.cons_head_tail hr).symm⟩
  have hneg : ∀ l : List Int, (l.map fun x => -x).sum = -l.sum := by
    intro l; induction l with
    | nil => simp
    | cons a l ih => simp [List.sum_cons, ih]; omega
  simp only [List.head_cons, List.tail_cons, hneg, List.sum_cons]
  cases a1 <;> cases a2 <;> cases b1 <;> cases b2 <;> simp [q] <;> omega

end PqTlsn.Circuit.Arith
