/-! # `PqTlsn.Spec.Gf128` — multiplication in `GF(2^128)` as GCM uses it (NIST SP 800-38D)

SP 800-38D §6.3 defines `X • Y` as the product in `GF(2^128)` with the field polynomial
`x^128 + x^7 + x^2 + x + 1`, where bit `i` of a block, counting from the most significant bit of
its first byte, is the coefficient of `x^i`. Here a field element is a `Nat` whose bit `i` is the
coefficient of `x^i`:

* `clmul n a b`: the carry-less product of `a`'s low `n` bits with `b`;
* `reduceFrom`: clearing bits `128 + k` for `k = 126 .. 0` by adding `x^k · poly`;
* `gmul a b = reduce (clmul 128 a b)`.

`ofBlock` maps a 16-byte block to its element; `mulAlg1` is Algorithm 1 of SP 800-38D (the
right-shift form) on blocks read as big-endian integers. `ghash_case2` checks GHASH of test case 2
of the GCM specification (McGrew and Viega) in the kernel, and `alg1_agrees` checks that `gmul`
and Algorithm 1 give the same products on it.

The coefficient-level product `pmul` and its algebra (`karatsuba`) are what the circuit's
correctness proof uses; `clmul_testBit` links the two. -/

namespace PqTlsn.Spec.Gf128

set_option autoImplicit false

def clmul : Nat → Nat → Nat → Nat
  | 0, _, _ => 0
  | n + 1, a, b => clmul n a b ^^^ (if a.testBit n then b <<< n else 0)

/-- `x^128 + x^7 + x^2 + x + 1`. -/
def poly : Nat := 2 ^ 128 + 0x87

def reduceFrom : Nat → Nat → Nat
  | 0, p => p
  | k + 1, p => reduceFrom k (if p.testBit (128 + k) then p ^^^ (poly <<< k) else p)

/-- The product in `GF(2^128)`. -/
def gmul (a b : Nat) : Nat := reduceFrom 127 (clmul 128 a b)

/-- Bit `i` of the block (most significant bit of byte `i / 8` first) as the coefficient of `x^i`. -/
def ofBlock (x : List UInt8) : Nat :=
  (List.range 128).foldl (fun acc i => if (x.getD (i / 8) 0).toNat.testBit (7 - i % 8) then acc ||| 2 ^ i else acc) 0

def toBlock (p : Nat) : List UInt8 :=
  (List.range 16).map fun j => UInt8.ofNat ((List.range 8).foldl (fun acc b => if p.testBit (8 * j + b) then acc ||| 2 ^ (7 - b) else acc) 0)

/-- The block as a big-endian 128-bit integer. -/
def blockInt (x : List UInt8) : Nat := x.foldl (fun acc b => acc * 256 + b.toNat) 0

/-- SP 800-38D Algorithm 1, `X • Y` on blocks read as big-endian integers (`x_0` is bit 127). -/
def mulAlg1 (X Y : Nat) : Nat :=
  ((List.range 128).foldl (fun (zv : Nat × Nat) i =>
    (if X.testBit (127 - i) then zv.1 ^^^ zv.2 else zv.1,
     if zv.2.testBit 0 then (zv.2 >>> 1) ^^^ (0xe1 <<< 120) else zv.2 >>> 1)) (0, Y)).1

/-- GHASH (SP 800-38D Algorithm 2) of the blocks `xs` under `h`, on field elements. -/
def ghash (h : Nat) (xs : List Nat) : Nat := xs.foldl (fun y x => gmul (y ^^^ x) h) 0

def h2 : List UInt8 := [0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e]
def c2 : List UInt8 := [0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78]
def len2 : List UInt8 := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]

/-- GCM specification test case 2 (`K = 0^128`, `P = 0^128`, `IV = 0^96`): `H`, the ciphertext block
and the length block give `GHASH = f38cbb1ad69223dcc3457ae5b6b0f885`. -/
theorem ghash_case2 :
    toBlock (ghash (ofBlock h2) [ofBlock c2, ofBlock len2]) =
      [0xf3, 0x8c, 0xbb, 0x1a, 0xd6, 0x92, 0x23, 0xdc, 0xc3, 0x45, 0x7a, 0xe5, 0xb6, 0xb0, 0xf8, 0x85] := by
  decide +kernel

/-- On test case 2, the products `C • H` and `(C • H ⊕ L) • H` of `gmul` are those of Algorithm 1. -/
theorem alg1_agrees :
    blockInt (toBlock (gmul (ofBlock c2) (ofBlock h2))) = mulAlg1 (blockInt c2) (blockInt h2) ∧
    blockInt (toBlock (gmul (gmul (ofBlock c2) (ofBlock h2) ^^^ ofBlock len2) (ofBlock h2))) =
      mulAlg1 (mulAlg1 (blockInt c2) (blockInt h2) ^^^ blockInt len2) (blockInt h2) := by
  decide +kernel

/-! ## Coefficient-level products -/

/-- `f 0 ⊕ .. ⊕ f (n - 1)`. -/
def xs : Nat → (Nat → Bool) → Bool
  | 0, _ => false
  | n + 1, f => xs n f ^^ f n

/-- Coefficient `k` of the product of `f` (its first `n` coefficients) and `g`. -/
def pmul (n : Nat) (f g : Nat → Bool) (k : Nat) : Bool := xs n fun i => f i && (decide (i ≤ k) && g (k - i))

theorem xs_congr {n : Nat} {f g : Nat → Bool} (h : ∀ i, i < n → f i = g i) : xs n f = xs n g := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [xs, ih fun i hi => h i (by omega), h n (by omega)]

theorem xs_xor (n : Nat) (f g : Nat → Bool) : xs n (fun i => f i ^^ g i) = (xs n f ^^ xs n g) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [xs, ih]
    cases xs n f <;> cases xs n g <;> cases f n <;> cases g n <;> rfl

theorem xs_and (n : Nat) (c : Bool) (f : Nat → Bool) : xs n (fun i => c && f i) = (c && xs n f) := by
  induction n with
  | zero => cases c <;> rfl
  | succ n ih =>
    simp only [xs, ih]
    cases c <;> cases xs n f <;> cases f n <;> rfl

theorem xs_false (n : Nat) (f : Nat → Bool) (h : ∀ i, i < n → f i = false) : xs n f = false := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [xs, ih fun i hi => h i (by omega), h n (by omega), Bool.xor_false]

theorem xs_add (m n : Nat) (f : Nat → Bool) : xs (m + n) f = (xs m f ^^ xs n fun i => f (m + i)) := by
  induction n with
  | zero => simp [xs]
  | succ n ih =>
    rw [show m + (n + 1) = (m + n) + 1 by omega, xs, ih, xs, Bool.xor_assoc]

theorem pmul_xor_left (n : Nat) (f f' g : Nat → Bool) (k : Nat) :
    pmul n (fun i => f i ^^ f' i) g k = (pmul n f g k ^^ pmul n f' g k) := by
  unfold pmul
  rw [← xs_xor]
  exact xs_congr fun i _ => by
    dsimp only
    cases f i <;> cases f' i <;> cases decide (i ≤ k) <;> cases g (k - i) <;> rfl

theorem pmul_xor_right (n : Nat) (f g g' : Nat → Bool) (k : Nat) :
    pmul n f (fun i => g i ^^ g' i) k = (pmul n f g k ^^ pmul n f g' k) := by
  unfold pmul
  rw [← xs_xor]
  exact xs_congr fun i _ => by
    dsimp only
    cases f i <;> cases decide (i ≤ k) <;> cases g (k - i) <;> cases g' (k - i) <;> rfl

/-- Multiplication by `x^s`. -/
def shl (s : Nat) (f : Nat → Bool) (j : Nat) : Bool := decide (s ≤ j) && f (j - s)

/-- The low `h` coefficients and the rest shifted down. -/
def lo (h : Nat) (f : Nat → Bool) (i : Nat) : Bool := decide (i < h) && f i
def hi (h : Nat) (f : Nat → Bool) (i : Nat) : Bool := f (h + i)

theorem split (h : Nat) (f : Nat → Bool) (i : Nat) : f i = (lo h f i ^^ shl h (hi h f) i) := by
  unfold lo shl hi
  by_cases hi : i < h
  · simp [hi, show ¬ h ≤ i by omega]
  · simp [hi, show h ≤ i by omega, show h + (i - h) = i by omega]

theorem pmul_shl_right (n s : Nat) (f g : Nat → Bool) (k : Nat) :
    pmul n f (shl s g) k = (decide (s ≤ k) && pmul n f g (k - s)) := by
  unfold pmul shl
  rw [← xs_and]
  refine xs_congr fun i _ => ?_
  by_cases h1 : i + s ≤ k
  · simp [show i ≤ k by omega, show s ≤ k - i by omega, show s ≤ k by omega, show i ≤ k - s by omega,
      show k - i - s = k - s - i by omega]
  · by_cases h2 : i ≤ k
    · by_cases h3 : s ≤ k
      · simp [h2, show ¬ s ≤ k - i by omega, h3, show ¬ i ≤ k - s by omega]
      · simp [h2, show ¬ s ≤ k - i by omega, h3]
    · simp [h2, show ¬ i ≤ k - s by omega]

theorem pmul_shl_left (n s : Nat) (f g : Nat → Bool) (k : Nat) :
    pmul (s + n) (shl s f) g k = (decide (s ≤ k) && pmul n f g (k - s)) := by
  unfold pmul
  rw [xs_add, xs_false s _ fun i hi => by simp [shl, show ¬ s ≤ i by omega], Bool.false_xor, ← xs_and]
  refine xs_congr fun i _ => ?_
  simp only [shl, show s ≤ s + i by omega, decide_true, Bool.true_and, show s + i - s = i by omega]
  by_cases h1 : s + i ≤ k
  · simp [h1, show s ≤ k by omega, show i ≤ k - s by omega, show k - (s + i) = k - s - i by omega]
  · by_cases h3 : s ≤ k
    · simp [h1, h3, show ¬ i ≤ k - s by omega]
    · simp [h1, h3]

theorem pmul_ext_left (n m : Nat) (f g : Nat → Bool) (k : Nat) (hf : ∀ i, n ≤ i → f i = false) (hnm : n ≤ m) :
    pmul m f g k = pmul n f g k := by
  unfold pmul
  rw [show m = n + (m - n) by omega, xs_add, xs_false (m - n) _ fun i _ => by simp [hf (n + i) (by omega)],
    Bool.xor_false]

theorem pmul_support (n : Nat) (f g : Nat → Bool) (k : Nat) (hf : ∀ i, n ≤ i → f i = false)
    (hg : ∀ i, n ≤ i → g i = false) (hk : 2 * n ≤ k + 1) : pmul n f g k = false :=
  xs_false _ _ fun i hi => by simp [hg (k - i) (by omega)]

theorem lo_support (h : Nat) (f : Nat → Bool) (i : Nat) (hi : h ≤ i) : lo h f i = false := by
  simp [lo, show ¬ i < h by omega]

/-- **Karatsuba**: the product of two polynomials of `2 h` coefficients from three products of
`h` coefficients, `lo · lo`, `hi · hi` and `(lo + hi) · (lo + hi)`. -/
theorem karatsuba (h : Nat) (f g : Nat → Bool) (k : Nat) :
    pmul (2 * h) f g k =
      ((pmul h (lo h f) (lo h g) k ^^
        (decide (h ≤ k) && ((pmul h (fun i => lo h f i ^^ hi h f i) (fun i => lo h g i ^^ hi h g i) (k - h) ^^
          pmul h (lo h f) (lo h g) (k - h)) ^^ pmul h (hi h f) (hi h g) (k - h)))) ^^
        (decide (2 * h ≤ k) && pmul h (hi h f) (hi h g) (k - 2 * h))) := by
  have ef : pmul (2 * h) f g k = pmul (2 * h) (fun i => lo h f i ^^ shl h (hi h f) i) g k := by
    unfold pmul; exact xs_congr fun i _ => by dsimp only; rw [← split]
  have eg : ∀ (u : Nat → Bool) (j : Nat), pmul h u g j = pmul h u (fun i => lo h g i ^^ shl h (hi h g) i) j :=
    fun u j => by unfold pmul; exact xs_congr fun i _ => by dsimp only; rw [← split]
  rw [ef, pmul_xor_left, pmul_ext_left h (2 * h) _ _ _ (lo_support h f) (by omega),
    show 2 * h = h + h by omega, pmul_shl_left, eg, eg, pmul_xor_right, pmul_xor_right, pmul_shl_right,
    pmul_shl_right, pmul_xor_left, pmul_xor_right, pmul_xor_right]
  rw [show k - h - h = k - (h + h) by omega]
  by_cases c1 : h ≤ k
  · by_cases c3 : h + h ≤ k
    · simp only [c1, c3, show h ≤ k - h by omega, decide_true, Bool.true_and]
      cases pmul h (lo h f) (lo h g) k <;> cases pmul h (lo h f) (hi h g) (k - h) <;>
        cases pmul h (hi h f) (lo h g) (k - h) <;> cases pmul h (hi h f) (hi h g) (k - (h + h)) <;>
        cases pmul h (lo h f) (lo h g) (k - h) <;> cases pmul h (hi h f) (hi h g) (k - h) <;> rfl
    · simp only [c1, c3, show ¬ h ≤ k - h by omega, decide_true, decide_false, Bool.true_and, Bool.false_and,
        Bool.xor_false]
      cases pmul h (lo h f) (lo h g) k <;> cases pmul h (lo h f) (hi h g) (k - h) <;>
        cases pmul h (hi h f) (lo h g) (k - h) <;>
        cases pmul h (lo h f) (lo h g) (k - h) <;> cases pmul h (hi h f) (hi h g) (k - h) <;> rfl
  · simp only [c1, show ¬ h + h ≤ k by omega, decide_false, Bool.false_and, Bool.xor_false]

theorem testBit_shiftLeft' (b n k : Nat) : (b <<< n).testBit k = (decide (n ≤ k) && b.testBit (k - n)) := by
  rw [Nat.testBit_shiftLeft]

theorem clmul_testBit (n a b k : Nat) : (clmul n a b).testBit k = pmul n a.testBit b.testBit k := by
  induction n with
  | zero => simp [clmul, pmul, xs]
  | succ n ih =>
    simp only [clmul, pmul, xs, Nat.testBit_xor, ih]
    by_cases ha : a.testBit n
    · simp [ha]
    · simp [ha]

end PqTlsn.Spec.Gf128
