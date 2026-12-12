import PqTlsn.Spec.Gf128

/-! # `PqTlsn.Spec.Gf128Alg` — the field laws of `gmul`, and GHASH as a polynomial in `H`

`PqTlsn.Spec.Gf128.gmul` is the product of SP 800-38D §6.3 (a carry-less product reduced modulo
`x^128 + x^7 + x^2 + x + 1`). This file proves what evaluating GHASH by powers of `H` needs: `gmul`
is commutative, associative and distributes over XOR on 128-bit operands, `gpow` adds exponents,
and `ghashV` (the evaluation order of the response check's `gcm_record` programs: products of
blocks with `H^r`, Horner in `H^K` over groups of `K`) equals Algorithm 2's left fold `ghash`. -/

namespace PqTlsn.Spec.Gf128

set_option autoImplicit false

/-- `h^0 = 1`, `h^(n+1) = h^n • h`. -/
def gpow (h : Nat) : Nat → Nat
  | 0 => 1
  | n + 1 => gmul (gpow h n) h

/-- Group `g`'s part of the polynomial, from `acc`: `acc ⊕ Σ_(r ≤ n) c (K g + r) • h^r`, the
largest `r` first (the order of `PqTlsn.Circuit.GcmCheck.innerP`). -/
def innerV (h K g : Nat) (c : Nat → Nat) : Nat → Nat → Nat
  | 0, acc => acc
  | r + 1, acc => innerV h K g c r (acc ^^^ gmul (c (K * g + r + 1)) (gpow h (r + 1)))

/-- Horner in `h^K` over groups `g - 1, .., 0`, from `acc` (`PqTlsn.Circuit.GcmCheck.hornerP`). -/
def hornerV (h K : Nat) (c : Nat → Nat) : Nat → Nat → Nat
  | 0, acc => acc
  | g + 1, acc => hornerV h K c g (gmul acc (gpow h K) ^^^ innerV h K g c K 0)

/-- `Σ_(1 ≤ j ≤ K G) c j • h^j` by groups (`PqTlsn.Circuit.GcmCheck.ghashP`). -/
def ghashV (h K : Nat) (c : Nat → Nat) : Nat → Nat
  | 0 => 0
  | G + 1 => hornerV h K c G (innerV h K G c K 0)


/-! ## XOR-additive maps

`gmul` is additive in each argument, so two additive maps that agree on `2^i` for `i < 128` agree on
every 128-bit operand (`additive_ext`). The field laws reduce to products of monomials, which
`mulXn` (multiplication by `x^n` modulo the field polynomial) computes. -/

/-- `f (p ⊕ q) = f p ⊕ f q`. -/
def Additive (f : Nat → Nat) : Prop := ∀ p q, f (p ^^^ q) = f p ^^^ f q

theorem Additive.map_zero {f : Nat → Nat} (hf : Additive f) : f 0 = 0 := by
  simpa using hf 0 0

theorem Additive.comp {f g : Nat → Nat} (hf : Additive f) (hg : Additive g) :
    Additive fun x => f (g x) := fun p q => by
  dsimp only
  rw [hg, hf]

theorem ite_bxor (c d : Bool) (x : Nat) :
    (if (c ^^ d) = true then x else 0) = (if c = true then x else 0) ^^^ (if d = true then x else 0) := by
  cases c <;> cases d <;> simp

theorem ite_xor_eq (c : Bool) (p x : Nat) :
    (if c = true then p ^^^ x else p) = p ^^^ (if c = true then x else 0) := by
  cases c <;> simp

theorem xor_two_pow_split (n a : Nat) (h1 : 2 ^ n ≤ a) (h2 : a < 2 ^ (n + 1)) : a = (a - 2 ^ n) ^^^ 2 ^ n := by
  obtain ⟨x, hx, rfl⟩ : ∃ x, x < 2 ^ n ∧ a = 2 ^ n + x := ⟨a - 2 ^ n, by rw [Nat.pow_succ] at h2; omega, by omega⟩
  rw [Nat.add_sub_cancel_left]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_xor, Nat.testBit_two_pow]
  rcases Nat.lt_trichotomy i n with hi | rfl | hi
  · rw [Nat.testBit_two_pow_add_gt hi]
    simp [show n ≠ i by omega]
  · rw [Nat.testBit_two_pow_add_eq, Nat.testBit_lt_two_pow hx]
    simp
  · have hle : 2 ^ (n + 1) ≤ 2 ^ i := Nat.pow_le_pow_right (by decide) hi
    rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h2 hle),
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hx (Nat.pow_le_pow_right (by decide) (Nat.le_of_lt hi)))]
    simp [show n ≠ i by omega]

/-- Additive maps that agree on `2^i` (`i < N`) agree below `2^N`. -/
theorem additive_ext {f g : Nat → Nat} (hf : Additive f) (hg : Additive g) (N : Nat)
    (h : ∀ i, i < N → f (2 ^ i) = g (2 ^ i)) (a : Nat) (ha : a < 2 ^ N) : f a = g a := by
  induction N generalizing a with
  | zero =>
    have : a = 0 := by rw [Nat.pow_zero] at ha; omega
    subst this
    rw [hf.map_zero, hg.map_zero]
  | succ n ih =>
    by_cases hlt : a < 2 ^ n
    · exact ih (fun i hi => h i (by omega)) a hlt
    · have hs : a - 2 ^ n < 2 ^ n := by rw [Nat.pow_succ] at ha; omega
      rw [xor_two_pow_split n a (by omega) ha, hf, hg, ih (fun i hi => h i (by omega)) _ hs,
        h n (by omega)]

/-! ## Additivity of `clmul`, `reduceFrom` and `gmul` -/

theorem clmul_xor_left (n a a' b : Nat) : clmul n (a ^^^ a') b = clmul n a b ^^^ clmul n a' b := by
  induction n with
  | zero => simp [clmul]
  | succ n ih =>
    rw [clmul, clmul, clmul, ih, Nat.testBit_xor, ite_bxor]
    ac_rfl

theorem clmul_xor_right (n a b b' : Nat) : clmul n a (b ^^^ b') = clmul n a b ^^^ clmul n a b' := by
  induction n with
  | zero => simp [clmul]
  | succ n ih =>
    rw [clmul, clmul, clmul, ih, Nat.shiftLeft_xor_distrib]
    cases a.testBit n
    · simp
    · simp only [ite_true]
      ac_rfl

theorem reduceFrom_xor (k p q : Nat) : reduceFrom k (p ^^^ q) = reduceFrom k p ^^^ reduceFrom k q := by
  induction k generalizing p q with
  | zero => rfl
  | succ k ih =>
    simp only [reduceFrom]
    rw [ite_xor_eq, ite_xor_eq, ite_xor_eq, ← ih, Nat.testBit_xor, ite_bxor]
    congr 1
    ac_rfl

theorem gmul_add_left (b : Nat) : Additive fun a => gmul a b := fun p q => by
  simp only [gmul, clmul_xor_left, reduceFrom_xor]

theorem gmul_xor_left' (a a' b : Nat) : gmul (a ^^^ a') b = gmul a b ^^^ gmul a' b := gmul_add_left b a a'

theorem gmul_add_right (a : Nat) : Additive (gmul a) := fun p q => by
  simp only [gmul, clmul_xor_right, reduceFrom_xor]

/-! ## Bounds -/

theorem shiftLeft_lt_two_pow (b m n : Nat) (hb : b < 2 ^ m) : b <<< n < 2 ^ (m + n) := by
  rw [Nat.shiftLeft_eq, Nat.pow_add]
  exact Nat.mul_lt_mul_of_pos_right hb (Nat.two_pow_pos n)

theorem clmul_lt_two_pow (n a b : Nat) (hb : b < 2 ^ 128) : clmul n a b < 2 ^ (n + 127) := by
  induction n with
  | zero => rw [clmul]; exact Nat.two_pow_pos _
  | succ n ih =>
    rw [clmul]
    apply Nat.xor_lt_two_pow
    · exact Nat.lt_of_lt_of_le ih (Nat.pow_le_pow_right (by decide) (by omega))
    · split
      · rw [show n + 1 + 127 = 128 + n by omega]
        exact shiftLeft_lt_two_pow b 128 n hb
      · exact Nat.two_pow_pos _

theorem poly_testBit_128 : poly.testBit 128 = true := by decide

theorem poly_lt : poly < 2 ^ 129 := by decide

theorem reduceFrom_lt (k p : Nat) (hp : p < 2 ^ (128 + k)) : reduceFrom k p < 2 ^ 128 := by
  induction k generalizing p with
  | zero => exact hp
  | succ k ih =>
    rw [reduceFrom]
    apply ih
    apply Nat.lt_pow_two_of_testBit
    intro i hi
    have hp' : ∀ j, 128 + k + 1 ≤ j → p.testBit j = false := fun j hj =>
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hp (Nat.pow_le_pow_right (by decide) (by omega)))
    by_cases ht : p.testBit (128 + k) = true
    · simp only [ht, ↓reduceIte]
      rw [Nat.testBit_xor, Nat.testBit_shiftLeft]
      by_cases hie : i = 128 + k
      · subst hie
        rw [ht, show 128 + k - k = 128 by omega, poly_testBit_128]
        simp
      · rw [hp' i (by omega), show poly.testBit (i - k) = false from
          Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le poly_lt (Nat.pow_le_pow_right (by decide) (by omega)))]
        simp
    · simp only [ht, Bool.false_eq_true, ↓reduceIte]
      by_cases hie : i = 128 + k
      · subst hie; simpa using ht
      · exact hp' i (by omega)

theorem gmul_lt (a b : Nat) (hb : b < 2 ^ 128) : gmul a b < 2 ^ 128 :=
  reduceFrom_lt 127 _ (clmul_lt_two_pow 128 a b hb)

theorem reduceFrom_small (k p : Nat) (hp : p < 2 ^ 128) : reduceFrom k p = p := by
  induction k with
  | zero => rfl
  | succ k ih =>
    have : p.testBit (128 + k) = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hp (Nat.pow_le_pow_right (by decide) (by omega)))
    simp only [reduceFrom, this, Bool.false_eq_true, ↓reduceIte, ih]

/-! ## Monomials: multiplication by `x` modulo the field polynomial -/

/-- `p • x` for `p < 2^128`. -/
def mulX (p : Nat) : Nat := (p <<< 1) ^^^ (if p.testBit 127 then poly else 0)

/-- `p • x^n`. -/
def mulXn : Nat → Nat → Nat
  | 0, p => p
  | n + 1, p => mulX (mulXn n p)

theorem mulX_add : Additive mulX := fun p q => by
  rw [mulX, mulX, mulX, Nat.shiftLeft_xor_distrib, Nat.testBit_xor, ite_bxor]
  ac_rfl

theorem mulXn_add_right (n : Nat) : Additive (mulXn n) := by
  induction n with
  | zero => exact fun _ _ => rfl
  | succ n ih => exact fun p q => by rw [mulXn, mulXn, mulXn, ih, mulX_add]

theorem mulXn_add (m n p : Nat) : mulXn (m + n) p = mulXn m (mulXn n p) := by
  induction m with
  | zero => rw [Nat.zero_add]; rfl
  | succ m ih => rw [show m + 1 + n = (m + n) + 1 by omega, mulXn, ih, mulXn]

/-- The reduced monomials `x^n`, `n < 255` (the degrees a product of two 128-bit operands reaches). -/
theorem reduceFrom_two_pow : ∀ n, n < 255 → reduceFrom 127 (2 ^ n) = mulXn n 1 := by
  decide +kernel

theorem mulXn_one (j : Nat) (hj : j < 128) : mulXn j 1 = 2 ^ j := by
  rw [← reduceFrom_two_pow j (by omega), reduceFrom_small _ _ (Nat.pow_lt_pow_right (by decide) hj)]

theorem two_pow_lt (i : Nat) (hi : i < 128) : 2 ^ i < 2 ^ 128 := Nat.pow_lt_pow_right (by decide) hi

theorem clmul_two_pow (n i x : Nat) : clmul n (2 ^ i) x = if i < n then x <<< i else 0 := by
  induction n with
  | zero => simp [clmul]
  | succ n ih =>
    rw [clmul, ih, Nat.testBit_two_pow]
    rcases Nat.lt_trichotomy i n with h | rfl | h
    · simp [h, show i ≠ n by omega, show i < n + 1 by omega]
    · simp
    · simp [show ¬ i < n by omega, show i ≠ n by omega, show ¬ i < n + 1 by omega]

theorem gmul_two_pow_left (i x : Nat) (hi : i < 128) : gmul (2 ^ i) x = reduceFrom 127 (x <<< i) := by
  rw [gmul, clmul_two_pow]
  simp only [hi, ↓reduceIte]

theorem gmul_two_pow_two_pow (i j : Nat) (hi : i < 128) : gmul (2 ^ i) (2 ^ j) = reduceFrom 127 (2 ^ (i + j)) := by
  rw [gmul_two_pow_left i _ hi, Nat.shiftLeft_eq, ← Nat.pow_add, Nat.add_comm j i]

/-- Algorithm 1's view: `x^i • y` is `y` multiplied by `x` `i` times. -/
theorem gmul_two_pow_mulXn (i x : Nat) (hi : i < 128) (hx : x < 2 ^ 128) : gmul (2 ^ i) x = mulXn i x := by
  refine additive_ext (gmul_add_right _) (mulXn_add_right i) 128 (fun j hj => ?_) x hx
  rw [gmul_two_pow_two_pow i j hi, reduceFrom_two_pow _ (by omega), mulXn_add, mulXn_one j hj]

/-! ## The field laws -/

theorem gmul_comm (a b : Nat) (ha : a < 2 ^ 128) (hb : b < 2 ^ 128) : gmul a b = gmul b a := by
  refine additive_ext (gmul_add_left b) (gmul_add_right b) 128 (fun i hi => ?_) a ha
  refine additive_ext (gmul_add_right _) (gmul_add_left _) 128 (fun j hj => ?_) b hb
  rw [gmul_two_pow_two_pow i j hi, gmul_two_pow_two_pow j i hj, Nat.add_comm]

theorem gmul_assoc (a b c : Nat) (ha : a < 2 ^ 128) (hb : b < 2 ^ 128) (hc : c < 2 ^ 128) :
    gmul (gmul a b) c = gmul a (gmul b c) := by
  refine additive_ext ((gmul_add_left c).comp (gmul_add_left b)) (gmul_add_left _) 128
    (fun i hi => ?_) a ha
  refine additive_ext ((gmul_add_left c).comp (gmul_add_right _)) ((gmul_add_right _).comp (gmul_add_left c))
    128 (fun j hj => ?_) b hb
  refine additive_ext (gmul_add_right _) ((gmul_add_right _).comp (gmul_add_right _)) 128
    (fun k hk => ?_) c hc
  have hij := gmul_lt (2 ^ i) (2 ^ j) (two_pow_lt j hj)
  have hjk := gmul_lt (2 ^ j) (2 ^ k) (two_pow_lt k hk)
  rw [gmul_comm _ _ hij (two_pow_lt k hk), gmul_two_pow_mulXn k _ hk hij, gmul_two_pow_mulXn i _ hi hjk,
    gmul_two_pow_two_pow i j hi, gmul_two_pow_two_pow j k hj, reduceFrom_two_pow _ (by omega),
    reduceFrom_two_pow _ (by omega), ← mulXn_add, ← mulXn_add, Nat.add_comm k, Nat.add_assoc]

set_option linter.unusedVariables false in
theorem gmul_xor_left (a a' b : Nat) (ha : a < 2 ^ 128) (ha' : a' < 2 ^ 128) (hb : b < 2 ^ 128) :
    gmul (a ^^^ a') b = gmul a b ^^^ gmul a' b :=
  gmul_add_left b a a'

set_option linter.unusedVariables false in
theorem gmul_xor_right (a b b' : Nat) (ha : a < 2 ^ 128) (hb : b < 2 ^ 128) (hb' : b' < 2 ^ 128) :
    gmul a (b ^^^ b') = gmul a b ^^^ gmul a b' :=
  gmul_add_right a b b'

theorem gmul_zero_left (b : Nat) : gmul 0 b = 0 := (gmul_add_left b).map_zero

theorem gmul_zero_right (a : Nat) : gmul a 0 = 0 := (gmul_add_right a).map_zero

theorem gmul_one_left (b : Nat) (hb : b < 2 ^ 128) : gmul 1 b = b := by
  rw [show (1 : Nat) = 2 ^ 0 from rfl, gmul_two_pow_left 0 b (by decide), Nat.shiftLeft_zero,
    reduceFrom_small _ _ hb]

theorem gmul_one_right (a : Nat) (ha : a < 2 ^ 128) : gmul a 1 = a := by
  rw [gmul_comm a 1 ha (by decide), gmul_one_left a ha]

/-- `gmul` reads only the low 128 bits of its left operand. -/
theorem gmul_mod_left (a b : Nat) : gmul (a % 2 ^ 128) b = gmul a b := by
  have : ∀ n, n ≤ 128 → clmul n (a % 2 ^ 128) b = clmul n a b := by
    intro n hn
    induction n with
    | zero => rfl
    | succ n ih => rw [clmul, clmul, ih (by omega), Nat.testBit_mod_two_pow]; simp [show n < 128 by omega]
  rw [gmul, gmul, this 128 (Nat.le_refl _)]

/-- Associativity with an unbounded left operand. -/
theorem gmul_assoc' (a b c : Nat) (hb : b < 2 ^ 128) (hc : c < 2 ^ 128) :
    gmul (gmul a b) c = gmul a (gmul b c) := by
  rw [← gmul_mod_left a b, ← gmul_mod_left a (gmul b c)]
  exact gmul_assoc _ _ _ (Nat.mod_lt _ (Nat.two_pow_pos _)) hb hc

/-! ## Powers -/

theorem gpow_lt (h n : Nat) (hh : h < 2 ^ 128) : gpow h n < 2 ^ 128 := by
  induction n with
  | zero => show 1 < 2 ^ 128; decide
  | succ n _ => exact gmul_lt _ _ hh

theorem gpow_one (h : Nat) (hh : h < 2 ^ 128) : gpow h 1 = h := by
  rw [gpow, gpow, gmul_one_left h hh]

theorem gpow_add (h m n : Nat) (hh : h < 2 ^ 128) : gpow h (m + n) = gmul (gpow h m) (gpow h n) := by
  induction n with
  | zero => rw [Nat.add_zero, gpow, gmul_one_right _ (gpow_lt h m hh)]
  | succ n ih => rw [← Nat.add_assoc, gpow, gpow, ih, gmul_assoc _ _ _ (gpow_lt h m hh) (gpow_lt h n hh) hh]

/-! ## XOR sums -/

/-- `f 0 ⊕ .. ⊕ f (n - 1)`. -/
def xsum : Nat → (Nat → Nat) → Nat
  | 0, _ => 0
  | n + 1, f => xsum n f ^^^ f n

theorem xsum_congr {n : Nat} {f g : Nat → Nat} (h : ∀ i, i < n → f i = g i) : xsum n f = xsum n g := by
  induction n with
  | zero => rfl
  | succ n ih => rw [xsum, xsum, ih fun i hi => h i (by omega), h n (by omega)]

theorem xsum_eq_zero {n : Nat} {f : Nat → Nat} (h : ∀ i, i < n → f i = 0) : xsum n f = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => rw [xsum, ih fun i hi => h i (by omega), h n (by omega), Nat.xor_self]

theorem xsum_add (m n : Nat) (f : Nat → Nat) : xsum (m + n) f = xsum m f ^^^ xsum n fun i => f (m + i) := by
  induction n with
  | zero => rw [Nat.add_zero, xsum, Nat.xor_zero]
  | succ n ih => rw [← Nat.add_assoc, xsum, ih, xsum, Nat.xor_assoc]

theorem Additive.map_xsum {f : Nat → Nat} (hf : Additive f) (n : Nat) (g : Nat → Nat) :
    f (xsum n g) = xsum n fun i => f (g i) := by
  induction n with
  | zero => exact hf.map_zero
  | succ n ih => rw [xsum, hf, ih, xsum]

theorem xsum_lt {n m : Nat} {f : Nat → Nat} (h : ∀ i, i < n → f i < 2 ^ m) : xsum n f < 2 ^ m := by
  induction n with
  | zero => exact Nat.two_pow_pos m
  | succ n ih => exact Nat.xor_lt_two_pow (ih fun i hi => h i (by omega)) (h n (by omega))

/-! ## GHASH as a polynomial in `H` -/

/-- `Σ_(1 ≤ j ≤ N) c j • h^j`. -/
def powSum (h : Nat) (c : Nat → Nat) (N : Nat) : Nat := xsum N fun j => gmul (c (j + 1)) (gpow h (j + 1))

theorem innerV_eq (h K g : Nat) (c : Nat → Nat) (r acc : Nat) :
    innerV h K g c r acc = acc ^^^ xsum r fun s => gmul (c (K * g + s + 1)) (gpow h (s + 1)) := by
  induction r generalizing acc with
  | zero => rw [innerV, xsum, Nat.xor_zero]
  | succ r ih =>
    rw [innerV, ih, xsum]
    ac_rfl

theorem innerV_lt (h K g : Nat) (c : Nat → Nat) (hh : h < 2 ^ 128) : innerV h K g c K 0 < 2 ^ 128 := by
  rw [innerV_eq, Nat.zero_xor]
  exact xsum_lt fun s _ => gmul_lt _ _ (gpow_lt h _ hh)

/-- Group `g` shifted to its place: `(Σ_(1 ≤ r ≤ K) c (K g + r) • h^r) • h^(K g)`. -/
theorem innerV_shift (h K g : Nat) (c : Nat → Nat) (hh : h < 2 ^ 128) :
    gmul (innerV h K g c K 0) (gpow h (K * g)) =
      xsum K fun i => gmul (c (K * g + i + 1)) (gpow h (K * g + i + 1)) := by
  rw [innerV_eq, Nat.zero_xor, (gmul_add_left _).map_xsum]
  refine xsum_congr fun s _ => ?_
  rw [gmul_assoc' _ _ _ (gpow_lt h _ hh) (gpow_lt h _ hh), ← gpow_add h _ _ hh,
    show s + 1 + K * g = K * g + s + 1 by omega]

theorem hornerV_eq (h K : Nat) (c : Nat → Nat) (hh : h < 2 ^ 128) (g acc : Nat) (hacc : acc < 2 ^ 128) :
    hornerV h K c g acc = gmul acc (gpow h (K * g)) ^^^ powSum h c (K * g) := by
  induction g generalizing acc with
  | zero =>
    rw [hornerV, Nat.mul_zero, gpow, gmul_one_right _ hacc, powSum, xsum, Nat.xor_zero]
  | succ g ih =>
    rw [hornerV, ih _ (Nat.xor_lt_two_pow (gmul_lt _ _ (gpow_lt h K hh)) (innerV_lt h K g c hh)),
      gmul_xor_left', innerV_shift h K g c hh, gmul_assoc' _ _ _ (gpow_lt h K hh) (gpow_lt h _ hh),
      ← gpow_add h _ _ hh, show K + K * g = K * (g + 1) by rw [Nat.mul_succ, Nat.add_comm],
      powSum, powSum, show K * (g + 1) = K * g + K by rw [Nat.mul_succ], xsum_add, Nat.xor_assoc,
      Nat.xor_comm (xsum K _)]

theorem ghashV_eq_powSum (h K : Nat) (c : Nat → Nat) (hh : h < 2 ^ 128) (G : Nat) :
    ghashV h K c G = powSum h c (K * G) := by
  cases G with
  | zero => rw [ghashV, Nat.mul_zero, powSum, xsum]
  | succ G =>
    rw [ghashV, hornerV_eq h K c hh G _ (innerV_lt h K G c hh), innerV_shift h K G c hh,
      powSum, powSum, show K * (G + 1) = K * G + K by rw [Nat.mul_succ], xsum_add, Nat.xor_comm]

theorem getD_append_singleton_lt (l : List Nat) (x j : Nat) (hj : j < l.length) :
    (l ++ [x]).getD j 0 = l.getD j 0 := by
  rw [List.getD_eq_getElem?_getD, List.getElem?_append_left hj, ← List.getD_eq_getElem?_getD]

theorem getD_append_singleton_length (l : List Nat) (x : Nat) : (l ++ [x]).getD l.length 0 = x := by
  rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
  rfl

/-- Algorithm 2 from any starting `y`: block `i` of `m` (from 0) gets `h^(m - i)`. -/
theorem foldl_ghash (h : Nat) (hh : h < 2 ^ 128) (xs : List Nat) (y : Nat) (hy : y < 2 ^ 128) :
    xs.foldl (fun y x => gmul (y ^^^ x) h) y =
      gmul y (gpow h xs.length) ^^^ xsum xs.length fun j => gmul (xs.reverse.getD j 0) (gpow h (j + 1)) := by
  induction xs generalizing y with
  | nil => rw [List.foldl, List.length_nil, gpow, gmul_one_right _ hy, xsum, Nat.xor_zero]
  | cons x xs ih =>
    rw [List.foldl, ih _ (gmul_lt _ _ hh), gmul_assoc' _ _ _ hh (gpow_lt h _ hh),
      show gmul h (gpow h xs.length) = gpow h (xs.length + 1) by
        rw [Nat.add_comm, gpow_add h 1 _ hh, gpow_one h hh],
      List.length_cons, gmul_xor_left']
    have e1 : (xsum xs.length fun j => gmul ((x :: xs).reverse.getD j 0) (gpow h (j + 1))) =
        xsum xs.length fun j => gmul (xs.reverse.getD j 0) (gpow h (j + 1)) :=
      xsum_congr fun j hj => by
        rw [List.reverse_cons, getD_append_singleton_lt _ _ _ (by rw [List.length_reverse]; exact hj)]
    have e2 : (x :: xs).reverse.getD xs.length 0 = x := by
      have := getD_append_singleton_length xs.reverse x
      rw [List.length_reverse] at this
      rw [List.reverse_cons, this]
    simp only [xsum]
    rw [e1, e2]
    ac_rfl

set_option linter.unusedVariables false in
/-- The response check's evaluation order is GHASH: the blocks reversed (`c j` is block
`m + 1 - j`, zero past the list), `K` powers, `G` groups of `K`. -/
theorem ghashV_eq_ghash (h K G : Nat) (xs : List Nat) (hh : h < 2 ^ 128) (hK : 0 < K)
    (hxs : ∀ x ∈ xs, x < 2 ^ 128) (hlen : xs.length ≤ K * G) :
    ghashV h K (fun j => xs.reverse.getD (j - 1) 0) G = ghash h xs := by
  rw [ghashV_eq_powSum h K _ hh G, ghash, foldl_ghash h hh xs 0 (Nat.two_pow_pos _), gmul_zero_left,
    Nat.zero_xor, powSum, show K * G = xs.length + (K * G - xs.length) by omega, xsum_add,
    xsum_eq_zero (n := K * G - xs.length) (fun i _ => ?_), Nat.xor_zero]
  · exact xsum_congr fun j _ => by simp only [Nat.add_sub_cancel]
  · simp only [Nat.add_sub_cancel]
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by simp), Option.getD_none, gmul_zero_left]

end PqTlsn.Spec.Gf128
